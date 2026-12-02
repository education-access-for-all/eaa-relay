'use strict';
// EAA relay: streams public PDFs for two cases only: (1) oms.bdu.ac.in, whose server sends an incomplete certificate chain; (2) web.archive.org captures, as a fallback when the direct fetch is slow.
// Full TLS verification stays ON (hostname + expiry + chain). Only one public intermediate is added for that host's agent.
// No storage, no logging of URLs or bodies, redirects only within web.archive.org capture paths (max 4, each re-checked) and none for oms.bdu.ac.in, PDF magic check, byte cap.
const { Transform } = require('stream');
const http = require('http'), https = require('https'), tls = require('tls'), dns = require('dns'), net = require('net'), fs = require('fs'), crypto = require('crypto'), path = require('path');
const HOST = 'oms.bdu.ac.in', ARCH_HOST = 'web.archive.org';
const ARCH_PATH = /^\/web\/[0-9]{1,14}(?:id_|if_|im_|js_|cs_)?\/https?:\/\/[A-Za-z0-9.-]{3,100}(?::[0-9]{1,5})?\//;
const PIN_SHA256 = 'BB:32:09:85:26:6F:61:C5:D1:82:72:4F:15:CE:C4:28:A6:98:ED:71:26:2B:4E:09:7C:B1:1A:ED:8A:41:AA:E6';
const PIN_NOT_AFTER = '2032-06-01T23:59:59Z'; // RapidSSL G5 TLS RSA4096 SHA384 2022 CA1 (DigiCert), expires 2032-06-01
const CAP = 300 * 1024 * 1024, MAXCONC = 4, CONNECT_MS = 10000, IDLE_MS = 20000, ARCH_IDLE_MS = 40000;
const KEY = Buffer.from(process.env.RELAY_KEY || '', 'utf8');
if (KEY.length < 32) { console.error('RELAY_KEY must be at least 32 bytes'); process.exit(1); }
const pem = fs.readFileSync(path.join(__dirname, 'rapidssl-g5-intermediate.pem'), 'utf8');
const x = new crypto.X509Certificate(pem);
if (x.fingerprint256 !== PIN_SHA256) { console.error('pinned intermediate fingerprint mismatch'); process.exit(1); }
if (Date.parse(x.validTo) < Date.now()) { console.error('pinned intermediate expired'); process.exit(1); }
const agent = new https.Agent({ ca: tls.rootCertificates.concat([pem]), rejectUnauthorized: true, keepAlive: false, maxSockets: MAXCONC });
const agentA = new https.Agent({ rejectUnauthorized: true, keepAlive: false, maxSockets: MAXCONC });
const isPrivate = (ip) => {
  if (net.isIPv4(ip)) { const p = ip.split('.').map(Number); return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] >= 224; }
  const s = ip.toLowerCase(); return s === '::1' || s === '::' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe80') || s.startsWith('::ffff:');
};
const safeLookup = (host, opts, cb) => dns.lookup(host, { all: true }, (err, addrs) => {
  if (err) return cb(err);
  const ok = addrs.filter(a => !isPrivate(a.address));
  if (!ok.length || ok.length !== addrs.length) return cb(new Error('blocked'));
  if (opts && opts.all) return cb(null, ok);
  cb(null, ok[0].address, ok[0].family);
});
const eqKey = (h) => { const b = Buffer.from(h || '', 'utf8'); const a = crypto.createHash('sha256').update(b).digest(), c = crypto.createHash('sha256').update(KEY).digest(); return crypto.timingSafeEqual(a, c) && b.length === KEY.length; };
const nf = (res) => { res.writeHead(404, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }); res.end('Not found'); };
const bad = (res, c, code) => { console.log('relay-result', c, code || 502); if (res.headersSent) { res.destroy(); return; } res.writeHead(code || 502, { 'Content-Type': 'text/plain', 'X-Upstream': c, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }); res.end('File not available right now'); };
let active = 0;
http.createServer((req, res) => {
  let u; try { u = new URL(req.url, 'http://x'); } catch (e) { return nf(res); }
  if (u.pathname !== '/dl' || (req.method !== 'GET' && req.method !== 'HEAD') || !eqKey(req.headers['x-relay-key'])) return nf(res);
  let t; try { t = new URL(u.searchParams.get('u') || ''); } catch (e) { return bad(res, 'badurl', 400); }
  const th = t.hostname.toLowerCase();
  const isArch = th === ARCH_HOST;
  if (t.protocol !== 'https:' || (th !== HOST && !isArch) || t.port || t.username || t.password || t.href.length > 900) return bad(res, 'notallowed', 403);
  if (isArch ? !ARCH_PATH.test(t.pathname) : !t.pathname.toLowerCase().endsWith('.pdf')) return bad(res, 'notallowed', 403);
  if (active >= MAXCONC) { res.writeHead(503, { 'Retry-After': '5', 'Content-Type': 'text/plain', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }); return res.end('Busy'); }
  const hdr = { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36', 'Accept': 'application/pdf,*/*;q=0.8', 'Accept-Encoding': 'identity', 'Referer': t.origin + '/' };
  const rg = req.headers['range'] || ''; if (/^bytes=[0-9]{1,10}-[0-9]{0,10}$/.test(rg)) hdr['Range'] = rg;
  active++; let done = false; const fin = () => { if (!done) { done = true; active--; } };
  res.on('close', fin);
  let cur = null; // current upstream request, so a client disconnect stops it
  req.on('close', () => { if (cur) cur.destroy(); });
  const idle = isArch ? ARCH_IDLE_MS : IDLE_MS;
  const fetchOne = (tt, hops) => {
    const ur = https.request({ host: tt.hostname.toLowerCase(), servername: tt.hostname.toLowerCase(), path: tt.pathname + tt.search, method: req.method, headers: hdr, agent: isArch ? agentA : agent, lookup: safeLookup, timeout: idle }, (r) => {
      if (r.statusCode >= 300 && r.statusCode < 400 && isArch) {
        r.resume();
        let nx; try { nx = new URL(r.headers['location'] || '', tt); } catch (e) { return bad(res, 'badredirect', 403); }
        if (hops >= 4 || nx.protocol !== 'https:' || nx.hostname.toLowerCase() !== ARCH_HOST || nx.port || nx.username || nx.password || !ARCH_PATH.test(nx.pathname) || nx.href.length > 900) return bad(res, 'badredirect', 403);
        return fetchOne(nx, hops + 1);
      }
      if (r.statusCode !== 200 && r.statusCode !== 206) { r.resume(); return bad(res, r.statusCode >= 500 ? 'server' : (r.statusCode === 404 ? 'missing' : (r.statusCode === 429 ? 'throttled' : 'refused'))); }
      const ct = String(r.headers['content-type'] || '').toLowerCase();
      if (/^(text\/(html|plain|javascript|xml)|application\/(json|javascript|xml))/.test(ct)) { r.resume(); return bad(res, 'notpdf'); }
      const cl = r.headers['content-length']; if (cl && /^[0-9]{1,12}$/.test(cl) && parseInt(cl, 10) > CAP) { r.resume(); return bad(res, 'toolarge', 413); }
      const wantPdf = !isArch || /\.pdf(?:[?#]|$)/i.test(tt.pathname + tt.search) || ct.indexOf('application/pdf') >= 0;
      const out = { 'Content-Type': wantPdf ? 'application/pdf' : (ct.split(';')[0] || 'application/octet-stream'), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
      if (cl && /^[0-9]{1,12}$/.test(cl) && !r.headers['content-encoding']) out['Content-Length'] = cl;
      const cr = r.headers['content-range'] || ''; if (r.statusCode === 206) { if (!/^bytes [0-9]+-[0-9]+\/[0-9]+$/.test(cr)) { r.resume(); return bad(res, 'badrange'); } out['Content-Range'] = cr; }
      if (r.headers['accept-ranges']) out['Accept-Ranges'] = r.headers['accept-ranges'];
      if (req.method === 'HEAD') { res.writeHead(r.statusCode, out); r.resume(); return res.end(); }
      const skipChk = !wantPdf || (r.statusCode === 206 && !/^bytes 0-/.test(cr));
      let sent = 0;
      let first = !skipChk, pend = Buffer.alloc(0), started = false;
      const go = () => { if (!started) { started = true; res.writeHead(r.statusCode, out); } };
      const tr = new Transform({ transform(c, enc, cb) {
        sent += c.length; if (sent > CAP) return cb(new Error('cap'));
        if (first) {
          pend = Buffer.concat([pend, c]);
          if (pend.subarray(0, 1024).toString('latin1').indexOf('%PDF-') < 0) { if (pend.length >= 1024) return cb(new Error('notpdf')); return cb(); }
          first = false; c = pend; pend = Buffer.alloc(0);
        }
        go(); cb(null, c);
      }, flush(cb) {
        if (first && pend.length && pend.length < 5 && r.statusCode === 206 && '%PDF-'.startsWith(pend.toString('latin1'))) { go(); this.push(pend); return cb(); }
        if (!started) return cb(new Error('empty'));
        cb();
      } });
      tr.on('error', () => { if (!res.headersSent) bad(res, 'notpdf'); else res.destroy(); r.destroy(); });
      r.on('error', () => { if (!res.headersSent) bad(res, 'unreachable'); else res.destroy(); });
      res.on('close', () => { r.destroy(); });
      r.pipe(tr).pipe(res);
    });
    cur = ur;
    ur.setTimeout(idle, () => { ur.destroy(new Error('timeout')); });
    const ct = setTimeout(() => { if (!ur.socket || ur.socket.connecting) ur.destroy(new Error('connect')); }, CONNECT_MS);
    ur.on('socket', (s) => { s.once('secureConnect', () => clearTimeout(ct)); });
    ur.on('error', (e) => { clearTimeout(ct); console.log('relay-error', String((e && e.code) || (e && e.message) || 'unknown').replace(/[^A-Za-z0-9_ .:-]/g, '').slice(0, 40)); bad(res, 'unreachable'); });
    ur.end();
  };
  fetchOne(t, 0);
}).listen(parseInt(process.env.PORT || '10000', 10), '0.0.0.0');
