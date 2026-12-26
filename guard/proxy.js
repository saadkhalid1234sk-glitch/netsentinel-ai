#!/usr/bin/env node
// Self-hosted protection: stands in front of any website. No change to the website's code.
//   node guard/proxy.js --target http://localhost:8080 --login /login --field email
// Visitors use --port (default 8000). The private dashboard opens on --dashboard (default 4000, this computer only).
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, request as http } from 'node:http';
import { request as https } from 'node:https';
import { parseArgs } from 'node:util';

const { values: o } = parseArgs({ options: { target: { type: 'string' }, login: { type: 'string', default: '/login' }, field: { type: 'string', default: 'username' }, port: { type: 'string', default: '8000' }, dashboard: { type: 'string', default: '4000' }, data: { type: 'string', default: './netsentinel-data' }, 'trust-proxy': { type: 'boolean', default: false }, 'fail-text': { type: 'string' }, protect: { type: 'boolean', default: false } } });
if (!o.target) { console.error('Usage: node guard/proxy.js --target http://localhost:8080 [--login /login] [--field email] [--fail-text "Wrong password"] [--protect] [--trust-proxy]'); process.exit(2); }
process.env.GUARD_DATA = o.data + '.json';
const { Guard, cleanIP } = await import('./core.js'), { getStore } = await import('./store.js'), { app } = await import('../scripts/dev-server.js');
const target = new URL(o.target), send = target.protocol === 'https:' ? https : http, store = getStore(), g = new Guard(store, { perMinute: 600 });   // pictures and scripts count too, so allow more

const keyFile = o.data + '.key'; let keys;
if (existsSync(keyFile)) keys = JSON.parse(readFileSync(keyFile, 'utf8'));
else { keys = await g.create({ url: target.origin }); await g.setVerified({ id: keys.id }); await g.act(await g.site(keys.id), { action: 'test', value: false }); writeFileSync(keyFile, JSON.stringify(keys), { mode: 0o600 }); }
if (o.protect) await g.act(await g.site(keys.id), { action: 'mode', value: 'protect' });

const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const visitor = req => { const f = String(req.headers['x-forwarded-for'] || '').split(',').at(-1).trim(); return cleanIP(o['trust-proxy'] && f ? f : req.socket.remoteAddress); };
const headers = (req, ip) => ({ ...Object.fromEntries(Object.entries(req.headers).filter(([k]) => !HOP.has(k))), host: target.host, 'x-forwarded-for': ip, 'x-forwarded-host': req.headers.host || '', 'x-real-ip': ip });
function username(buf, type = '') {
  const t = buf.toString('utf8');
  try {
    if (type.includes('json')) return String(JSON.parse(t)?.[o.field] ?? '');
    if (type.includes('urlencoded')) return new URLSearchParams(t).get(o.field) || '';
    if (type.includes('multipart')) return t.match(new RegExp(`name="${o.field.replace(/[^\w.-]/g, '')}"\\r\\n\\r\\n([^\\r]*)`))?.[1] || '';
  } catch {} return '';
}
const read = (s, max) => new Promise((ok, no) => { const c = []; let n = 0; s.on('data', d => { n += d.length; if (n > max) { no(new Error('too large')); s.destroy(); } else c.push(d); }); s.on('end', () => ok(Buffer.concat(c))); s.on('error', no); });
function deny(res, r) { res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Retry-After': String(r.retryAfter || 900), 'Cache-Control': 'no-store' }); res.end('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Blocked</title><body style="font:18px/1.5 system-ui;max-width:32rem;margin:18vh auto;padding:0 1rem"><h1>You are blocked</h1><p>There were too many suspicious requests from your connection. Try again later, or contact the website owner.</p><p style="color:#52666f">Protected by NetSentinel AI, a product of Shaden</p>'); }

const proxy = createServer(async (req, res) => {
  try {
    const ip = visitor(req), path = req.url.split('?')[0], login = req.method === 'POST' && path.replace(/\/$/, '') === o.login.replace(/\/$/, ''), ua = req.headers['user-agent'] || '';
    let body = null, user; if (login) { body = await read(req, 256_000); user = username(body, req.headers['content-type']); }
    const site = await g.site(keys.id), info = { ip, path: login ? path : req.url, ua, username: user };
    const c = await g.check(site, info); if (!c.allow) return deny(res, c);
    const h = headers(req, ip); if (login) { h['content-length'] = body.length; if (o['fail-text']) h['accept-encoding'] = 'identity'; }
    const up = send(target, { method: req.method, path: req.url, headers: h }, async r => {
      const out = {}; for (const [k, v] of Object.entries(r.headers)) if (!HOP.has(k)) out[k] = v;
      const loc = r.headers.location; if (loc?.startsWith(target.origin)) out.location = loc.slice(target.origin.length) || '/';
      if (out['set-cookie']) out['set-cookie'] = out['set-cookie'].map(x => x.replace(/;\s*domain=[^;]*/i, ''));
      if (!login) { res.writeHead(r.statusCode, out); return r.pipe(res); }
      try {
        const page = await read(r, 5_000_000); out['content-length'] = page.length;
        const success = o['fail-text'] ? !page.includes(o['fail-text']) && r.statusCode < 400 : r.statusCode < 400 && !(loc && new URL(loc, target).pathname.replace(/\/$/, '') === o.login.replace(/\/$/, ''));
        await g.report(site, { ...info, success }); res.writeHead(r.statusCode, out); res.end(page);
      } catch { if (!res.headersSent) res.writeHead(502); res.end(); }
    });
    up.on('error', () => { if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' }); res.end('The website behind NetSentinel is not answering.'); });
    res.on('close', () => up.destroy());
    login ? up.end(body) : req.pipe(up);
  } catch (e) { console.error('proxy:', e.message); if (!res.headersSent) res.writeHead(e.message === 'too large' ? 413 : 500); res.end(); }
});
proxy.on('upgrade', async (req, sock, head) => {      // WebSocket connections
  sock.on('error', () => {});
  try {
    const ip = visitor(req), c = await g.check(await g.site(keys.id), { ip, path: req.url, ua: req.headers['user-agent'] }); if (!c.allow) return sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    const up = send(target, { path: req.url, headers: { ...headers(req, ip), connection: 'Upgrade', upgrade: req.headers.upgrade } });
    up.on('upgrade', (r, s2, h2) => { s2.on('error', () => sock.destroy()); sock.write(`HTTP/1.1 101 Switching Protocols\r\n${Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`); if (h2.length) sock.write(h2); if (head.length) s2.write(head); s2.pipe(sock); sock.pipe(s2); });
    up.on('response', () => sock.destroy()); up.on('error', () => sock.destroy()); up.end();
  } catch { sock.destroy(); }
});
proxy.listen(+o.port, () => console.log(`Protected site:  http://localhost:${o.port}  ->  ${target.origin}`));
app.listen(+o.dashboard, '127.0.0.1', () => console.log(`Dashboard:       http://localhost:${o.dashboard}/#protect/${keys.id}/${keys.dash}\nMode:            ${o.protect ? 'protect' : 'as saved in the dashboard (watch only at first)'}`));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { store.flush?.(); process.exit(0); });
