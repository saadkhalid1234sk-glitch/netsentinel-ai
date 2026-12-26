// NetSentinel AI for Node.js 18 or newer. No dependencies.
// It sends the IP address, page, browser name, username and result. It never sends passwords.
// If NetSentinel cannot be reached, visitors are let through, so your login keeps working.
const ODD = /\.env|\.git(\/|$)|wp-login|xmlrpc|phpmyadmin|\.aws|etc\/passwd|\.\.\/|union.+select|<script/i;
export function netsentinel({ site, secret, endpoint = 'https://netsentinel-ai-kohl.vercel.app/api/guard', timeout = 2000 }) {
  if (!site || !secret) throw new Error('NetSentinel needs site and secret');
  const call = async (a, body) => {
    try {
      const r = await fetch(`${endpoint}?a=${a}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secret}` }, body: JSON.stringify({ site, ...body }), signal: AbortSignal.timeout(timeout) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.status); return await r.json();
    } catch (e) { console.warn('NetSentinel:', e.message); return { allow: true, action: 'unreachable' }; }
  };
  const check = ({ ip, username, path, ua }) => call('check', { ip, username, path, ua });
  const report = ({ ip, username, path, ua, success }) => call('report', { ip, username, path, ua, success: !!success });
  const deny = (res, r) => { res.statusCode = 403; res.setHeader('Content-Type', 'text/plain; charset=utf-8'); if (r.retryAfter) res.setHeader('Retry-After', String(r.retryAfter)); res.end('Too many suspicious attempts. Try again later.'); };

  // Express middleware. Put it after express.json() / express.urlencoded() and before your routes.
  // Behind a proxy, set app.set('trust proxy', ...) correctly, because req.ip decides who gets blocked.
  const express = ({ loginPath = '/login', usernameField = 'username', everyPage = false, isSuccess } = {}) => async (req, res, next) => {
    const path = req.originalUrl || req.url, login = req.method === 'POST' && path.split('?')[0].replace(/\/$/, '') === loginPath;
    if (!login && !everyPage && !ODD.test(path)) return next();
    const info = { ip: req.ip, ua: req.headers['user-agent'] || '', path: path.split('?')[0], username: login ? String(req.body?.[usernameField] ?? '') : undefined };
    if (!login) info.path = path.slice(0, 200);
    const r = await check(info); if (!r.allow) return deny(res, r);
    if (login) res.on('finish', () => {
      const back = String(res.getHeader('location') || '').includes(loginPath);
      report({ ...info, success: isSuccess ? isSuccess(req, res) : res.statusCode < 400 && !back });
    });
    next();
  };
  return { check, report, express };
}
