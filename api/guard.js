// One endpoint for the protection service: /api/guard?a=<action>
import { Guard, GuardError, cleanIP, sha, sourceOf } from '../guard/core.js';
import { getStore } from '../guard/store.js';
import { verifySite } from '../guard/verify.js';
import { readJSON, send } from './_shared.js';

// On Vercel these headers are set by the platform and cannot be faked by the visitor.
export const visitorIP = req => { const h = req.headers; return cleanIP(process.env.VERCEL ? h['x-real-ip'] || String(h['x-forwarded-for']).split(',')[0] : req.socket.remoteAddress); };
const forbidden = o => o && typeof o === 'object' && Object.keys(o).some(k => /pass(word|wd)?|pwd|otp|pin|card|cvv/i.test(k) && !/^path$/i.test(k));

export default async function handler(req, res) {
  try {
    const store = getStore(), q = new URL(req.url, 'http://x').searchParams, a = q.get('a');
    if (a === 'status') return send(res, 200, { ready: !!store });
    if (!store) return send(res, 503, { error: 'Storage is not connected yet, so real sites cannot be protected.', code: 'no_storage' });
    const g = new Guard(store), key = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (a === 'state') return send(res, 200, await g.state(await g.auth(q.get('site'), key, 'dash')));
    if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return send(res, 405, { error: 'Use POST.' }); }
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Send JSON.' });
    let b; try { b = await readJSON(req, 20_000); } catch { return send(res, 400, { error: 'Body must be valid JSON.' }); }
    if (!b || typeof b !== 'object') return send(res, 400, { error: 'Body must be an object.' });

    if (a === 'create') {
      const k = `g:new:${sha(sourceOf(visitorIP(req))).slice(0, 20)}`, [n] = await store.run([['INCR', k], ['EXPIRE', k, 3600]]);
      if (n > 10) return send(res, 429, { error: 'Too many new sites from this connection. Try again in an hour.' });
      return send(res, 201, await g.create(b));
    }
    if (a === 'test-login') return testLogin(g, req, res, b);
    if (a === 'check' || a === 'report') {
      if (forbidden(b)) return send(res, 422, { error: 'Never send passwords, codes or card data to NetSentinel.' });
      const s = await g.auth(b.site, key, 'secret'); delete b.test;
      return send(res, 200, await g[a](s, b));
    }
    const s = await g.auth(b.site, key, 'dash');
    if (a === 'verify') { const ok = s.verified === '1' || await verifySite(s.url, s.verify); if (ok) await g.setVerified(s); return ok ? send(res, 200, { verified: true }) : send(res, 422, { error: 'The code was not found on the site yet.' }); }
    if (a === 'act') { await g.act(s, b); return send(res, 200, { ok: true }); }
    send(res, 404, { error: 'Unknown action' });
  } catch (e) {
    if (e instanceof GuardError) return send(res, e.status, { error: e.message });
    console.error('guard:', e.message); send(res, 500, { error: 'Something went wrong. Try again.' });
  }
}

// A working login page for trying the protection with real visitors. Its only account is public on purpose.
async function testLogin(g, req, res, b) {
  const s = await g.site(b.site); if (s.test !== '1') return send(res, 403, { error: 'The test page is turned off for this site.' });
  const username = typeof b.username === 'string' ? b.username.slice(0, 100) : '', e = { ip: visitorIP(req), username, ua: req.headers['user-agent'] || '', path: '/test-login', test: true };
  if (!username) return send(res, 422, { error: 'Enter a username.' });
  const c = await g.check(s, e); if (!c.allow) return blocked(res, c);
  const success = username.trim().toLowerCase() === 'student@test.com' && b.password === 'Shaden123';
  const r = await g.report(s, { ...e, success }); if (!r.allow) return blocked(res, r);
  send(res, success ? 200 : 401, success ? { ok: true } : { error: 'Wrong username or password.' });
}
function blocked(res, c) { res.setHeader('Retry-After', c.retryAfter); send(res, 403, { error: 'You are blocked by NetSentinel AI.', reason: c.reason, minutes: Math.ceil(c.retryAfter / 60) }); }
