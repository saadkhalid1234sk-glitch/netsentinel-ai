// Login protection. Decides from real visitor behaviour, never from passwords (it refuses to receive them).
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';

const KEEP = 30 * 86400, MAX_EVENTS = 500, MIN = 60;
export const LIMITS = { pairFails: 5, ipFails: 20, ipUsers: 5, stuffingFails: 8, accountIps: 5, accountFails: 10, perMinute: 120, scans: 3 };
export const RULES = {
  brute_force: { name: 'Password guessing', severity: 'High', technique: 'T1110.001 Password Guessing', advice: ['Ask the account owner to change the password', 'Turn on two-step login for this account'] },
  stuffing: { name: 'Many accounts, one source', severity: 'Critical', technique: 'T1110.004 Credential Stuffing', advice: ['Reset the password of any account that logged in from this source', 'Turn on two-step login for everyone', 'Add a CAPTCHA to the login page'] },
  distributed: { name: 'One account, many sources', severity: 'High', technique: 'T1110 Brute Force', advice: ['Warn the account owner', 'Turn on two-step login for this account'] },
  flood: { name: 'Request flood', severity: 'High', technique: 'T1499 Endpoint Denial of Service', advice: ['Add a rate limit or a service such as Cloudflare in front of the site'] },
  scan: { name: 'Looking for weak points', severity: 'Medium', technique: 'T1595.003 Wordlist Scanning', advice: ['Check that files such as .env and .git are not public'] },
  tool: { name: 'Attack tool', severity: 'High', technique: 'T1595.002 Vulnerability Scanning', advice: ['Check the server log for what this source requested'] },
  manual: { name: 'Blocked by a person', severity: 'Info', technique: '', advice: [] },
};
const SCAN = /(^|\/)(\.env|\.git(\/|$)|wp-login\.php|xmlrpc\.php|wp-config|phpmyadmin|\.aws|id_rsa|etc\/passwd|cgi-bin|vendor\/phpunit)|\.\.\/|union(\s|\+|%20)+select|<script/i;
const TOOL = /sqlmap|nikto|nmap|masscan|hydra|wpscan|acunetix|nessus|dirbuster|gobuster|ffuf|zgrab/i;
const SCRIPT = /curl|wget|python-requests|python-urllib|aiohttp|go-http-client|scrapy|headlesschrome|phantomjs|libwww/i;

export const sha = s => createHash('sha256').update(s).digest('hex');
export const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
export class GuardError extends Error { constructor(status, message) { super(message); this.status = status; } }
const id = n => randomBytes(n).toString('hex');
const obj = a => { if (!Array.isArray(a)) return a || {}; const o = {}; for (let i = 0; i < a.length; i += 2) o[a[i]] = a[i + 1]; return o; };
const text = (v, n) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n) : '';

export function cleanIP(v) {
  let ip = String(v || '').trim(); if (ip.startsWith('::ffff:') && isIP(ip.slice(7)) === 4) ip = ip.slice(7);
  if (!isIP(ip)) throw new GuardError(422, 'ip must be a valid IP address'); return ip.toLowerCase();
}
// One home or phone usually gets a whole IPv6 /64, so count and block that range as one source.
export function sourceOf(ip) {
  if (isIP(ip) !== 6) return ip;
  const [h, t = ''] = ip.split('::'), a = h ? h.split(':') : [], b = t ? t.split(':') : [];
  const full = ip.includes('::') ? [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b] : a;
  return full.slice(0, 4).map(x => parseInt(x, 16).toString(16)).join(':') + '::/64';
}
export function mask(u) {
  const [n, d] = u.split('@'), m = n.length <= 2 ? n[0] + '*' : n.slice(0, 2) + '*'.repeat(Math.min(5, n.length - 2)); return d ? `${m}@${d}` : m;
}
export function cleanURL(v) {
  let u; try { u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`); } catch { throw new GuardError(422, 'Enter a full website address, such as https://example.com'); }
  if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.') && u.hostname !== 'localhost' || u.username) throw new GuardError(422, 'Enter a full website address, such as https://example.com');
  return u.origin;
}

export class Guard {
  constructor(store, { now = () => Date.now(), perMinute = LIMITS.perMinute } = {}) { this.s = store; this.now = now; this.perMinute = perMinute; }

  async create({ url, name }) {
    const site = { id: id(6), url: cleanURL(String(url || '').trim()), name: text(name, 60), created: this.now(), mode: 'watch', verified: 0, test: 1, verify: 'netsentinel-' + id(12), salt: id(16) };
    const secret = 'sk_' + id(24), dash = 'dk_' + id(24);
    await this.s.run([['HSET', `g:${site.id}`, ...Object.entries({ ...site, secret: sha(secret), dash: sha(dash) }).flat()]]);
    return { id: site.id, url: site.url, secret, dash, verify: site.verify };
  }
  async site(sid) {
    if (!/^[0-9a-f]{12}$/.test(String(sid))) throw new GuardError(404, 'No such site');
    const s = obj((await this.s.run([['HGETALL', `g:${sid}`]]))[0]); if (!s.id) throw new GuardError(404, 'No such site'); return s;
  }
  async auth(sid, key, kind) { const s = await this.site(sid); if (!key || !same(sha(String(key)), s[kind])) throw new GuardError(401, 'Wrong key'); return s; }

  // Called before a login (or any request) is handled. Returns { allow, action, reason }.
  async check(s, e) {
    const ip = cleanIP(e.ip), src = sourceOf(ip), k = `g:${s.id}`, path = text(e.path, 200) || '/', ua = text(e.ua, 200), user = this.user(s, e.username);
    const now = this.now(), minute = Math.floor(now / 60000), rate = `${k}:r:${src}:${minute}`;
    const [allowed, ipBlock, pairBlock, hits] = await this.s.run([['HGET', `${k}:allow`, src], ['HGET', `${k}:blocks`, src], user ? ['HGET', `${k}:blocks`, `${src}|${user.hash}`] : ['GET', `${k}:none`], ['INCR', rate], ['EXPIRE', rate, 2 * MIN]]);
    if (allowed) return { allow: true, action: 'allow', reason: 'On the allowlist' };
    for (const raw of [ipBlock, pairBlock]) {
      const b = raw && JSON.parse(raw); if (!b || b.until && b.until <= now) continue;
      const stop = this.enforce(s, e) || b.rule === 'manual' && s.verified === '1';
      await this.log(s, { type: 'blocked', ip, path, ua, user, rule: b.rule, stopped: stop });
      return stop ? { allow: false, action: 'block', reason: RULES[b.rule].name, retryAfter: b.until ? Math.ceil((b.until - now) / 1000) : 86400 } : { allow: true, action: 'would_block', reason: RULES[b.rule].name };
    }
    let hit = null;
    if (TOOL.test(ua)) hit = ['tool', 86400];
    else if (hits > this.perMinute) hit = ['flood', 5 * MIN];
    else if (SCAN.test(this.decode(path))) { const f = `${k}:sc:${src}`, [n] = await this.s.run([['INCR', f], ['EXPIRE', f, 10 * MIN]]); await this.log(s, { type: 'scan', ip, path, ua }); if (n >= LIMITS.scans) hit = ['scan', 86400]; }
    if (hit) return this.stop(s, e, { ip, src, rule: hit[0], secs: hit[1], path, ua, user });
    return { allow: true, action: 'allow' };
  }

  // Called after a login attempt, with its result.
  async report(s, e) {
    const ip = cleanIP(e.ip), src = sourceOf(ip), k = `g:${s.id}`, user = this.user(s, e.username), ua = text(e.ua, 200), path = text(e.path, 200) || '/login';
    if (typeof e.success !== 'boolean') throw new GuardError(422, 'success must be true or false');
    await this.log(s, { type: e.success ? 'login' : 'fail', ip, path, ua, user, script: SCRIPT.test(ua), test: !!e.test });
    const [allowed] = await this.s.run([['HGET', `${k}:allow`, src]]); if (allowed) return { allow: true, action: 'allow' };
    const u = user?.hash || '-', W = 10 * MIN, pf = `${k}:pf:${src}:${u}`, f = `${k}:f:${src}`, us = `${k}:us:${src}`, af = `${k}:af:${u}`, ai = `${k}:ai:${u}`;
    if (e.success) {
      const [n] = await this.s.run([['SCARD', us], ['DEL', pf]]);
      return n >= LIMITS.ipUsers ? this.stop(s, e, { ip, src, rule: 'stuffing', secs: 86400, path, ua, user, took: true }) : { allow: true, action: 'allow' };
    }
    const r = await this.s.run([['INCR', pf], ['INCR', f], ['SADD', us, u], ['SCARD', us], ['INCR', af], ['SADD', ai, src], ['SCARD', ai], ...[pf, f, us, af, ai].map(x => ['EXPIRE', x, W])]);
    const [pair, total, , users, account, , sources] = r;
    if (users >= LIMITS.ipUsers && total >= LIMITS.stuffingFails) return this.stop(s, e, { ip, src, rule: 'stuffing', secs: 86400, path, ua, user });
    if (total >= LIMITS.ipFails) return this.stop(s, e, { ip, src, rule: 'brute_force', secs: 60 * MIN, path, ua, user });
    // Five wrong tries lock this source out of this one account only, so people who share an IP address are not punished.
    if (user && pair >= LIMITS.pairFails) return this.stop(s, e, { ip, src, rule: 'brute_force', secs: 15 * MIN, path, ua, user, pair: true });
    // Only warn: blocking here would let an attacker lock the real owner out.
    if (user && sources >= LIMITS.accountIps && account >= LIMITS.accountFails) await this.alert(s, { ip, src, rule: 'distributed', user, path, ua }, 'watch');
    return { allow: true, action: 'allow' };
  }

  async stop(s, e, h) {
    const now = this.now(), key = h.pair ? `${h.src}|${h.user.hash}` : h.src, stopIt = this.enforce(s, e);
    await this.s.run([['HSET', `g:${s.id}:blocks`, key, JSON.stringify({ src: h.src, user: h.pair ? h.user.shown : '', rule: h.rule, at: now, until: now + h.secs * 1000 })]]);
    await this.alert(s, h, stopIt ? 'block' : 'watch');
    return stopIt ? { allow: false, action: 'block', reason: RULES[h.rule].name, retryAfter: h.secs } : { allow: true, action: 'would_block', reason: RULES[h.rule].name };
  }
  async alert(s, h, action) {
    const k = `g:${s.id}`, [first] = await this.s.run([['SET', `${k}:seen:${h.rule}:${h.src}:${h.user?.hash || ''}`, 1, 'EX', 10 * MIN, 'NX']]); if (!first) return;
    const a = { id: id(4), at: this.now(), rule: h.rule, src: h.src, user: h.user?.shown || '', path: h.path, ua: h.ua, action, took: !!h.took };
    await this.s.run([['LPUSH', `${k}:alerts`, JSON.stringify(a)], ['LTRIM', `${k}:alerts`, 0, 199], ['EXPIRE', `${k}:alerts`, KEEP], ['HINCRBY', `${k}:n`, 'alerts', 1]]);
  }
  async log(s, { type, ip, path, ua, user, rule, script, test, stopped }) {
    const k = `g:${s.id}`, ev = { at: this.now(), type, ip, path, ua: ua.slice(0, 120), user: user?.shown || '', rule, script: script || undefined, test: test || undefined, stopped };
    const count = type === 'blocked' ? (stopped ? 'blocked' : 'would') : type;
    await this.s.run([['LPUSH', `${k}:ev`, JSON.stringify(ev)], ['LTRIM', `${k}:ev`, 0, MAX_EVENTS - 1], ['EXPIRE', `${k}:ev`, KEEP], ['HINCRBY', `${k}:n`, count, 1], ['HSET', `${k}:n`, 'last', ev.at]]);
  }
  // Real blocking needs a verified owner who turned it on. The built-in test page always blocks.
  enforce(s, e) { return e.test === true || s.mode === 'protect' && s.verified === '1'; }
  user(s, v) { const u = text(v, 200).trim().toLowerCase(); return u ? { hash: createHmac('sha256', s.salt).update(u).digest('hex').slice(0, 20), shown: mask(u) } : null; }
  decode(p) { try { return decodeURIComponent(p); } catch { return p; } }

  async state(s) {
    const k = `g:${s.id}`, now = this.now(), [ev, al, bl, allow, n] = await this.s.run([['LRANGE', `${k}:ev`, 0, 99], ['LRANGE', `${k}:alerts`, 0, 49], ['HGETALL', `${k}:blocks`], ['HGETALL', `${k}:allow`], ['HGETALL', `${k}:n`]]);
    const blocks = [], old = []; for (const [key, v] of Object.entries(obj(bl))) { const b = JSON.parse(v); b.until && b.until <= now ? old.push(key) : blocks.push({ key, ...b }); }
    if (old.length) await this.s.run([['HDEL', `${k}:blocks`, ...old]]);
    return { site: { id: s.id, url: s.url, mode: s.mode, verified: s.verified === '1', test: s.test === '1', verify: s.verify, created: +s.created }, events: ev.map(x => JSON.parse(x)), alerts: al.map(x => JSON.parse(x)).map(a => ({ ...a, ...RULES[a.rule] })), blocks: blocks.sort((a, b) => b.at - a.at), allow: Object.keys(obj(allow)), counts: obj(n), now };
  }
  async act(s, { action, value }) {
    const k = `g:${s.id}`;
    if (action === 'mode') { if (!['watch', 'protect'].includes(value)) throw new GuardError(422, 'mode must be watch or protect'); if (value === 'protect' && s.verified !== '1') throw new GuardError(403, 'Prove that you own the site first.'); await this.s.run([['HSET', k, 'mode', value]]); }
    else if (action === 'test') await this.s.run([['HSET', k, 'test', value ? 1 : 0]]);
    else if (action === 'block') { const src = sourceOf(cleanIP(value)); await this.s.run([['HDEL', `${k}:allow`, src], ['HSET', `${k}:blocks`, src, JSON.stringify({ src, user: '', rule: 'manual', at: this.now(), until: 0 })]]); }
    else if (action === 'unblock') { const key = text(value, 120), src = key.split('|')[0]; const h = key.split('|')[1]; await this.s.run([['HDEL', `${k}:blocks`, key], ['DEL', `${k}:f:${src}`, `${k}:us:${src}`, `${k}:sc:${src}`, ...(h ? [`${k}:pf:${src}:${h}`] : [])]]); }
    else if (action === 'allow') { const src = sourceOf(cleanIP(value)); await this.s.run([['HDEL', `${k}:blocks`, src], ['HSET', `${k}:allow`, src, this.now()]]); }
    else if (action === 'disallow') await this.s.run([['HDEL', `${k}:allow`, text(value, 120)]]);
    else if (action === 'delete') await this.s.run([['DEL', k, `${k}:ev`, `${k}:alerts`, `${k}:blocks`, `${k}:allow`, `${k}:n`]]);
    else throw new GuardError(422, 'Unknown action');
  }
  async setVerified(s) { await this.s.run([['HSET', `g:${s.id}`, 'verified', 1]]); }
}
