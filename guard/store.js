// Storage behind one small interface: run(commands) takes Redis commands and returns their results.
// - Cloud: Upstash Redis over HTTPS (added from the Vercel dashboard, which sets the variables).
// - Self-hosted: memory, saved to a JSON file.
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

export class RestStore {
  constructor(url, token) { this.url = url.replace(/\/$/, ''); this.token = token; }
  async run(cmds) {
    const r = await fetch(`${this.url}/pipeline`, { method: 'POST', headers: { Authorization: `Bearer ${this.token}` }, body: JSON.stringify(cmds.map(c => c.map(String))), signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`Storage answered ${r.status}`);
    return (await r.json()).map(x => { if (x.error) throw new Error(x.error); return x.result; });
  }
}

export class LocalStore {
  constructor(file) {
    this.file = file; this.m = new Map();
    if (file && existsSync(file)) for (const [k, t, v, e] of JSON.parse(readFileSync(file, 'utf8'))) this.m.set(k, { t, v: t === 'set' ? new Set(v) : t === 'hash' ? new Map(v) : v, e });
  }
  save() {
    if (!this.file || this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; this.flush(); }, 300); this.timer.unref();
  }
  flush() {
    if (!this.file) return; const now = Date.now(), out = [];
    for (const [k, { t, v, e }] of this.m) if (!e || e > now) out.push([k, t, t === 'str' || t === 'list' ? v : [...v], e]); else this.m.delete(k);
    writeFileSync(this.file + '.tmp', JSON.stringify(out), { mode: 0o600 }); renameSync(this.file + '.tmp', this.file);
  }
  at(k, t, make) {
    let x = this.m.get(k); if (x?.e && x.e <= Date.now()) { this.m.delete(k); x = undefined; }
    if (!x && make) this.m.set(k, x = { t, v: make(), e: 0 });
    if (x && x.t !== t) throw new Error('WRONGTYPE'); return x;
  }
  one([op, k, ...a]) {
    a = a.map(String);
    switch (op) {
      case 'GET': return this.at(k, 'str')?.v ?? null;
      case 'SET': { const nx = a.includes('NX'), i = a.indexOf('EX'); if (nx && this.at(k, 'str')) return null; this.m.set(k, { t: 'str', v: a[0], e: i > 0 ? Date.now() + a[i + 1] * 1000 : 0 }); return 'OK'; }
      case 'INCR': { const x = this.at(k, 'str', () => '0'); x.v = String(+x.v + 1); return +x.v; }
      case 'EXPIRE': { const x = this.m.get(k); if (!x) return 0; x.e = Date.now() + a[0] * 1000; return 1; }
      case 'DEL': { let n = 0; for (const d of [k, ...a]) n += this.m.delete(d); return n; }
      case 'SADD': { const s = this.at(k, 'set', () => new Set()).v, n = s.size; a.forEach(v => s.add(v)); return s.size - n; }
      case 'SCARD': return this.at(k, 'set')?.v.size ?? 0;
      case 'HSET': { const h = this.at(k, 'hash', () => new Map()).v; for (let i = 0; i < a.length; i += 2) h.set(a[i], a[i + 1]); return a.length / 2; }
      case 'HGETALL': return [...(this.at(k, 'hash')?.v ?? [])].flat();
      case 'HGET': return this.at(k, 'hash')?.v.get(a[0]) ?? null;
      case 'HDEL': { const x = this.at(k, 'hash'); return x ? a.reduce((n, f) => n + x.v.delete(f), 0) : 0; }
      case 'HINCRBY': { const h = this.at(k, 'hash', () => new Map()).v, v = +(h.get(a[0]) ?? 0) + +a[1]; h.set(a[0], String(v)); return v; }
      case 'LPUSH': { const l = this.at(k, 'list', () => []).v; a.forEach(v => l.unshift(v)); return l.length; }
      case 'LTRIM': { const x = this.at(k, 'list'); if (x) x.v = x.v.slice(+a[0], +a[1] + 1); return 'OK'; }
      case 'LRANGE': return (this.at(k, 'list')?.v ?? []).slice(+a[0], +a[1] + 1);
      default: throw new Error(`Unsupported command ${op}`);
    }
  }
  async run(cmds) { const r = cmds.map(c => this.one(c)); if (cmds.some(c => !/^(GET|HGET|HGETALL|LRANGE|SCARD)$/.test(c[0]))) this.save(); return r; }
}

let cached;
export function getStore(env = process.env) {
  const url = env.UPSTASH_REDIS_REST_URL || env.KV_REST_API_URL, token = env.UPSTASH_REDIS_REST_TOKEN || env.KV_REST_API_TOKEN;
  if (url && token) return cached ??= new RestStore(url, token);
  if (env.VERCEL) return null;                       // the cloud has no disk that lasts, so say so instead of losing data
  return cached ??= new LocalStore(env.GUARD_DATA || undefined);
}
