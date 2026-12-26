// Test helper: speaks Upstash's HTTP format in front of a real redis-server.
import { createServer } from 'node:http';
import { connect } from 'node:net';
export function redisRest(port) {
  return createServer(async (q, r) => {
    let t = ''; for await (const c of q) t += c; const cmds = JSON.parse(t), s = connect(port, '127.0.0.1'); let buf = '';
    if (q.headers.authorization !== 'Bearer t') { r.statusCode = 401; return r.end('{}'); }
    s.write(cmds.map(c => `*${c.length}\r\n` + c.map(a => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join('')).join(''));
    const parse = b => { let i = 0; const line = () => { const e = b.indexOf('\r\n', i); if (e < 0) throw 0; const l = b.toString('utf8', i, e); i = e + 2; return l; }; const one = () => { const l = line(), k = l[0], v = l.slice(1); if (k === '+') return v; if (k === ':') return +v; if (k === '-') return { error: v }; if (k === '$') { if (+v < 0) return null; if (b.length < i + +v + 2) throw 0; const x = b.toString('utf8', i, i + +v); i += +v + 2; return x; } return Array.from({ length: +v }, one); }; return cmds.map(one); };
    buf = Buffer.alloc(0); s.on('data', d => { buf = Buffer.concat([buf, d]); try { const o = parse(buf); s.end(); r.end(JSON.stringify(o.map(x => x?.error ? x : { result: x }))); } catch (e) { if (e !== 0) throw e; } });
  });
}
