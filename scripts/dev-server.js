// Local server: serves public/ and the /api functions the way Vercel does.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import agent from '../api/agent.js'; import guard from '../api/guard.js'; import health from '../api/health.js'; import predict from '../api/predict.js';
const API = { agent, guard, health, predict }, PUB = fileURLToPath(new URL('../public/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.csv': 'text/csv', '.mjs': 'text/javascript; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.png': 'image/png', '.woff2': 'font/woff2' };
// Same security headers as production, so tests catch policy problems locally.
const HEADERS = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8')).headers[0].headers;
export const app = createServer(async (req, res) => {
  for (const h of HEADERS) res.setHeader(h.key, h.value);
  const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (path.startsWith('/api/')) { const h = Object.hasOwn(API, path.slice(5)) && API[path.slice(5)]; if (h) return h(req, res); res.statusCode = 404; return res.end('Not found'); }
  const file = normalize(join(PUB, path === '/' ? 'index.html' : path));
  if (!file.startsWith(PUB)) { res.statusCode = 403; return res.end(); }
  try { const data = await readFile(file); res.setHeader('Content-Type', TYPES[extname(file)] || 'application/octet-stream'); res.end(data); } catch { res.statusCode = 404; res.end('Not found'); }
});
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) app.listen(process.env.PORT || 3000, () => console.log(`http://localhost:${process.env.PORT || 3000}`));
