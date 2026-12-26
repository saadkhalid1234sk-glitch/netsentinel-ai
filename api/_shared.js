import { readFileSync } from 'node:fs';
import { createEngine } from '../public/lib/engine.js';
let engine;
export const getEngine = () => engine ??= createEngine(JSON.parse(readFileSync(new URL('../public/model/model.json', import.meta.url), 'utf8')));
export function send(res, status, body) {
  res.statusCode = status; res.setHeader('Content-Type', 'application/json; charset=utf-8'); res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}
export async function readJSON(req, max = 1_000_000) {
  if (req.body !== undefined) return typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
  let s = ''; for await (const c of req) { s += c; if (s.length > max) throw new Error('Body too large'); }
  return JSON.parse(s);
}
