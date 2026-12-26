import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { app } from '../scripts/dev-server.js';
const s = JSON.parse(readFileSync(new URL('../public/model/stream.json', import.meta.url)));
const rec = i => Object.fromEntries(s.columns.map((c, k) => [c, s.rows[i][k]]));
let base; before(() => new Promise(r => app.listen(0, () => { base = `http://localhost:${app.address().port}`; r(); }))); after(() => app.close());
const post = async (p, b) => { const r = await fetch(base + p, { method: 'POST', body: typeof b === 'string' ? b : JSON.stringify(b) }); return [r.status, await r.json()]; };

test('health', async () => { const r = await (await fetch(base + '/api/health')).json(); assert.equal(r.status, 'ok'); assert.equal(r.agent, 'rules'); });
test('predict: success and every error path', async () => {
  const [c, b] = await post('/api/predict', { records: [rec(0), rec(1)] }); assert.equal(c, 200); assert.equal(b.results.length, 2);
  assert.ok(Math.abs(Object.values(b.results[0].probabilities).reduce((a, x) => a + x) - 1) < 1e-9);
  assert.equal((await fetch(base + '/api/predict')).status, 405);
  assert.equal((await post('/api/predict', '{bad'))[0], 400); assert.equal((await post('/api/predict', { records: [] }))[0], 400);
  assert.equal((await post('/api/predict', { records: Array(501).fill(rec(0)) }))[0], 400); assert.equal((await post('/api/predict', { records: [{}] }))[0], 422);
});
test('agent with built-in rules', async () => {
  const [c, b] = await post('/api/agent', { source: '203.0.113.7', record: rec(0) }); assert.equal(c, 200); assert.equal(b.mode, 'rules');
  assert.equal((await post('/api/agent', { source: 'x', record: rec(0) }))[0], 422);
});
test('agent with a language model (mock provider): tool loop, safety limit, fallback', async () => {
  let turn = 0, fail = false; const seen = [];
  const mock = createServer(async (q, r) => { let t = ''; for await (const c of q) t += c; if (fail) { r.statusCode = 500; return r.end(); } seen.push(JSON.parse(t));
    const call = [['classify_flow', { why: 'score' }], ['source_history', { why: 'past' }], ['finish', { action: 'block', reason: 'Strong evidence.' }]][turn++];
    r.end(JSON.stringify({ choices: [{ message: { role: 'assistant', tool_calls: [{ id: 'c' + turn, type: 'function', function: { name: call[0], arguments: JSON.stringify(call[1]) } }] } }] })); });
  await new Promise(r => mock.listen(0, r));
  Object.assign(process.env, { LLM_API_KEY: 'test', LLM_BASE_URL: `http://localhost:${mock.address().port}` });
  try {
    let [, b] = await post('/api/agent', { source: '203.0.113.7', record: rec(0) }); assert.equal(b.mode, 'llm'); assert.equal(b.action, 'block'); assert.equal(b.steps.length, 2); assert.equal(seen[2].messages.at(-1).role, 'tool');
    turn = 0; [, b] = await post('/api/agent', { source: '10.0.0.7', record: rec(0) }); assert.equal(b.action, 'escalate');
    fail = true; [, b] = await post('/api/agent', { source: '203.0.113.7', record: rec(0) }); assert.equal(b.mode, 'rules'); assert.ok(b.note);
  } finally { delete process.env.LLM_API_KEY; delete process.env.LLM_BASE_URL; mock.close(); }
});
test('static files, and no path traversal', async () => { assert.equal((await fetch(base + '/model/model.json')).status, 200); assert.notEqual((await fetch(base + '/..%2fpackage.json')).status, 200); });
