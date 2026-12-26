import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createEngine, parseCSV } from '../public/lib/engine.js';
import { Firewall, isIPv4 } from '../public/lib/policy.js';
import { FAMILIES, STORY, TYPES } from '../public/lib/attacks.js';
import { SCENES, scene } from '../public/lib/scenes.js';
import { planWithRules } from '../public/lib/agent.js';
const load = p => JSON.parse(readFileSync(new URL(p, import.meta.url)));
const engine = createEngine(load('../public/model/model.json')), stream = load('../public/model/stream.json'), parity = load('./parity.json');
const rows = stream.rows.map(r => Object.fromEntries([...stream.columns, 'label', 'family'].map((c, i) => [c, r[i]])));
const find = f => rows.find(r => f(engine.predict(r), r));

test('JavaScript engine matches scikit-learn on 400 test records', () => {
  for (const { record, probs, error } of parity) {
    const p = engine.predict(record);
    probs.forEach((v, i) => assert.ok(Math.abs(v - p.probs[i]) < 1e-5, `prob ${v} vs ${p.probs[i]}`));
    assert.ok(Math.abs(error - p.error) < 1e-4 + error * 2e-3, `error ${error} vs ${p.error}`);
  }
});
test('validation rejects bad records', () => {
  assert.deepEqual(engine.validate(rows[0]), []);
  assert.ok(engine.validate({}).length > 30);
  assert.ok(engine.validate({ ...rows[0], src_bytes: -1 })[0].includes('negative'));
  assert.ok(engine.validate({ ...rows[0], count: 'abc' }).length === 1);
  assert.ok(engine.validate(null).length);
});
test('unseen service does not crash', () => assert.ok(Number.isFinite(engine.predict({ ...rows[0], service: 'quic' }).score)));
test('explanation ranks features by impact', () => { const e = engine.explain(find(p => p.verdict === 'DoS')); assert.ok(e.length && e[0].impact >= e.at(-1).impact); });
test('CSV: NSL-KDD order, header, and errors', () => {
  const raw = stream.rows.slice(0, 5).map(r => r.slice(0, 42).join(',')).join('\n');
  const a = parseCSV(raw, stream.columns); assert.equal(a.length, 5); assert.equal(a[0].label, stream.rows[0][41]);
  const b = parseCSV([...stream.columns, 'label'].join(',') + '\r\n' + raw, stream.columns); assert.deepEqual(a, b);
  assert.equal(engine.predict(a[0]).score, engine.predict(rows[0]).score);
  assert.throws(() => parseCSV('a,b\n1,2', stream.columns), /Expected/); assert.throws(() => parseCSV(' ', stream.columns), /empty/);
  assert.throws(() => parseCSV('protocol_type,service\ntcp,http', stream.columns), /Missing/);
});
test('firewall policy', () => {
  const f = new Firewall(), hit = { attack: true, score: .99 }, weak = { attack: true, score: .6 };
  assert.equal(f.decide('203.0.113.5', { attack: false, score: .1 }, 0).action, 'allow');
  assert.equal(f.decide('203.0.113.5', hit, 1).action, 'block');
  assert.equal(f.decide('203.0.113.5', weak, 1).action, 'monitor');
  assert.equal(f.decide('203.0.113.5', weak, 3).action, 'block');
  assert.equal(f.decide('10.0.0.4', hit, 9).action, 'escalate');
  f.mode = 'manual'; assert.equal(f.decide('203.0.113.5', hit, 1).action, 'escalate');
  f.block('203.0.113.5', 'x'); f.block('203.0.113.5', 'x'); assert.equal(f.blocked.length, 1);
  assert.match(f.rules(), /-s 203\.0\.113\.5 -j DROP/); assert.match(f.rules('nftables'), /elements = \{ 203\.0\.113\.5 \}/);
  f.allow('203.0.113.5'); assert.ok(!f.isBlocked('203.0.113.5')); assert.throws(() => f.block('203.0.113.5'), /allowlist/);
  assert.equal(f.decide('203.0.113.5', hit, 1).action, 'monitor');
  assert.throws(() => f.block('1.2.3.4; rm -rf /')); assert.ok(!isIPv4('300.1.1.1'));
  assert.deepEqual(new Firewall(JSON.parse(JSON.stringify(f))).allowed, ['203.0.113.5']);
});
test('agent takes different paths for different cases', () => {
  const run = (record, source, history = []) => planWithRules(engine, { id: 'T', source, record, history });
  const dos = find(p => p.verdict === 'DoS' && p.score > .95), norm = find(p => !p.attack), unk = find(p => p.verdict === 'Unknown');
  assert.equal(run(norm, '203.0.113.9').action, 'dismiss'); assert.equal(run(norm, '203.0.113.9').steps.length, 1);
  assert.equal(run(dos, '203.0.113.9').action, 'block'); assert.equal(run(dos, '10.0.0.9').action, 'escalate');
  const u = run(unk, '203.0.113.9'); assert.equal(u.action, 'escalate'); assert.ok(u.steps.some(s => s.tool === 'explain_flow')); assert.match(u.report, /## Evidence/);
  assert.equal(run(unk, '203.0.113.9', Array(4).fill({ verdict: 'Unknown' })).action, 'block');
});

test('verdicts on the whole KDDTest+ file match the Python results', { skip: !existsSync(new URL('../ml/data/KDDTest+.txt', import.meta.url)) && 'dataset not downloaded' }, () => {
  const m = load('../public/model/metrics.json'), col = [...m.classes, 'Unknown'], rows = parseCSV(readFileSync(new URL('../ml/data/KDDTest+.txt', import.meta.url), 'utf8'), stream.columns);
  const fam = Object.fromEntries([['normal', 'Normal'], ...m.per_attack.map(a => [a.label, a.family])]);
  const M = m.classes.map(() => col.map(() => 0)); for (const r of rows) M[m.classes.indexOf(fam[r.label])][col.indexOf(engine.predict(r).verdict)]++;
  assert.equal(rows.length, 22544); assert.deepEqual(M, m.verdict_matrix);
});

test('every attack type is described and every picture draws at any time', () => {
  for (const a of load('../public/model/metrics.json').per_attack) assert.ok(TYPES[a.label], a.label);
  for (const s of [...Object.values(FAMILIES), ...STORY]) assert.ok(SCENES.includes(s.scene));
  for (const s of SCENES) for (let t = 0; t <= 1; t += 0.02) assert.ok(!/NaN|undefined|Infinity/.test(scene(s, t)), `${s} ${t}`);
});
