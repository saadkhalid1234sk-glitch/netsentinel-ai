import { getEngine, readJSON, send } from './_shared.js';
// POST { "records": [ {41 NSL-KDD features}, ... ] }  (up to 500)
export default async function handler(req, res) {
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return send(res, 405, { error: 'Use POST.' }); }
  let body; try { body = await readJSON(req); } catch { return send(res, 400, { error: 'Body must be valid JSON.' }); }
  const records = body?.records;
  if (!Array.isArray(records) || !records.length || records.length > 500) return send(res, 400, { error: 'Send "records": an array of 1 to 500 connection records.' });
  const engine = getEngine();
  for (let i = 0; i < records.length; i++) { const e = engine.validate(records[i]); if (e.length) return send(res, 422, { error: `Record ${i}: ${e.slice(0, 5).join('; ')}` }); }
  const results = records.map(r => { const p = engine.predict(r); return { verdict: p.verdict, attack: p.attack, score: p.score, autoencoder_unusual: p.unusual, probabilities: Object.fromEntries(engine.model.classes.map((c, i) => [c, p.probs[i]])), reconstruction_error: p.error }; });
  send(res, 200, { model: engine.model.version, results });
}
