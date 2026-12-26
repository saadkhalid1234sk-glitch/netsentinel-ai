// Detection engine. The same file runs in the browser and in the /api functions.
export const CATEGORICAL = ['protocol_type', 'service', 'flag'];

export function createEngine(model) {
  const { numeric, log, lo, hi, categories, classes } = model;
  const logSet = new Set(log);

  function validate(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return ['record must be an object'];
    const errors = [];
    for (const f of numeric) {
      const v = r[f];
      if (v === undefined || v === null || v === '' || !Number.isFinite(Number(v))) errors.push(`${f} must be a number`);
      else if (Number(v) < 0) errors.push(`${f} cannot be negative`);
    }
    for (const c of CATEGORICAL) if (typeof r[c] !== 'string' || !r[c]) errors.push(`${c} is required`);
    return errors;
  }

  function encode(r) {
    const x = [];
    numeric.forEach((f, i) => {
      let v = Number(r[f]);
      if (logSet.has(f)) v = Math.log1p(v);
      const range = hi[i] > lo[i] ? hi[i] - lo[i] : 1;
      x.push(Math.min(1.5, Math.max(0, (v - lo[i]) / range)));
    });
    for (const c of CATEGORICAL) for (const v of categories[c]) x.push(r[c] === v ? 1 : 0);
    return x;
  }

  // W is stored as [output][input]; hidden layers use ReLU, the last layer is linear.
  function forward(layers, x) {
    layers.forEach(({ W, b }, k) => {
      const last = k === layers.length - 1;
      x = W.map((row, j) => {
        let s = b[j];
        for (let i = 0; i < row.length; i++) s += row[i] * x[i];
        return last ? s : Math.max(0, s);
      });
    });
    return x;
  }

  // Random forest: average the leaf distributions. A tree is [feature, threshold, left, right];
  // feature -1 marks a leaf, and "left" then points into forest.leaves.
  function forestProbs(x) {
    const { trees, leaves } = model.forest, p = new Array(classes.length).fill(0), z = x.map(Math.fround);
    for (const [f, t, l, r] of trees) {
      let i = 0;
      while (f[i] >= 0) i = z[f[i]] <= t[i] ? l[i] : r[i];
      leaves[l[i]].forEach((v, k) => { p[k] += v; });
    }
    return p.map(v => v / trees.length);
  }

  function predict(r) {
    const x = encode(r), T = model.threshold;
    const probs = forestProbs(x), pAttack = 1 - probs[0];
    const out = forward(model.autoencoder, x);
    const error = out.reduce((s, v, i) => s + (v - x[i]) ** 2, 0) / x.length;
    const unusual = error > model.ae_threshold;
    // The forest decides. The threshold was calibrated to flag at most 3% of validation normals.
    const attack = pAttack > T + 1e-5;
    const score = attack ? 0.5 + 0.5 * (pAttack - T) / (1 - T) : Math.min(0.5, 0.5 * pAttack / T);
    const family = probs.indexOf(Math.max(...probs.slice(1)), 1);
    return { attack, score, probs, pAttack, error, unusual, verdict: !attack ? 'Normal' : pAttack >= 0.5 ? classes[family] : 'Unknown', engine: !attack ? 'none' : unusual ? 'both' : 'forest' };
  }

  // Occlusion: put one feature back to its typical normal value and see how far the score falls.
  function explain(r, n = 6) {
    const base = predict(r).score;
    return [...numeric, ...CATEGORICAL]
      .filter(f => String(r[f]) !== String(model.baseline[f]))
      .map(f => ({ feature: f, value: r[f], typical: model.baseline[f], impact: base - predict({ ...r, [f]: model.baseline[f] }).score }))
      .sort((a, b) => b.impact - a.impact).slice(0, n);
  }

  return { predict, explain, validate, encode, model };
}

export function parseCSV(text, columns) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim());
  if (!lines.length) throw new Error('The file is empty.');
  const split = l => l.split(',').map(s => s.trim().replace(/^"|"$/g, ''));
  let head = split(lines[0]), names = columns, start = 0;
  if (head.includes('protocol_type')) {
    names = head; start = 1;
    const missing = columns.filter(c => c !== 'num_outbound_cmds' && !head.includes(c));
    if (missing.length) throw new Error(`Missing columns: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? '…' : ''}`);
  } else if (head.length < columns.length) {
    throw new Error(`Expected ${columns.length} columns in NSL-KDD order, found ${head.length}.`);
  }
  return lines.slice(start).map(l => {
    const v = split(l), r = {};
    names.forEach((c, i) => { r[c] = CATEGORICAL.includes(c) || c === 'label' ? v[i] : v[i] === '' || v[i] === undefined ? NaN : Number(v[i]); });
    if (names === columns && v.length > columns.length) r.label = v[columns.length];
    return r;
  });
}
