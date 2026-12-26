import { createEngine, parseCSV, CATEGORICAL } from './lib/engine.js';
import { Firewall, PLAYBOOK } from './lib/policy.js';
import { scene } from './lib/scenes.js';
import { protect, leave } from './protect.js';
import { FAMILIES, STORY, TYPES } from './lib/attacks.js';
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pct = (x, d = 1) => (x * 100).toFixed(d) + '%', num = n => Number(n).toLocaleString('en-US');
const get = async u => { const r = await fetch(u); if (!r.ok) throw new Error(`${u}: ${r.status}`); return r.json(); };
const app = $('#app');
let engine, metrics, stream, timer = null, incident = null;
const S = { pos: 0, seen: [], inspected: 0, alerts: 0, dropped: 0, right: 0, incidents: [], bySource: {}, speed: 4 };
let saved = {}; try { saved = JSON.parse(localStorage.getItem('netsentinel-fw')) || {}; } catch {}
const fw = new Firewall(saved);
const saveFw = () => { try { localStorage.setItem('netsentinel-fw', JSON.stringify(fw)); } catch {} };
const toast = t => { const e = $('#toast'); e.textContent = t; e.classList.add('on'); clearTimeout(toast.t); toast.t = setTimeout(() => e.classList.remove('on'), 2600); };
function download(name, text, type = 'text/plain') { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }
const V = v => `<span class="v ${esc(v)}">${esc(v)}</span>`;

// NSL-KDD has no IP addresses, so the replay gives each record a simulated one (documentation ranges and 10.x).
function sourceFor(family, i) {
  const h = (i * 7919) % 97;
  if (family === 'Normal') return h % 3 ? `10.20.0.${10 + h % 24}` : `192.0.2.${10 + h % 30}`;
  return ({ DoS: '203.0.113.', Probe: '198.51.100.', R2L: '203.0.113.', U2R: '198.51.100.' })[family] + (({ DoS: 10, Probe: 20, R2L: 100, U2R: 150 })[family] + h % 8);
}
function step() {
  if (S.pos >= stream.rows.length) { stop(); toast('Replay finished. Press Reset to run it again.'); return render(); }
  const i = S.pos++, row = stream.rows[i], n = stream.columns.length;
  const record = Object.fromEntries(stream.columns.map((c, k) => [c, row[k]])), family = row[n + 1], source = sourceFor(family, i);
  const e = { i, time: new Date().toISOString(), source, record, label: row[n], family };
  if (fw.isBlocked(source)) { S.dropped++; Object.assign(e, { dropped: true, action: 'dropped', score: 0 }); }
  else {
    const p = engine.predict(record); S.inspected++;
    const hist = S.bySource[source] ||= []; if (p.attack) S.alerts++;
    const d = fw.decide(source, p, hist.length + 1);
    Object.assign(e, p, d); if (p.attack === (family !== 'Normal')) S.right++;
    if (p.attack) { e.id = 'INC-' + String(S.incidents.length + 1).padStart(4, '0'); e.history = hist.map(h => ({ verdict: h })); hist.push(p.verdict); S.incidents.unshift(e); }
    if (d.action === 'block') { fw.block(source, `${p.verdict}: ${d.reason}`, 'auto'); saveFw(); }
  }
  S.seen.unshift(e); if (S.seen.length > 240) S.seen.pop();
}
function start() { stop(); timer = setInterval(() => { step(); if (page() === 'monitor') paint(); badge(); }, 1000 / S.speed); }
function stop() { clearInterval(timer); timer = null; }
function badge() { const b = $('#navCount'); b.hidden = !S.incidents.length; b.textContent = S.incidents.length; }

const pages = { protect: () => protect(app, { esc, num, toast, download }), monitor, how, attacks, analyze, agent, prevention, model, about };
const page = () => { const h = location.hash.slice(1).split('/')[0]; return Object.hasOwn(pages, h) ? h : 'protect'; };
function render() { cancelAnimationFrame(play.id); leave(); const p = page(); document.body.dataset.page = p; const group = $$('nav a').find(a => a.dataset.g.split(' ').includes(p)), inGroup = group.dataset.g.split(' '); $('#sub').hidden = inGroup.length < 2; $$('#sub a').forEach(a => { a.hidden = !inGroup.includes(a.hash.slice(1)); }); $$('nav a, #sub a').forEach(a => { const on = a === group || a.hash === '#' + p; a.classList.toggle('on', on); on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'); }); pages[p](); badge(); }

/* ---------- Monitor ---------- */
function monitor() {
  app.innerHTML = `<h1>Network traffic, scored connection by connection</h1>
  <p class="lead">This replays real connection records from the NSL-KDD test set, which the model never saw in training. IP addresses are simulated because the dataset has none.</p>
  <div class="row" style="margin-bottom:14px"><button class="pri" id="go"></button><button id="one">Next connection</button><button id="reset">Reset</button>
  <label class="row" style="gap:6px">Speed <select id="speed" style="width:auto">${[[1, '1 per second'], [4, '4 per second'], [15, '15 per second']].map(([v, t]) => `<option value="${v}" ${S.speed == v ? 'selected' : ''}>${t}</option>`).join('')}</select></label></div>
  <div class="tape"><div class="row"><span><i class="k" style="background:#22a06b"></i>Normal</span><span><i class="k" style="background:#e4572e"></i>Known attack</span><span><i class="k" style="background:#e9a820"></i>Unknown anomaly</span><span><i class="k" style="background:#c3d2da"></i>Dropped by firewall</span></div><canvas id="tape" role="img" aria-label="Threat score of recent connections"></canvas></div>
  <div class="stats" id="stats"></div>
  <div class="card"><h2>Latest connections</h2><div class="tw scroll"><table><thead><tr><th>Source</th><th>Connection</th><th>Verdict</th><th class="r">Score</th><th>Action</th><th>Why</th><th>True label</th></tr></thead><tbody id="flows"></tbody></table></div></div>`;
  $('#go').onclick = () => { timer ? stop() : start(); paint(); };
  $('#one').onclick = () => { stop(); step(); paint(); badge(); };
  $('#reset').onclick = () => { stop(); Object.assign(S, { pos: 0, seen: [], inspected: 0, alerts: 0, dropped: 0, right: 0, incidents: [], bySource: {} }); fw.blocked = fw.blocked.filter(b => b.by !== 'auto'); saveFw(); incident = null; paint(); badge(); toast('Replay reset. Automatic blocks were cleared.'); };
  $('#speed').onchange = e => { S.speed = +e.target.value; if (timer) start(); };
  paint();
}
function paint() {
  if (!$('#tape')) return;
  $('#go').textContent = timer ? 'Pause' : S.pos ? 'Resume replay' : 'Start replay';
  $('#stats').innerHTML = [[S.inspected, 'Inspected'], [S.alerts, 'Alerts'], [S.dropped, 'Dropped by firewall'], [fw.blocked.length, 'Blocked sources'], [S.inspected ? pct(S.right / S.inspected) : '–', 'Correct so far']].map(([a, b]) => `<div><p class="num" style="margin:0">${a}</p><span>${b}</span></div>`).join('');
  $('#flows').innerHTML = S.seen.slice(0, 40).map(e => `<tr><td class="m">${e.source}</td><td class="m">${esc(e.record.protocol_type)}/${esc(e.record.service)} ${esc(e.record.flag)}</td><td>${e.dropped ? '<span class="muted">Not inspected</span>' : V(e.verdict)}</td><td class="r">${e.dropped ? '–' : pct(e.score, 0)}</td><td>${e.dropped ? '<span class="muted">dropped</span>' : V(e.action)}</td><td class="muted">${e.dropped ? 'Source is blocked' : esc(e.reason)}</td><td class="muted">${esc(e.label)}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">Press Start replay to begin.</td></tr>';
  const c = $('#tape'), d = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight; c.width = w * d; c.height = h * d;
  const g = c.getContext('2d'); g.scale(d, d); const bw = 7, base = h - 4, H = h - 16;
  g.strokeStyle = '#9fb3bd'; g.setLineDash([4, 4]); g.beginPath(); g.moveTo(0, base - H / 2); g.lineTo(w, base - H / 2); g.stroke(); g.setLineDash([]);
  S.seen.slice(0, Math.floor(w / bw)).forEach((e, i) => { g.fillStyle = e.dropped ? '#c3d2da' : e.verdict === 'Normal' ? '#22a06b' : e.verdict === 'Unknown' ? '#e9a820' : '#e4572e'; const y = e.dropped ? 10 : Math.max(3, e.score * H); g.fillRect(w - (i + 1) * bw, base - y, bw - 2, y); });
  g.font = '12px Inter,sans-serif'; g.fillStyle = '#ffffff'; g.fillRect(0, base - H / 2 - 18, g.measureText('alert threshold 50%').width + 10, 16); g.fillStyle = '#52666f'; g.fillText('alert threshold 50%', 4, base - H / 2 - 6);
}

/* ---------- Pictures ---------- */
// Redraws each [data-scene] on screen. With reduced motion, a still frame is shown instead.
const LOOP = 8000, still = matchMedia('(prefers-reduced-motion: reduce)');
function play(frame) {
  cancelAnimationFrame(play.id); const t0 = performance.now(); let last = 0;
  const tick = now => { play.id = requestAnimationFrame(tick); if (now - last < 33) return; last = now; frame(now - t0); };
  still.matches ? frame(null) : play.id = requestAnimationFrame(tick);
}
const visible = e => { const r = e.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; };

function attacks() {
  const by = {}; metrics.per_attack.forEach(a => (by[a.family] ||= []).push(a));
  app.innerHTML = `<h1>The attacks it looks for</h1><p class="lead">The dataset groups attacks into four families. Each picture shows how that family works. The tables list every type in the test set and how often NetSentinel AI finds it.</p>
  ${Object.entries(FAMILIES).map(([k, f]) => `<section class="card" id="fam-${k}"><div class="fam"><div class="scene" data-scene="${f.scene}">${scene(f.scene)}</div><div><h2 style="margin-bottom:4px">${f.name} <span class="muted">(${k})</span></h2><p style="margin:0">${f.what}</p><dl style="margin:0"><dt>In everyday life</dt><dd>${f.example}</dd><dt>Signs in the data</dt><dd>${f.signs}</dd><dt>First response</dt><dd>${PLAYBOOK[k].advice[0]}. Severity: ${PLAYBOOK[k].severity.toLowerCase()}.</dd><dt>Found in the test set</dt><dd>${pct(metrics.per_class_recall[k])} of ${num(metrics.data.test_classes[k])} connections</dd></dl></div></div>
  <details><summary>${by[k].length} attack types</summary><div class="tw"><table><tr><th>Type</th><th>What it does</th><th>In training data?</th><th class="r">Connections</th><th class="r">Found</th></tr>${by[k].map(a => `<tr><td class="m">${a.label}</td><td>${TYPES[a.label] || ''}</td><td>${a.novel ? 'No, new' : 'Yes'}</td><td class="r">${num(a.n)}</td><td class="r">${pct(a.detected, 0)}</td></tr>`).join('')}</table></div></details></section>`).join('')}`;
  const els = $$('[data-scene]'); play(ms => { if (ms !== null) els.forEach(e => { if (visible(e)) e.innerHTML = scene(e.dataset.scene, ms % LOOP / LOOP); }); });
}
function how() {
  let i = 0, paused = still.matches, base = 0, now = 0;
  app.innerHTML = `<h1>How it works</h1><p class="lead">One attack, from the first packet to the written report, in six scenes.</p><section class="card"><div class="story"><div class="scene" id="big"></div><div aria-live="polite"><p class="muted" id="sn" style="margin:0"></p><h2 id="st"></h2><p id="sx"></p><div class="row"><button id="prev">Back</button><button class="pri" id="pp"></button><button id="next">Next</button></div></div></div></section>
  <h2>Storyboard</h2><div class="board">${STORY.map((s, k) => `<button data-k="${k}" aria-label="Scene ${k + 1}: ${s.title}"><div class="scene">${scene(s.scene)}</div><span>${k + 1}. ${s.title}</span></button>`).join('')}</div>`;
  const show = k => { i = (k + STORY.length) % STORY.length; base = now; const s = STORY[i]; $('#sn').textContent = `Scene ${i + 1} of ${STORY.length}`; $('#st').textContent = s.title; $('#sx').textContent = s.text; $('#pp').textContent = paused ? 'Play' : 'Pause'; $('#big').innerHTML = scene(s.scene, paused ? .9 : 0); $$('.board button').forEach((b, j) => b.classList.toggle('on', j === i)); };
  const run = () => play(ms => { if (ms === null || paused) return; now = ms; const e = ms - base; if (e > LOOP) return show(i + 1); $('#big').innerHTML = scene(STORY[i].scene, Math.min(.999, e / (LOOP - 1200))); });
  show(0); run();
  $('#prev').onclick = () => show(i - 1); $('#next').onclick = () => show(i + 1); $('#pp').onclick = () => { paused = !paused; now = base = 0; show(i); paused ? cancelAnimationFrame(play.id) : run(); };
  $$('[data-k]').forEach(b => b.onclick = () => { show(+b.dataset.k); scrollTo({ top: 0, behavior: 'smooth' }); });
}

/* ---------- Analyze ---------- */
const MAIN = ['protocol_type', 'service', 'flag', 'duration', 'src_bytes', 'dst_bytes', 'logged_in', 'count', 'srv_count', 'serror_rate', 'same_srv_rate', 'dst_host_count', 'dst_host_srv_count', 'num_failed_logins', 'hot'];
let draft = null;
const sample = fam => { const c = stream.rows.filter(r => r.at(-1) === fam), r = c[Math.floor(Math.random() * c.length)]; return Object.fromEntries(stream.columns.map((k, i) => [k, r[i]])); };
function analyze() {
  draft ||= { ...engine.model.baseline };
  const M = engine.model, rest = M.numeric.filter(f => !MAIN.includes(f));
  const field = f => `<div><label for="f_${f}">${f}</label>${CATEGORICAL.includes(f) ? `<select id="f_${f}" data-f="${f}">${M.categories[f].map(o => `<option ${o === draft[f] ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>` : `<input id="f_${f}" data-f="${f}" type="number" min="0" step="any" value="${esc(draft[f])}">`}</div>`;
  app.innerHTML = `<h1>Analyze your own traffic</h1><p class="lead">Score one connection by hand, or upload a CSV file of connections in NSL-KDD format. Files stay in your browser.</p>
  <div class="grid"><section class="card s7"><h2>One connection</h2><div class="row" style="margin-bottom:14px"><span class="muted">Fill with a real example:</span>${['Normal', 'DoS', 'Probe', 'R2L', 'U2R'].map(f => `<button class="sm" data-s="${f}">${f}</button>`).join('')}</div>
  <form id="one" novalidate><div class="fields">${MAIN.map(field).join('')}</div><details><summary>${rest.length} more features</summary><div class="fields">${rest.map(field).join('')}</div></details><p><button class="pri">Score connection</button></p></form></section>
  <section class="card s5" aria-live="polite"><h2>Result</h2><div id="res"><p class="muted">The verdict and the reasons will appear here.</p></div></section>
  <section class="card s12"><h2>CSV file</h2><div class="row"><input type="file" id="csv" accept=".csv,.txt" aria-label="CSV file" style="width:auto;max-width:100%"><button id="tmpl">Download sample CSV</button></div><div id="batch"></div></section></div>`;
  $$('[data-s]').forEach(b => b.onclick = () => { draft = sample(b.dataset.s); analyze(); score(); });
  $('#one').onsubmit = e => { e.preventDefault(); score(); };
  $('#tmpl').onclick = () => download('netsentinel-sample.csv', [[...stream.columns, 'label'], ...stream.rows.slice(0, 60).map(r => r.slice(0, -1))].map(r => r.join(',')).join('\n'), 'text/csv');
  $('#csv').onchange = async e => { const f = e.target.files[0]; if (f) { $('#batch').innerHTML = '<p class="muted">Reading the file…</p>'; batch(await f.text()); } };
}
function score() {
  $$('[data-f]').forEach(i => { draft[i.dataset.f] = CATEGORICAL.includes(i.dataset.f) ? i.value : i.value === '' ? '' : Number(i.value); });
  const bad = engine.validate(draft); if (bad.length) { $('#res').innerHTML = `<p class="err">${bad.slice(0, 4).map(esc).join('<br>')}</p>`; return; }
  const p = engine.predict(draft), ex = p.attack ? engine.explain(draft).filter(x => x.impact > .0005) : [];
  $('#res').innerHTML = `<p class="num" style="margin:0">${V(p.verdict === 'Unknown' ? 'Unknown' : p.verdict)}</p><p class="muted">Threat score ${pct(p.score)}. ${p.attack ? (p.verdict === 'Unknown' ? 'Suspicious, but it does not clearly match one attack family.' : 'The forest recognises this attack family.') : 'No alert.'} Alerts start at 50%.</p>
  <h3>Random forest</h3><div class="kv">${engine.model.classes.map((c, i) => `<span>${c}</span><div class="bar"><i class="${i ? 'bad' : 'ok'}" style="width:${p.probs[i] * 100}%"></i></div><span>${pct(p.probs[i])}</span>`).join('')}</div>
  <h3>Second opinion</h3><p style="margin:0">${p.unusual ? 'The autoencoder agrees that this is unusual' : 'The autoencoder sees this as ordinary traffic'} (error ${(p.error / engine.model.ae_threshold).toFixed(2)} times its limit).</p>
  ${p.attack ? `<h3>What raised the score</h3>${ex.length ? `<table><tr><th>Feature</th><th>Value</th><th>Typical</th><th class="r">Impact</th></tr>${ex.map(x => `<tr><td class="m">${x.feature}</td><td class="m">${esc(x.value)}</td><td class="m">${esc(x.typical)}</td><td class="r">${pct(x.impact)}</td></tr>`).join('')}</table>` : '<p class="muted">No single feature explains this alert. The whole pattern is unusual.</p>'}` : ''}`;
}
function batch(text) {
  const box = $('#batch');
  try {
    const rows = parseCSV(text, stream.columns); if (rows.length > 5000) throw new Error(`The file has ${num(rows.length)} rows. The limit is 5,000.`);
    const out = []; let skipped = 0;
    rows.forEach((r, i) => { if (engine.validate(r).length) skipped++; else out.push({ i: i + 1, r, p: engine.predict(r) }); });
    if (!out.length) throw new Error('No valid rows found. Download the sample CSV to see the format.');
    const by = {}; out.forEach(o => by[o.p.verdict] = (by[o.p.verdict] || 0) + 1);
    const lab = out.filter(o => o.r.label), ok = lab.filter(o => (o.r.label.toLowerCase() !== 'normal') === o.p.attack).length;
    box.innerHTML = `<p><b>${num(out.length)}</b> connections scored: ${Object.entries(by).map(([k, v]) => `${V(k)} ${num(v)}`).join(', ')}.${skipped ? ` <span class="err">${num(skipped)} invalid rows skipped.</span>` : ''}${lab.length ? ` Attack or normal was right for ${pct(ok / lab.length)} of labelled rows.` : ''}</p><p><button id="dl">Download results</button></p><div class="tw scroll"><table><tr><th>Row</th><th>Connection</th><th>Verdict</th><th class="r">Score</th><th>Autoencoder</th><th>Label in file</th></tr>${out.slice(0, 200).map(o => `<tr><td>${o.i}</td><td class="m">${esc(o.r.protocol_type)}/${esc(o.r.service)} ${esc(o.r.flag)}</td><td>${V(o.p.verdict)}</td><td class="r">${pct(o.p.score, 0)}</td><td>${o.p.unusual ? 'unusual' : 'ordinary'}</td><td>${esc(o.r.label || '–')}</td></tr>`).join('')}</table></div>${out.length > 200 ? '<p class="muted">Showing the first 200 rows. The download has all of them.</p>' : ''}`;
    $('#dl').onclick = () => download('netsentinel-results.csv', 'row,verdict,score,autoencoder\n' + out.map(o => [o.i, o.p.verdict, o.p.score.toFixed(4), o.p.unusual ? 'unusual' : 'ordinary'].join(',')).join('\n'), 'text/csv');
  } catch (e) { box.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
}

/* ---------- Agent ---------- */
function agent() {
  incident = incident && S.incidents.includes(incident) ? incident : S.incidents[0];
  app.innerHTML = `<h1>Incident agent</h1><p class="lead">Pick an alert. The agent investigates it with four tools, decides what to do, and writes the report. You approve any block it recommends.</p>
  ${S.incidents.length ? `<div class="grid"><section class="card s4 list"><h2>Alerts (${S.incidents.length})</h2><div class="scroll">${S.incidents.slice(0, 100).map(e => `<button class="inc ${e === incident ? 'on' : ''}" data-id="${e.id}"><span class="mono">${e.id}</span> ${V(e.verdict)}<br><span class="muted">${e.source}, score ${pct(e.score, 0)}, ${e.action}</span></button>`).join('')}</div></section>
  <section class="card s8"><div class="row sp"><h2 style="margin:0">${incident.id}: ${incident.verdict} from <span class="mono">${incident.source}</span></h2><button class="pri" id="run">${incident.agent ? 'Run again' : 'Investigate'}</button></div><div id="trace" aria-live="polite" style="margin-top:16px"></div></section></div>`
  : `<div class="card"><p>There are no alerts yet. Run the replay to create some.</p><button class="pri" id="quick">Scan 40 connections now</button></div>`}`;
  const q = $('#quick'); if (q) q.onclick = () => { for (let i = 0; i < 40; i++) step(); render(); };
  $$('.inc').forEach(b => b.onclick = () => { incident = S.incidents.find(e => e.id === b.dataset.id); agent(); });
  if ($('#run')) { $('#run').onclick = investigate; trace(); }
}
async function investigate() {
  const me = incident, b = $('#run'); b.disabled = true; b.textContent = 'Investigating…'; $('#trace').innerHTML = '';
  try {
    const r = await fetch('/api/agent', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: me.id, time: me.time, source: me.source, record: me.record, history: me.history }) });
    const j = await r.json(); if (!r.ok) throw new Error(j.error || r.status); me.agent = j;
  } catch (e) { me.error = `The agent could not run (${e.message}). Try again.`; }
  if (page() === 'agent' && incident === me) agent();
}
function trace() {
  const a = incident.agent, t = $('#trace');
  if (incident.error) { t.innerHTML = `<p class="err">${esc(incident.error)}</p>`; incident.error = null; return; }
  if (!a) { t.innerHTML = '<p class="muted">Press Investigate to start.</p>'; return; }
  const can = a.action === 'block' || a.action === 'escalate', blocked = fw.isBlocked(incident.source);
  t.innerHTML = `<p class="muted">Steps chosen by ${a.mode === 'llm' ? 'a language model' : 'the built-in rules'}.${a.note ? ' ' + esc(a.note) : ''}</p><ol class="steps">${a.steps.map(s => `<li><b class="mono">${esc(s.tool)}</b><br>${esc(s.why)}<details><summary class="muted">Result</summary><pre>${esc(JSON.stringify(s.result, null, 2))}</pre></details></li>`).join('')}</ol>
  <h2>Decision: ${V(a.action)}</h2><p>${esc(a.reason)}</p><div class="row">${blocked ? '<span class="muted">This source is already blocked.</span>' : can ? '<button id="ap">Block this source</button>' : ''}<button id="rep">Download report</button></div><pre class="rep">${esc(a.report)}</pre>`;
  $('#rep').onclick = () => download(`${incident.id}.md`, a.report, 'text/markdown');
  if ($('#ap')) $('#ap').onclick = () => { try { fw.block(incident.source, `${incident.verdict}: approved after investigation`); saveFw(); toast(`${incident.source} blocked`); } catch (e) { toast(e.message); } agent(); };
}

/* ---------- Prevention ---------- */
function prevention() {
  app.innerHTML = `<h1>Prevention</h1><p class="lead">Blocks apply to the replay in this browser. To protect a real Linux server, export the rules and run them there after review.</p><div class="grid">
  <section class="card s12"><h2>Response mode</h2><div class="row"><label class="row" style="color:inherit;font-size:15px"><input type="radio" name="mode" value="auto" style="width:auto" ${fw.mode === 'auto' ? 'checked' : ''}> Automatic: block external sources at 90% confidence or on the third alert</label><label class="row" style="color:inherit;font-size:15px"><input type="radio" name="mode" value="manual" style="width:auto" ${fw.mode === 'manual' ? 'checked' : ''}> Manual: a person approves every block</label></div><p class="muted" style="margin-bottom:0">Internal hosts are never blocked automatically.</p></section>
  <section class="card s8"><h2>Blocked sources (${fw.blocked.length})</h2><form class="row" id="addB" style="margin-bottom:10px"><input name="ip" placeholder="203.0.113.50" aria-label="IP address to block" style="width:200px"><button>Block</button><span class="err" id="eB"></span></form><div class="tw scroll"><table>${fw.blocked.length ? '<tr><th>Source</th><th>Reason</th><th>By</th><th></th></tr>' : ''}${fw.blocked.map(b => `<tr><td class="m">${esc(b.ip)}</td><td>${esc(b.reason)}</td><td>${b.by === 'auto' ? 'System' : 'Analyst'}</td><td class="r"><button class="sm" data-un="${esc(b.ip)}">Unblock</button></td></tr>`).join('') || '<tr><td class="muted">Nothing is blocked.</td></tr>'}</table></div></section>
  <section class="card s4"><h2>Allowlist (${fw.allowed.length})</h2><form class="row" id="addA" style="margin-bottom:10px"><input name="ip" placeholder="192.0.2.10" aria-label="IP address to allow" style="width:150px"><button>Allow</button><span class="err" id="eA"></span></form>${fw.allowed.map(a => `<div class="row sp" style="padding:5px 0"><span class="mono">${esc(a)}</span><button class="sm" data-dis="${esc(a)}">Remove</button></div>`).join('') || '<p class="muted">Sources here are never blocked.</p>'}</section>
  <section class="card s12"><div class="row sp"><h2 style="margin:0">Firewall rules</h2><div class="row"><select id="fmt" style="width:auto" aria-label="Rule format"><option>iptables</option><option>nftables</option></select><button id="ex">Download rules</button></div></div><pre class="rep" id="rules"></pre></section></div>`;
  const again = f => { try { f(); saveFw(); prevention(); } catch (e) { return e.message; } };
  $$('[name=mode]').forEach(r => r.onchange = () => { fw.mode = r.value; saveFw(); toast(r.value === 'auto' ? 'Automatic mode on' : 'Manual mode on'); });
  $('#addB').onsubmit = e => { e.preventDefault(); const m = again(() => fw.block(e.target.ip.value.trim(), 'Added by analyst')); if (m) $('#eB').textContent = m; };
  $('#addA').onsubmit = e => { e.preventDefault(); const m = again(() => fw.allow(e.target.ip.value.trim())); if (m) $('#eA').textContent = m; };
  $$('[data-un]').forEach(b => b.onclick = () => again(() => fw.unblock(b.dataset.un))); $$('[data-dis]').forEach(b => b.onclick = () => again(() => fw.disallow(b.dataset.dis)));
  const show = () => $('#rules').textContent = fw.rules($('#fmt').value); $('#fmt').onchange = show; show();
  $('#ex').onclick = () => download($('#fmt').value === 'iptables' ? 'netsentinel-rules.sh' : 'netsentinel.nft', fw.rules($('#fmt').value));
}

/* ---------- Model ---------- */
function model() {
  const m = metrics, h = m.models[m.deployed].test, d50 = m.models[m.deployed].default.test, col = [...m.classes, 'Unknown'];
  app.innerHTML = `<h1>How good is the model?</h1><p class="lead">Every number here comes from KDDTest+: ${num(m.data.test)} connections kept out of training. It includes ${m.data.novel_types} attack types that never appear in the training data.</p>
  <div class="stats">${[[h.accuracy, 'Accuracy'], [h.precision, 'Precision'], [h.recall, 'Recall'], [h.f1, 'F1 score'], [h.fpr, 'False alarm rate']].map(([a, b]) => `<div><p class="num" style="margin:0">${pct(a)}</p><span>${b}</span></div>`).join('')}</div>
  <div class="grid"><section class="card s12"><h2>Calibrating the threshold matters as much as the model</h2><p>At the usual 50% cut-off, this same forest finds only ${pct(d50.recall)} of attacks. With a threshold calibrated on validation data it finds ${pct(h.recall)}, and false alarms rise from ${pct(d50.fpr)} to ${pct(h.fpr)}.</p><div class="tw"><table><tr><th>Model</th><th class="r">Accuracy</th><th class="r">Recall</th><th class="r">F1</th><th class="r">False alarms</th><th class="r">New attack types found</th><th class="r">Attacks found at 50% cut-off</th></tr>${Object.entries(m.models).map(([k, v]) => `<tr ${k === m.deployed ? 'style="font-weight:600"' : ''}><td>${k}${k === m.deployed ? ' (used here)' : ''}</td><td class="r">${pct(v.test.accuracy)}</td><td class="r">${pct(v.test.recall)}</td><td class="r">${pct(v.test.f1)}</td><td class="r">${pct(v.test.fpr)}</td><td class="r">${pct(v.test.novel_recall)}</td><td class="r">${v.default ? pct(v.default.test.recall) : '–'}</td></tr>`).join('')}</table></div><p class="muted">Every threshold allows at most 3% false alarms on validation data, so the models are compared on equal terms. The false alarm rate on the test set is higher because its traffic differs from the training data.</p></section>
  <section class="card s7"><h2>What the system said, by true class</h2><div class="tw"><table><tr><th>True class</th>${col.map(c => `<th class="r">${c}</th>`).join('')}</tr>${m.verdict_matrix.map((r, i) => `<tr><td>${m.classes[i]}</td>${r.map((v, j) => `<td class="r" ${j === i ? 'style="font-weight:600;color:var(--ok)"' : ''}>${num(v)}</td>`).join('')}</tr>`).join('')}</table></div><p class="muted">“Unknown” means suspicious traffic that does not clearly match one attack family. An analyst should look at it.</p></section>
  <section class="card s5"><h2>Attacks detected, by family</h2><div class="kv">${Object.entries(m.per_class_recall).map(([c, v]) => `<span>${c}</span><div class="bar"><i class="ok" style="width:${v * 100}%"></i></div><span>${pct(v)}</span>`).join('')}</div><p class="muted">R2L and U2R are harder because they have very few training examples.</p></section>
  <section class="card s12"><h2>Every attack type in the test set</h2><div class="tw scroll"><table><tr><th>Attack</th><th>Family</th><th>In training data?</th><th class="r">Connections</th><th class="r">Detected</th></tr>${m.per_attack.map(a => `<tr><td class="m">${a.label}</td><td>${a.family}</td><td>${a.novel ? 'No, new' : 'Yes'}</td><td class="r">${num(a.n)}</td><td class="r">${pct(a.detected, 0)}</td></tr>`).join('')}</table></div></section></div>`;
}

/* ---------- About ---------- */
function about() {
  app.innerHTML = `<h1>About NetSentinel AI</h1><p class="lead">A Shaden product, built as a university project by Saad Khalid, Saif Ali and Eman Khurram, Department of Artificial Intelligence and Mathematical Sciences, Sindh Madressatul Islam University, Karachi.</p><div class="grid">
  <section class="card s6"><h2>How it works</h2><ol style="padding-left:20px;margin:0"><li>A random forest scores each connection and names the attack family.</li><li>An autoencoder, a neural network trained only on normal traffic, gives a second opinion.</li><li>If the forest raises an alert, the policy decides: block, escalate or monitor.</li><li>The agent investigates alerts and writes an incident report.</li></ol></section>
  <section class="card s6"><h2>Limits you should know</h2><ul style="padding-left:20px;margin:0"><li>The Replay page shows recorded test data. The Protect page works on real visitors.</li><li>Protect uses behaviour rules for logins. The trained model scores network connections, not logins.</li><li>It does not capture packets from your network.</li><li>NSL-KDD comes from 1998 traffic, so a real deployment needs newer data.</li><li>About ${Math.round(metrics.models[metrics.deployed].test.fpr * 100)} in 100 normal connections raise a false alarm.</li><li>One attack type, snmpgetattack, is missed almost entirely.</li></ul></section>
  <section class="card s12"><h2>API</h2><p>Send up to 500 connection records to <span class="mono">POST /api/predict</span>.</p><pre class="rep">curl -X POST ${esc(location.origin)}/api/predict \\
  -H "Content-Type: application/json" \\
  -d '{"records":[{"protocol_type":"tcp","service":"http","flag":"SF", ...}]}'</pre><p class="row"><button id="try">Send a test request</button></p><pre class="rep" id="out" hidden></pre></section>
  <section class="card s12"><h2>Dataset</h2><p style="margin:0">NSL-KDD: M. Tavallaee, E. Bagheri, W. Lu and A. Ghorbani, “A Detailed Analysis of the KDD CUP 99 Data Set”, IEEE CISDA, 2009.</p></section></div>`;
  $('#try').onclick = async () => { const o = $('#out'); o.hidden = false; o.textContent = 'Sending…'; try { const r = await fetch('/api/predict', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ records: [sample('DoS')] }) }); o.textContent = JSON.stringify(await r.json(), null, 2); } catch (e) { o.textContent = 'Request failed: ' + e.message; } };
}

addEventListener('hashchange', () => { render(); scrollTo(0, 0); }); addEventListener('resize', () => page() === 'monitor' && paint());
try { const [a, b, c] = await Promise.all(['model', 'metrics', 'stream'].map(f => get(`/model/${f}.json`))); engine = createEngine(a); metrics = b; stream = c; render(); }
catch (e) { app.innerHTML = `<p class="err">The detection model could not be loaded (${esc(e.message)}). Reload the page to try again.</p>`; }
