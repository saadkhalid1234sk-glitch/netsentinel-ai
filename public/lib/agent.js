// Incident agent. It works through tools and records every step.
// planWithRules() needs no API key. The server can let an LLM choose the steps instead (api/agent.js).
import { PLAYBOOK, isInternal } from './policy.js';

export const TOOLS = {
  classify_flow: 'Score the connection with the forest and get the autoencoder second opinion',
  explain_flow: 'List the features that push the threat score up',
  source_history: 'Count earlier alerts from the same source',
  lookup_playbook: 'Get severity, ATT&CK technique and response steps for a verdict',
};
export const ACTIONS = ['block', 'escalate', 'monitor', 'dismiss'];

export function makeTools(engine, incident) {
  const { record, source, history = [] } = incident;
  return {
    classify_flow: () => { const p = engine.predict(record); return { verdict: p.verdict, score: +p.score.toFixed(4), engine: p.engine, forest_attack_probability: +p.pAttack.toFixed(4), autoencoder_agrees: p.unusual, anomaly_ratio: +(p.error / engine.model.ae_threshold).toFixed(2) }; },
    explain_flow: () => engine.explain(record, 5).map(e => ({ ...e, impact: +e.impact.toFixed(4) })),
    source_history: () => ({ source, internal: isInternal(source), alerts: history.length, verdicts: history.reduce((a, h) => (a[h.verdict] = (a[h.verdict] || 0) + 1, a), {}) }),
    lookup_playbook: ({ verdict } = {}) => PLAYBOOK[verdict] || { error: `No playbook for ${verdict}` },
  };
}

export function planWithRules(engine, incident) {
  const tools = makeTools(engine, incident), steps = [];
  const use = (tool, why, args) => { const result = tools[tool](args); steps.push({ tool, why, args: args || {}, result }); return result; };

  const c = use('classify_flow', 'Start by scoring the connection.');
  if (c.verdict === 'Normal') return finish('dismiss', 'The detector reports no threat, so no action is needed.', { c });

  const h = use('source_history', 'Check whether this source has raised alerts before.');
  const agree = c.engine === 'both';
  let why = null;
  if (!agree || c.score < 0.9 || c.verdict === 'Unknown')
    why = use('explain_flow', agree ? 'The case is not clear-cut, so look at the evidence.' : 'The autoencoder does not see this traffic as unusual, so look at the evidence before acting.');
  const p = use('lookup_playbook', `Get the response steps for ${c.verdict}.`, { verdict: c.verdict });

  if (h.internal) return finish('escalate', 'The source is an internal host. Blocking it could stop a real user or server, so a person must decide.', { c, h, p, why });
  if (c.verdict === 'Unknown' && h.alerts < 3) return finish('escalate', 'The traffic is unusual but matches no known attack family. An analyst should confirm it before any block.', { c, h, p, why });
  if (c.score >= 0.9) return finish('block', `The detector is highly confident${agree ? ', the autoencoder agrees,' : ''} and the source is external.`, { c, h, p, why });
  if (h.alerts >= 3) return finish('block', `This source has already raised ${h.alerts} alerts.`, { c, h, p, why });
  return finish('monitor', 'Confidence is moderate and there is little history. Keep watching the source.', { c, h, p, why });

  function finish(action, reason, facts) { return { mode: 'rules', steps, action, reason, report: writeReport(incident, action, reason, facts) }; }
}

export function writeReport({ id, source, record, time }, action, reason, { c, h, p, why } = {}) {
  const L = [`# Incident report ${id || ''}`.trim(), '', `- Time: ${time || new Date().toISOString()}`, `- Source: ${source}`,
    `- Connection: ${record.protocol_type}/${record.service}, flag ${record.flag}, ${record.src_bytes} bytes out, ${record.dst_bytes} bytes in`];
  if (c) L.push(`- Verdict: ${c.verdict} (score ${(c.score * 100).toFixed(1)}%)`, `- Autoencoder second opinion: ${c.autoencoder_agrees ? 'unusual traffic' : 'looks like normal traffic'}`);
  if (p?.severity) L.push(`- Severity: ${p.severity}`, `- MITRE ATT&CK: ${p.technique}`);
  if (h) L.push(`- Earlier alerts from this source: ${h.alerts}`);
  L.push('', `## Decision: ${action.toUpperCase()}`, '', reason);
  if (why?.length) L.push('', '## Evidence', '', ...why.filter(e => e.impact > 0.0001).map(e => `- ${e.feature} = ${e.value} (typical normal value: ${e.typical})`));
  if (p?.advice) L.push('', '## Next steps', '', ...p.advice.map((a, i) => `${i + 1}. ${a}`));
  return L.join('\n') + '\n';
}
