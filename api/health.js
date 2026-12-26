import { getEngine, send } from './_shared.js';
export default function handler(req, res) {
  const m = getEngine().model;
  send(res, 200, { status: 'ok', model: m.version, classes: m.classes, agent: process.env.LLM_API_KEY ? 'llm' : 'rules' });
}
