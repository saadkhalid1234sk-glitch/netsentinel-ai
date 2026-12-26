// "Protect a site": add a website, prove ownership, connect its login, and watch real attempts arrive.
import qrcode from './lib/qr.js';
let timer = null, last = '', X;
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const load = () => { try { return JSON.parse(localStorage.getItem('netsentinel-sites')) || []; } catch { return []; } };
const store = l => { try { localStorage.setItem('netsentinel-sites', JSON.stringify(l)); return true; } catch { return false; } };
let memory = [];                                              // used when the browser refuses to store anything
const sites = () => { const l = load(); return l.length ? l : memory; }, save = l => { memory = l; store(l); };
export const leave = () => { clearTimeout(timer); timer = null; };
async function api(a, { site, body, key } = {}) {
  const r = await fetch(`/api/guard?a=${a}${body ? '' : `&site=${site || ''}`}`, { method: body ? 'POST' : 'GET', headers: { ...(body && { 'Content-Type': 'application/json' }), ...(key && { Authorization: `Bearer ${key}` }) }, body: body && JSON.stringify(body) });
  const j = await r.json().catch(() => ({ error: 'The server did not answer.' })); if (!r.ok) throw Object.assign(new Error(j.error), { code: j.code, status: r.status }); return j;
}
const ago = (t, now) => { const s = Math.max(0, Math.round((now - t) / 1000)); return s < 60 ? `${s} s ago` : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : new Date(t).toLocaleDateString('en-GB'); };
const EVENT = { login: ['Logged in', 'Normal'], fail: ['Wrong password', 'Unknown'], scan: ['Looked for a weak point', 'Unknown'], blocked: ['Blocked', 'DoS'] };

export async function protect(app, tools) {
  X = tools; const [, sid, key] = location.hash.split('/');
  if (sid && key) { try { const s = await api('state', { site: sid, key }); save([{ id: sid, dash: key, url: s.site.url, ...sites().find(x => x.id === sid) }, ...sites().filter(x => x.id !== sid)]); } catch (e) { X.toast(e.message); } history.replaceState(null, '', '#protect/' + sid); }
  const open = sites().find(s => s.id === sid); open ? site(app, open) : home(app);
}
async function home(app) {
  const list = sites();
  app.innerHTML = `<h1>Protect a real website</h1><p class="lead">Add a website you own or manage. Every login attempt then appears here as it happens, and password guessing gets blocked. Passwords are never sent to us.</p>
  <p class="card err" id="nostore" hidden></p>
  <section class="card"><form id="add" novalidate><label for="u">Website address</label><div class="row" style="margin-top:4px"><input id="u" placeholder="https://example.com" autocomplete="url" inputmode="url" style="flex:1;min-width:200px;max-width:420px"><button class="pri">Add website</button></div><p class="err" id="ae" role="alert" style="margin:8px 0 0"></p></form></section>
  ${list.length ? `<section class="card"><h2>Your websites</h2>${list.map(s => `<div class="row sp" style="padding:8px 0;border-top:1px solid var(--line)"><a class="mono" href="#protect/${s.id}" style="color:var(--ink);overflow-wrap:anywhere">${X.esc(s.url)}</a><a class="btn" href="#protect/${s.id}" style="text-decoration:none">Open</a></div>`).join('')}</section>` : ''}
  <section class="grid"><div class="card s4"><h2>1. Add the address</h2><p style="margin:0">You get a private dashboard and two keys.</p></div><div class="card s4"><h2>2. The owner agrees</h2><p style="margin:0">They put a short code on the site. Without it, nothing can be blocked there.</p></div><div class="card s4"><h2>3. Connect the login</h2><p style="margin:0">A few lines of code, or our proxy with no code change. An address alone cannot show who logs in.</p></div></section>`;
  $('#add').onsubmit = async e => {
    e.preventDefault(); const b = $('button', e.target); b.disabled = true; $('#ae').textContent = '';
    try { const s = await api('create', { body: { url: $('#u').value } }); save([s, ...sites()]); location.hash = '#protect/' + s.id; } catch (x) { $('#ae').textContent = x.message; b.disabled = false; }
  };
  try { const { ready } = await api('status'); const n = $('#nostore'); if (!ready && n) { n.hidden = false; n.textContent = 'Storage is not connected to this server yet, so websites cannot be added.'; $('#add button').disabled = true; } } catch {}
}

const codeFor = (s, kind) => {
  const sec = s.secret || 'YOUR_SECRET_KEY', o = location.origin;
  return {
    node: `// 1. Save ${o}/sdk/netsentinel.mjs next to your server file\n// 2. Add this after express.json() and before your routes\nimport { netsentinel } from './netsentinel.mjs';\n\nconst guard = netsentinel({\n  site: '${s.id}',\n  secret: process.env.NETSENTINEL_SECRET,\n  endpoint: '${o}/api/guard',\n});\napp.use(guard.express({ loginPath: '/login', usernameField: 'email' }));\n\n// 3. Set this on the server, never in the page:\n// NETSENTINEL_SECRET=${sec}`,
    php: `<?php\n// 1. Save ${o}/sdk/netsentinel.php.txt as netsentinel.php\n// 2. Add this to the file that checks the password\nrequire 'netsentinel.php';\n$guard = new NetSentinel('${s.id}', '${sec}', null, '${o}/api/guard');\n\n$guard->check($_POST['email']);          // before checking the password\n$ok = /* your own password check */ false;\n$guard->report($_POST['email'], $ok);    // after checking it`,
    http: `# Any language. Call this before checking the password:\ncurl -X POST '${o}/api/guard?a=check' \\\n  -H 'Authorization: Bearer ${sec}' -H 'Content-Type: application/json' \\\n  -d '{"site":"${s.id}","ip":"VISITOR_IP","username":"USER","path":"/login","ua":"BROWSER"}'\n# If "allow" is false, answer 403.\n\n# Then report the result. Never send the password:\ncurl -X POST '${o}/api/guard?a=report' \\\n  -H 'Authorization: Bearer ${sec}' -H 'Content-Type: application/json' \\\n  -d '{"site":"${s.id}","ip":"VISITOR_IP","username":"USER","success":false}'`,
    proxy: `# No change to the website. Runs on the owner's own server and keeps all data there.\ngit clone https://github.com/saadkhalid1234sk-glitch/netsentinel-ai\ncd netsentinel-ai\nnode guard/proxy.js --target http://localhost:8080 --login /login --field email\n\n# Visitors then use port 8000. The dashboard opens on port 4000 of that server.`,
  }[kind];
};
function site(app, s) {
  last = ''; let kind = 'node'; const test = `${location.origin}/test-login.html?site=${s.id}`;
  app.innerHTML = `<p style="margin:0 0 8px"><a href="#protect" style="color:var(--mut)">All websites</a></p><div class="row sp"><h1 style="overflow-wrap:anywhere">${X.esc(s.url)}</h1><span class="muted" id="live" role="status">Connecting…</span></div>
  <div id="banner"></div><div class="stats" id="pstats"></div>
  <div class="grid"><section class="card s8"><h2>Attempts, live</h2><div class="tw scroll" id="feed"></div></section><section class="card s4"><h2>Alerts</h2><div class="scroll" id="alerts"></div></section>
  <section class="card s6"><h2>Blocked</h2><form class="row" id="fb" style="margin-bottom:10px"><input name="ip" placeholder="IP address" aria-label="IP address to block" style="width:180px"><button>Block</button><button type="button" id="al">Always allow</button></form><p class="err" id="be" role="alert" style="margin:0"></p><div id="blocks"></div></section>
  <section class="card s6"><h2>What happens on an attack</h2><label class="row" style="color:inherit;font-size:15px;align-items:flex-start;flex-wrap:nowrap"><input type="radio" name="pm" value="watch" style="width:auto;margin-top:5px"><span><b>Watch only.</b> Show alerts, block nobody. Best for the first weeks.</span></label><label class="row" style="color:inherit;font-size:15px;margin-top:10px;align-items:flex-start;flex-wrap:nowrap"><input type="radio" name="pm" value="protect" style="width:auto;margin-top:5px"><span><b>Protect.</b> Five wrong passwords lock that visitor out of that account for 15 minutes. One visitor trying many accounts is blocked for a day.</span></label></section>
  <section class="card s6"><h2>Try it with real people</h2><p>This page has a working login. Open it on any phone and type wrong passwords. Each attempt shows up above, and the fifth one gets blocked.</p><div class="row" style="align-items:flex-start;flex-wrap:nowrap"><div id="qr" style="width:150px;flex:none"></div><div><p style="margin-top:0"><a class="btn" href="${X.esc(test)}" target="_blank" rel="noopener" style="text-decoration:none;display:inline-block">Open the test login</a></p><p class="muted" style="margin:0">Right login: <span class="mono">student@test.com</span>, <span class="mono">Shaden123</span></p><label class="row" style="margin-top:10px"><input type="checkbox" id="tt" style="width:auto"> Test page is on</label></div></div></section>
  <section class="card s6"><h2>Prove ownership</h2><div id="own"></div></section>
  <section class="card s12"><h2>Connect the real login</h2><div class="row" role="tablist">${[['node', 'Node.js'], ['php', 'PHP'], ['http', 'Other languages'], ['proxy', 'No code change']].map(([k, t]) => `<button class="sm" role="tab" data-kind="${k}">${t}</button>`).join('')}<button class="sm" id="cp" style="margin-left:auto">Copy</button></div><pre class="rep" id="code"></pre><p class="muted" style="margin-bottom:0">Keep the secret key on the server. Passwords must never be sent, and the service refuses them.</p></section>
  <section class="card s12"><div class="row sp"><span class="muted">Usernames are stored masked. Events are deleted after 30 days without activity.</span><div class="row"><button id="rp">Download report</button><button id="cl">Copy private link</button><button id="rm">Remove website</button></div></div></section></div>`;
  const q = qrcode(0, 'M'); q.addData(test); q.make(); $('#qr').innerHTML = q.createSvgTag({ cellSize: 4, margin: 8, scalable: true }); $('#qr').style.background = '#fff';
  const act = async (action, value) => { await api('act', { body: { site: s.id, action, value }, key: s.dash }); last = ''; await tick(); };
  const show = () => { $('#code').textContent = codeFor(s, kind); $$('[data-kind]').forEach(b => { b.classList.toggle('pri', b.dataset.kind === kind); b.setAttribute('aria-selected', b.dataset.kind === kind); }); };
  $$('[data-kind]').forEach(b => b.onclick = () => { kind = b.dataset.kind; show(); }); show();
  const copy = async (t, m) => { try { await navigator.clipboard.writeText(t); X.toast(m); } catch { X.toast('Copying is not allowed here. Select the text instead.'); } };
  $('#cp').onclick = () => copy($('#code').textContent, 'Code copied'); $('#cl').onclick = () => copy(`${location.origin}/#protect/${s.id}/${s.dash}`, 'Link copied. Anyone who has it can control this dashboard.');
  $('#rm').onclick = async e => { if (!e.target.dataset.sure) { e.target.dataset.sure = 1; e.target.textContent = 'Delete all its data?'; return; } try { await act2('delete'); } catch (x) { X.toast(x.message); } };
  const act2 = async a => { await api('act', { body: { site: s.id, action: a }, key: s.dash }); save(sites().filter(x => x.id !== s.id)); location.hash = '#protect'; };
  $$('[name=pm]').forEach(r => r.onchange = async () => { try { await act('mode', r.value); X.toast(r.value === 'protect' ? 'Protection is on' : 'Watching only'); } catch (x) { X.toast(x.message); last = ''; tick(); } });
  $('#tt').onchange = async e => { try { await act('test', e.target.checked); } catch (x) { X.toast(x.message); } };
  const ip = async a => { $('#be').textContent = ''; try { await act(a, $('#fb').ip.value); $('#fb').reset(); } catch (x) { $('#be').textContent = x.message; } };
  $('#fb').onsubmit = e => { e.preventDefault(); ip('block'); }; $('#al').onclick = () => ip('allow');
  let st = null; $('#rp').onclick = () => st && X.download(`netsentinel-${s.id}.md`, report(st), 'text/markdown');

  const tick = async () => {
    clearTimeout(timer); if (!$('#pstats')) return;
    if (document.visibilityState === 'visible') try {
      st = await api('state', { site: s.id, key: s.dash }); if (!$('#pstats')) return;
      $('#live').textContent = st.counts.last ? `Live. Last activity ${ago(+st.counts.last, st.now)}` : 'Live. Waiting for the first attempt'; draw(st);
    } catch (e) { if (!$('#live')) return; $('#live').textContent = e.status === 404 || e.status === 401 ? 'This website is no longer available.' : 'Connection lost. Trying again…'; if (e.status === 404 || e.status === 401) return; }
    timer = setTimeout(tick, 4000);
  };
  const draw = d => {
    const sig = JSON.stringify([d.site, d.events, d.alerts, d.blocks, d.allow, d.counts, Math.floor(d.now / 30000)]); if (sig === last) return; last = sig; const c = d.counts, E = X.esc;
    $('#pstats').innerHTML = [[c.login, 'Logins'], [c.fail, 'Wrong passwords'], [c.alerts, 'Alerts'], [c.blocked, 'Requests stopped'], [d.blocks.length, 'Active blocks']].map(([a, b]) => `<div><p class="num" style="margin:0">${X.num(a || 0)}</p><span>${b}</span></div>`).join('');
    $('#feed').innerHTML = d.events.length ? `<table><tr><th>When</th><th>What</th><th>Who</th><th>From</th><th>Browser</th></tr>${d.events.map(e => { const [t, k] = EVENT[e.type]; return `<tr><td>${ago(e.at, d.now)}</td><td><span class="v ${e.type === 'blocked' && !e.stopped ? 'Unknown' : k}">${e.type === 'blocked' && !e.stopped ? 'Would be blocked' : t}</span></td><td class="m">${E(e.user) || '–'}</td><td class="m">${E(e.ip)}</td><td class="muted">${E(browser(e.ua))}${e.test ? ', test page' : ''}</td></tr>`; }).join('')}</table>` : '<p class="muted">No attempts yet. Scan the code below with a phone, or connect the real login.</p>';
    $('#alerts').innerHTML = d.alerts.map(a => `<div style="padding:9px 0;border-top:1px solid var(--line)"><b class="v ${a.action === 'block' ? 'DoS' : 'Unknown'}">${E(a.name)}</b> <span class="muted">${ago(a.at, d.now)}</span><br><span class="mono">${E(a.src)}</span>${a.user ? ` on <span class="mono">${E(a.user)}</span>` : ''}<br><span class="muted">${a.action === 'block' ? 'Blocked' : 'Not blocked'}. ${E(a.technique)}</span>${a.took ? '<br><b class="v DoS">This source also logged in. Reset that account.</b>' : ''}</div>`).join('') || '<p class="muted">Nothing suspicious.</p>';
    $('#blocks').innerHTML = [...d.blocks.map(b => `<div class="row sp" style="padding:7px 0;border-top:1px solid var(--line)"><span><span class="mono">${E(b.src)}</span>${b.user ? ` on <span class="mono">${E(b.user)}</span>` : ''}<br><span class="muted">${E(({ brute_force: 'Password guessing', stuffing: 'Many accounts', flood: 'Request flood', scan: 'Looking for weak points', tool: 'Attack tool', manual: 'Blocked by you' })[b.rule])}, ${b.until ? `${Math.max(1, Math.ceil((b.until - d.now) / 60000))} min left` : 'until you unblock it'}</span></span><button class="sm" data-ub="${E(b.key)}">Unblock</button></div>`), ...d.allow.map(a => `<div class="row sp" style="padding:7px 0;border-top:1px solid var(--line)"><span><span class="mono">${E(a)}</span><br><span class="muted">Always allowed</span></span><button class="sm" data-da="${E(a)}">Remove</button></div>`)].join('') || '<p class="muted">Nobody is blocked.</p>';
    $$('[data-ub]').forEach(b => b.onclick = () => act('unblock', b.dataset.ub).catch(x => X.toast(x.message))); $$('[data-da]').forEach(b => b.onclick = () => act('disallow', b.dataset.da).catch(x => X.toast(x.message)));
    $$('[name=pm]').forEach(r => { r.checked = r.value === d.site.mode; }); $('#tt').checked = d.site.test;
    $('#banner').innerHTML = d.site.verified ? (d.site.mode === 'watch' ? '<p class="card" style="padding:12px 16px">Watching only. Real visitors are not blocked until you choose Protect.</p>' : '') : '<p class="card" style="padding:12px 16px">Ownership is not proven yet. The test page works fully. On the real site, attacks are shown but not blocked.</p>';
    if (d.site.verified) $('#own').innerHTML = '<p><b class="v Normal">Ownership proven.</b> You can switch protection on.</p>';
    else if (!$('#vf')) { const tag = `<meta name="netsentinel" content="${d.site.verify}">`; $('#own').innerHTML = `<p style="margin-top:0">Ask the owner to do one of these:</p><p>Add this line inside the <span class="mono">&lt;head&gt;</span> of the home page:</p><pre class="rep">${E(tag)}</pre><p>Or upload a file named <span class="mono">netsentinel.txt</span> to the site with this text:</p><pre class="rep">${E(d.site.verify)}</pre><p><button class="pri" id="vf">Check now</button> <span class="err" id="ve" role="alert"></span></p>`; $('#vf').onclick = async e => { e.target.disabled = true; $('#ve').textContent = ''; try { await api('verify', { body: { site: s.id }, key: s.dash }); last = ''; await tick(); X.toast('Ownership proven'); } catch (x) { if ($('#ve')) { $('#ve').textContent = x.message; e.target.disabled = false; } } }; }
  };
  tick(); document.onvisibilitychange = () => document.visibilityState === 'visible' && $('#pstats') && tick();
}
function browser(u) { const os = /android/i.test(u) ? 'Android' : /iphone|ipad/i.test(u) ? 'iPhone' : /windows/i.test(u) ? 'Windows' : /mac os/i.test(u) ? 'Mac' : /linux/i.test(u) ? 'Linux' : '', b = /edg\//i.test(u) ? 'Edge' : /firefox|fxios/i.test(u) ? 'Firefox' : /chrome|crios/i.test(u) ? 'Chrome' : /safari/i.test(u) ? 'Safari' : ''; return b ? `${b}${os ? ' on ' + os : ''}` : (u || 'Unknown').split(' ')[0].slice(0, 30); }
function report(d) {
  const t = x => new Date(x).toISOString().replace('T', ' ').slice(0, 16) + ' UTC', c = d.counts;
  return [`# Security report: ${d.site.url}`, '', `Written by NetSentinel AI, a product of Shaden, on ${t(d.now)}.`, '', '## Totals', '', `- Logins: ${c.login || 0}`, `- Wrong passwords: ${c.fail || 0}`, `- Alerts: ${c.alerts || 0}`, `- Requests stopped: ${c.blocked || 0}`, `- Mode: ${d.site.mode === 'protect' ? 'protect' : 'watch only'}`, '', '## Alerts', '', ...(d.alerts.length ? d.alerts.flatMap(a => [`### ${a.name}, ${a.severity.toLowerCase()} severity`, '', `- Time: ${t(a.at)}`, `- Source: ${a.src}`, ...(a.user ? [`- Account: ${a.user}`] : []), `- Action: ${a.action === 'block' ? 'blocked' : 'alert only'}`, ...(a.technique ? [`- MITRE ATT&CK: ${a.technique}`] : []), ...a.advice.map(x => `- Next step: ${x}`), '']) : ['None.', ''])].join('\n');
}
