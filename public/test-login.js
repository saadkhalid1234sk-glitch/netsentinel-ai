const $ = s => document.querySelector(s), site = new URLSearchParams(location.search).get('site'); let n = 0;
$('#f').onsubmit = async e => {
  e.preventDefault(); const b = $('#f button'), m = $('#m'); b.disabled = true; m.className = ''; m.textContent = '';
  try {
    const r = await fetch('/api/guard?a=test-login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ site, username: $('#n').value, password: $('#p').value }) }), j = await r.json();
    if (r.ok) { m.className = 'v Normal'; m.textContent = 'Right password. You are logged in.'; }
    else if (r.status === 403 && j.minutes) { const h = document.createElement('h1'), p = document.createElement('p'); h.textContent = 'You are blocked'; p.textContent = `Reason: ${j.reason}. Try again in ${j.minutes < 120 ? `${j.minutes} minutes` : `${Math.round(j.minutes / 60)} hours`}.`; $('#box').replaceChildren(h, p); return; }
    else { m.className = 'err'; m.textContent = r.status === 401 ? `${j.error} Attempt ${++n}.` : j.error; }
  } catch { m.className = 'err'; m.textContent = 'No connection. Try again.'; }
  $('#p').value = ''; b.disabled = false; $('#p').focus();
};
