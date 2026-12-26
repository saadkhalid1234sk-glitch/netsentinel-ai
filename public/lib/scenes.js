// Animated pictures. scene(name, t) returns an SVG string for time t (0 to 1, looping),
// so the website, the video and the still images all come from one source.
const INK = '#0b2530', BLUE = '#0ea4e8', BAD = '#e4572e', OK = '#0f9d8a', AMB = '#e9a820', LINE = '#c5d3da', SOFT = '#e6eff4', MUT = '#5a7079', BG = '#f3f8fb';
const cl = x => Math.min(1, Math.max(0, x)), seg = (t, a, b) => cl((t - a) / (b - a)), ez = x => 1 - (1 - x) ** 3, lerp = (a, b, k) => a + (b - a) * k, fr = x => x - Math.floor(x);
const n = v => +v.toFixed(1);
const box = (x, y, w, h, f = '#fff', s = INK, r = 8, sw = 2.5) => `<rect x="${n(x)}" y="${n(y)}" width="${n(w)}" height="${n(h)}" rx="${r}" fill="${f}" stroke="${s}" stroke-width="${sw}"/>`;
const line = (x1, y1, x2, y2, c = LINE, w = 2.5, d = '') => `<line x1="${n(x1)}" y1="${n(y1)}" x2="${n(x2)}" y2="${n(y2)}" stroke="${c}" stroke-width="${w}" stroke-linecap="round" ${d && `stroke-dasharray="${d}"`}/>`;
const dot = (x, y, r = 6, c = OK, o = 1) => `<circle cx="${n(x)}" cy="${n(y)}" r="${n(r)}" fill="${c}" opacity="${n(o)}"/>`;
const txt = (x, y, s, { size = 17, c = INK, a = 'middle', w = 600, o = 1 } = {}) => `<text x="${n(x)}" y="${n(y)}" text-anchor="${a}" opacity="${n(o)}" style="font:${w} ${size}px Inter,'IBM Plex Sans',system-ui,sans-serif;fill:${c}">${s}</text>`;
const laptop = (x, y, c = INK, g = '') => box(x, y, 66, 42, '#fff', c, 6) + line(x - 8, y + 49, x + 74, y + 49, c, 5) + (g === 'bad' ? txt(x + 33, y + 28, '&gt;_', { size: 19, c, w: 700 }) : dot(x + 33, y + 17, 6, c) + `<path d="M${x + 21} ${y + 34}a12 9 0 0 1 24 0" fill="${c}"/>`);
const server = (x, y, c = INK) => box(x, y, 88, 112, '#fff', c, 9) + [0, 1, 2].map(i => box(x + 13, y + 14 + i * 30, 62, 21, SOFT, 'none', 5, 0) + dot(x + 24, y + 24.5 + i * 30, 3.6, c) + line(x + 38, y + 24.5 + i * 30, x + 64, y + 24.5 + i * 30, c, 3)).join('');
export const shield = (x, y, s, f = INK, d = BLUE) => `<g transform="translate(${n(x)} ${n(y)}) scale(${s})"><path d="M0-50 42-34V4C42 30 22 46 0 56-22 46-42 30-42 4V-34Z" fill="${f}" stroke="${f}" stroke-width="8" stroke-linejoin="round"/><path d="M-17 21V-17L17 21V-1" fill="none" stroke="#fff" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/><circle cx="17" cy="-20" r="6.4" fill="${d}"/></g>`;
const tag = (x, y, s, c, o = 1) => { const w = s.length * 9.2 + 26; return `<g opacity="${n(o)}"><rect x="${n(x - w / 2)}" y="${n(y - 17)}" width="${n(w)}" height="30" rx="15" fill="${c}"/>${txt(x, y + 4, s, { size: 16, c: '#fff' })}</g>`; };

const S = {
  normal: t => laptop(70, 80) + laptop(70, 230) + server(480, 124) + line(150, 104, 474, 165) + line(150, 254, 474, 195) +
    [0, 1, 2, 3].map(i => { const k = fr(t * 2 + i / 4); return dot(lerp(150, 474, k), lerp(104, 165, k)) + dot(lerp(474, 150, k), lerp(195, 254, k), 6, BLUE); }).join('') + txt(103, 160, 'People', { c: MUT }) + txt(524, 268, 'Server', { c: MUT }) + tag(312, 330, 'Requests get answers', OK),
  dos: t => {
    const load = ez(seg(t, .05, .65)), down = t > .65, sc = down ? BAD : INK; let s = '';
    for (let i = 0; i < 5; i++) { const y = 18 + 62 * i; s += line(112, y + 24, 486, 172, SOFT, 2); for (let j = 0; j < 7; j++) { const k = fr(t * 4 + j / 7 + i * .07); s += dot(lerp(112, 486, k), lerp(y + 24, 172, k), 5.5, BAD, seg(t, 0, .04)); } }
    for (let i = 0; i < 5; i++) s += laptop(36, 18 + 62 * i, BAD, 'bad').replace(/height="42"/, 'height="38"');
    const u = fr(t * 3), k = down ? Math.min(.55, u) : u;
    return s + server(492, 100, sc) + box(492, 226, 88, 14, '#fff', sc, 7, 2) + `<rect x="494" y="228" width="${n(84 * load)}" height="10" rx="5" fill="${down ? BAD : AMB}"/>` + txt(536, 262, `Load ${Math.round(load * 100)}%`, { c: sc }) +
      laptop(300, 280, OK) + dot(lerp(366, 500, k), lerp(290, 222, k), 6, OK, down ? 1 - seg(u, .5, .9) : 1) + txt(424, 334, down ? 'Real user waits' : 'Real user', { c: OK, a: 'start' }) + (down ? tag(536, 74, 'Out of service', BAD, seg(t, .65, .7)) : '');
  },
  probe: t => {
    const P = ['21 FTP', '22 SSH', '25 Mail', '53 DNS', '80 Web', '443 Secure', '3306 Data'], open = [1, 4], at = Math.min(7, t * 8.6), i = Math.min(6, Math.floor(at)); let s = box(400, 22, 196, 296, '#fff', INK, 12);
    P.forEach((p, k) => { const y = 38 + k * 39, done = at > k + .6, o = open.includes(k); s += box(414, y, 168, 31, done && o ? '#fdeee9' : BG, k === i && at < 7 ? BLUE : 'none', 7, 2.5) + txt(426, y + 21, p, { a: 'start', size: 15 }) + (done ? txt(572, y + 21, o ? 'open' : 'closed', { a: 'end', size: 15, c: o ? BAD : MUT }) : ''); });
    const y = 53 + i * 39; return s + laptop(54, 146, BAD, 'bad') + (at < 7 ? line(134, 167, 408, y, BLUE, 2.5, '6 7') + dot(lerp(134, 408, fr(at * 1.6)), lerp(167, y, fr(at * 1.6)), 6, BLUE) : line(134, 167, 408, 92, BAD, 3) + line(134, 167, 408, 209, BAD, 3)) + txt(87, 222, 'Scanner', { c: BAD }) + tag(210, 330, at < 7 ? 'Knocking on every door' : 'Two weak points found', at < 7 ? BLUE : BAD);
  },
  r2l: t => {
    const k = Math.min(3, Math.floor(t / .17)), u = (t - k * .17) / .17, ok = t > .62, wrong = !ok && u > .7, c = ok ? BAD : wrong ? AMB : INK;
    return laptop(40, 150, BAD, 'bad') + txt(73, 226, 'Outsider', { c: BAD }) + line(116, 172, 206, 172, BAD, 3, '6 7') + box(212, 78, 196, 204, '#fff', c, 12) + txt(310, 112, 'Login', { size: 20 }) + box(230, 128, 160, 34, BG, LINE, 7, 1.5) + txt(242, 151, 'admin', { a: 'start', w: 500 }) + box(230, 172, 160, 34, BG, wrong || ok ? c : LINE, 7, 1.5) + Array.from({ length: Math.round(6 * (ok ? 1 : cl(u / .55))) }, (_, i) => dot(246 + i * 16, 189, 4.5, INK)).join('') +
      txt(310, 240, ok ? 'Accepted' : wrong ? 'Wrong password' : `Try ${[1, 412, 2906, 5118][k].toLocaleString('en-US')}`, { c: ok ? BAD : wrong ? '#9a6b00' : MUT }) + server(500, 124, ok ? BAD : INK) + (ok ? line(414, 180, lerp(414, 494, ez(seg(t, .62, .72))), 180, BAD, 4) : line(414, 180, 494, 180, LINE, 3)) + (t > .72 ? tag(530, 104, 'Inside', BAD, seg(t, .72, .77)) : '');
  },
  u2r: t => {
    const st = [[50, 262, 'Guest', 'can look'], [232, 190, 'User', 'can work'], [414, 118, 'Root', 'can do anything']], a = ez(seg(t, .08, .25)), b = ez(seg(t, .5, .66)), x = lerp(lerp(120, 302, a), 484, b), y = lerp(lerp(262, 190, a), 118, b) - 40 * (Math.sin(Math.PI * seg(t, .08, .25)) + Math.sin(Math.PI * seg(t, .5, .66))), top = t > .64, c = t > .48 ? BAD : INK;
    return st.map(([X, Y, l, d], i) => box(X, Y, 176, 338 - Y, i === 2 && top ? '#fdeee9' : '#fff', i === 2 && top ? BAD : INK, 8) + txt(X + 88, Y + 32, l, { size: 20, c: i === 2 && top ? BAD : INK }) + txt(X + 88, Y + 55, d, { size: 15, w: 500, c: MUT })).join('') + dot(x, y - 44, 12, c) + `<path d="M${n(x - 20)} ${n(y - 5)}a20 23 0 0 1 40 0z" fill="${c}"/>` +
      (t > .3 && t < .56 ? tag(302, 84, 'Uses a software bug', AMB, seg(t, .3, .35)) : '') + (top ? tag(484, 34, 'Full control', BAD, seg(t, .66, .72)) : '');
  },
  detect: t => {
    const F = ['duration', 'service', 'src_bytes', 'count', 'error rate'], sc = ez(seg(t, .5, .78)) * .97; let s = box(28, 70, 142, 206, '#fff', INK, 10);
    F.forEach((f, i) => { s += txt(42, 102 + i * 36, f, { a: 'start', size: 15, w: 500 }) + `<rect x="42" y="${108 + i * 36}" width="${n([40, 88, 106, 96, 70][i] * ez(seg(t, .02 + i * .04, .2 + i * .04)))}" height="6" rx="3" fill="${BLUE}"/>`; });
    for (let k = 0; k < 3; k++) { const X = 292, Y = 26 + k * 104, on = t > .28 + k * .07, L = [[X - 48, Y + 66], [X - 16, Y + 66], [X + 16, Y + 66], [X + 48, Y + 66]], M = [[X - 32, Y + 36], [X + 32, Y + 36]], p = [1, 2, 0][k], q = p > 1 ? 1 : 0; s += line(174, 172, X - 62, Y + 36, on ? BLUE : LINE, 2.5); M.forEach((m, i) => { s += line(X, Y + 8, ...m, on && i === q ? BAD : LINE, 3); }); L.forEach((l, i) => { s += line(...M[i > 1 ? 1 : 0], ...l, on && i === p ? BAD : LINE, 3); }); s += dot(X, Y + 8, 7, on ? BAD : MUT) + M.map((m, i) => dot(...m, 6, on && i === q ? BAD : MUT)).join('') + L.map((l, i) => dot(...l, 6, on && i === p ? BAD : LINE)).join('') + line(X + 62, Y + 36, 440, 172, t > .45 ? BLUE : LINE, 2.5); }
    return s + box(448, 70, 164, 206, '#fff', INK, 10) + txt(530, 100, 'Threat score', { size: 16 }) + txt(530, 156, `${Math.round(sc * 100)}%`, { size: 46, c: sc > .5 ? BAD : INK, w: 700 }) + box(466, 180, 128, 14, SOFT, 'none', 7, 0) + `<rect x="466" y="180" width="${n(128 * sc)}" height="14" rx="7" fill="${sc > .5 ? BAD : OK}"/>` + line(530, 174, 530, 200, INK, 3) + txt(530, 220, 'alert line', { size: 14, w: 500, c: MUT }) + (sc > .9 ? tag(530, 252, 'Attack: DoS', BAD, seg(t, .74, .8)) : '') + txt(292, 350, '100 trees vote', { c: MUT });
  },
  autoencoder: t => {
    const A = [60, 92, 40, 118, 76, 100, 52, 84], B = [56, 88, 46, 60, 74, 42, 55, 80], a = ez(seg(t, 0, .2)), m = seg(t, .2, .42), b = ez(seg(t, .45, .65)), e = seg(t, .7, .78); let s = '';
    A.forEach((h, i) => { s += `<rect x="${34 + i * 19}" y="${n(240 - h * a)}" width="13" height="${n(h * a)}" rx="3" fill="${BLUE}"/>`; const bad = i === 3 || i === 5; s += `<rect x="${464 + i * 19}" y="${n(240 - B[i] * b)}" width="13" height="${n(B[i] * b)}" rx="3" fill="${BLUE}"/>` + (bad ? `<rect x="${464 + i * 19}" y="${240 - h}" width="13" height="${h - B[i]}" rx="3" fill="none" stroke="${BAD}" stroke-width="2.5" stroke-dasharray="4 4" opacity="${n(e)}"/>` : ''); });
    s += `<path d="M204 104 300 158V204L204 258Z" fill="#fff" stroke="${INK}" stroke-width="2.5" stroke-linejoin="round"/><path d="M436 104 340 158V204L436 258Z" fill="#fff" stroke="${INK}" stroke-width="2.5" stroke-linejoin="round"/>` + box(302, 148, 36, 66, INK, INK, 6) + [0, 1, 2, 3].map(i => dot(313, 160 + i * 14, 4, '#fff', m) + dot(327, 160 + i * 14, 4, '#fff', m)).join('');
    return s + txt(106, 284, 'The connection', { c: MUT }) + txt(320, 284, 'Squeezed to 8 values', { c: MUT }) + txt(538, 284, 'Rebuilt', { c: MUT }) + (e > 0 ? tag(320, 60, 'Big difference: unusual traffic', BAD, e) : '');
  },
  block: t => {
    let s = laptop(46, 60, BAD, 'bad') + laptop(46, 244, OK) + server(506, 124) + line(126, 84, 264, 146, SOFT, 3) + line(126, 266, 500, 196, SOFT, 3);
    for (let i = 0; i < 5; i++) { const k = fr(t * 2 + i / 5); s += k < .72 ? dot(lerp(126, 264, k / .72), lerp(84, 146, k / .72), 6, BAD) : [-1, 0, 1].map(j => dot(264 - (k - .72) * 130, 146 + j * (k - .72) * 130, 3.5, BAD, 1 - (k - .72) / .28)).join(''); const g = fr(t * 1.4 + i / 5); s += dot(lerp(126, 500, g), lerp(266, 196, g), 6, OK); }
    return s + shield(318, 176, 1.32) + txt(79, 136, 'Attacker', { c: BAD }) + txt(79, 320, 'Real user', { c: OK }) + tag(318, 330, 'Attack dropped, users pass', INK);
  },
  agent: t => {
    const T = ['Classify', 'History', 'Explain', 'Playbook'], Q = ['What is it?', 'Seen before?', 'Why?', 'What to do?'], at = seg(t, .03, .55) * 4; let s = line(82, 92, 82 + 158 * Math.min(3, at), 92, BLUE, 5) + line(82, 92, 556, 92, LINE, 2);
    T.forEach((x, i) => { const on = at > i; s += dot(82 + i * 158, 92, 27, on ? BLUE : '#fff') + `<circle cx="${82 + i * 158}" cy="92" r="27" fill="none" stroke="${on ? BLUE : LINE}" stroke-width="3"/>` + txt(82 + i * 158, 99, i + 1, { size: 20, c: on ? '#fff' : MUT, w: 700 }) + txt(82 + i * 158, 146, x) + txt(82 + i * 158, 168, Q[i], { size: 14, w: 500, c: MUT }); });
    const r = seg(t, .58, .85); s += box(120, 198, 400, 138, '#fff', r > 0 ? INK : LINE, 12) + txt(144, 230, 'Incident report', { a: 'start', c: r > 0 ? INK : MUT }); [330, 300, 350].forEach((w, i) => { s += `<rect x="144" y="${248 + i * 20}" width="${n(w * cl(r * 3 - i))}" height="8" rx="4" fill="${SOFT}" stroke="${LINE}" stroke-width="1"/>`; });
    return s + (r >= 1 ? tag(456, 224, 'Block', BAD, seg(t, .85, .9)) : '');
  },
};
export const SCENES = Object.keys(S);
export const LABELS = { normal: 'Normal traffic between people and a server', dos: 'Many machines flood one server until real users cannot reach it', probe: 'A scanner tries every port on a server and finds two open', r2l: 'An outsider guesses passwords until one is accepted', u2r: 'A normal user uses a software bug to become root', detect: 'Features go to a forest of trees, whose votes become a threat score', autoencoder: 'A connection is squeezed, rebuilt and compared with the original', block: 'The shield drops attack traffic and lets real users pass', agent: 'The agent uses four tools in turn, then writes a report' };
export const scene = (name, t = .9) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 360" role="img" aria-label="${LABELS[name]}"><rect width="640" height="360" rx="14" fill="${BG}"/>${S[name](t)}</svg>`;
