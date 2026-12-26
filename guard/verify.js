// Ownership check: fetch the owner's page and look for the code. Never connects to private addresses.
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { GuardError } from './core.js';
const bad = new BlockList();
for (const [n, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]]) bad.addSubnet(n, p, 'ipv4');
export const isPublic = ip => isIP(ip) === 4 ? !bad.check(ip, 'ipv4') : isIP(ip) === 6 && /^[23]/.test(ip) && !/^2002:|^2001:0?:|^2001::|^2001:db8:/i.test(ip);

function page(url, address) {
  return new Promise((ok, no) => {
    const fail = () => no(new GuardError(502, 'The website did not answer. Check the address and try again.'));
    // The connection is pinned to the address that was checked, so DNS cannot change in between.
    const q = request(url, { timeout: 6000, headers: { 'User-Agent': 'NetSentinel-Verify/1.0' }, lookup: (h, o, cb) => o.all ? cb(null, [{ address, family: isIP(address) }]) : cb(null, address, isIP(address)) }, r => {
      let t = ''; r.setEncoding('utf8'); r.on('data', c => { t += c; if (t.length > 300_000) { r.destroy(); ok({ status: r.statusCode, text: t }); } }); r.on('end', () => ok({ status: r.statusCode, text: t })); r.on('error', fail);
    });
    q.on('timeout', () => q.destroy()); q.on('error', fail); q.end();
  });
}
export async function verifySite(origin, code) {
  const u = new URL(origin); if (u.protocol !== 'https:' || u.port) throw new GuardError(422, 'The website must use https to be verified.');
  let ips; try { ips = (await lookup(u.hostname, { all: true })).map(x => x.address); } catch { throw new GuardError(502, 'This web address does not exist.'); }
  if (!ips.length || !ips.every(isPublic)) throw new GuardError(422, 'This address is not a public website.');
  for (const path of ['/netsentinel.txt', '/']) {
    const r = await page(new URL(path, origin), ips[0]);
    if (r.status !== 200) continue;
    if (path !== '/' ? r.text.trim() === code : (r.text.match(/<meta\b[^>]*>/gi) || []).some(m => /name=["']?netsentinel/i.test(m) && m.includes(code))) return true;
  }
  return false;
}
