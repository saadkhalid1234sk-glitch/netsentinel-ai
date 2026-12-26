import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Guard, cleanURL, mask, sourceOf } from '../guard/core.js';
import { LocalStore, RestStore, getStore } from '../guard/store.js';
import { isPublic } from '../guard/verify.js';
import { redisRest } from './redis-rest.js';

const tmp = mkdtempSync(join(tmpdir(), 'ns-')); const stores = { memory: () => new LocalStore() }; let redis, rest;
let have = true; try { execFileSync('redis-server', ['--version']); } catch { have = false; }
before(async () => { if (!have) return; redis = spawn('redis-server', ['--port', '6399', '--save', '', '--dir', tmp], { stdio: 'ignore' }); rest = redisRest(6399); await new Promise(r => rest.listen(0, r)); await new Promise(r => setTimeout(r, 500)); });
after(() => { redis?.kill(); rest?.close(); rmSync(tmp, { recursive: true, force: true }); });
if (have) stores.redis = () => new RestStore(`http://localhost:${rest.address().port}`, 't');

for (const [name, make] of Object.entries(stores)) {
  const setup = async (mode = 'protect') => { let t = Date.now(); const g = new Guard(make(), { now: () => t }), c = await g.create({ url: 'shop.example.com/login' }); await g.setVerified(c); await g.act(await g.site(c.id), { action: 'mode', value: mode }); return { g, c, s: () => g.site(c.id), skip: ms => { t += ms; } }; };
  const fail = async (x, ip, username, n = 1) => { let r; for (let i = 0; i < n; i++) r = await x.g.report(await x.s(), { ip, username, success: false, ua: 'Mozilla' }); return r; };
  const check = async (x, ip, username, more = {}) => x.g.check(await x.s(), { ip, username, path: '/login', ua: 'Mozilla', ...more });

  test(`${name}: five wrong passwords lock one account for one visitor only`, async () => {
    const x = await setup(); assert.equal((await fail(x, '8.8.8.8', 'ali@x.com', 4)).allow, true); assert.equal((await fail(x, '8.8.8.8', 'Ali@x.com ')).allow, false);
    assert.equal((await check(x, '8.8.8.8', 'ali@x.com')).allow, false); assert.equal((await check(x, '8.8.8.8', 'sara@x.com')).allow, true); assert.equal((await check(x, '9.9.9.9', 'ali@x.com')).allow, true);
    x.skip(16 * 60000); assert.equal((await check(x, '8.8.8.8', 'ali@x.com')).allow, true, 'block ends after 15 minutes');
  });
  test(`${name}: a right password clears earlier mistakes`, async () => { const x = await setup(); await fail(x, '8.8.4.4', 'a@x.com', 4); await x.g.report(await x.s(), { ip: '8.8.4.4', username: 'a@x.com', success: true }); assert.equal((await fail(x, '8.8.4.4', 'a@x.com', 4)).allow, true); });
  test(`${name}: one source trying many accounts is blocked everywhere`, async () => {
    const x = await setup(); let r; for (let i = 0; i < 8; i++) r = await fail(x, '1.1.1.1', `u${i}@x.com`); assert.equal(r.allow, false); assert.equal((await check(x, '1.1.1.1', 'new@x.com')).allow, false);
    const d = await x.g.state(await x.s()); assert.equal(d.alerts[0].rule, 'stuffing'); assert.equal(d.counts.fail, '8'); assert.ok(!JSON.stringify(d).includes('new@x.com'), 'names are masked');
  });
  test(`${name}: many sources on one account warn but never lock the owner out`, async () => { const x = await setup(); for (let i = 0; i < 6; i++) await fail(x, `20.0.0.${i}`, 'boss@x.com', 2); assert.equal((await x.g.state(await x.s())).alerts[0].rule, 'distributed'); assert.equal((await check(x, '20.0.0.99', 'boss@x.com')).allow, true); });
  test(`${name}: flood, scanner and attack tool`, async () => {
    const x = await setup(); let r; for (let i = 0; i < 121; i++) r = await check(x, '3.3.3.3'); assert.equal(r.reason, 'Request flood');
    for (const p of ['/.env', '/wp-login.php', '/%2e%2e/etc/passwd']) r = await check(x, '4.4.4.4', undefined, { path: p }); assert.equal(r.allow, false); assert.equal((await check(x, '5.5.5.5', undefined, { ua: 'sqlmap/1.8' })).allow, false);
  });
  test(`${name}: watch mode never blocks, and protection needs a proven owner`, async () => {
    const x = await setup('watch'); assert.deepEqual([(await fail(x, '6.6.6.6', 'a@x.com', 9)).allow, (await check(x, '6.6.6.6', 'a@x.com')).action], [true, 'would_block']);
    const c = await x.g.create({ url: 'https://other.com' }); await assert.rejects(async () => x.g.act(await x.g.site(c.id), { action: 'mode', value: 'protect' }), /own the site/);
  });
  test(`${name}: block, unblock, allow and delete by hand`, async () => {
    const x = await setup(), act = async (action, value) => x.g.act(await x.s(), { action, value }); await act('block', '7.7.7.7'); assert.equal((await check(x, '7.7.7.7')).allow, false); await act('unblock', '7.7.7.7'); assert.equal((await check(x, '7.7.7.7')).allow, true);
    await act('allow', '7.7.7.7'); await fail(x, '7.7.7.7', 'a@x.com', 30); assert.equal((await check(x, '7.7.7.7', 'a@x.com')).allow, true); await assert.rejects(act('block', 'x; rm')); await act('delete'); await assert.rejects(x.s(), /No such site/);
  });
  test(`${name}: keys are checked and never stored in the clear`, async () => { const x = await setup(); await assert.rejects(x.g.auth(x.c.id, x.c.dash, 'secret'), /Wrong key/); await x.g.auth(x.c.id, x.c.secret, 'secret'); assert.ok(!JSON.stringify(await x.s()).includes(x.c.secret)); });
}
test('addresses, masking and private networks', () => {
  assert.equal(sourceOf('2a02:1:2:3:4::9'), '2a02:1:2:3::/64'); assert.equal(sourceOf('2a02::1'), '2a02:0:0:0::/64'); assert.equal(mask('saad@gmail.com'), 'sa**@gmail.com'); assert.equal(cleanURL('example.com/a?b'), 'https://example.com'); for (const b of ['', 'abc', 'ftp://x.com', 'javascript:alert(1)']) assert.throws(() => cleanURL(b));
  for (const ip of ['127.0.0.1', '10.1.1.1', '169.254.169.254', '192.168.1.1', '::1', 'fd00::1', '::ffff:127.0.0.1', '100.64.0.1']) assert.equal(isPublic(ip), false, ip); assert.ok(isPublic('8.8.8.8') && isPublic('2606:4700::1111'));
});
test('local data survives a restart, and the cloud refuses to run without storage', async () => {
  const f = join(tmp, 'd.json'), a = new LocalStore(f), c = await new Guard(a).create({ url: 'https://a.com' }); a.flush(); assert.equal((await new Guard(new LocalStore(f)).site(c.id)).url, 'https://a.com'); assert.equal(getStore({ VERCEL: '1' }), null);
  assert.ok(!readFileSync(f, 'utf8').includes(c.secret));
});
