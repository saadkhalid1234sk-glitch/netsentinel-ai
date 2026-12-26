// Runs the ownership check over the real internet. Used in GitHub Actions.
import assert from 'node:assert/strict'; import { verifySite } from '../guard/verify.js';
const site = process.argv[2] || 'https://netsentinel-ai-kohl.vercel.app';
assert.equal(await verifySite(site, 'netsentinel-public-test-code'), true); assert.equal(await verifySite(site, 'netsentinel-wrong'), false);
await assert.rejects(verifySite('https://localtest.me', 'x'), /not a public website/);
console.log('ownership check works on a real website');
