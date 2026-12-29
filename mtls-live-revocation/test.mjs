import test from 'node:test';
import assert from 'node:assert/strict';
import { Policy, start } from './lab.mjs';

test('policy defaults to denial and grants expire at the boundary', () => {
  const p = new Policy();
  assert.equal(p.permits('a', 1), false);
  p.grant('a', 50);
  assert.equal(p.permits('a', 49), true);
  assert.equal(p.permits('a', 50), false);
  assert.throws(() => p.grant('a', Infinity), TypeError);
});

for (const hybrid of process.env.TEST_HYBRID === '1' ? [false, true] : [false]) {
  const mode = hybrid ? 'hybrid' : 'classical';
  test(mode + ' TLS 1.3 session and authorization', async t => {
    let now = Date.now();
    const lab = await start({ hybrid, clock: () => now });
    t.after(() => lab.close());
    await t.test('missing certificate fails before application access', async () => {
      await assert.rejects(lab.client('none')(), /certificate|alert|socket hang up|reset/i);
      assert.equal(lab.reads(), 0);
    });
    await t.test('CA signature alone grants no permission', async () => {
      assert.equal((await lab.client('guest')()).status, 403);
      assert.equal(lab.reads(), 0);
    });
    await t.test('same connection and same certificate, different decision', async () => {
      lab.policy.grant(lab.member, now + 100);
      const request = lab.client('member');
      const before = await request();
      assert.equal(before.status, 200);
      assert.equal(before.group, hybrid ? 'X25519MLKEM768' : 'prime256v1');
      assert.equal(before.keyType, hybrid ? 'ml-dsa-65' : 'ec');
      lab.policy.revoke(lab.member);
      const after = await request();
      assert.equal(after.status, 403);
      assert.equal(after.connection, before.connection);
      assert.ok(after.reused);
      assert.equal(after.body, '');
      assert.equal(lab.reads(), 1);
      assert.equal((await lab.client('member')()).status, 403);
    });
    await t.test('expiry is evaluated at request time', async () => {
      const request = lab.client('member');
      lab.policy.grant(lab.member, now + 1);
      assert.equal((await request()).status, 200);
      now++;
      assert.equal((await request()).status, 403);
    });
    await t.test('unavailable policy stops reads', async () => {
      lab.policy.grant(lab.member, now + 100);
      const request = lab.client('member');
      const count = lab.reads();
      assert.equal((await request('/other')).status, 404);
      lab.policy.available = false;
      assert.equal((await request()).status, 403);
      assert.equal(lab.reads(), count);
    });
  });
}
