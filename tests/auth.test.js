import test from 'node:test';
import assert from 'node:assert/strict';
import { createTestServer } from './helpers/testHarness.js';

test('Authentication lifecycle: register, /me, logout revokes session, login, privilege escalation blocked', async () => {
  const env = await createTestServer();
  try {
    const client = env.newClient();

    // Attempt privilege escalation by sending role: 'admin'
    const reg = await client.register('alice@example.com', 'StrongPass123!', 'Alice', {
      role: 'admin',
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.data.user.role, 'user', 'Public signup must ignore client-supplied role');
    assert.ok(client.cookies.get('tv_session'), 'Session cookie should be set');

    const savedCookie = client.cookies.get('tv_session');

    const me = await client.json('/api/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.data.user.email, 'alice@example.com');

    // Logout revokes session server-side
    const logout = await client.json('/api/auth/logout', { method: 'POST' });
    assert.equal(logout.status, 200);

    // Replaying the old session token after logout must fail with 401
    client.cookies.set('tv_session', savedCookie);
    const afterLogout = await client.json('/api/auth/me');
    assert.equal(afterLogout.status, 401);

    // Wrong password returns 401
    const badLogin = await client.login('alice@example.com', 'WrongPass!');
    assert.equal(badLogin.status, 401);

    // Valid login succeeds
    const goodLogin = await client.login('alice@example.com', 'StrongPass123!');
    assert.equal(goodLogin.status, 200);
    assert.equal(goodLogin.data.user.email, 'alice@example.com');
  } finally {
    await env.cleanup();
  }
});

test('Duplicate registration returns 409 and CSRF cross-origin requests are blocked', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    await alice.register('alice@example.com');

    const dup = await env.newClient().register('ALICE@example.com');
    assert.equal(dup.status, 409);

    // Cross-site request with mismatched Origin must be rejected
    const csrfAttempt = await alice.json('/api/documents', {
      method: 'DELETE',
      headers: { Origin: 'https://evil-attacker.example' },
    });
    assert.equal(csrfAttempt.status, 403);

    // Sec-Fetch-Site: cross-site must also be rejected
    const crossSiteAttempt = await alice.json('/api/auth/logout', {
      method: 'POST',
      headers: { 'Sec-Fetch-Site': 'cross-site' },
    });
    assert.equal(crossSiteAttempt.status, 403);
  } finally {
    await env.cleanup();
  }
});

test('Auth endpoint rate limiting blocks brute-force bursts', async () => {
  const env = await createTestServer({ disableRateLimit: false });
  try {
    const attacker = env.newClient();
    let hit429 = false;
    for (let i = 0; i < 30; i += 1) {
      const res = await attacker.login('nobody@example.com', 'guess');
      if (res.status === 429) {
        hit429 = true;
        break;
      }
    }
    assert.equal(hit429, true, 'Repeated login attempts should trigger 429 rate limit');
  } finally {
    await env.cleanup();
  }
});
