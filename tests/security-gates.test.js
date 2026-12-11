import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createTestServer } from './helpers/testHarness.js';

test('G1 & G4: Private by default, unauthorized direct ID access and owner-only actions are refused', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();
    const charlie = env.newClient();

    await alice.register('alice@example.com', 'Password123!', 'Alice');
    await bob.register('bob@example.com', 'Password123!', 'Bob');
    await charlie.register('charlie@example.com', 'Password123!', 'Charlie');

    // Unauthenticated request -> 401
    const unauth = await env.newClient().json('/api/documents');
    assert.equal(unauth.status, 401);

    const upload = await alice.uploadFile({
      title: 'Board Acquisition Plan',
      filename: 'acquisition.txt',
      content: 'Top secret acquisition terms',
    });
    assert.equal(upload.status, 201);
    const docId = upload.data.document.id;

    // Nonexistent random UUID -> 404
    const missing = await bob.json(`/api/documents/${crypto.randomUUID()}`);
    assert.equal(missing.status, 404);

    // G1: Bob cannot view, download, or inspect Alice's unshared document
    assert.equal((await bob.json(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);

    // G4: Bob cannot share, list shares, read audit log, or delete Alice's document
    assert.equal(
      (await bob.json(`/api/documents/${docId}/shares`, {
        method: 'POST',
        body: { email: 'charlie@example.com', permission: 'download' },
      })).status,
      403
    );
    assert.equal((await bob.json(`/api/documents/${docId}/shares`)).status, 403);
    assert.equal((await bob.json(`/api/documents/${docId}/audit`)).status, 403);
    assert.equal((await bob.json(`/api/documents/${docId}`, { method: 'DELETE' })).status, 403);
  } finally {
    await env.cleanup();
  }
});

test('G3 & G4: Permission levels (view vs download) enforced server-side; shared user cannot re-share', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();
    const charlie = env.newClient();

    await alice.register('alice@example.com', 'Password123!', 'Alice');
    await bob.register('bob@example.com', 'Password123!', 'Bob');
    await charlie.register('charlie@example.com', 'Password123!', 'Charlie');

    const upload = await alice.uploadFile({
      title: 'Salary Bands',
      filename: 'salaries.txt',
      content: 'Band A: 100k',
    });
    const docId = upload.data.document.id;

    // Share with Bob at 'view' level
    const shareRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });
    assert.equal(shareRes.status, 201);
    const shareToken = shareRes.data.shareToken;
    assert.ok(shareToken);

    // Bob CAN view via direct endpoint and share link
    const viewRes = await bob.request(`/api/documents/${docId}/view`);
    assert.equal(viewRes.status, 200);
    assert.equal(await viewRes.text(), 'Band A: 100k');
    assert.match(viewRes.headers.get('cache-control') || '', /no-store/);

    const linkViewRes = await bob.request(`/api/shares/t/${shareToken}/view`);
    assert.equal(linkViewRes.status, 200);

    // G3: Bob CANNOT download via direct endpoint OR share link when permission is 'view'
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.request(`/api/shares/t/${shareToken}/download`)).status, 403);

    // G3 & G4: Bob CANNOT change sharing or share with Charlie
    assert.equal(
      (await bob.json(`/api/documents/${docId}/shares`, {
        method: 'POST',
        body: { email: 'charlie@example.com', permission: 'download' },
      })).status,
      403
    );

    // Upgrade Bob to 'download'
    const upgradeRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'download' },
    });
    assert.equal(upgradeRes.status, 200);

    // Now Bob CAN download via both routes
    const dlRes = await bob.request(`/api/documents/${docId}/download`);
    assert.equal(dlRes.status, 200);
    assert.match(dlRes.headers.get('content-disposition') || '', /^attachment;/);
    assert.equal(await dlRes.text(), 'Band A: 100k');
    assert.equal((await bob.request(`/api/shares/t/${shareToken}/download`)).status, 200);

    // Even with 'download' permission, Bob still CANNOT share, revoke, or delete (G4)
    assert.equal(
      (await bob.json(`/api/documents/${docId}/shares`, {
        method: 'POST',
        body: { email: 'charlie@example.com', permission: 'view' },
      })).status,
      403
    );
    assert.equal((await bob.json(`/api/documents/${docId}`, { method: 'DELETE' })).status, 403);
  } finally {
    await env.cleanup();
  }
});

test('G2: Revocation takes effect immediately across direct URLs, share tokens, and re-sharing', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();
    const charlie = env.newClient();

    await alice.register('alice@example.com');
    await bob.register('bob@example.com');
    await charlie.register('charlie@example.com');

    const upload = await alice.uploadFile({
      title: 'Incident Report',
      filename: 'incident.txt',
      content: 'Root cause summary',
    });
    const docId = upload.data.document.id;

    const shareRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'download' },
    });
    const shareId = shareRes.data.share.id;
    const oldToken = shareRes.data.shareToken;

    // Confirm Bob works before revocation
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 200);
    assert.equal((await bob.request(`/api/shares/t/${oldToken}/download`)).status, 200);

    // Charlie cannot use Bob's share token even while Bob's share is active
    assert.equal((await charlie.request(`/api/shares/t/${oldToken}/view`)).status, 403);

    // Alice revokes Bob's share
    const revokeRes = await alice.json(`/api/documents/${docId}/shares/${shareId}`, {
      method: 'DELETE',
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.data.revoked, true);

    // Immediately refused on EVERY path
    assert.equal((await bob.json(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.json(`/api/shares/t/${oldToken}`)).status, 403);
    assert.equal((await bob.request(`/api/shares/t/${oldToken}/view`)).status, 403);
    assert.equal((await bob.request(`/api/shares/t/${oldToken}/download`)).status, 403);

    // Even if Alice later re-shares with Bob, the OLD revoked token remains permanently invalid
    const reshareRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });
    assert.equal(reshareRes.status, 201);
    assert.notEqual(reshareRes.data.shareToken, oldToken);
    assert.equal((await bob.request(`/api/shares/t/${oldToken}/view`)).status, 403);
    assert.equal((await bob.request(`/api/shares/t/${reshareRes.data.shareToken}/view`)).status, 200);
  } finally {
    await env.cleanup();
  }
});

test('Stored XSS neutralization and filename sanitization on upload and view', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    await alice.register('alice@example.com');

    const upload = await alice.uploadFile({
      title: 'Suspicious HTML',
      filename: '../../evil"\r\n.html',
      content: '<script>alert("xss")</script>',
      mimeType: 'text/html',
    });
    assert.equal(upload.status, 201);
    assert.ok(!upload.data.document.originalFilename.includes('..'));
    assert.ok(!upload.data.document.originalFilename.includes('\n'));

    const viewRes = await alice.request(`/api/documents/${upload.data.document.id}/view`);
    assert.equal(viewRes.status, 200);
    assert.match(viewRes.headers.get('content-type') || '', /^text\/plain/);
    assert.equal(viewRes.headers.get('x-content-type-options'), 'nosniff');
    assert.match(viewRes.headers.get('content-security-policy') || '', /sandbox/);
  } finally {
    await env.cleanup();
  }
});
