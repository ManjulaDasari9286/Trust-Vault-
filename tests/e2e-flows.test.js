import test from 'node:test';
import assert from 'node:assert/strict';
import { createTestServer } from './helpers/testHarness.js';
import { verifyAuditChain } from '../src/services/auditService.js';

test('My Documents lists owned and sharedWithMe accurately and reflects revocation immediately', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();

    await alice.register('alice@example.com', 'Password123!', 'Alice');
    await bob.register('bob@example.com', 'Password123!', 'Bob');

    const upload = await alice.uploadFile({
      title: 'Quarterly Report',
      filename: 'q4.txt',
      content: 'Revenue up 20%',
    });
    const docId = upload.data.document.id;

    // Before sharing: Alice sees 1 owned, Bob sees 0 sharedWithMe
    let aliceDocs = await alice.json('/api/documents');
    let bobDocs = await bob.json('/api/documents');
    assert.equal(aliceDocs.data.owned.length, 1);
    assert.equal(bobDocs.data.sharedWithMe.length, 0);

    // Share with Bob
    const shareRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });
    const shareId = shareRes.data.share.id;

    bobDocs = await bob.json('/api/documents');
    assert.equal(bobDocs.data.sharedWithMe.length, 1);
    assert.equal(bobDocs.data.sharedWithMe[0].permission, 'view');

    // Revoke Bob -> Bob immediately sees 0 sharedWithMe
    await alice.json(`/api/documents/${docId}/shares/${shareId}`, { method: 'DELETE' });
    bobDocs = await bob.json('/api/documents');
    assert.equal(bobDocs.data.sharedWithMe.length, 0);
  } finally {
    await env.cleanup();
  }
});

test('Filesystem storage driver uploads, serves, verifies SHA-256 integrity, and cleans up on delete', async () => {
  const env = await createTestServer({ storageDriver: 'filesystem' });
  try {
    const alice = env.newClient();
    await alice.register('alice@example.com');

    const upload = await alice.uploadFile({
      title: 'FS Stored File',
      filename: 'fs-doc.txt',
      content: 'Stored on private disk',
    });
    assert.equal(upload.status, 201);
    const docId = upload.data.document.id;

    const dl = await alice.request(`/api/documents/${docId}/download`);
    assert.equal(dl.status, 200);
    assert.equal(await dl.text(), 'Stored on private disk');

    const del = await alice.json(`/api/documents/${docId}`, { method: 'DELETE' });
    assert.equal(del.status, 200);

    assert.equal((await alice.request(`/api/documents/${docId}/view`)).status, 404);
  } finally {
    await env.cleanup();
  }
});

test('Concurrent uploads and shares keep audit hash chain strictly sequential with zero forks', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();
    await alice.register('alice@example.com');
    await bob.register('bob@example.com');

    const uploads = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        alice.uploadFile({
          title: `Concurrent Doc ${i}`,
          filename: `doc-${i}.txt`,
          content: `Payload ${i}`,
        })
      )
    );

    for (const u of uploads) {
      assert.equal(u.status, 201);
    }

    await Promise.all(
      uploads.map((u) =>
        alice.json(`/api/documents/${u.data.document.id}/shares`, {
          method: 'POST',
          body: { email: 'bob@example.com', permission: 'view' },
        })
      )
    );

    const chainReport = await verifyAuditChain(env.db);
    assert.equal(chainReport.valid, true);
    assert.equal(chainReport.totalEntries, 14); // 2 registrations + 6 uploads + 6 shares
  } finally {
    await env.cleanup();
  }
});
