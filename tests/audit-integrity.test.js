import test from 'node:test';
import assert from 'node:assert/strict';
import { createTestServer } from './helpers/testHarness.js';
import { verifyAuditChain } from '../src/services/auditService.js';

test('G5: Complete audit trail with exact entries, scoped visibility, API immutability, and DB tamper protection', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    const bob = env.newClient();

    await alice.register('alice@example.com', 'Password123!', 'Alice');
    await bob.register('bob@example.com', 'Password123!', 'Bob');

    const upload = await alice.uploadFile({
      title: 'Audit Target',
      filename: 'audit.txt',
      content: 'Important record',
    });
    const docId = upload.data.document.id;

    // Share with Bob (view)
    const shareRes = await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });
    const shareId = shareRes.data.share.id;

    // Bob views (allowed) and tries download (denied)
    assert.equal((await bob.request(`/api/documents/${docId}/view`)).status, 200);
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 403);

    // Alice upgrades to download, Bob downloads, Alice revokes, Alice deletes
    await alice.json(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'download' },
    });
    assert.equal((await bob.request(`/api/documents/${docId}/download`)).status, 200);
    await alice.json(`/api/documents/${docId}/shares/${shareId}`, { method: 'DELETE' });
    await alice.json(`/api/documents/${docId}`, { method: 'DELETE' });

    // Audit trail for document remains intact after deletion
    const docAudit = await alice.json(`/api/documents/${docId}/audit`);
    assert.equal(docAudit.status, 200);
    const actions = docAudit.data.entries.map((e) => e.action).reverse();
    assert.deepEqual(actions, [
      'DOCUMENT_UPLOADED',
      'DOCUMENT_SHARED',
      'DOCUMENT_VIEWED',
      'ACCESS_DENIED',
      'SHARE_PERMISSION_UPDATED',
      'DOCUMENT_DOWNLOADED',
      'SHARE_REVOKED',
      'DOCUMENT_DELETED',
    ]);

    // Every entry has actor, action, document, timestamp, and valid hash links
    for (const entry of docAudit.data.entries) {
      assert.ok(entry.actorEmail);
      assert.ok(entry.action);
      assert.equal(entry.documentId, docId);
      assert.equal(entry.documentTitle, 'Audit Target');
      assert.ok(entry.createdAt);
      assert.ok(entry.entryHash);
    }

    // Bob cannot see Alice's document audit entries
    const bobLogs = await bob.json('/api/audit-logs');
    assert.equal(bobLogs.status, 200);
    const leakedDocEntries = bobLogs.data.entries.filter((e) => e.documentId === docId);
    assert.equal(leakedDocEntries.length, 0);

    // HTTP mutation methods on /api/audit-logs are refused (405)
    for (const method of ['PUT', 'PATCH', 'DELETE', 'POST']) {
      const res = await alice.json('/api/audit-logs', { method, body: {} });
      assert.equal(res.status, 405, `${method} /api/audit-logs must return 405`);
    }

    // Cryptographic hash chain verifies cleanly
    const verifyRes = await alice.json('/api/audit-logs/verify');
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.data.valid, true);
    assert.ok(verifyRes.data.totalEntries >= 10);

    // Database triggers reject direct UPDATE or DELETE on audit_logs
    await assert.rejects(
      () => env.db.run("UPDATE audit_logs SET action = 'TAMPERED' WHERE seq = 1"),
      /append-only/i
    );
    await assert.rejects(
      () => env.db.run('DELETE FROM audit_logs WHERE seq = 1'),
      /append-only/i
    );

    // Simulate out-of-band tampering (e.g. if triggers were dropped) and prove verifyAuditChain catches it
    await env.db.exec('DROP TRIGGER prevent_audit_update;');
    await env.db.run("UPDATE audit_logs SET action = 'FORGED' WHERE seq = 2");
    const tamperedReport = await verifyAuditChain(env.db);
    assert.equal(tamperedReport.valid, false);
    assert.equal(tamperedReport.brokenAtSeq, 2);
  } finally {
    await env.cleanup();
  }
});

test('Admin can read full audit trail and enforce G4 without bypassing private document content', async () => {
  const env = await createTestServer();
  try {
    const alice = env.newClient();
    await alice.register('alice@example.com');
    const upload = await alice.uploadFile({
      title: 'Private Memo',
      filename: 'memo.txt',
      content: 'Eyes only',
    });
    const docId = upload.data.document.id;

    const { client: admin } = await env.createAdmin();

    // Admin can read document audit log
    const auditRes = await admin.json(`/api/documents/${docId}/audit`);
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.data.entries.length, 1);

    // Admin cannot silently read private document contents unless shared
    const viewAttempt = await admin.request(`/api/documents/${docId}/view`);
    assert.equal(viewAttempt.status, 403);

    // Admin CAN delete per G4 moderation capability
    const delRes = await admin.json(`/api/documents/${docId}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
  } finally {
    await env.cleanup();
  }
});
