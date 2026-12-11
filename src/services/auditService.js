import crypto from 'node:crypto';
import { sha256Hex } from './password.js';

export const AUDIT_ACTIONS = Object.freeze({
  USER_REGISTERED: 'USER_REGISTERED',
  USER_LOGIN: 'USER_LOGIN',
  USER_LOGOUT: 'USER_LOGOUT',
  LOGIN_FAILED: 'LOGIN_FAILED',
  DOCUMENT_UPLOADED: 'DOCUMENT_UPLOADED',
  DOCUMENT_SHARED: 'DOCUMENT_SHARED',
  SHARE_PERMISSION_UPDATED: 'SHARE_PERMISSION_UPDATED',
  SHARE_REVOKED: 'SHARE_REVOKED',
  DOCUMENT_VIEWED: 'DOCUMENT_VIEWED',
  DOCUMENT_DOWNLOADED: 'DOCUMENT_DOWNLOADED',
  DOCUMENT_DELETED: 'DOCUMENT_DELETED',
  ACCESS_DENIED: 'ACCESS_DENIED',
});

function computeEntryHash(payload) {
  const canonical = JSON.stringify({
    seq: Number(payload.seq),
    id: payload.id,
    actorId: payload.actor_id ?? null,
    actorEmail: payload.actor_email,
    action: payload.action,
    documentId: payload.document_id ?? null,
    documentTitle: payload.document_title ?? null,
    targetUserId: payload.target_user_id ?? null,
    targetEmail: payload.target_email ?? null,
    metadataJson: payload.metadata_json,
    createdAt: payload.created_at,
    prevHash: payload.prev_hash,
  });
  return sha256Hex(canonical);
}

/**
 * Appends a single tamper-evident entry to `audit_logs` within an active,
 * serialized database transaction.
 */
export async function appendAuditEntry(tx, event) {
  const last = await tx.get('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1');
  const nextSeq = last ? Number(last.seq) + 1 : 1;
  const prevHash = last ? last.entry_hash : 'GENESIS';

  const row = {
    seq: nextSeq,
    id: crypto.randomUUID(),
    actor_id: event.actorId ?? null,
    actor_email: event.actorEmail,
    action: event.action,
    document_id: event.documentId ?? null,
    document_title: event.documentTitle ?? null,
    target_user_id: event.targetUserId ?? null,
    target_email: event.targetEmail ?? null,
    metadata_json: JSON.stringify(event.metadata ?? {}),
    prev_hash: prevHash,
    created_at: event.createdAt ?? new Date().toISOString(),
  };

  const entryHash = computeEntryHash(row);

  await tx.run(
    `INSERT INTO audit_logs (
      seq, id, actor_id, actor_email, action,
      document_id, document_title, target_user_id, target_email,
      metadata_json, prev_hash, entry_hash, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.seq,
      row.id,
      row.actor_id,
      row.actor_email,
      row.action,
      row.document_id,
      row.document_title,
      row.target_user_id,
      row.target_email,
      row.metadata_json,
      row.prev_hash,
      entryHash,
      row.created_at,
    ]
  );

  return { ...row, entry_hash: entryHash };
}

export async function recordAuditEvent(db, event) {
  return db.withTransaction(
    async (tx) => appendAuditEntry(tx, event),
    { lockAudit: true }
  );
}

function formatAuditRow(row) {
  let metadata = {};
  try {
    metadata = JSON.parse(row.metadata_json);
  } catch {
    metadata = {};
  }
  return {
    seq: Number(row.seq),
    id: row.id,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    action: row.action,
    documentId: row.document_id,
    documentTitle: row.document_title,
    targetUserId: row.target_user_id,
    targetEmail: row.target_email,
    metadata,
    prevHash: row.prev_hash,
    entryHash: row.entry_hash,
    createdAt: row.created_at,
  };
}

/**
 * Lists audit entries visible to the requesting user:
 * - Admin: sees all audit entries (optionally filtered by documentId or action).
 * - Regular user: sees ONLY entries for documents they own, plus their own account events
 *   when no specific documentId is queried.
 */
export async function listAuditLogsForUser(db, user, { documentId = null, action = null, limit = 100 } = {}) {
  const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const params = [];
  const clauses = [];

  if (user.role !== 'admin') {
    if (documentId) {
      clauses.push('d.owner_id = ?');
      params.push(user.id);
    } else {
      clauses.push('(d.owner_id = ? OR (a.document_id IS NULL AND a.actor_id = ?))');
      params.push(user.id, user.id);
    }
  }

  if (documentId) {
    clauses.push('a.document_id = ?');
    params.push(documentId);
  }

  if (action) {
    clauses.push('a.action = ?');
    params.push(action);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  params.push(safeLimit);

  const rows = await db.all(
    `SELECT a.*
     FROM audit_logs a
     LEFT JOIN documents d ON d.id = a.document_id
     ${whereSql}
     ORDER BY a.seq DESC
     LIMIT ?`,
    params
  );

  return rows.map(formatAuditRow);
}

/**
 * Recomputes every entry_hash and checks seq continuity across the entire ledger.
 * Any manual database tampering, row deletion, or re-ordering breaks the chain.
 */
export async function verifyAuditChain(db) {
  const rows = await db.all('SELECT * FROM audit_logs ORDER BY seq ASC');
  let expectedSeq = 1;
  let expectedPrevHash = 'GENESIS';

  for (const row of rows) {
    const seqNum = Number(row.seq);
    if (seqNum !== expectedSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Sequence gap detected: expected ${expectedSeq}, found ${seqNum}`,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Previous hash mismatch at seq ${seqNum}`,
      };
    }

    const recomputed = computeEntryHash(row);
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Entry hash tampered at seq ${seqNum}`,
      };
    }

    expectedSeq += 1;
    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: rows.length > 0 ? rows[rows.length - 1].entry_hash : 'GENESIS',
  };
}
