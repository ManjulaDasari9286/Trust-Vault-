import crypto from 'node:crypto';
import { AUDIT_ACTIONS, appendAuditEntry, recordAuditEvent } from './auditService.js';
import { AppError, authorizeDocument, readDocumentBytes } from './documentService.js';
import { normalizeEmail } from './authService.js';
import { generateOpaqueToken, sha256Hex } from './password.js';

const VALID_PERMISSIONS = new Set(['view', 'download']);

export async function listDocumentShares(db, actor, documentId, context = {}) {
  await authorizeDocument(db, actor, documentId, 'owner_or_admin', context);

  const rows = await db.all(
    `SELECT s.id, s.document_id, s.recipient_id, s.permission, s.created_at, s.updated_at, s.revoked_at,
            u.email AS recipient_email, u.name AS recipient_name,
            g.email AS granted_by_email
     FROM document_shares s
     JOIN users u ON u.id = s.recipient_id
     JOIN users g ON g.id = s.granted_by
     WHERE s.document_id = ?
     ORDER BY s.revoked_at IS NOT NULL ASC, s.created_at DESC`,
    [documentId]
  );

  return rows.map((row) => ({
    id: row.id,
    documentId: row.document_id,
    recipientId: row.recipient_id,
    recipientEmail: row.recipient_email,
    recipientName: row.recipient_name,
    grantedByEmail: row.granted_by_email,
    permission: row.permission,
    active: row.revoked_at === null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    revokedAt: row.revoked_at,
  }));
}

export async function grantOrUpdateShare(db, actor, documentId, { email, permission }, context = {}) {
  const { doc } = await authorizeDocument(db, actor, documentId, 'owner_or_admin', context);

  const cleanPermission = String(permission ?? '').trim().toLowerCase();
  if (!VALID_PERMISSIONS.has(cleanPermission)) {
    throw new AppError('Permission must be "view" or "download"', 400);
  }

  const cleanEmail = normalizeEmail(email);
  if (!cleanEmail) {
    throw new AppError('Recipient email is required', 400);
  }

  const recipient = await db.get(
    'SELECT id, email, name FROM users WHERE email = ?',
    [cleanEmail]
  );
  if (!recipient) {
    throw new AppError('No registered account found with that email', 404);
  }
  if (recipient.id === doc.owner_id) {
    throw new AppError('Document owner already has full access', 400);
  }

  const now = new Date().toISOString();

  return db.withTransaction(
    async (tx) => {
      const existing = await tx.get(
        `SELECT * FROM document_shares
         WHERE document_id = ? AND recipient_id = ? AND revoked_at IS NULL`,
        [doc.id, recipient.id]
      );

      if (existing) {
        if (existing.permission === cleanPermission) {
          return {
            share: {
              id: existing.id,
              documentId: existing.document_id,
              recipientId: recipient.id,
              recipientEmail: recipient.email,
              recipientName: recipient.name,
              permission: existing.permission,
              active: true,
              createdAt: existing.created_at,
              updatedAt: existing.updated_at,
            },
            shareToken: null,
            unchanged: true,
          };
        }

        await tx.run(
          'UPDATE document_shares SET permission = ?, updated_at = ? WHERE id = ?',
          [cleanPermission, now, existing.id]
        );

        await appendAuditEntry(tx, {
          actorId: actor.id,
          actorEmail: actor.email,
          action: AUDIT_ACTIONS.SHARE_PERMISSION_UPDATED,
          documentId: doc.id,
          documentTitle: doc.title,
          targetUserId: recipient.id,
          targetEmail: recipient.email,
          metadata: {
            shareId: existing.id,
            previousPermission: existing.permission,
            newPermission: cleanPermission,
            ip: context.ip ?? null,
          },
          createdAt: now,
        });

        return {
          share: {
            id: existing.id,
            documentId: existing.document_id,
            recipientId: recipient.id,
            recipientEmail: recipient.email,
            recipientName: recipient.name,
            permission: cleanPermission,
            active: true,
            createdAt: existing.created_at,
            updatedAt: now,
          },
          shareToken: null,
          updated: true,
        };
      }

      const shareId = crypto.randomUUID();
      const rawShareToken = generateOpaqueToken(24);
      const shareTokenHash = sha256Hex(rawShareToken);

      await tx.run(
        `INSERT INTO document_shares (
          id, document_id, recipient_id, granted_by, permission,
          share_token_hash, created_at, updated_at, revoked_at, revoked_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
        [
          shareId,
          doc.id,
          recipient.id,
          actor.id,
          cleanPermission,
          shareTokenHash,
          now,
          now,
        ]
      );

      await appendAuditEntry(tx, {
        actorId: actor.id,
        actorEmail: actor.email,
        action: AUDIT_ACTIONS.DOCUMENT_SHARED,
        documentId: doc.id,
        documentTitle: doc.title,
        targetUserId: recipient.id,
        targetEmail: recipient.email,
        metadata: {
          shareId,
          permission: cleanPermission,
          ip: context.ip ?? null,
        },
        createdAt: now,
      });

      return {
        share: {
          id: shareId,
          documentId: doc.id,
          recipientId: recipient.id,
          recipientEmail: recipient.email,
          recipientName: recipient.name,
          permission: cleanPermission,
          active: true,
          createdAt: now,
          updatedAt: now,
        },
        shareToken: rawShareToken,
        created: true,
      };
    },
    { lockAudit: true }
  );
}

export async function revokeShare(db, actor, documentId, shareIdOrUserId, context = {}) {
  const { doc } = await authorizeDocument(db, actor, documentId, 'owner_or_admin', context);
  const now = new Date().toISOString();

  return db.withTransaction(
    async (tx) => {
      const activeShare = await tx.get(
        `SELECT s.*, u.email AS recipient_email
         FROM document_shares s
         JOIN users u ON u.id = s.recipient_id
         WHERE s.document_id = ?
           AND (s.id = ? OR s.recipient_id = ?)
           AND s.revoked_at IS NULL`,
        [doc.id, shareIdOrUserId, shareIdOrUserId]
      );

      if (!activeShare) {
        throw new AppError('Active share not found', 404);
      }

      await tx.run(
        `UPDATE document_shares
         SET revoked_at = ?, revoked_by = ?, updated_at = ?
         WHERE id = ? AND revoked_at IS NULL`,
        [now, actor.id, now, activeShare.id]
      );

      await appendAuditEntry(tx, {
        actorId: actor.id,
        actorEmail: actor.email,
        action: AUDIT_ACTIONS.SHARE_REVOKED,
        documentId: doc.id,
        documentTitle: doc.title,
        targetUserId: activeShare.recipient_id,
        targetEmail: activeShare.recipient_email,
        metadata: {
          shareId: activeShare.id,
          previousPermission: activeShare.permission,
          ip: context.ip ?? null,
        },
        createdAt: now,
      });

      return {
        revoked: true,
        shareId: activeShare.id,
        recipientId: activeShare.recipient_id,
        recipientEmail: activeShare.recipient_email,
        revokedAt: now,
      };
    },
    { lockAudit: true }
  );
}

/**
 * Resolves a per-share link token on the live database.
 * Requires an authenticated session matching the share's intended recipient,
 * checks revoked_at IS NULL, and enforces view vs download permission.
 */
export async function accessViaShareToken(db, config, user, rawToken, mode, context = {}) {
  const tokenHash = sha256Hex(String(rawToken ?? ''));
  const row = await db.get(
    `SELECT s.*,
            d.id AS doc_id, d.owner_id, d.title, d.original_filename, d.mime_type,
            d.size_bytes, d.sha256_hash, d.storage_driver, d.storage_key,
            d.deleted_at, d.created_at AS doc_created_at, d.updated_at AS doc_updated_at,
            u.name AS owner_name, u.email AS owner_email
     FROM document_shares s
     JOIN documents d ON d.id = s.document_id
     JOIN users u ON u.id = d.owner_id
     WHERE s.share_token_hash = ?`,
    [tokenHash]
  );

  if (!row) {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      metadata: { via: 'share_link', reason: 'invalid_share_token', ip: context.ip ?? null },
    });
    throw new AppError('Share link is invalid or expired', 403);
  }

  if (row.deleted_at !== null) {
    throw new AppError('Document not found', 404);
  }

  if (row.recipient_id !== user.id) {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: row.doc_id,
      documentTitle: row.title,
      metadata: {
        via: 'share_link',
        shareId: row.id,
        reason: 'share_token_wrong_recipient',
        ip: context.ip ?? null,
      },
    });
    throw new AppError('This share link belongs to another user', 403);
  }

  if (row.revoked_at !== null) {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: row.doc_id,
      documentTitle: row.title,
      metadata: {
        via: 'share_link',
        shareId: row.id,
        reason: 'share_revoked',
        ip: context.ip ?? null,
      },
    });
    throw new AppError('Access to this document has been revoked', 403);
  }

  if (mode === 'download' && row.permission !== 'download') {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: row.doc_id,
      documentTitle: row.title,
      metadata: {
        via: 'share_link',
        shareId: row.id,
        permission: row.permission,
        reason: 'download_permission_required',
        ip: context.ip ?? null,
      },
    });
    throw new AppError('Download permission is required for this document', 403);
  }

  const doc = {
    id: row.doc_id,
    owner_id: row.owner_id,
    title: row.title,
    original_filename: row.original_filename,
    mime_type: row.mime_type,
    size_bytes: row.size_bytes,
    sha256_hash: row.sha256_hash,
    storage_driver: row.storage_driver,
    storage_key: row.storage_key,
  };

  if (mode === 'metadata') {
    return {
      doc: {
        id: doc.id,
        title: doc.title,
        originalFilename: doc.original_filename,
        mimeType: doc.mime_type,
        sizeBytes: Number(doc.size_bytes),
        sha256Hash: doc.sha256_hash,
        ownerName: row.owner_name,
        ownerEmail: row.owner_email,
        permission: row.permission,
        createdAt: row.doc_created_at,
      },
    };
  }

  const buffer = await readDocumentBytes(db, config, doc);

  await recordAuditEvent(db, {
    actorId: user.id,
    actorEmail: user.email,
    action: mode === 'download' ? AUDIT_ACTIONS.DOCUMENT_DOWNLOADED : AUDIT_ACTIONS.DOCUMENT_VIEWED,
    documentId: doc.id,
    documentTitle: doc.title,
    metadata: {
      via: 'share_link',
      accessLevel: row.permission,
      shareId: row.id,
      ip: context.ip ?? null,
    },
  });

  return { doc, permission: row.permission, buffer };
}
