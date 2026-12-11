import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { AUDIT_ACTIONS, appendAuditEntry, recordAuditEvent } from './auditService.js';

export class AppError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

const ACTIVE_BROWSER_MIME_TYPES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'application/javascript',
  'text/javascript',
  'application/ecmascript',
  'application/xml',
  'text/xml',
]);

export function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName ?? 'document')).replace(/[\r\n\0<>:"/\\|?*]+/g, '_').trim();
  const cleaned = base.replace(/^\.+/, '') || 'document';
  return cleaned.slice(0, 180);
}

export function getSafeViewHeaders(doc) {
  const safeName = sanitizeFilename(doc.original_filename);
  const rawMime = String(doc.mime_type || 'application/octet-stream').toLowerCase().split(';')[0].trim();

  if (ACTIVE_BROWSER_MIME_TYPES.has(rawMime)) {
    return {
      contentType: 'text/plain; charset=utf-8',
      disposition: `inline; filename="${safeName}"`,
      csp: "default-src 'none'; sandbox",
    };
  }

  if (rawMime === 'application/pdf') {
    return {
      contentType: 'application/pdf',
      disposition: `inline; filename="${safeName}"`,
      csp: "default-src 'self'; script-src 'none'; object-src 'self'",
    };
  }

  return {
    contentType: rawMime,
    disposition: `inline; filename="${safeName}"`,
    csp: "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox",
  };
}

export function getDownloadHeaders(doc) {
  const safeName = sanitizeFilename(doc.original_filename);
  return {
    contentType: doc.mime_type || 'application/octet-stream',
    disposition: `attachment; filename="${safeName}"`,
  };
}

export async function createDocument(db, config, owner, { title, file }, context = {}) {
  if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length === 0) {
    throw new AppError('A non-empty file is required', 400);
  }
  if (file.buffer.length > config.maxUploadBytes) {
    throw new AppError(`File exceeds maximum size of ${config.maxUploadBytes} bytes`, 413);
  }

  const originalFilename = sanitizeFilename(file.originalname);
  const cleanTitle = String(title ?? '').trim() || originalFilename;
  if (cleanTitle.length > 160) {
    throw new AppError('Document title must be 160 characters or fewer', 400);
  }

  const mimeType = String(file.mimetype || 'application/octet-stream').slice(0, 120);
  const sizeBytes = file.buffer.length;
  const sha256Hash = crypto.createHash('sha256').update(file.buffer).digest('hex');
  const documentId = crypto.randomUUID();
  const now = new Date().toISOString();
  const storageDriver = config.storageDriver;
  const storageKey = storageDriver === 'filesystem' ? crypto.randomUUID() : null;

  if (storageDriver === 'filesystem') {
    await fs.mkdir(config.storageDir, { recursive: true });
    const targetPath = path.join(config.storageDir, storageKey);
    await fs.writeFile(targetPath, file.buffer, { mode: 0o600 });
  }

  try {
    await db.withTransaction(
      async (tx) => {
        await tx.run(
          `INSERT INTO documents (
            id, owner_id, title, original_filename, mime_type,
            size_bytes, sha256_hash, storage_driver, storage_key,
            created_at, updated_at, deleted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
          [
            documentId,
            owner.id,
            cleanTitle,
            originalFilename,
            mimeType,
            sizeBytes,
            sha256Hash,
            storageDriver,
            storageKey,
            now,
            now,
          ]
        );

        if (storageDriver === 'database') {
          await tx.run(
            'INSERT INTO document_blobs (document_id, content) VALUES (?, ?)',
            [documentId, file.buffer]
          );
        }

        await appendAuditEntry(tx, {
          actorId: owner.id,
          actorEmail: owner.email,
          action: AUDIT_ACTIONS.DOCUMENT_UPLOADED,
          documentId,
          documentTitle: cleanTitle,
          metadata: {
            originalFilename,
            mimeType,
            sizeBytes,
            sha256Hash,
            ip: context.ip ?? null,
          },
          createdAt: now,
        });
      },
      { lockAudit: true }
    );
  } catch (err) {
    if (storageDriver === 'filesystem' && storageKey) {
      await fs.unlink(path.join(config.storageDir, storageKey)).catch(() => {});
    }
    throw err;
  }

  return {
    id: documentId,
    ownerId: owner.id,
    title: cleanTitle,
    originalFilename,
    mimeType,
    sizeBytes,
    sha256Hash,
    createdAt: now,
    updatedAt: now,
  };
}

/**
 * Centralized server-side authorization gate for every document operation.
 * Never trusts client-side state or cached permissions; queries live DB rows.
 */
export async function authorizeDocument(db, user, documentId, capability, context = {}) {
  const doc = await db.get(
    `SELECT d.*, u.email AS owner_email, u.name AS owner_name
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     WHERE d.id = ?`,
    [documentId]
  );

  if (!doc) {
    throw new AppError('Document not found', 404);
  }

  const isOwner = doc.owner_id === user.id;
  const isAdmin = user.role === 'admin';

  if (capability === 'audit_read') {
    if (isOwner || isAdmin) {
      return { doc, accessLevel: isOwner ? 'owner' : 'admin', share: null };
    }

    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: doc.id,
      documentTitle: doc.title,
      metadata: { capability, reason: 'owner_or_admin_required', ip: context.ip ?? null },
    });
    throw new AppError('Only the document owner or an admin can perform this action', 403);
  }

  if (doc.deleted_at !== null) {
    throw new AppError('Document not found', 404);
  }

  if (capability === 'owner_or_admin') {
    if (isOwner || isAdmin) {
      return { doc, accessLevel: isOwner ? 'owner' : 'admin', share: null };
    }

    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: doc.id,
      documentTitle: doc.title,
      metadata: { capability, reason: 'owner_or_admin_required', ip: context.ip ?? null },
    });
    throw new AppError('Only the document owner or an admin can perform this action', 403);
  }

  if (isOwner) {
    return { doc, accessLevel: 'owner', share: null };
  }

  const share = await db.get(
    `SELECT * FROM document_shares
     WHERE document_id = ? AND recipient_id = ? AND revoked_at IS NULL`,
    [documentId, user.id]
  );

  if (!share) {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: doc.id,
      documentTitle: doc.title,
      metadata: { capability, reason: 'no_active_share', ip: context.ip ?? null },
    });
    throw new AppError('You do not have access to this document', 403);
  }

  if (capability === 'download' && share.permission !== 'download') {
    await recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: AUDIT_ACTIONS.ACCESS_DENIED,
      documentId: doc.id,
      documentTitle: doc.title,
      metadata: {
        capability,
        shareId: share.id,
        permission: share.permission,
        reason: 'download_permission_required',
        ip: context.ip ?? null,
      },
    });
    throw new AppError('Download permission is required for this document', 403);
  }

  return { doc, accessLevel: share.permission, share };
}

export async function readDocumentBytes(db, config, doc) {
  let buffer;
  if (doc.storage_driver === 'filesystem') {
    const filePath = path.join(config.storageDir, path.basename(doc.storage_key));
    buffer = await fs.readFile(filePath);
  } else {
    const blobRow = await db.get(
      'SELECT content FROM document_blobs WHERE document_id = ?',
      [doc.id]
    );
    if (!blobRow) {
      throw new AppError('Document contents are unavailable', 404);
    }
    buffer = Buffer.from(blobRow.content);
  }

  const actualHash = crypto.createHash('sha256').update(buffer).digest('hex');
  if (actualHash !== doc.sha256_hash) {
    throw new AppError('Document integrity verification failed', 500);
  }

  return buffer;
}

export async function getDocumentMetadata(db, user, documentId, context = {}) {
  const { doc, accessLevel } = await authorizeDocument(db, user, documentId, 'view', context);
  return {
    id: doc.id,
    title: doc.title,
    originalFilename: doc.original_filename,
    mimeType: doc.mime_type,
    sizeBytes: Number(doc.size_bytes),
    sha256Hash: doc.sha256_hash,
    ownerId: doc.owner_id,
    ownerName: doc.owner_name,
    ownerEmail: doc.owner_email,
    accessLevel,
    createdAt: doc.created_at,
    updatedAt: doc.updated_at,
  };
}

export async function fetchDocumentForAction(db, config, user, documentId, mode, context = {}) {
  const capability = mode === 'download' ? 'download' : 'view';
  const { doc, accessLevel, share } = await authorizeDocument(db, user, documentId, capability, context);
  const buffer = await readDocumentBytes(db, config, doc);

  await recordAuditEvent(db, {
    actorId: user.id,
    actorEmail: user.email,
    action: mode === 'download' ? AUDIT_ACTIONS.DOCUMENT_DOWNLOADED : AUDIT_ACTIONS.DOCUMENT_VIEWED,
    documentId: doc.id,
    documentTitle: doc.title,
    metadata: {
      via: 'direct',
      accessLevel,
      shareId: share?.id ?? null,
      ip: context.ip ?? null,
    },
  });

  return { doc, accessLevel, buffer };
}

export async function listUserDocuments(db, user) {
  const ownedRows = await db.all(
    `SELECT d.*,
            (SELECT COUNT(*) FROM document_shares s
             WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
     FROM documents d
     WHERE d.owner_id = ? AND d.deleted_at IS NULL
     ORDER BY d.created_at DESC`,
    [user.id]
  );

  const sharedRows = await db.all(
    `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
            d.sha256_hash, d.owner_id, d.created_at, d.updated_at,
            u.name AS owner_name, u.email AS owner_email,
            s.id AS share_id, s.permission, s.created_at AS shared_at
     FROM document_shares s
     JOIN documents d ON d.id = s.document_id
     JOIN users u ON u.id = d.owner_id
     WHERE s.recipient_id = ? AND s.revoked_at IS NULL AND d.deleted_at IS NULL
     ORDER BY s.created_at DESC`,
    [user.id]
  );

  return {
    owned: ownedRows.map((row) => ({
      id: row.id,
      title: row.title,
      originalFilename: row.original_filename,
      mimeType: row.mime_type,
      sizeBytes: Number(row.size_bytes),
      sha256Hash: row.sha256_hash,
      activeShareCount: Number(row.active_share_count),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    sharedWithMe: sharedRows.map((row) => ({
      id: row.id,
      shareId: row.share_id,
      title: row.title,
      originalFilename: row.original_filename,
      mimeType: row.mime_type,
      sizeBytes: Number(row.size_bytes),
      sha256Hash: row.sha256_hash,
      ownerId: row.owner_id,
      ownerName: row.owner_name,
      ownerEmail: row.owner_email,
      permission: row.permission,
      sharedAt: row.shared_at,
      createdAt: row.created_at,
    })),
  };
}

export async function deleteDocument(db, config, user, documentId, context = {}) {
  const { doc } = await authorizeDocument(db, user, documentId, 'owner_or_admin', context);
  const now = new Date().toISOString();

  await db.withTransaction(
    async (tx) => {
      await tx.run(
        'UPDATE documents SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL',
        [now, now, doc.id]
      );

      await tx.run(
        'UPDATE document_shares SET revoked_at = ?, revoked_by = ?, updated_at = ? WHERE document_id = ? AND revoked_at IS NULL',
        [now, user.id, now, doc.id]
      );

      if (doc.storage_driver === 'database') {
        await tx.run('DELETE FROM document_blobs WHERE document_id = ?', [doc.id]);
      }

      await appendAuditEntry(tx, {
        actorId: user.id,
        actorEmail: user.email,
        action: AUDIT_ACTIONS.DOCUMENT_DELETED,
        documentId: doc.id,
        documentTitle: doc.title,
        metadata: { ip: context.ip ?? null },
        createdAt: now,
      });
    },
    { lockAudit: true }
  );

  if (doc.storage_driver === 'filesystem' && doc.storage_key) {
    await fs.unlink(path.join(config.storageDir, path.basename(doc.storage_key))).catch(() => {});
  }

  return { deleted: true, id: doc.id };
}
