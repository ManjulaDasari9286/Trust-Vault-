import crypto from 'node:crypto';
import {
  generateOpaqueToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from './password.js';
import { AUDIT_ACTIONS, appendAuditEntry, recordAuditEvent } from './auditService.js';

export class AuthError extends Error {
  constructor(message, status = 401) {
    super(message);
    this.status = status;
  }
}

export function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase();
}

function validateSignupInput({ email, name, password }) {
  const cleanEmail = normalizeEmail(email);
  const cleanName = String(name ?? '').trim();
  const rawPassword = String(password ?? '');

  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    throw new AuthError('Please enter a valid email address', 400);
  }
  if (cleanName.length < 2 || cleanName.length > 80) {
    throw new AuthError('Name must be between 2 and 80 characters', 400);
  }
  if (rawPassword.length < 8 || rawPassword.length > 128) {
    throw new AuthError('Password must be between 8 and 128 characters', 400);
  }

  return { email: cleanEmail, name: cleanName, password: rawPassword };
}

export async function registerUser(db, config, input, context = {}) {
  const { email, name, password } = validateSignupInput(input);
  const existing = await db.get('SELECT id FROM users WHERE email = ?', [email]);
  if (existing) {
    throw new AuthError('An account with this email already exists', 409);
  }

  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const now = new Date();
  const createdAt = now.toISOString();
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(now.getTime() + config.sessionTtlHours * 3600 * 1000).toISOString();

  await db.withTransaction(
    async (tx) => {
      // Public signup always assigns 'user' — never trusts client-supplied role.
      await tx.run(
        'INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        [userId, email, name, passwordHash, 'user', createdAt]
      );

      await tx.run(
        `INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          sessionId,
          userId,
          tokenHash,
          context.ip ?? null,
          context.userAgent ?? null,
          expiresAt,
          createdAt,
        ]
      );

      await appendAuditEntry(tx, {
        actorId: userId,
        actorEmail: email,
        action: AUDIT_ACTIONS.USER_REGISTERED,
        metadata: { ip: context.ip ?? null },
        createdAt,
      });
    },
    { lockAudit: true }
  );

  return {
    user: { id: userId, email, name, role: 'user', createdAt },
    sessionToken: rawToken,
    expiresAt,
  };
}

export async function loginUser(db, config, { email, password }, context = {}) {
  const cleanEmail = normalizeEmail(email);
  const rawPassword = String(password ?? '');

  if (!cleanEmail || !rawPassword) {
    throw new AuthError('Email and password are required', 400);
  }

  const user = await db.get(
    'SELECT id, email, name, password_hash, role, created_at FROM users WHERE email = ?',
    [cleanEmail]
  );

  const valid = user ? await verifyPassword(rawPassword, user.password_hash) : false;
  if (!user || !valid) {
    await recordAuditEvent(db, {
      actorId: user?.id ?? null,
      actorEmail: cleanEmail,
      action: AUDIT_ACTIONS.LOGIN_FAILED,
      metadata: { ip: context.ip ?? null, reason: 'invalid_credentials' },
    });
    throw new AuthError('Invalid email or password', 401);
  }

  const now = new Date();
  const createdAt = now.toISOString();
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(now.getTime() + config.sessionTtlHours * 3600 * 1000).toISOString();

  await db.withTransaction(
    async (tx) => {
      await tx.run(
        `INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          sessionId,
          user.id,
          tokenHash,
          context.ip ?? null,
          context.userAgent ?? null,
          expiresAt,
          createdAt,
        ]
      );

      await appendAuditEntry(tx, {
        actorId: user.id,
        actorEmail: user.email,
        action: AUDIT_ACTIONS.USER_LOGIN,
        metadata: { ip: context.ip ?? null, sessionId },
        createdAt,
      });
    },
    { lockAudit: true }
  );

  return {
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      createdAt: user.created_at,
    },
    sessionToken: rawToken,
    expiresAt,
  };
}

export async function authenticateSession(db, rawToken) {
  if (!rawToken || typeof rawToken !== 'string') {
    return null;
  }
  const tokenHash = sha256Hex(rawToken);
  const row = await db.get(
    `SELECT
       s.id AS session_id,
       s.expires_at,
       s.revoked_at,
       u.id AS user_id,
       u.email,
       u.name,
       u.role,
       u.created_at AS user_created_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`,
    [tokenHash]
  );

  if (!row || row.revoked_at !== null) {
    return null;
  }

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    return null;
  }

  return {
    sessionId: row.session_id,
    user: {
      id: row.user_id,
      email: row.email,
      name: row.name,
      role: row.role,
      createdAt: row.user_created_at,
    },
  };
}

export async function logoutSession(db, sessionId, user, context = {}) {
  if (!sessionId) return;
  const now = new Date().toISOString();

  await db.withTransaction(
    async (tx) => {
      await tx.run(
        'UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
        [now, sessionId]
      );

      if (user) {
        await appendAuditEntry(tx, {
          actorId: user.id,
          actorEmail: user.email,
          action: AUDIT_ACTIONS.USER_LOGOUT,
          metadata: { ip: context.ip ?? null, sessionId },
          createdAt: now,
        });
      }
    },
    { lockAudit: true }
  );
}
