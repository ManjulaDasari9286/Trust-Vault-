import crypto from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { createDbClient } from '../src/db/client.js';
import { runMigrations } from '../src/db/migrator.js';
import { hashPassword } from '../src/services/password.js';
import { AUDIT_ACTIONS, appendAuditEntry } from '../src/services/auditService.js';
import { normalizeEmail } from '../src/services/authService.js';

async function main() {
  const email = normalizeEmail(process.env.ADMIN_EMAIL);
  const password = process.env.ADMIN_PASSWORD;
  const name = (process.env.ADMIN_NAME || 'TrustVault Admin').trim();

  if (!email || !password || password.length < 8) {
    console.error('Set ADMIN_EMAIL and ADMIN_PASSWORD (min 8 chars) to seed an admin account.');
    process.exit(1);
  }

  const config = loadConfig();
  const db = createDbClient(config);

  try {
    await runMigrations(db);
    const existing = await db.get('SELECT id, role FROM users WHERE email = ?', [email]);
    if (existing) {
      console.log(`Admin account already exists for ${email} (role: ${existing.role})`);
      return;
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);
    const now = new Date().toISOString();

    await db.withTransaction(
      async (tx) => {
        await tx.run(
          'INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          [userId, email, name, passwordHash, 'admin', now]
        );
        await appendAuditEntry(tx, {
          actorId: userId,
          actorEmail: email,
          action: AUDIT_ACTIONS.USER_REGISTERED,
          metadata: { role: 'admin', source: 'seed-admin' },
          createdAt: now,
        });
      },
      { lockAudit: true }
    );

    console.log(`Seeded admin account: ${email}`);
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error('Failed to seed admin:', err);
  process.exit(1);
});
