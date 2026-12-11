import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.resolve(__dirname, '../../migrations');

export async function runMigrations(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const suffix = db.dialect === 'pg' ? '_pg.sql' : '_sqlite.sql';
  const files = (await fs.readdir(MIGRATIONS_DIR))
    .filter((name) => name.endsWith(suffix))
    .sort();

  const appliedRows = await db.all('SELECT version FROM schema_migrations');
  const applied = new Set(appliedRows.map((row) => row.version));

  for (const file of files) {
    const version = file.replace(suffix, '');
    if (applied.has(version)) {
      continue;
    }

    const sql = await fs.readFile(path.join(MIGRATIONS_DIR, file), 'utf8');
    await db.withTransaction(async (tx) => {
      await tx.exec(sql);
      await tx.run(
        'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)',
        [version, new Date().toISOString()]
      );
    });
  }
}
