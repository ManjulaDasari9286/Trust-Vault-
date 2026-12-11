import { loadConfig } from '../src/config.js';
import { createDbClient } from '../src/db/client.js';
import { runMigrations } from '../src/db/migrator.js';

async function main() {
  const config = loadConfig();
  const db = createDbClient(config);
  try {
    await runMigrations(db);
    console.log(`Migrations applied successfully (${db.dialect})`);
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error('Migration failed:', err);
  process.exit(1);
});
