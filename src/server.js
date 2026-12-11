import { loadConfig } from './config.js';
import { createDbClient } from './db/client.js';
import { runMigrations } from './db/migrator.js';
import { createApp } from './app.js';

async function start() {
  const config = loadConfig();
  const db = createDbClient(config);

  await runMigrations(db);

  const app = createApp(db, config);
  const server = app.listen(config.port, () => {
    console.log(`TrustVault listening on port ${config.port} (db: ${db.dialect}, storage: ${config.storageDriver})`);
  });

  const shutdown = async (signal) => {
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

start().catch((err) => {
  console.error('Failed to start TrustVault:', err);
  process.exit(1);
});
