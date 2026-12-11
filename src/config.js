import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config({ quiet: true });

export function loadConfig(overrides = {}) {
  const env = process.env;
  const nodeEnv = overrides.nodeEnv ?? env.NODE_ENV ?? 'development';
  const port = Number(overrides.port ?? env.PORT ?? 3000);
  const databaseUrl = overrides.databaseUrl ?? env.DATABASE_URL ?? '';
  const sqlitePath = path.resolve(overrides.sqlitePath ?? env.SQLITE_PATH ?? './data/trustvault.sqlite');
  const storageDriver = overrides.storageDriver ?? env.STORAGE_DRIVER ?? 'database';
  const storageDir = path.resolve(overrides.storageDir ?? env.STORAGE_DIR ?? './storage');
  const maxUploadBytes = Number(overrides.maxUploadBytes ?? env.MAX_UPLOAD_BYTES ?? 15 * 1024 * 1024);
  const sessionTtlHours = Number(overrides.sessionTtlHours ?? env.SESSION_TTL_HOURS ?? 24);
  const cookieSecure =
    overrides.cookieSecure ??
    (env.COOKIE_SECURE !== undefined ? env.COOKIE_SECURE === 'true' : nodeEnv === 'production');
  const trustProxy = overrides.trustProxy ?? env.TRUST_PROXY === 'true';
  const appOrigin = overrides.appOrigin ?? env.APP_ORIGIN ?? '';
  const disableRateLimit = overrides.disableRateLimit ?? env.DISABLE_RATE_LIMIT === 'true';

  if (!['database', 'filesystem'].includes(storageDriver)) {
    throw new Error(`Unsupported STORAGE_DRIVER: ${storageDriver}`);
  }

  return {
    nodeEnv,
    port,
    databaseUrl,
    sqlitePath,
    storageDriver,
    storageDir,
    maxUploadBytes,
    sessionTtlHours,
    cookieSecure,
    trustProxy,
    appOrigin,
    disableRateLimit,
    sessionCookieName: 'tv_session',
  };
}
