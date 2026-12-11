import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';

const { Pool } = pg;

/**
 * Converts `?` placeholders to `$1, $2, ...` for PostgreSQL while skipping
 * single-quoted SQL string literals.
 */
function toPgPlaceholders(sql) {
  let index = 0;
  let inSingleQuote = false;
  let out = '';

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];
    if (ch === "'") {
      if (inSingleQuote && sql[i + 1] === "'") {
        out += "''";
        i += 1;
        continue;
      }
      inSingleQuote = !inSingleQuote;
      out += ch;
      continue;
    }
    if (ch === '?' && !inSingleQuote) {
      index += 1;
      out += `$${index}`;
      continue;
    }
    out += ch;
  }

  return out;
}

function normalizeValue(val) {
  if (val === undefined) return null;
  if (val instanceof Uint8Array && !Buffer.isBuffer(val)) {
    return Buffer.from(val);
  }
  return val;
}

export function createDbClient(config) {
  if (config.databaseUrl) {
    return createPostgresClient(config.databaseUrl);
  }
  return createSqliteClient(config.sqlitePath);
}

function createSqliteClient(sqlitePath) {
  if (sqlitePath !== ':memory:') {
    fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
  }

  const db = new DatabaseSync(sqlitePath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');

  let txQueue = Promise.resolve();

  const runner = {
    dialect: 'sqlite',
    async get(sql, params = []) {
      const stmt = db.prepare(sql);
      const row = stmt.get(...params.map(normalizeValue));
      return row ?? null;
    },
    async all(sql, params = []) {
      const stmt = db.prepare(sql);
      return stmt.all(...params.map(normalizeValue));
    },
    async run(sql, params = []) {
      const stmt = db.prepare(sql);
      const info = stmt.run(...params.map(normalizeValue));
      return { changes: Number(info.changes ?? 0) };
    },
    async exec(sql) {
      db.exec(sql);
    },
  };

  return {
    ...runner,
    async withTransaction(fn) {
      const execute = async () => {
        db.exec('BEGIN IMMEDIATE;');
        try {
          const result = await fn(runner);
          db.exec('COMMIT;');
          return result;
        } catch (err) {
          try {
            db.exec('ROLLBACK;');
          } catch {
            // Ignore rollback failure if transaction was already aborted
          }
          throw err;
        }
      };

      const next = txQueue.then(execute, execute);
      txQueue = next.catch(() => {});
      return next;
    },
    async close() {
      await txQueue;
      db.close();
    },
  };
}

function createPostgresClient(databaseUrl) {
  const useSsl =
    databaseUrl.includes('sslmode=require') ||
    process.env.PGSSLMODE === 'require' ||
    (process.env.NODE_ENV === 'production' && !databaseUrl.includes('localhost') && !databaseUrl.includes('127.0.0.1'));

  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: useSsl ? { rejectUnauthorized: false } : false,
  });

  function makeRunner(queryable) {
    return {
      dialect: 'pg',
      async get(sql, params = []) {
        const res = await queryable.query(toPgPlaceholders(sql), params.map(normalizeValue));
        return res.rows[0] ?? null;
      },
      async all(sql, params = []) {
        const res = await queryable.query(toPgPlaceholders(sql), params.map(normalizeValue));
        return res.rows;
      },
      async run(sql, params = []) {
        const res = await queryable.query(toPgPlaceholders(sql), params.map(normalizeValue));
        return { changes: Number(res.rowCount ?? 0) };
      },
      async exec(sql) {
        await queryable.query(sql);
      },
    };
  }

  const rootRunner = makeRunner(pool);

  return {
    ...rootRunner,
    async withTransaction(fn, options = {}) {
      const client = await pool.connect();
      const txRunner = makeRunner(client);
      try {
        await client.query('BEGIN');
        if (options.lockAudit) {
          await client.query('SELECT pg_advisory_xact_lock(748291)');
        }
        const result = await fn(txRunner);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}
