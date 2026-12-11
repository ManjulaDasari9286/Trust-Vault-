import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../../src/config.js';
import { createDbClient } from '../../src/db/client.js';
import { runMigrations } from '../../src/db/migrator.js';
import { createApp } from '../../src/app.js';

export class TestClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
  }

  _updateCookies(res) {
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [];

    for (const header of setCookies) {
      const [pair] = header.split(';');
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) continue;
      const name = pair.slice(0, eqIdx).trim();
      const val = pair.slice(eqIdx + 1).trim();
      if (!val) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
    }
  }

  _cookieHeader() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async request(urlPath, { method = 'GET', headers = {}, body } = {}) {
    const reqHeaders = new Headers(headers);
    const cookieStr = this._cookieHeader();
    if (cookieStr) {
      reqHeaders.set('Cookie', cookieStr);
    }

    const res = await fetch(`${this.baseUrl}${urlPath}`, {
      method,
      headers: reqHeaders,
      body,
      redirect: 'manual',
    });

    this._updateCookies(res);
    return res;
  }

  async json(urlPath, { method = 'GET', body, headers = {} } = {}) {
    const res = await this.request(urlPath, {
      method,
      headers: {
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    return { status: res.status, headers: res.headers, data };
  }

  async register(email, password = 'Password123!', name = 'Test User', extra = {}) {
    return this.json('/api/auth/register', {
      method: 'POST',
      body: { email, password, name, ...extra },
    });
  }

  async login(email, password = 'Password123!') {
    return this.json('/api/auth/login', {
      method: 'POST',
      body: { email, password },
    });
  }

  async uploadFile({
    title = 'Secret Doc',
    filename = 'secret.txt',
    content = 'Confidential payload',
    mimeType = 'text/plain',
  } = {}) {
    const form = new FormData();
    form.append('title', title);
    const blob = new Blob([content], { type: mimeType });
    form.append('file', blob, filename);

    const res = await this.request('/api/documents', {
      method: 'POST',
      body: form,
    });
    const data = await res.json();
    return { status: res.status, data };
  }
}

export async function createTestServer(configOverrides = {}) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'trustvault-test-'));
  const sqlitePath = path.join(tmpDir, 'test.sqlite');
  const storageDir = path.join(tmpDir, 'storage');

  const config = loadConfig({
    nodeEnv: 'test',
    sqlitePath,
    storageDir,
    cookieSecure: false,
    disableRateLimit: true,
    ...configOverrides,
  });

  const db = createDbClient(config);
  await runMigrations(db);
  const app = createApp(db, config);

  const server = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });

  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    db,
    config,
    newClient: () => new TestClient(baseUrl),
    async createAdmin(email = 'admin@trustvault.test', password = 'AdminPassword123!') {
      const { hashPassword } = await import('../../src/services/password.js');
      const { appendAuditEntry, AUDIT_ACTIONS } = await import('../../src/services/auditService.js');
      const id = crypto.randomUUID();
      const hash = await hashPassword(password);
      const now = new Date().toISOString();
      await db.withTransaction(
        async (tx) => {
          await tx.run(
            'INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            [id, email, 'Admin User', hash, 'admin', now]
          );
          await appendAuditEntry(tx, {
            actorId: id,
            actorEmail: email,
            action: AUDIT_ACTIONS.USER_REGISTERED,
            metadata: { role: 'admin' },
            createdAt: now,
          });
        },
        { lockAudit: true }
      );
      const client = new TestClient(baseUrl);
      await client.login(email, password);
      return { id, email, client };
    },
    async cleanup() {
      await new Promise((resolve) => server.close(resolve));
      await db.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    },
  };
}
