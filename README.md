# TrustVault

TrustVault is a zero-trust, server-enforced confidential document-sharing system with immediate access revocation and a tamper-evident hash-chained audit ledger.

## Architecture Overview

- **Backend (`src/`)**: Node.js + Express (`>=22.5.0`) with centralized server-side authorization (`authorizeDocument` in `src/services/documentService.js`).
- **Database (`src/db/`, `migrations/`)**:
  - Uses PostgreSQL (`pg`) automatically when `DATABASE_URL` is set (production / cloud deployment).
  - Uses built-in `node:sqlite` persistent SQLite (`./data/trustvault.sqlite`) when `DATABASE_URL` is unset (zero-config local dev & tests).
- **Sessions & Passwords (`src/services/authService.js`, `src/services/password.js`)**:
  - Per-user salted `scrypt` password hashing with `crypto.timingSafeEqual`.
  - Server-side `sessions` table storing only `SHA-256(token)`. Clients receive an opaque `HttpOnly`, `SameSite=Lax` cookie (`tv_session`).
- **File Storage (`src/services/documentService.js`)**:
  - Default `STORAGE_DRIVER=database` stores file bytes in `document_blobs` with SHA-256 integrity verification on every read—ensuring uploaded documents survive ephemeral cloud restarts and never sit inside a web-served static folder.
  - Optional `STORAGE_DRIVER=filesystem` stores blobs outside `public/` under opaque UUID keys with `0600` permissions.
- **Tamper-Evident Audit Ledger (`src/services/auditService.js`)**:
  - Every security-relevant action (`USER_REGISTERED`, `USER_LOGIN`, `LOGIN_FAILED`, `USER_LOGOUT`, `DOCUMENT_UPLOADED`, `DOCUMENT_SHARED`, `SHARE_PERMISSION_UPDATED`, `DOCUMENT_VIEWED`, `DOCUMENT_DOWNLOADED`, `SHARE_REVOKED`, `DOCUMENT_DELETED`, `ACCESS_DENIED`) is appended inside a serialized transaction with `seq`, `prev_hash`, and `entry_hash` (`SHA-256`).
  - Database triggers (`prevent_audit_update`, `prevent_audit_delete`) reject any `UPDATE` or `DELETE` on `audit_logs`.

## Security Guarantees

| Guarantee | Enforcement |
| :--- | :--- |
| **G1: No unauthorized access** | Every route requires a valid server-side session (`requireAuth`) and passes `authorizeDocument` against live DB state. UUIDv4 IDs prevent enumeration. |
| **G2: Immediate revocation** | `DELETE /api/documents/:id/shares/:shareId` sets `revoked_at` immediately. Both `/api/documents/:id/*` and `/api/shares/t/:token/*` query live `revoked_at IS NULL` rows with `Cache-Control: no-store`. Re-sharing creates a brand-new token so revoked links stay dead. |
| **G3: Permission levels** | `view` shares allow `GET /view` (with safe CSP/XSS neutralization) and return `403` on `GET /download`. Only `owner` or `admin` can modify shares. |
| **G4: Owners only** | Sharing, listing shares, revoking, and deleting require `doc.owner_id === user.id || user.role === 'admin'`. Recipients (even with `download`) get `403`. |
| **G5: Complete, tamper-evident audit** | Atomic transactional writes + DB immutability triggers + SHA-256 hash chain + `405` on mutating `/api/audit-logs` HTTP methods + `GET /api/audit-logs/verify`. |

## Local Setup

```bash
# 1. Install dependencies
npm install

# 2. Configure environment (optional; works out of the box with SQLite)
cp .env.example .env

# 3. Apply database migrations
npm run migrate

# 4. (Optional) Seed an admin user
# ADMIN_EMAIL=admin@trustvault.local ADMIN_PASSWORD=StrongAdminPassword123 npm run seed:admin

# 5. Start the server
npm start
```

Open `http://localhost:3000`.

## Running Tests

```bash
npm test
```

Test suites in `tests/`:
- `tests/auth.test.js` — session lifecycle, logout invalidation, signup privilege escalation protection, CSRF checks, auth rate limiting.
- `tests/security-gates.test.js` — G1–G4 enforcement, immediate revocation across direct IDs and share tokens, view vs download enforcement, stored XSS neutralization.
- `tests/audit-integrity.test.js` — G5 completeness, scoped visibility, `405` mutation blocking, DB trigger immutability, hash-chain tamper detection, admin boundaries.
- `tests/e2e-flows.test.js` — My Documents lists, filesystem storage driver, concurrent audit chain serialization.

## Deploying to Production (Render / Railway / Docker)

1. Provision a PostgreSQL database and set `DATABASE_URL`.
2. Set `NODE_ENV=production`, `TRUST_PROXY=true`, `COOKIE_SECURE=true`, `STORAGE_DRIVER=database`, and `APP_ORIGIN=https://your-app-domain`.
3. Build & start with:
   - Build command: `npm ci`
   - Start command: `node scripts/migrate.js && node src/server.js`
   (Or deploy using the included `Dockerfile` or `render.yaml` Blueprint.)
