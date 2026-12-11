# Threat Model & Security Controls (`THREATS.md`)

This document maps concrete attack vectors against TrustVault to the server-side controls that stop them and the automated tests in `tests/` that verify each defense.

---

## 1. Broken Object Level Authorization / ID Guessing (IDOR) — **G1**

- **Threat**: An authenticated user (`Bob`) guesses or copies a document UUID belonging to `Alice` and calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, or `GET /api/documents/:id/download` directly via `curl` or DevTools.
- **How TrustVault stops it**:
  - Documents, users, shares, and sessions all use non-sequential UUIDv4 identifiers (`crypto.randomUUID()`).
  - Every document endpoint passes through `authorizeDocument(db, req.user, documentId, capability)` in `src/services/documentService.js`, which queries `documents` and `document_shares` (`WHERE revoked_at IS NULL`) on the server. Unshared requests record an `ACCESS_DENIED` audit event and return `403 Forbidden`.
  - Files are never placed under `public/`, so there are no static URLs like `/uploads/secret.pdf` to guess.
- **Proof in tests**: `tests/security-gates.test.js` — *"G1 & G4: Private by default, unauthorized direct ID access and owner-only actions are refused"*.

---

## 2. Stale Permissions / Cached Access After Revocation — **G2**

- **Threat**: After `Alice` revokes `Bob`'s access, `Bob` continues accessing the file via:
  1. A previously working direct URL (`/api/documents/:id/view` or `/download`),
  2. A previously issued share link token (`/api/shares/t/:token/view` or `/download`),
  3. A stale browser/proxy cache, or
  4. Replaying an old token after `Alice` later re-shares the document.
- **How TrustVault stops it**:
  - Permissions are **never** embedded in stateless JWTs or cached in memory. Every request queries live `document_shares` rows with `revoked_at IS NULL`.
  - `revokeShare` in `src/services/shareService.js` sets `revoked_at` inside a serialized transaction, invalidating both direct document access and the share link token immediately.
  - All document content and metadata routes emit `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0`.
  - Re-sharing a previously revoked user inserts a **new** row with a fresh `share_token_hash`, so old revoked links remain permanently dead.
- **Proof in tests**: `tests/security-gates.test.js` — *"G2: Revocation takes effect immediately across direct URLs, share tokens, and re-sharing"*.

---

## 3. Share Link Theft / Forwarding by Another User — **G1 / G2**

- **Threat**: `Bob` forwards his share link (`/share/<token>`) to `Charlie` (or an unauthenticated outsider).
- **How TrustVault stops it**:
  - `/api/shares/t/:token*` enforces `requireAuth` (unauthenticated callers get `401`).
  - `accessViaShareToken` in `src/services/shareService.js` checks `row.recipient_id === user.id`. If `Charlie` uses `Bob`'s token, the server logs `ACCESS_DENIED` (`reason: 'share_token_wrong_recipient'`) and returns `403`.
- **Proof in tests**: `tests/security-gates.test.js` — *"Charlie cannot use Bob's share token even while Bob's share is active"*.

---

## 4. Permission Level Bypass (`view` User Downloading) — **G3**

- **Threat**: `Bob` is granted `view` permission. In the UI the Download button is hidden, so `Bob` directly calls `GET /api/documents/:id/download` or `GET /api/shares/t/:token/download`.
- **How TrustVault stops it**:
  - `authorizeDocument(..., 'download')` and `accessViaShareToken(..., 'download')` explicitly check `share.permission === 'download'`. Any `view`-only share receives `403 Forbidden` and generates an `ACCESS_DENIED` audit log.
- **Proof in tests**: `tests/security-gates.test.js` — *"G3 & G4: Permission levels (view vs download) enforced server-side; shared user cannot re-share"*.

---

## 5. Horizontal / Vertical Privilege Escalation — **G4 & Auth**

- **Threat A (Document takeover)**: `Bob` (even with `download` permission) calls `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:shareId`, `GET /api/documents/:id/audit`, or `DELETE /api/documents/:id` using `Alice`'s document ID.
  - **Stop**: `authorizeDocument(..., 'owner_or_admin')` restricts sharing, share listing, revocation, deletion, and audit reading strictly to `doc.owner_id === user.id || user.role === 'admin'`.
- **Threat B (Signup role injection)**: An attacker sends `{"role": "admin"}` to `POST /api/auth/register`.
  - **Stop**: `registerUser` in `src/services/authService.js` hardcodes `'user'` and ignores any client-supplied `role`.
- **Threat C (Admin overreach on private content)**: An admin inspects confidential file contents without being shared.
  - **Stop**: `admin` can moderate (`owner_or_admin` per G4) and view the audit trail, but `authorizeDocument(..., 'view' | 'download')` does **not** grant `admin` bypass access to private file bytes.
- **Proof in tests**:
  - `tests/auth.test.js` — signup role escalation test.
  - `tests/security-gates.test.js` — Bob share/revoke/delete refusal.
  - `tests/audit-integrity.test.js` — Admin audit access + private content `403` refusal.

---

## 6. Audit Trail Tampering, Gaps, or Forgery — **G5**

- **Threat**: An attacker or rogue caller tries to `DELETE /api/audit-logs`, `PUT`/`PATCH` an audit record, create race-condition gaps, or directly `UPDATE`/`DELETE` rows in the `audit_logs` table.
- **How TrustVault stops it**:
  1. **No mutation routes**: `src/routes/auditRoutes.js` rejects `POST`, `PUT`, `PATCH`, `DELETE` on `/api/audit-logs` with `405 Method Not Allowed`.
  2. **Atomic transactional logging**: Mutations (`register`, `login`, `logout`, `upload`, `share`, `revoke`, `delete`) execute in the same serialized database transaction as `appendAuditEntry`, preventing action-without-audit or audit-without-action gaps.
  3. **Database immutability triggers**: Both `migrations/001_init_sqlite.sql` and `migrations/001_init_pg.sql` install `prevent_audit_update` and `prevent_audit_delete` triggers that abort any `UPDATE` or `DELETE` at the DB engine level.
  4. **Cryptographic SHA-256 hash chain**: Each row records `seq`, `prev_hash`, and `entry_hash = SHA-256(canonicalPayload + prev_hash)`. Any out-of-band modification or row deletion breaks `verifyAuditChain` (`GET /api/audit-logs/verify`).
  5. **Soft-delete for documents**: Deleting a document erases its `document_blobs` bytes (or disk file) and revokes shares while keeping `documents` metadata tombstone rows and `audit_logs` intact.
- **Proof in tests**: `tests/audit-integrity.test.js` and `tests/e2e-flows.test.js` (concurrent chain serialization).

---

## 7. Stored XSS, Path Traversal & Header Injection via Uploads

- **Threat**: A user uploads a file named `../../evil"\r\n.html` containing `<script>alert(1)</script>` and tricks a colleague into clicking `View` (`/api/documents/:id/view`).
- **How TrustVault stops it**:
  - `sanitizeFilename` strips directory paths, quotes, CR/LF, and control characters before storing `original_filename` or emitting `Content-Disposition`.
  - Files are stored in `document_blobs` (or under `crypto.randomUUID()` keys in `filesystem` mode), never using the user-supplied filename on disk.
  - `getSafeViewHeaders` downgrades active browser MIME types (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `application/javascript`, `text/xml`) to `text/plain; charset=utf-8` with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
- **Proof in tests**: `tests/security-gates.test.js` — *"Stored XSS neutralization and filename sanitization on upload and view"*.

---

## 8. Session Hijacking, CSRF & Brute-Force Login

- **Threat**:
  - Stolen DB snapshot leaks session tokens or passwords.
  - Cross-site form/fetch abuses cookie auth (`CSRF`).
  - Logged-out session token is replayed.
  - Credential stuffing / brute-force hits `/api/auth/login`.
- **How TrustVault stops it**:
  - Passwords hashed with salted `scrypt` (`src/services/password.js`).
  - Only `SHA-256(sessionToken)` is stored in `sessions.token_hash`; cookie uses `HttpOnly`, `SameSite=Lax`, and `Secure` in production.
  - `logoutSession` marks `revoked_at` in DB immediately.
  - `csrfGuard` (`src/middleware/csrf.js`) blocks `Sec-Fetch-Site: cross-site` and `Origin` mismatches on unsafe methods.
  - `createRateLimiter` (`src/middleware/rateLimit.js`) throttles `/api/auth/login` and `/api/auth/register` (`429 Too Many Requests`).
- **Proof in tests**: `tests/auth.test.js`.
