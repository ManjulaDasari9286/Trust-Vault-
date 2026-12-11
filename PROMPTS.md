# AI Usage & Engineering Decisions Log (`PROMPTS.md`)

> Note: Keep updating this log honestly as you test, deploy, and refine TrustVault before submission. Evaluators look for concrete cases where AI suggestions had subtle flaws, edge cases you caught, and why you chose specific designs.

---

## 1. Ephemeral Cloud Disks vs. Persistent File Storage

- **Initial AI / naive pattern**: Store uploaded files in `./uploads/<id>-<filename>` on local disk.
- **What was wrong with it**:
  1. On free cloud hosts (Render, Railway), the container filesystem is ephemeral and wiped on redeploy or sleep—violating the requirement that real persistent storage survives restarts.
  2. Using user-controlled filenames in disk paths risks path traversal or static-file exposure if misconfigured.
- **What we did instead**: Implemented `STORAGE_DRIVER=database` as the default (`document_blobs` table with `BYTEA` / `BLOB` and SHA-256 integrity checks on read), plus an optional `STORAGE_DRIVER=filesystem` mode that stores files outside `public/` under random `crypto.randomUUID()` keys with `0600` permissions.

---

## 2. Stateless JWTs vs. Immediate Revocation (**G2**)

- **Initial AI / common pattern**: Use JWTs for login sessions and signed JWTs for document share links (`?token=eyJ...`).
- **What was wrong with it**: Stateless JWTs cannot be revoked immediately without building a server-side revocation list anyway—meaning either logout leaves sessions valid or a revoked share link continues working until token expiry (failing **G2**).
- **What we did instead**:
  - Login sessions are random 256-bit tokens whose `SHA-256` hash is stored in the `sessions` table (`revoked_at` checked on every request).
  - Share links (`/api/shares/t/:token`) store `SHA-256(token)` in `document_shares` and check `revoked_at IS NULL` + `recipient_id === req.user.id` on the live database for every single request.
  - Re-sharing with a previously revoked user creates a new row and new token hash, guaranteeing old revoked links never reactivate.

---

## 3. Stored XSS via Uploaded HTML / SVG Preview (**View endpoint**)

- **Initial AI / naive pattern**: Serve `GET /api/documents/:id/view` with the uploader's raw `mime_type` and `Content-Disposition: inline`.
- **What was wrong with it**: If an attacker uploads an `.html` or `.svg` file containing `<script>` and shares it with a victim who clicks `View`, the browser executes the script in TrustVault's origin—allowing it to call `/api/documents` and steal other documents.
- **What we did instead**: Added `getSafeViewHeaders` in `src/services/documentService.js` to downgrade active browser types (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `application/javascript`, `text/xml`) to `text/plain; charset=utf-8` with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`. Added a dedicated regression test in `tests/security-gates.test.js`.

---

## 4. Document Deletion vs. Audit Trail Completeness (**G5**)

- **Initial AI / naive pattern**: `ON DELETE CASCADE` on `audit_logs(document_id)` or hard `DELETE FROM documents`.
- **What was wrong with it**: Hard-deleting a document either fails foreign-key checks or cascades and wipes out the audit history of who uploaded, viewed, and downloaded that document—creating gaps in **G5**.
- **What we did instead**: Soft-delete `documents` (`deleted_at = NOW()`), immediately revoke active shares, purge confidential bytes from `document_blobs` (or disk), and keep `audit_logs` untouched with `document_title` snapshotted at event time.

---

## 5. Concurrent Hash-Chain Forks in `audit_logs`

- **Initial AI / naive pattern**: Read `MAX(seq)` and `entry_hash` outside a serialized lock, then `INSERT`.
- **What was wrong with it**: Under concurrent requests (e.g., two parallel uploads), two transactions can read the same previous row, compute colliding `seq` numbers, or fork `prev_hash`.
- **What we did instead**: Serialized SQLite transactions via an async transaction queue + `BEGIN IMMEDIATE` in `src/db/client.js`, and serialized PostgreSQL audit writes using `pg_advisory_xact_lock(748291)` inside `withTransaction(..., { lockAudit: true })`. Verified under concurrency in `tests/e2e-flows.test.js`.

---

## 6. Dependency Audit Catch (`multer` 1.x -> 2.x)

- **What happened**: Installing `multer@^1.4.5-lts.1` triggered an npm deprecation warning citing known vulnerabilities in Multer 1.x.
- **What we did**: Upgraded immediately to `multer@^2.0.0`, re-ran `npm audit`, and confirmed `0 vulnerabilities`.

---

## 7. Soft-Deleted Documents Blocking Owner Audit Inspection

- **What happened**: In `src/services/documentService.js`, `authorizeDocument` initially checked `doc.deleted_at !== null` before checking the requested capability (`audit_read`). As a result, after an owner deleted a document, `GET /api/documents/:id/audit` returned `404 Not Found` even though the audit records were preserved.
- **How we caught & fixed it**: Caught by `tests/audit-integrity.test.js` (`404 !== 200`). Moved `audit_read` authorization ahead of the `deleted_at !== null` check so owners and admins can still inspect the full audit history of deleted documents while still blocking non-owners (`403`) and blocking all content/share/delete operations (`404`).
