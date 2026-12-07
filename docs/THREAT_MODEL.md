# Rampart — Formal STRIDE Threat Model

**Framework:** Microsoft STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
**Scope:** Client Web App (`@rampart/web`), Cryptographic Engine (`@rampart/crypto`), Backend API (`@rampart/api`), PostgreSQL Persistence, and External Integrations (HIBP).

---

## Threat Analysis Matrix

### T-01: Full Database Compromise / Insecure Backups (Information Disclosure)
- **STRIDE Category:** Information Disclosure
- **Attack Scenario:** An attacker obtains a full SQL dump or backup snapshot of the PostgreSQL database.
- **Potential Impact:** Offline brute-force attempts against weak master passwords; exposure of account emails and structural metadata.
- **Attack Prerequisites:** SQL vulnerability, compromised cloud storage bucket, or stolen disk backup.
- **Mitigation:**
  1. Zero-knowledge architecture: all vault metadata, folders, items, notes, TOTP seeds, and file attachments are encrypted client-side with `AES-256-GCM`.
  2. `UMK` is wrapped under `KEK` derived via memory-hard `Argon2id` (`m=64 MiB, t=3, p=1`).
  3. Authentication verifiers are double-hashed (client HKDF `AuthKey` -> server `Argon2id` hash).
  4. Session tokens and recovery codes are stored only as `SHA-256` / `Argon2id` hashes; IP addresses are hashed with a server secret pepper.
- **Residual Risk:** Users choosing weak, low-entropy Master Passwords remain susceptible to high-cost offline GPU/ASIC dictionary attacks against their individual `encrypted_umk`. Enforced minimum Master Password strength/length guidance mitigates this at registration.
- **Verification Method:** Unit & integration tests inspect raw PostgreSQL rows after creating vaults, items, TOTP entries, notes, and attachments to assert zero plaintext substrings exist in the database.

---

### T-02: Malicious Insider / Compromised API Server (Information Disclosure & Tampering)
- **STRIDE Category:** Information Disclosure, Tampering
- **Attack Scenario:** A rogue administrator or passive server-memory snooper inspects API requests or attempts to swap ciphertexts between items/users.
- **Potential Impact:** Metadata observation or active ciphertext substitution.
- **Attack Prerequisites:** Root/admin access on the backend host.
- **Mitigation:**
  1. `KEK` and plaintext vault items are never transmitted to the API.
  2. `AuthKey` is cryptographically isolated from `KEK` via `HKDF-SHA256` domain separation (`"rampart.v1.auth"` vs `"rampart.v1.kek"`).
  3. Every `CipherEnvelopeV1` binds contextual `AAD` (`userId`, `vaultId`, `itemId`, `revision`), causing `AES-256-GCM` decryption to fail immediately if ciphertexts are transplanted or rolled back.
  4. User-to-user grants are signed with `ECDSA P-256` and display verifiable safety fingerprints.
- **Residual Risk:** An active attacker who modifies static frontend JavaScript bundles served to a browser can capture secrets entered after compromise (inherent constraint of web-delivered cryptography; mitigated via Subresource Integrity, strict CSP, and self-hosted Docker reproducibility).
- **Verification Method:** Cryptographic tamper tests modify `ct`, `iv`, `aad`, and swap envelopes across item IDs, verifying `DecryptionError` rejection.

---

### T-03: Network Interception / MITM (Information Disclosure & Spoofing)
- **STRIDE Category:** Spoofing, Information Disclosure, Tampering
- **Attack Scenario:** On-path attacker intercepts traffic between client and Rampart API or between client/server and HIBP API.
- **Potential Impact:** Capture of `AuthKey` or session cookies if sent over cleartext; exposure of 5-char SHA-1 prefixes.
- **Attack Prerequisites:** Compromised Wi-Fi/ISP without TLS, or rogue CA.
- **Mitigation:**
  1. HSTS (`Strict-Transport-Security`), TLS 1.2/1.3 enforcement in production deployment configs, `Secure` + `HttpOnly` session cookies.
  2. Even under TLS termination inspection at a reverse proxy, vault contents remain encrypted end-to-end under `AES-256-GCM`.
  3. HIBP checks transmit only the 5-hex-character SHA-1 prefix (`k-anonymity`, ~500–1,000 hash collisions per prefix) with `Add-Padding: true`.
- **Residual Risk:** Compromised root CA on user endpoint device.
- **Verification Method:** Security header assertions and HIBP request payload tests ensuring full password or full SHA-1 hash is never transmitted.

---

### T-04: Cross-Site Scripting (XSS) & Malicious Browser Scripts (Information Disclosure)
- **STRIDE Category:** Information Disclosure, Elevation of Privilege
- **Attack Scenario:** Attacker stores malicious HTML/JS inside a shared credential, secure note Markdown, URL field (`javascript:alert(1)`), or imported CSV/JSON file.
- **Potential Impact:** Extraction of in-memory `UMK`/`VaultKey` while the vault is unlocked.
- **Attack Prerequisites:** Unescaped DOM rendering (`dangerouslySetInnerHTML`) or unsafe `href` protocol opening.
- **Mitigation:**
  1. Strict Content Security Policy (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`).
  2. Zero raw HTML injection in React; structured Markdown rendering uses safe AST tokenization without raw HTML pass-through.
  3. Strict URL protocol allowlisting (`https:`, `http:`) before rendering clickable launch links (`javascript:`, `data:`, `vbscript:` blocked).
  4. Decrypted keys reside only in closure-scoped JS memory (`VaultKeyring`), never in `localStorage` or `sessionStorage`, and are zeroed upon auto-lock.
- **Residual Risk:** Malicious third-party browser extensions installed by the user with `<all_urls>` host permissions can read DOM content when passwords are unmasked.
- **Verification Method:** Security tests with XSS payloads in item titles, notes, URLs (`javascript:...`), and imports.

---

### T-05: Cross-Site Request Forgery (CSRF) (Tampering)
- **STRIDE Category:** Tampering, Spoofing
- **Attack Scenario:** Victim visits a malicious website while logged into Rampart; the malicious site triggers state-changing `POST`/`PUT`/`DELETE` calls.
- **Potential Impact:** Deletion of encrypted items, revocation of sessions, or changing notification preferences.
- **Attack Prerequisites:** Cookie-authenticated session without CSRF verification.
- **Mitigation:**
  1. Cryptographic per-session `X-CSRF-Token` required on all state-mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) whenever cookie authentication is used.
  2. `SameSite=Lax` cookie attribute + strict `Origin`/`Referer` validation middleware.
- **Residual Risk:** Negligible when both `SameSite` and `X-CSRF-Token` verification are active.
- **Verification Method:** Automated security test replaying authenticated cookie requests without/with invalid `X-CSRF-Token` and asserting `403 Forbidden`.

---

### T-06: SQL Injection & Input Validation Bypass (Tampering & Information Disclosure)
- **STRIDE Category:** Tampering, Information Disclosure
- **Attack Scenario:** Crafted SQL payloads in email, search parameters, UUIDs, or JSON envelopes.
- **Potential Impact:** Unauthorized database query execution.
- **Attack Prerequisites:** String-concatenated SQL queries.
- **Mitigation:**
  1. 100% parameterized queries via **Drizzle ORM** (`pg` / `PGlite` prepared parameter bindings).
  2. Strict **Zod** schema validation at every controller boundary (enforcing UUID formats, length caps, base64url character sets, and integer bounds).
- **Residual Risk:** Negligible.
- **Verification Method:** Security test suite injecting classic SQLi strings (`' OR 1=1 --`, `UNION SELECT`) into auth, vault, and share endpoints.

---

### T-07: Credential Stuffing, Brute Force & User Enumeration (Spoofing & DoS)
- **STRIDE Category:** Spoofing, Denial of Service
- **Attack Scenario:** Automated botnet probes `/auth/kdf-params`, `/auth/login`, `/auth/mfa/verify`, or `/share/:token`.
- **Potential Impact:** Account compromise (if weak password and no MFA) or discovery of registered email addresses.
- **Attack Prerequisites:** Network access to public auth endpoints.
- **Mitigation:**
  1. Pre-login `/auth/kdf-params` generates deterministic HMAC-SHA256 pseudonymized salts for unknown emails so response structure and status codes (`200 OK`) are identical to real users.
  2. Multi-tier sliding-window rate limiter on auth, MFA, recovery, and share-link endpoints.
  3. Account-level failed-login tracking, `security_events` alerting, suspicious session flagging, and optional TOTP MFA + Recovery Codes.
- **Residual Risk:** Distributed low-and-slow credential stuffing if user reuses their Rampart Master Password elsewhere and declines MFA.
- **Verification Method:** Security tests verifying identical KDF response shapes for registered vs. unregistered emails and `429 Too Many Requests` enforcement under burst load.

---

### T-08: Session Theft & Session Fixation (Spoofing)
- **STRIDE Category:** Spoofing, Elevation of Privilege
- **Attack Scenario:** Stolen session token or pre-login session fixation attempt.
- **Potential Impact:** Authenticated API access to ciphertext envelopes (still requires `KEK` to decrypt, unless attacker also compromises client device).
- **Mitigation:**
  1. Fresh 256-bit CSPRNG session token generated strictly post-authentication (and regenerated after MFA verification); only `SHA-256(token)` is stored in PostgreSQL.
  2. Explicit session expiration, idle timeout, per-device session listing, single-session revocation, and automatic revocation of other sessions on password change/recovery.
- **Residual Risk:** Stolen active session allows downloading encrypted blobs for offline brute-force.
- **Verification Method:** Integration tests verifying session rotation on login/MFA, immediate `401` after revocation, and cross-session isolation.

---

### T-09: Insecure Direct Object Reference (IDOR) & Cross-User Access (Elevation of Privilege)
- **STRIDE Category:** Elevation of Privilege, Information Disclosure
- **Attack Scenario:** Authenticated User A attempts to read, update, delete, share, or attach files to User B's `vaultId` or `itemId`.
- **Potential Impact:** Unauthorized read of User B's ciphertext or unauthorized deletion of User B's records.
- **Mitigation:**
  1. Every repository query scopes lookups by `vault_members` authorization (`userId` + required role: `viewer` / `editor` / `admin` / `owner`).
  2. Returns uniform `404 Not Found` / `403 Forbidden` without leaking resource existence.
- **Residual Risk:** None when covered by mandatory authorization guards + tenant-scoped SQL predicates.
- **Verification Method:** Dedicated multi-user IDOR security test suite testing cross-user read, update, delete, share, folder, and attachment endpoints.

---

### T-10: Synchronization Conflicts & Replay Attacks (Tampering)
- **STRIDE Category:** Tampering
- **Attack Scenario:** Two devices edit an item offline, or a network attacker replays a stale `PUT /items/:id` request.
- **Potential Impact:** Silent overwrite of newly rotated credentials or rollback to an older compromised password.
- **Mitigation:**
  1. Optimistic concurrency control via mandatory `expectedRevision`: updates increment `revision` atomically (`WHERE id = $1 AND revision = $2`) and return `409 Conflict` with current server state on mismatch.
  2. Previous ciphertext is archived automatically in `vault_item_revisions` before mutation.
  3. Idempotency keys prevent duplicate item creation on network retries.
- **Residual Risk:** User must choose or merge conflicting drafts in UI when editing the exact same item concurrently offline.
- **Verification Method:** Integration test simulating concurrent updates from Device A and Device B, verifying `409 Conflict` and zero data loss.

---

### T-11: Unauthorized Account Recovery & Emergency Access Abuse (Elevation of Privilege)
- **STRIDE Category:** Elevation of Privilege
- **Attack Scenario:** Attacker attempts to bypass Master Password via recovery flow or prematurely claim Emergency Access.
- **Potential Impact:** Account takeover.
- **Mitigation:**
  1. Zero server-side recovery backdoor: Recovery requires the 256-bit client-generated `RecoveryKey` to unwrap `UMK` locally.
  2. Emergency Access enforces a mandatory configurable waiting period (`wait_days`, e.g., 1–30 days), logs a high-priority `security_event` + notification immediately upon request, allows 1-click rejection/revocation by the grantor, and server-side guards refuse releasing `wrapped_umk_for_grantee` until `now() >= requested_at + wait_days` or explicit grantor approval.
- **Residual Risk:** Grantor incapacitated or ignoring notifications for longer than their chosen `wait_days` window after losing control of their designated emergency contact's account.
- **Verification Method:** Integration tests attempting early retrieval of emergency wrapped key before `wait_days` elapses (`403 Forbidden`), testing grantor rejection, and testing post-wait release.

---

### T-12: Unauthorized Vault Sharing & Link Enumeration (Information Disclosure)
- **STRIDE Category:** Information Disclosure
- **Attack Scenario:** Brute-forcing share URLs, accessing expired/revoked links, or server logging decryption keys.
- **Potential Impact:** Exposure of shared item.
- **Mitigation:**
  1. `token_id` is 128-bit CSPRNG (`base64url`); `ShareKey` is 256-bit CSPRNG kept strictly in the client URL `#fragment` (never sent to server).
  2. Atomic PostgreSQL `UPDATE ... WHERE revoked_at IS NULL AND expires_at > NOW() AND (max_views IS NULL OR view_count < max_views) RETURNING *` enforces view caps without race conditions.
  3. Optional passcode verifier adds a second barrier before ciphertext delivery.
- **Residual Risk:** Recipient of a valid share link manually copying/screenshotting the secret while authorized.
- **Verification Method:** Integration tests verifying `max_views = 1` burn-after-reading enforcement under concurrent requests, expiration rejection, and revocation rejection.

---

### T-13: Malicious File Attachment Uploads (Tampering & DoS)
- **STRIDE Category:** Tampering, Denial of Service
- **Attack Scenario:** Uploading oversized blobs to exhaust storage, or uploading disguised executable/HTML files that execute in the browser upon download.
- **Potential Impact:** Disk exhaustion or stored XSS upon opening attachment.
- **Mitigation:**
  1. Strict per-file size cap (default 10 MiB ciphertext) and per-user storage quota (default 100 MiB) enforced in transactions.
  2. Files are encrypted client-side into opaque binary ciphertext (`AES-256-GCM`) with SHA-256 plaintext integrity verification upon decryption.
  3. Client downloads decrypted attachments exclusively via `Blob` + `a[download]` attribute (never navigating top-level window to `blob:` HTML) and restricts allowed MIME/extension categories with explicit warnings.
- **Residual Risk:** User downloading an encrypted document onto their OS and opening a macro-infected file externally.
- **Verification Method:** Quota overflow tests, MIME/size validation tests, and encrypted round-trip SHA-256 integrity tests.

---

### T-14: Supply-Chain & Dependency Attacks (Elevation of Privilege)
- **STRIDE Category:** Tampering, Elevation of Privilege
- **Attack Scenario:** Compromised transitive npm dependency exfiltrates secrets.
- **Mitigation:**
  1. Minimal, high-trust dependency tree (`@noble/hashes`, Web Crypto API, `zod`, `drizzle-orm`, `@nestjs/*`, `react`).
  2. Committed deterministic `package-lock.json` and automated `npm audit` + secret scanning in GitHub Actions CI.
  3. Isolated `@rampart/crypto` workspace package with zero network/DOM dependencies.
- **Residual Risk:** Zero-day compromise prior to lockfile update; mitigated by pinned lockfiles and review.
- **Verification Method:** CI dependency audit check and package dependency graph inspection.
