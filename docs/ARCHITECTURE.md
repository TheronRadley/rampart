# Rampart — Engineering Architecture & Master Blueprint

**Product:** Rampart (`TheronRadley/rampart`)
**Tagline:** *Your digital life. Under your protection.*
**License:** GNU Affero General Public License v3.0 (AGPL-3.0)
**Status:** Phase 0 Completed -> Proceeding through Controlled Implementation Phases

---

## 1. Product Architecture

Rampart is a modular, zero-knowledge, open-source digital security and password management platform designed with strict trust boundaries between client-side cryptography and server-side ciphertext persistence.

### Core Architectural Tenets
1. **Zero-Knowledge Boundary:** All vault encryption, decryption, key derivation, password generation, password health analysis, SHA-1 k-anonymity hashing for breach checks, and RFC 6238 TOTP generation execute **exclusively on the client** (`@rampart/crypto`).
2. **Strict Separation of Auth and Encryption:** Account authentication secrets (`AuthKey`) and vault encryption keys (`MasterEncryptionKey` / `KEK`) are derived down cryptographically orthogonal HKDF branches from the Argon2id root key. Neither is derivable from the other, and the server further hashes the received `AuthKey` with server-side Argon2id before storing an authentication verifier.
3. **Envelope Key Hierarchy:** Each user holds an asymmetric keypair (X25519 / ECDH P-256 + Ed25519 / ECDSA P-256) with private keys wrapped under their `KEK`, enabling multi-vault isolation, recipient-authenticated sharing, and waiting-period emergency access without server plaintext visibility.
4. **No Fake Security Claims:** Where external network constraints exist (e.g., outbound firewall rules in sandboxed or air-gapped environments), Rampart surfaces transparent operational telemetry rather than fabricating breach statuses.

---

## 2. Technology Stack & Reasoning

| Layer | Technology | Reasoning |
|---|---|---|
| **Monorepo** | npm Workspaces (`packages/*`, `apps/*`) | Zero external build-daemon overhead, deterministic lockfile, strict package boundaries. |
| **Shared Contracts** | TypeScript + `zod` (`@rampart/shared`) | Single source of truth for API schemas, envelope metadata, validation rules, and DTO types across client and server. |
| **Cryptography** | Web Crypto API (`crypto.subtle`) + `@noble/hashes` (`@rampart/crypto`) | Audited, pure-TypeScript RFC 9106 Argon2id, HKDF-SHA256, HMAC-SHA1/256/512 (RFC 6238 TOTP), and hardware-accelerated Web Crypto `AES-256-GCM`, `ECDH P-256`, and `ECDSA P-256`. Zero custom crypto primitives. |
| **Backend** | `NestJS` + Express + `OpenAPI/Swagger` (`@rampart/api`) | Dependency injection, modular domain boundaries, guards, rate-limiting, structured exception handling, and OpenAPI documentation. |
| **Database & ORM** | `PostgreSQL` via `Drizzle ORM` (`pg` + `@electric-sql/pglite` fallback) | Production `node-postgres` pool when `DATABASE_URL` is configured, seamlessly backed by embedded real PostgreSQL (`PGlite` persisted to disk or in-memory for isolated tests) when running standalone or in CI without Docker. Zero SQL dialect divergence. |
| **Frontend** | `React 19` + `TypeScript` + `Vite` + `Tailwind CSS` (`@rampart/web`) | Fast, accessible, dark-mode-first minimalist UI with responsive layouts, keyboard navigation, and strict in-memory vault state isolation. |
| **Testing** | `Vitest` + `Supertest` + `@testing-library/react` | Unit tests for crypto vectors/KDF/TOTP/health/generator, integration tests against real NestJS + PostgreSQL (PGlite) endpoints, security tests (IDOR, CSRF, replay, auth bypass, rate limits), and full user-journey end-to-end verification. |
| **Observability** | `@opentelemetry/api` + structured JSON audit logger | Operational telemetry with strict redaction filters preventing logging of secrets, keys, verifiers, or ciphertext payloads. |

---

## 3. Repository Structure

```text
rampart/
├── apps/
│   ├── api/                    # NestJS REST + OpenAPI backend server
│   │   ├── src/
│   │   │   ├── common/         # Guards, CSRF, rate-limiter, redaction logger, filters
│   │   │   ├── db/             # Drizzle PostgreSQL schema, migrations, pg / PGlite provider
│   │   │   ├── auth/           # Registration, login, sessions, MFA (TOTP + recovery), devices
│   │   │   ├── vaults/         # Multi-vault CRUD, sync revisions, conflict detection
│   │   │   ├── items/          # Encrypted vault entries, history, bulk ops, trash, import/export
│   │   │   ├── attachments/    # Encrypted binary/blob attachments, quotas, integrity metadata
│   │   │   ├── sharing/        # Encrypted sharing links & recipient grants, revocations, audit
│   │   │   ├── emergency/      # Trusted emergency contacts, waiting-period state machine
│   │   │   ├── security/       # HIBP k-anonymity range proxy/cache, audit events, health trends
│   │   │   └── users/          # Preferences, account export, password rotation, account deletion
│   │   └── test/               # Backend integration, security, and full E2E API journey tests
│   └── web/                    # React + TypeScript + Vite + Tailwind CSS client
│       ├── src/
│       │   ├── crypto/         # In-memory VaultKeyring & auto-lock session manager
│       │   ├── api/            # Typed API client with CSRF & session handling
│       │   ├── components/     # Accessible minimalist UI primitives & layout shell
│       │   ├── features/       # 17 application modules (Dashboard, Vault, Generator, Health, etc.)
│       │   └── styles/         # Dark-mode-first design tokens & theme engine
│       └── test/               # UI & client workflow tests
├── packages/
│   ├── shared/                 # Zod schemas, DTO types, error codes, constants
│   └── crypto/                 # Isolated zero-knowledge cryptography, KDF, TOTP, generator, health
├── docs/
│   ├── ARCHITECTURE.md         # Complete system & data architecture
│   ├── CRYPTOGRAPHY.md         # Key hierarchy, algorithms, parameters, envelope specs
│   ├── THREAT_MODEL.md         # Formal STRIDE threat model with mitigations & verification
│   ├── API.md                  # REST + OpenAPI endpoint specification
│   ├── DATABASE.md             # PostgreSQL schema & sync conflict model
│   ├── PRIVACY.md              # Zero-knowledge & data minimization specification
│   ├── DEPLOYMENT.md           # Docker, PostgreSQL, TLS, and self-hosting guide
│   └── PROJECT_STATUS.md       # Live engineering tracker & decision register
├── .github/workflows/ci.yml    # Automated lint, typecheck, test, build, and secret scan
├── docker-compose.yml          # Reproducible PostgreSQL + API + Web stack
├── .env.example                # Documented configuration template (no secrets)
├── SECURITY.md                 # Vulnerability disclosure policy
├── CONTRIBUTING.md             # Contribution & security review guidelines
├── CODE_OF_CONDUCT.md          # Contributor Covenant
├── CHANGELOG.md                # Release history
└── LICENSE                     # AGPL-3.0
```

---

## 4. Core Database Schema (PostgreSQL + Drizzle ORM)

All sensitive user content is stored strictly as authenticated ciphertext envelopes (`ciphertext`, `iv`, `authTag` / combined WebCrypto AES-GCM output, `keyVersion`, `alg`, `aad`).

1. **`users`**: `id (uuid)`, `email (citext/lower unique)`, `display_name`, `kdf_algorithm ('argon2id-v1')`, `kdf_salt (hex)`, `kdf_memory_kib`, `kdf_iterations`, `kdf_parallelism`, `auth_verifier_hash` (server-side Argon2id hash of client `AuthKey`), `encrypted_Symmetric_key_envelope` (User Master Key wrapped by `KEK`), `public_encryption_key` (ECDH P-256 JWK/raw), `encrypted_private_encryption_key` (wrapped by UMK), `public_signing_key` (ECDSA P-256), `encrypted_private_signing_key` (wrapped by UMK), `recovery_wrapped_umk` (optional UMK wrapped by client-generated Recovery Key), `email_verified_at`, `storage_quota_bytes`, `created_at`, `updated_at`.
2. **`mfa_configs`**: `id`, `user_id`, `totp_enabled`, `totp_secret_server_encrypted` (for Rampart login MFA verification only — completely separate from Vault TOTP items), `recovery_code_hashes (jsonb)`, `created_at`, `verified_at`.
3. **`sessions`**: `id`, `user_id`, `token_hash (sha256)`, `csrf_token_hash`, `device_id`, `ip_hash`, `user_agent`, `created_at`, `last_active_at`, `expires_at`, `revoked_at`, `suspicious_flag`.
4. **`devices`**: `id`, `user_id`, `device_fingerprint_hash`, `device_name`, `trusted_until`, `first_seen_at`, `last_seen_at`.
5. **`vaults`**: `id`, `owner_id`, `encrypted_metadata` (encrypted name, description, icon, theme color), `vault_type ('personal' | 'work' | 'family' | 'project')`, `key_version`, `revision (bigint)`, `auto_lock_minutes`, `is_default`, `created_at`, `updated_at`.
6. **`vault_members`**: `id`, `vault_id`, `user_id`, `role ('owner' | 'admin' | 'editor' | 'viewer')`, `wrapped_vault_key` (Vault Key wrapped for member's `public_encryption_key` or `UMK`), `key_version`, `created_at`.
7. **`vault_items`**: `id`, `vault_id`, `item_type` (`login` | `note` | `card` | `identity` | `document` | `wifi` | `license` | `ssh` | `api` | `totp` | `custom`), `encrypted_payload` (AES-256-GCM envelope wrapped with Item Key), `wrapped_item_key` (Item Key wrapped with Vault Key), `folder_id`, `is_favorite`, `is_pinned`, `revision (integer)`, `client_updated_at`, `last_accessed_at`, `deleted_at` (soft-delete/Trash before permanent wipe), `created_at`, `updated_at`.
8. **`vault_item_revisions`**: `id`, `item_id`, `vault_id`, `revision_number`, `encrypted_payload`, `wrapped_item_key`, `created_at` (supports password & secure note revision history and sync conflict preservation).
9. **`vault_folders`**: `id`, `vault_id`, `parent_folder_id`, `encrypted_name`, `created_at`, `updated_at`.
10. **`attachments`**: `id`, `vault_id`, `item_id`, `encrypted_metadata` (filename, mimeType, sha256Checksum), `encrypted_blob (bytea/base64)`, `wrapped_file_key`, `size_bytes`, `created_at`, `deleted_at`.
11. **`share_links`**: `id`, `vault_id`, `item_id`, `creator_id`, `token_id` (server lookup ID — **never** contains the decryption key), `encrypted_share_payload` (item snapshot encrypted under ephemeral `ShareKey`; the `ShareKey` stays in the URL `#fragment` or wrapped to recipient public key), `recipient_email`, `permissions ('view' | 'copy_once')`, `max_views`, `view_count`, `expires_at`, `revoked_at`, `passcode_verifier_hash`, `created_at`.
12. **`emergency_contacts`**: `id`, `grantor_id`, `grantee_email`, `grantee_user_id`, `access_level ('view' | 'takeover')`, `wait_days`, `status ('invited' | 'accepted' | 'requested' | 'approved' | 'rejected' | 'expired' | 'revoked')`, `wrapped_umk_for_grantee` (encrypted to grantee's `public_encryption_key`, released by server **only** when `status = 'approved'` or `requested_at + wait_days <= now()`), `requested_at`, `resolved_at`, `created_at`.
13. **`security_events`**: `id`, `user_id`, `event_type`, `severity ('info' | 'warning' | 'critical')`, `ip_hash`, `user_agent`, `metadata (jsonb, sanitized)`, `created_at`.
14. **`health_snapshots`**: `id`, `user_id`, `vault_id`, `score (0-100)`, `total_items`, `weak_count`, `reused_count`, `exposed_count`, `old_count`, `incomplete_count`, `recorded_at` (counts only — zero item identifiers or secrets).
15. **`user_preferences` & `audit_schedules`**: `user_id`, `theme ('dark' | 'light' | 'system')`, `accent_color`, `density ('compact' | 'comfortable')`, `clipboard_clear_seconds`, `auto_lock_minutes`, `audit_frequency ('manual' | 'daily' | 'weekly')`, `hibp_enabled (boolean — explicit opt-in)`, `notifications_config (jsonb)`, `locale`.

---

## 5. Complete Cryptographic Architecture

Detailed further in `docs/CRYPTOGRAPHY.md`.

1. **Master Key Derivation (Client-Only):**
   - Input: normalized UTF-8 Master Password (`NFKC`) + 32-byte random `kdf_salt` (stored on user profile, retrievable via pre-login KDF challenge endpoint with deterministic dummy salt generation for unknown emails to prevent user enumeration).
   - KDF: **Argon2id** (RFC 9106) via `@noble/hashes/argon2`:
     - Production parameters: `m = 65536 KiB` (64 MiB), `t = 3` iterations, `p = 1` lane, `dkLen = 32 bytes` (`MasterRootKey`). Configurable upward per user; test profile explicitly parameterized for fast CI execution while testing production parameter validation.
2. **Orthogonal Domain Separation via HKDF-SHA256:**
   - `KEK = HKDF-SHA256(ikm = MasterRootKey, salt = kdf_salt, info = "rampart.v1.kek", len = 32)` -> Wraps `UserMasterKey (UMK)` only; never leaves client.
   - `AuthKey = HKDF-SHA256(ikm = MasterRootKey, salt = kdf_salt, info = "rampart.v1.auth", len = 32)` -> Transmitted over TLS during registration/login/password-change as hex/base64url. Server immediately computes `ServerVerifier = Argon2id(AuthKey, server_salt)` and discards `AuthKey`.
3. **Envelope Key Hierarchy:**
   - **`UserMasterKey (UMK)`**: 32-byte CSPRNG random key generated at registration. Wrapped with `KEK` via `AES-256-GCM` with AAD `rampart:v1:umk:<userEmailCanonical>`. Enabling Master Password rotation in $O(1)$ without re-encrypting every vault item (unless the user chooses full key rotation, which is also supported).
   - **User Asymmetric Keypairs**:
     - `ECDH P-256` keypair for key agreement (sharing to registered Rampart users & emergency access). Private key wrapped by `UMK`.
     - `ECDSA P-256` keypair for signing vault key grants and emergency bundles (preventing server key-substitution MITM when keys are verified/pinned). Private key wrapped by `UMK`.
   - **`VaultKey (VK)`**: 32-byte CSPRNG key per vault. Wrapped by `UMK` (for owner) or via `ECDH P-256 + HKDF-SHA256 + AES-256-GCM` (for shared vault members) with AAD `rampart:v1:vk:<vaultId>:v<keyVersion>`.
   - **`ItemKey (IK)`**: 32-byte CSPRNG key per vault item. Wrapped by `VaultKey` with AAD `rampart:v1:ik:<vaultId>:<itemId>`. Item payload is encrypted under `ItemKey` using `AES-256-GCM` (96-bit CSPRNG nonce, 128-bit authentication tag) with AAD `rampart:v1:item:<vaultId>:<itemId>:rev<revision>`. Binding `vaultId`, `itemId`, and `revision` in AAD cryptographically prevents ciphertext transplant/cut-and-paste and rollback attacks by a malicious server or database attacker!
   - **`AttachmentKey (FK)`**: 32-byte CSPRNG key per file attachment, wrapped with `ItemKey`, encrypting the binary payload + SHA-256 integrity digest with AAD `rampart:v1:attachment:<vaultId>:<itemId>:<attachmentId>`.
   - **`RecoveryKey`**: Optional user-generated 256-bit high-entropy recovery secret (displayed once as grouped base32/hex blocks + downloadable emergency kit). Derives `RecoveryKEK` via HKDF to wrap `UMK`. Zero server knowledge of `RecoveryKey`.

---

## 6. Authentication & Session Architecture

- **Cookie / Token Security**: HttpOnly, `SameSite=Lax`, `Secure` (in HTTPS) session cookie paired with double-submit / header-verified cryptographic CSRF token (`X-CSRF-Token`) and optional Bearer session header for non-cookie API tests, backed by SHA-256 hashed session tokens in PostgreSQL.
- **MFA**: Optional RFC 6238 TOTP second factor for Rampart account login + 8 single-use hashed recovery codes. Login issues a short-lived `mfa_challenge_token` (5 min TTL) before granting an authenticated session.
- **Brute-Force & Enumeration Defense**:
  - Pre-login `/api/v1/auth/kdf-params` returns real KDF parameters for existing users and deterministic HMAC-derived salt + default KDF parameters for non-existent emails (constant structure, indistinguishable to attackers).
  - Sliding-window rate limiting per IP + account identifier with exponential lockout tracking and `security_events` logging.
- **Vault Lock vs. Account Logout**:
  - **Locking the vault** zeroes/evicts `KEK`, `UMK`, and all `VaultKey` instances from JavaScript memory while keeping the authenticated session alive (requiring Master Password re-entry to re-derive `KEK` and unwrap `UMK` locally).
  - **Inactivity Auto-Lock** monitors pointer, keyboard, visibility, and timer thresholds to automatically lock decrypted state.

---

## 7. Zero-Knowledge Design & Metadata Exposure

- **Server Cannot See**: Master Password, `MasterRootKey`, `KEK`, `UMK`, `VaultKey`, `ItemKey`, `RecoveryKey`, `ShareKey` (fragment), item titles, usernames, passwords, URLs, notes, custom fields, TOTP seeds, credit cards, identities, folder names, attachment filenames, or file contents.
- **Server Can See (Metadata)**: Account email, session timestamps, hashed IP / user-agent for device security view, number of vaults, item count, item broad type enum (configurable/padded or opaque envelope; we store item category inside the encrypted payload and only expose opaque `schema_version` + ciphertext size + timestamps on the server to minimize metadata leakage!), encrypted blob sizes, share expiration timestamps, and aggregate opt-in health score snapshots.
- *Design improvement*: Even `item_type`, `title`, `tags`, `url`, and `username` live **inside** the AES-256-GCM encrypted payload! The server `vault_items` table only sees `id`, `vault_id`, `folder_id`, `encrypted_payload`, `wrapped_item_key`, `is_favorite`, `is_pinned`, `revision`, and timestamps.

---

## 8. Synchronization & Conflict Resolution

- Every vault item carries an integer `revision` (starting at `1`).
- Updates require `expectedRevision`. In a PostgreSQL transaction, if `current.revision !== expectedRevision`, the server returns `409 Conflict` with the latest encrypted server record instead of overwriting.
- The client decrypts both the local draft and server record, presenting a lossless conflict resolution workflow (or preserving the diverged copy in `vault_item_revisions` so zero secret data is ever silently lost).
- Client maintains an encrypted IndexedDB / local offline cache of ciphertext envelopes (never plaintext!) so locked/offline inspection once unlocked works cleanly and queues mutations with idempotency keys.

---

## 9. Known Environment Constraints & Decisions

1. **Outbound HIBP Network Access**: In deployed environments with internet access to `api.pwnedpasswords.com`, Rampart queries the HIBP v3 `/range/{5-hex-prefix}` API with `Add-Padding: true` and privacy-preserving prefix caching. In restricted/air-gapped sandboxes where `api.pwnedpasswords.com` is blocked by network policy, Rampart supplements live range checks with a built-in curated k-anonymity offline corpus of top breached password SHA-1 hashes **and** explicitly labels whether a check used the Live HIBP API or the Offline Breach Corpus—never faking live API connectivity.
2. **PostgreSQL Runtime**: Supports external PostgreSQL via `DATABASE_URL` (`pg.Pool`) and automatically falls back to embedded PostgreSQL (`@electric-sql/pglite` persisted at `./data/pgdata`) when `DATABASE_URL` is unset, ensuring 100% genuine PostgreSQL execution in local development, preview, and CI.
3. **Human Review Decisions Documented**:
   - License set to `AGPL-3.0` as proposed in the product brief (documented in `LICENSE` and `docs/PROJECT_STATUS.md` for repository owner confirmation before public release).
   - Browser extensions and CLI are strictly excluded per scope rules.
