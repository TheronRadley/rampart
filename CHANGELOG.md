# Changelog

All notable changes to Rampart are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-07

### Added
- **Zero-Knowledge Cryptographic Engine (`@rampart/crypto`):**
  - RFC 9106 `Argon2id` master password key derivation with Unicode NFKC normalization.
  - Orthogonal `HKDF-SHA256` domain separation between client-only `KEK` and authentication `AuthKey`.
  - Hierarchical `AES-256-GCM` authenticated envelope encryption (`UserMasterKey` -> `VaultKey` -> `ItemKey` -> `AttachmentKey`) with mandatory contextual Additional Authenticated Data (`AAD`) binding.
  - Asymmetric `ECDH P-256` + `ECDSA P-256` user identity keypairs with SHA-256 safety fingerprints for vault sharing and emergency access.
  - Unbiased CSPRNG password, diceware passphrase, and pronounceable secret generator (`crypto.getRandomValues` rejection sampling).
  - RFC 6238 / RFC 4226 TOTP generator, verifier, and `otpauth://` QR provisioning URI parser.
  - Deterministic, explainable Password Health analyzer and k-anonymity SHA-1 5-char prefix matcher.
- **Modular NestJS + PostgreSQL Backend (`@rampart/api`):**
  - Drizzle ORM PostgreSQL schema supporting external `pg.Pool` (`DATABASE_URL`) and zero-setup embedded PostgreSQL (`@electric-sql/pglite`).
  - Enumeration-resistant KDF challenge endpoint, double-hashed Argon2id server verifiers, HttpOnly cookies + `X-CSRF-Token` verification, sliding-window rate limiting, and structured exception handling.
  - Account login TOTP MFA with replay-counter defense and 8 single-use recovery codes.
  - Zero-knowledge 256-bit Recovery Key escrow and Master Password rotation (`O(1)` UMK re-wrapping).
  - Multi-vault RBAC (`owner`, `admin`, `editor`, `viewer`), optimistic concurrency control (`expectedRevision` + `409 Conflict`), historical item revision archival, encrypted file attachments with quota enforcement, `#fragment` burn-after-reading share links, waiting-period Emergency Access escrow, and OpenAPI documentation (`/api/docs`).
- **Dark-Mode-First React Security Interface (`@rampart/web`):**
  - 17 integrated application surfaces including Overview Dashboard, Split-Pane Encrypted Vault (11 entry types, folders, tags, bulk ops, Trash), Secure Notes, Cards & Identity, RFC 6238 Authenticator, Cryptographic Generator, Password Health Center, k-Anonymity Breach Check, Zero-Knowledge Sharing, Encrypted Files, Multiple Vaults, Emergency Access, Security Activity Audit Trail, and Account/Security/Notification Governance.
  - Inactivity auto-lock with buffer zeroization, clipboard auto-clear timer, keyboard shortcuts (`/`, `Ctrl+K`, `Alt+N`, `Alt+L`), and lossless sync conflict resolution dialog.
