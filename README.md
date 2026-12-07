# Rampart

> **Your digital life. Under your protection.**
> A security-first, open-source password manager and digital security platform featuring end-to-end encrypted vaults, intelligent password health monitoring, k-anonymity breach detection, RFC 6238 two-factor authentication, zero-knowledge sharing, and waiting-period emergency access.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-10b981.svg)](./LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6.svg)](./tsconfig.base.json)
[![Cryptography](https://img.shields.io/badge/Crypto-Argon2id_%C2%B7_AES--256--GCM_%C2%B7_ECDH_P--256-18181b.svg)](./docs/CRYPTOGRAPHY.md)

---

## Why Rampart Exists

Most open-source password managers fall into one of two extremes: lightweight prototypes that encrypt individual database columns on the server (exposing plaintext secrets in backend memory), or sprawling legacy codebases that are difficult to inspect and self-host.

**Rampart** is engineered from first principles around a **strict zero-knowledge cryptographic boundary**:
- Master Passwords never leave the client device.
- Authentication credentials (`AuthKey`) and encryption keys (`KEK`) are derived down cryptographically orthogonal **HKDF-SHA256** branches from a memory-hard **RFC 9106 Argon2id** root key.
- Every vault, folder, item, password revision, TOTP seed, and file attachment is sealed client-side using **AES-256-GCM** with contextual **Additional Authenticated Data (AAD)** binding IDs and revision numbers—preventing ciphertext transplantation and rollback attacks even if the database or server is compromised.

> **Transparency Note:** Rampart uses established, audited primitives (`@noble/hashes` and the platform Web Crypto API), and includes a full STRIDE threat model and automated security test suite. Rampart's overall protocol composition has not yet undergone an independent third-party commercial audit.

---

## Key Capabilities (What Works Today)

### 1. End-to-End Encrypted Multi-Type Vault
- **11 Structured Encrypted Record Types:** Login Credentials, Secure Notes (Markdown/Code with revision history), Payment Cards, Personal Identities, Sensitive Documents, Wi-Fi Credentials, Software Licenses, SSH Keypairs, API Credentials, TOTP Authenticators, and Custom Records.
- **Organization & Workflow:** Encrypted folders, tags, categories, custom hidden/text fields, favorites, pinned records, duplicate account detection, instant client-memory search (`/` or `Ctrl+K`), bulk operations, and recoverable Trash.
- **Session Hygiene:** Manual one-click Vault Lock (`Alt+L`), configurable inactivity auto-lock with in-place `Uint8Array` buffer zeroization, and automatic clipboard wipe timers.

### 2. Cryptographic Secret Generator
- Uses Web Crypto `crypto.getRandomValues()` with **unbiased rejection sampling** (`Math.random()` is banned).
- Supports configurable random character passwords (ambiguous & custom character exclusions), EFF-style Diceware passphrases, and pronounceable syllable secrets with transparent bit-entropy explanations and volatile-only session history.

### 3. Password Health Center & k-Anonymity Breach Detection
- **Explainable Health Score (`0–100`):** Deterministic client-side detection of compromised, weak, reused, stale (`>180d`), incomplete, and URL-missing credentials, plus historical posture trend snapshots.
- **k-Anonymity Range Protocol:** Computes SHA-1 locally and transmits only the **5-character hex prefix** (`Add-Padding: true` against HIBP Pwned Passwords v3 when online, with transparent fallback to Rampart's local k-anonymity breach corpus in air-gapped/restricted environments).

### 4. Comprehensive Authentication & Account Protection
- Enumeration-resistant `/api/v1/auth/kdf-params` challenge, double-hashed server Argon2id verifiers, HttpOnly cookies paired with mandatory `X-CSRF-Token` verification, device fingerprinting, session revocation, and brute-force lockout protection.
- **Account Login 2FA:** Optional RFC 6238 TOTP second factor with QR provisioning, 30-second counter replay defense, and 8 single-use recovery codes (strictly separated from user TOTP seeds stored inside the encrypted vault).
- **Zero-Backdoor Recovery:** User-generated 256-bit Recovery Key (`RK1-...`) wraps a backup copy of `UMK` locally without server knowledge.

### 5. Zero-Knowledge Sharing, Multiple Vaults, Emergency Access & Encrypted Files
- **Burn-After-Reading Share Links:** Encrypts a credential snapshot under an ephemeral 256-bit `ShareKey` placed inside the URL `#fragment` (never sent in HTTP requests per RFC 3986), with atomic view limits (`maxViews = 1`), expiration windows, optional HKDF passcode mixing, and instant revocation.
- **Isolated Multiple Vaults & Member Sharing:** Separate Personal, Work, Family, and Project vaults with role-based permissions (`owner`, `admin`, `editor`, `viewer`) and **ECDH P-256 + ECDSA P-256** signed key grants.
- **Waiting-Period Emergency Access:** Designate trusted Rampart contacts with configurable waiting periods (1–30 days); server escrow blocks premature key claims (`403 Forbidden`) until the waiting window elapses without owner rejection or until explicit owner approval.
- **Encrypted File Attachments:** Client-side AES-256-GCM binary encryption with SHA-256 plaintext integrity verification and per-user storage quotas.
- **Optimistic Concurrency Sync:** Revision-tracked updates (`expectedRevision`) return `409 Conflict` rather than overwriting concurrent edits, paired with a lossless conflict resolution dialog.

---

## Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                        Browser Client (@rampart/web)                       │
│  Master Password ──► Argon2id ──► HKDF-SHA256 ─┬─► KEK (Client Memory Only)│
│                                                └─► AuthKey ──────────────┐ │
│  VaultKeyring: UMK ─► VaultKey ─► ItemKey ─► FileKey (AES-256-GCM + AAD) │ │
└──────────────────────────────────────┬───────────────────────────────────┼─┘
                                       │ Ciphertext Envelopes Only         │
                                       ▼                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                     NestJS REST + OpenAPI (@rampart/api)                   │
│  Zod Trust Validation · CSRF & Session Guards · RBAC · Optimistic Sync     │
│  Argon2id(AuthKey) Verifier · Waiting-Period Escrow · k-Anonymity Proxy    │
└──────────────────────────────────────┬─────────────────────────────────────┘
                                       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                    PostgreSQL + Drizzle ORM (pg / PGlite)                  │
│  users · mfa_configs · sessions · devices · vaults · vault_members         │
│  vault_folders · vault_items · vault_item_revisions · attachments          │
│  share_links · emergency_contacts · security_events · health_snapshots     │
└────────────────────────────────────────────────────────────────────────────┘
```

### Monorepo Packages
- [`packages/shared`](./packages/shared) — Strict `zod` schemas, envelope contracts, and TypeScript DTOs.
- [`packages/crypto`](./packages/crypto) — Isolated zero-knowledge cryptography, Argon2id/HKDF, AES-256-GCM, ECDH/ECDSA P-256, RFC 6238 TOTP, CSPRNG generator, and Password Health engine.
- [`apps/api`](./apps/api) — Modular NestJS + Express + OpenAPI + Drizzle ORM PostgreSQL backend.
- [`apps/web`](./apps/web) — Dark-mode-first React 19 + TypeScript + Vite + Tailwind CSS client.

---

## Quick Start & Development Setup

### Prerequisites
- **Node.js** `>= 20.0.0` (Node 22 LTS recommended)
- **PostgreSQL 15+** *(Optional for local dev — when `DATABASE_URL` is unset, Rampart automatically uses embedded PostgreSQL via `@electric-sql/pglite` persisted at `./data/pgdata`)*.

### Run Locally in 3 Commands

```bash
# 1. Install dependencies & build shared cryptographic workspaces
npm install
npm run build

# 2. Start the NestJS API server (http://0.0.0.0:3001 | Swagger at /api/docs)
npm run dev:api

# 3. In another terminal, start the Vite React client (http://0.0.0.0:5173)
npm run dev:web
```

### Run Verification & Security Test Suites

```bash
# Run all unit, cryptographic vector, API integration, IDOR/CSRF/MFA security, and UI tests
npm test

# Run strict TypeScript checking across all workspaces
npm run typecheck
```

---

## Documentation Index

- **[System Architecture Blueprint](./docs/ARCHITECTURE.md)**
- **[Cryptographic Specification & Key Hierarchy](./docs/CRYPTOGRAPHY.md)**
- **[Formal STRIDE Threat Model](./docs/THREAT_MODEL.md)**
- **[REST & OpenAPI Endpoint Reference](./docs/API.md)**
- **[Database, Privacy & Docker Self-Hosting Guide](./docs/DEPLOYMENT.md)**
- **[Live Project Status & Roadmap](./docs/PROJECT_STATUS.md)**
- **[Vulnerability Disclosure Policy](./SECURITY.md)**
- **[Contribution Guidelines](./CONTRIBUTING.md)**

---

## Scope & Roadmap

- **Included in v1.0:** Complete zero-knowledge web vault, multi-vault ECDH sharing, burn-after-reading `#fragment` links, RFC 6238 authenticator, k-anonymity breach checks, emergency access escrow, encrypted file attachments, optimistic sync conflict resolution, and Docker self-hosting.
- **Future Roadmap:** WebAuthn / Passkey PRF vault unlock, hardware security key MFA (FIDO2), organization-wide SCIM/SSO directories, and optional WebAssembly/Rust KDF acceleration.
- **Explicitly Out of Scope:** Browser extensions, CLI tools, and automated third-party password changing.

---

## License

Rampart is open-source software licensed under the **[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)**.
