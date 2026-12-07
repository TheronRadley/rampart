# Rampart — Database, Privacy & Self-Hosting Guide

## 1. PostgreSQL Persistence Architecture (`apps/api/src/db/`)

Rampart uses **PostgreSQL** via **Drizzle ORM** (`apps/api/src/db/schema.ts`):
- **Production / Docker Mode:** When `DATABASE_URL` is provided (e.g., `postgresql://rampart:...@postgres:5432/rampart`), Rampart connects using `node-postgres` (`pg.Pool`) with connection pooling and transactional guarantees.
- **Standalone / Local / CI Mode:** When `DATABASE_URL` is omitted, Rampart automatically runs genuine PostgreSQL via `@electric-sql/pglite` (persisted on disk at `./data/pgdata`, or isolated in-memory during automated `vitest` runs). Both modes execute the exact same PostgreSQL DDL and Drizzle queries.

### Relational Integrity & Deletion Semantics
Every foreign key referencing `users(id)` or `vaults(id)` enforces `ON DELETE CASCADE`. Deleting a user account (`POST /api/v1/users/delete-account`) atomically purges:
- `users`, `mfa_configs`, `sessions`, `devices`
- `vaults`, `vault_members`, `vault_folders`, `vault_items`, `vault_item_revisions`
- `attachments`, `share_links`, `emergency_contacts`, `security_events`, `health_snapshots`

---

## 2. Privacy & Data Protection Specification

### Data Minimization Matrix

| Data Category | Stored on Server? | Format & Retention | Who Can Access Plaintext? |
|---|---|---|---|
| Master Password | **Never** | Never leaves client memory | User only |
| `KEK`, `UMK`, `VaultKey`, `ItemKey` | **Wrapped Ciphertext Only** | `AES-256-GCM` envelopes until deleted | User (and explicitly granted ECDH recipients) |
| Item Titles, Usernames, Passwords, URLs, Notes, Custom Fields, TOTP Seeds, Cards | **Ciphertext Only** | Inside opaque `vault_items.encrypted_payload` | User only |
| File Attachment Names & Contents | **Ciphertext Only** | Inside `attachments.encrypted_metadata` & `encrypted_blob` | User only |
| Share Link Decryption Key | **Never** | Client URL `#fragment` only | Link sender & recipient |
| Account Email & Display Name | Yes | Plaintext (`users` table) until account deletion | User & server |
| Client IP Address | **Pseudonymized Only** | `SHA-256(IP_HASH_PEPPER || ip)` truncated | Used only for rate limiting & device anomaly alerts |
| Third-Party Analytics / Telemetry | **None** | Zero third-party trackers or external scripts | Nobody |
| HIBP Breach Lookups | **Opt-In 5-Hex Prefix Only** | Explicit user consent in Breach Check / Preferences | K-anonymity (~500–1,000 hash collisions per prefix) |

---

## 3. Production Self-Hosting & Deployment

### Prerequisites
- Docker Engine 24+ & Docker Compose v2, OR Node.js 22 LTS + PostgreSQL 15+.
- Reverse proxy terminating TLS 1.2/1.3 (Caddy, Nginx, or Traefik) — **Web Crypto API (`crypto.subtle`) requires a Secure Context (`https://` or `localhost`) in modern browsers.**

### Docker Compose Deployment

```bash
# 1. Clone repository
git clone https://github.com/TheronRadley/rampart.git
cd rampart

# 2. Generate strong server secrets
cp .env.example .env
sed -i "s/replace-with-random-256-bit-hex-secret-in-production/$(openssl rand -hex 32)/" .env
sed -i "s/replace-with-random-256-bit-ip-pseudonymization-pepper/$(openssl rand -hex 32)/" .env

# 3. Build and start PostgreSQL + API + Web
docker compose up -d --build

# 4. Verify health
curl http://localhost:3001/api/v1/health
```

### Backup & Disaster Recovery
1. **Server-Level PostgreSQL Backups:** Schedule `pg_dump -Fc rampart > rampart_$(date +%F).dump` to encrypted off-site object storage. Because all vault records in PostgreSQL are already `AES-256-GCM` encrypted under user-held keys, database backups do not expose user secrets.
2. **User-Level Zero-Knowledge Archives:** Users can download portable `rampart-encrypted-backup-v1` JSON archives at any time from **Account & Backup**.
