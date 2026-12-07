import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePg, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { drizzle as drizzlePglite, type PgliteDatabase } from 'drizzle-orm/pglite';
import pg from 'pg';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as schema from './schema.js';

export type RampartDatabase = PgliteDatabase<typeof schema> | NodePgDatabase<typeof schema>;

export const DB_TOKEN = Symbol('RAMPART_DATABASE');

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../');

const MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  kdf_algorithm TEXT NOT NULL DEFAULT 'argon2id-v1',
  kdf_salt TEXT NOT NULL,
  kdf_memory_kib INTEGER NOT NULL,
  kdf_iterations INTEGER NOT NULL,
  kdf_parallelism INTEGER NOT NULL,
  auth_verifier_hash TEXT NOT NULL,
  encrypted_umk JSONB NOT NULL,
  public_encryption_key TEXT NOT NULL,
  encrypted_private_encryption_key JSONB NOT NULL,
  public_signing_key TEXT NOT NULL,
  encrypted_private_signing_key JSONB NOT NULL,
  recovery_wrapped_umk JSONB DEFAULT NULL,
  recovery_verifier_hash TEXT,
  email_verification_token_hash TEXT,
  email_verified_at TIMESTAMPTZ,
  failed_login_count INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  storage_quota_bytes BIGINT NOT NULL DEFAULT 104857600,
  preferences JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_idx ON users(email);

CREATE TABLE IF NOT EXISTS mfa_configs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  totp_secret_encrypted TEXT NOT NULL,
  last_used_totp_counter BIGINT,
  recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS mfa_configs_user_unique_idx ON mfa_configs(user_id);

CREATE TABLE IF NOT EXISTS devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fingerprint_hash TEXT NOT NULL,
  device_name TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '',
  ip_hash TEXT NOT NULL DEFAULT '',
  trusted_until TIMESTAMPTZ,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS devices_user_idx ON devices(user_id);
CREATE UNIQUE INDEX IF NOT EXISTS devices_user_fp_unique_idx ON devices(user_id, fingerprint_hash);

CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  token_hash TEXT NOT NULL,
  csrf_token_hash TEXT NOT NULL,
  ip_hash TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  is_suspicious BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS sessions_token_hash_unique_idx ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);

CREATE TABLE IF NOT EXISTS vaults (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  vault_type TEXT NOT NULL DEFAULT 'personal',
  encrypted_metadata JSONB NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  revision INTEGER NOT NULL DEFAULT 1,
  auto_lock_minutes INTEGER NOT NULL DEFAULT 15,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS vaults_owner_idx ON vaults(owner_id);

CREATE TABLE IF NOT EXISTS vault_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'viewer',
  wrapped_vault_key JSONB DEFAULT NULL,
  ecdh_vault_key_grant JSONB DEFAULT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS vault_members_unique_idx ON vault_members(vault_id, user_id);
CREATE INDEX IF NOT EXISTS vault_members_user_idx ON vault_members(user_id);

CREATE TABLE IF NOT EXISTS vault_folders (
  id UUID PRIMARY KEY,
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  parent_folder_id UUID,
  encrypted_metadata JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS vault_folders_vault_idx ON vault_folders(vault_id);

CREATE TABLE IF NOT EXISTS vault_items (
  id UUID PRIMARY KEY,
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  folder_id UUID REFERENCES vault_folders(id) ON DELETE SET NULL,
  encrypted_payload JSONB NOT NULL,
  wrapped_item_key JSONB NOT NULL,
  is_favorite BOOLEAN NOT NULL DEFAULT FALSE,
  is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
  revision INTEGER NOT NULL DEFAULT 1,
  idempotency_key TEXT,
  client_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_accessed_at TIMESTAMPTZ,
  deleted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS vault_items_vault_idx ON vault_items(vault_id);
CREATE INDEX IF NOT EXISTS vault_items_updated_idx ON vault_items(vault_id, updated_at);

CREATE TABLE IF NOT EXISTS vault_item_revisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  item_id UUID NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  revision_number INTEGER NOT NULL,
  encrypted_payload JSONB NOT NULL,
  wrapped_item_key JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS vault_item_revisions_item_idx ON vault_item_revisions(item_id);

CREATE TABLE IF NOT EXISTS attachments (
  id UUID PRIMARY KEY,
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  item_id UUID NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  uploader_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  encrypted_metadata JSONB NOT NULL,
  encrypted_blob JSONB NOT NULL,
  wrapped_file_key JSONB NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS attachments_item_idx ON attachments(item_id);
CREATE INDEX IF NOT EXISTS attachments_uploader_idx ON attachments(uploader_id);

CREATE TABLE IF NOT EXISTS share_links (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  item_id UUID NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_id TEXT NOT NULL,
  encrypted_share_payload JSONB NOT NULL,
  recipient_email TEXT,
  permissions TEXT NOT NULL DEFAULT 'view',
  max_views INTEGER,
  view_count INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  passcode_verifier_hash TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_accessed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS share_links_token_unique_idx ON share_links(token_id);
CREATE INDEX IF NOT EXISTS share_links_creator_idx ON share_links(creator_id);

CREATE TABLE IF NOT EXISTS emergency_contacts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  grantor_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grantee_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  grantee_email TEXT NOT NULL,
  access_level TEXT NOT NULL DEFAULT 'view',
  wait_days INTEGER NOT NULL DEFAULT 7,
  status TEXT NOT NULL DEFAULT 'active',
  ecdh_wrapped_umk JSONB NOT NULL,
  requested_at TIMESTAMPTZ,
  unlocks_at TIMESTAMPTZ,
  resolved_at TIMESTAMPTZ,
  request_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS emergency_contacts_pair_unique_idx ON emergency_contacts(grantor_id, grantee_user_id);
CREATE INDEX IF NOT EXISTS emergency_contacts_grantee_idx ON emergency_contacts(grantee_user_id);

CREATE TABLE IF NOT EXISTS security_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  description TEXT NOT NULL,
  ip_hash TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS security_events_user_created_idx ON security_events(user_id, created_at);

CREATE TABLE IF NOT EXISTS health_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  score INTEGER NOT NULL,
  total_items INTEGER NOT NULL,
  weak_count INTEGER NOT NULL,
  reused_count INTEGER NOT NULL,
  exposed_count INTEGER NOT NULL,
  old_count INTEGER NOT NULL,
  incomplete_count INTEGER NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS health_snapshots_user_idx ON health_snapshots(user_id, recorded_at);
`;

export interface DatabaseConnectionHandle {
  db: RampartDatabase;
  engine: 'pg' | 'pglite';
  rawQuery: (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>;
  close: () => Promise<void>;
}

export async function createDatabaseConnection(options?: {
  inMemory?: boolean;
  dataDir?: string;
  databaseUrl?: string;
}): Promise<DatabaseConnectionHandle> {
  const dbUrl = options?.databaseUrl ?? process.env['DATABASE_URL'];

  if (dbUrl && !options?.inMemory) {
    const pool = new pg.Pool({
      connectionString: dbUrl,
      max: 20,
      idleTimeoutMillis: 30000,
    });
    await pool.query(MIGRATION_SQL);
    const db = drizzlePg(pool, { schema });
    return {
      db,
      engine: 'pg',
      rawQuery: async (text, params = []) => {
        const res = await pool.query(text, params);
        return { rows: res.rows as Record<string, unknown>[] };
      },
      close: async () => {
        await pool.end();
      },
    };
  }

  let pglite: PGlite;
  if (options?.inMemory || process.env['NODE_ENV'] === 'test') {
    pglite = new PGlite();
  } else {
    const dir =
      options?.dataDir ??
      process.env['PGLITE_DATA_DIR'] ??
      path.join(REPO_ROOT, 'data', 'pgdata');
    fs.mkdirSync(dir, { recursive: true });
    pglite = new PGlite(dir);
  }

  await pglite.exec(MIGRATION_SQL);
  const db = drizzlePglite(pglite, { schema });

  return {
    db,
    engine: 'pglite',
    rawQuery: async (text, params = []) => {
      const res = await pglite.query(text, params);
      return { rows: res.rows as Record<string, unknown>[] };
    },
    close: async () => {
      await pglite.close();
    },
  };
}
