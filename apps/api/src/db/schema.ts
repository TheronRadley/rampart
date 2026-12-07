import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import type { CipherEnvelopeV1, ECDHGrantEnvelope, UserPreferences } from '@rampart/shared';

export const users = pgTable(
  'users',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    email: text('email').notNull(),
    displayName: text('display_name').notNull(),
    kdfAlgorithm: text('kdf_algorithm').notNull().default('argon2id-v1'),
    kdfSalt: text('kdf_salt').notNull(),
    kdfMemoryKiB: integer('kdf_memory_kib').notNull(),
    kdfIterations: integer('kdf_iterations').notNull(),
    kdfParallelism: integer('kdf_parallelism').notNull(),
    authVerifierHash: text('auth_verifier_hash').notNull(),
    encryptedUmk: jsonb('encrypted_umk').$type<CipherEnvelopeV1>().notNull(),
    publicEncryptionKey: text('public_encryption_key').notNull(),
    encryptedPrivateEncryptionKey: jsonb('encrypted_private_encryption_key')
      .$type<CipherEnvelopeV1>()
      .notNull(),
    publicSigningKey: text('public_signing_key').notNull(),
    encryptedPrivateSigningKey: jsonb('encrypted_private_signing_key')
      .$type<CipherEnvelopeV1>()
      .notNull(),
    recoveryWrappedUmk: jsonb('recovery_wrapped_umk').$type<CipherEnvelopeV1 | null>().default(null),
    recoveryVerifierHash: text('recovery_verifier_hash'),
    emailVerificationTokenHash: text('email_verification_token_hash'),
    emailVerifiedAt: timestamp('email_verified_at', { withTimezone: true }),
    failedLoginCount: integer('failed_login_count').notNull().default(0),
    lockedUntil: timestamp('locked_until', { withTimezone: true }),
    storageQuotaBytes: bigint('storage_quota_bytes', { mode: 'number' })
      .notNull()
      .default(100 * 1024 * 1024), // 100 MiB default quota
    preferences: jsonb('preferences').$type<UserPreferences>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex('users_email_unique_idx').on(table.email)]
);

export const mfaConfigs = pgTable(
  'mfa_configs',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    totpEnabled: boolean('totp_enabled').notNull().default(false),
    // Server-side encrypted TOTP secret used ONLY to verify Rampart account login MFA
    totpSecretEncrypted: text('totp_secret_encrypted').notNull(),
    lastUsedTotpCounter: bigint('last_used_totp_counter', { mode: 'number' }),
    recoveryCodeHashes: jsonb('recovery_code_hashes').$type<string[]>().notNull().default([]),
    verifiedAt: timestamp('verified_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex('mfa_configs_user_unique_idx').on(table.userId)]
);

export const devices = pgTable(
  'devices',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    fingerprintHash: text('fingerprint_hash').notNull(),
    deviceName: text('device_name').notNull(),
    userAgent: text('user_agent').notNull().default(''),
    ipHash: text('ip_hash').notNull().default(''),
    trustedUntil: timestamp('trusted_until', { withTimezone: true }),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('devices_user_idx').on(table.userId),
    uniqueIndex('devices_user_fp_unique_idx').on(table.userId, table.fingerprintHash),
  ]
);

export const sessions = pgTable(
  'sessions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    deviceId: uuid('device_id').references(() => devices.id, { onDelete: 'set null' }),
    tokenHash: text('token_hash').notNull(),
    csrfTokenHash: text('csrf_token_hash').notNull(),
    ipHash: text('ip_hash').notNull().default(''),
    userAgent: text('user_agent').notNull().default(''),
    isSuspicious: boolean('is_suspicious').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    lastActiveAt: timestamp('last_active_at', { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [
    uniqueIndex('sessions_token_hash_unique_idx').on(table.tokenHash),
    index('sessions_user_idx').on(table.userId),
  ]
);

export const vaults = pgTable(
  'vaults',
  {
    id: uuid('id').primaryKey(),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    vaultType: text('vault_type').notNull().default('personal'), // personal | work | family | project
    encryptedMetadata: jsonb('encrypted_metadata').$type<CipherEnvelopeV1>().notNull(),
    keyVersion: integer('key_version').notNull().default(1),
    revision: integer('revision').notNull().default(1),
    autoLockMinutes: integer('auto_lock_minutes').notNull().default(15),
    isDefault: boolean('is_default').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('vaults_owner_idx').on(table.ownerId)]
);

export const vaultMembers = pgTable(
  'vault_members',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull().default('viewer'), // owner | admin | editor | viewer
    wrappedVaultKey: jsonb('wrapped_vault_key').$type<CipherEnvelopeV1 | null>().default(null),
    ecdhVaultKeyGrant: jsonb('ecdh_vault_key_grant').$type<ECDHGrantEnvelope | null>().default(null),
    keyVersion: integer('key_version').notNull().default(1),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('vault_members_unique_idx').on(table.vaultId, table.userId),
    index('vault_members_user_idx').on(table.userId),
  ]
);

export const vaultFolders = pgTable(
  'vault_folders',
  {
    id: uuid('id').primaryKey(),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    parentFolderId: uuid('parent_folder_id'),
    encryptedMetadata: jsonb('encrypted_metadata').$type<CipherEnvelopeV1>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('vault_folders_vault_idx').on(table.vaultId)]
);

export const vaultItems = pgTable(
  'vault_items',
  {
    id: uuid('id').primaryKey(),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    folderId: uuid('folder_id').references(() => vaultFolders.id, { onDelete: 'set null' }),
    encryptedPayload: jsonb('encrypted_payload').$type<CipherEnvelopeV1>().notNull(),
    wrappedItemKey: jsonb('wrapped_item_key').$type<CipherEnvelopeV1>().notNull(),
    isFavorite: boolean('is_favorite').notNull().default(false),
    isPinned: boolean('is_pinned').notNull().default(false),
    revision: integer('revision').notNull().default(1),
    idempotencyKey: text('idempotency_key'),
    clientUpdatedAt: timestamp('client_updated_at', { withTimezone: true }).notNull().defaultNow(),
    lastAccessedAt: timestamp('last_accessed_at', { withTimezone: true }),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('vault_items_vault_idx').on(table.vaultId),
    index('vault_items_updated_idx').on(table.vaultId, table.updatedAt),
  ]
);

export const vaultItemRevisions = pgTable(
  'vault_item_revisions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    itemId: uuid('item_id')
      .notNull()
      .references(() => vaultItems.id, { onDelete: 'cascade' }),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    revisionNumber: integer('revision_number').notNull(),
    encryptedPayload: jsonb('encrypted_payload').$type<CipherEnvelopeV1>().notNull(),
    wrappedItemKey: jsonb('wrapped_item_key').$type<CipherEnvelopeV1>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('vault_item_revisions_item_idx').on(table.itemId)]
);

export const attachments = pgTable(
  'attachments',
  {
    id: uuid('id').primaryKey(),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    itemId: uuid('item_id')
      .notNull()
      .references(() => vaultItems.id, { onDelete: 'cascade' }),
    uploaderId: uuid('uploader_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    encryptedMetadata: jsonb('encrypted_metadata').$type<CipherEnvelopeV1>().notNull(),
    encryptedBlob: jsonb('encrypted_blob').$type<CipherEnvelopeV1>().notNull(),
    wrappedFileKey: jsonb('wrapped_file_key').$type<CipherEnvelopeV1>().notNull(),
    sizeBytes: integer('size_bytes').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index('attachments_item_idx').on(table.itemId),
    index('attachments_uploader_idx').on(table.uploaderId),
  ]
);

export const shareLinks = pgTable(
  'share_links',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    itemId: uuid('item_id')
      .notNull()
      .references(() => vaultItems.id, { onDelete: 'cascade' }),
    creatorId: uuid('creator_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    tokenId: text('token_id').notNull(),
    encryptedSharePayload: jsonb('encrypted_share_payload').$type<CipherEnvelopeV1>().notNull(),
    recipientEmail: text('recipient_email'),
    permissions: text('permissions').notNull().default('view'),
    maxViews: integer('max_views'),
    viewCount: integer('view_count').notNull().default(0),
    failedAttempts: integer('failed_attempts').notNull().default(0),
    passcodeVerifierHash: text('passcode_verifier_hash'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    lastAccessedAt: timestamp('last_accessed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('share_links_token_unique_idx').on(table.tokenId),
    index('share_links_creator_idx').on(table.creatorId),
  ]
);

export const emergencyContacts = pgTable(
  'emergency_contacts',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    grantorId: uuid('grantor_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    granteeUserId: uuid('grantee_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    granteeEmail: text('grantee_email').notNull(),
    accessLevel: text('access_level').notNull().default('view'), // view | takeover
    waitDays: integer('wait_days').notNull().default(7),
    status: text('status').notNull().default('active'), // active | requested | approved | rejected | revoked
    ecdhWrappedUmk: jsonb('ecdh_wrapped_umk').$type<ECDHGrantEnvelope>().notNull(),
    requestedAt: timestamp('requested_at', { withTimezone: true }),
    unlocksAt: timestamp('unlocks_at', { withTimezone: true }),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    requestReason: text('request_reason'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('emergency_contacts_pair_unique_idx').on(table.grantorId, table.granteeUserId),
    index('emergency_contacts_grantee_idx').on(table.granteeUserId),
  ]
);

export const securityEvents = pgTable(
  'security_events',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }),
    eventType: text('event_type').notNull(),
    severity: text('severity').notNull().default('info'), // info | warning | critical
    description: text('description').notNull(),
    ipHash: text('ip_hash').notNull().default(''),
    userAgent: text('user_agent').notNull().default(''),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    isRead: boolean('is_read').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('security_events_user_created_idx').on(table.userId, table.createdAt)]
);

export const healthSnapshots = pgTable(
  'health_snapshots',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    vaultId: uuid('vault_id')
      .notNull()
      .references(() => vaults.id, { onDelete: 'cascade' }),
    score: integer('score').notNull(),
    totalItems: integer('total_items').notNull(),
    weakCount: integer('weak_count').notNull(),
    reusedCount: integer('reused_count').notNull(),
    exposedCount: integer('exposed_count').notNull(),
    oldCount: integer('old_count').notNull(),
    incompleteCount: integer('incomplete_count').notNull(),
    recordedAt: timestamp('recorded_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index('health_snapshots_user_idx').on(table.userId, table.recordedAt)]
);
