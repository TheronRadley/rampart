import { z } from 'zod';

// ============================================================================
// 1. Cryptographic Envelope & Key Metadata Contracts
// ============================================================================

export const Base64UrlString = z
  .string()
  .min(1)
  .max(20_000_000)
  .regex(/^[A-Za-z0-9_-]+$/, 'Must be valid base64url without padding');

export const HexString = z
  .string()
  .min(2)
  .max(4096)
  .regex(/^[0-9a-fA-F]+$/, 'Must be valid hexadecimal');

export const CipherEnvelopeV1Schema = z.object({
  v: z.literal(1),
  alg: z.literal('A256GCM'),
  iv: Base64UrlString.refine((s) => s.length === 16, 'AES-GCM IV must be 12 bytes (16 base64url chars)'),
  ct: Base64UrlString,
  aad: z.string().min(1).max(512),
  kv: z.number().int().positive().default(1),
});

export type CipherEnvelopeV1 = z.infer<typeof CipherEnvelopeV1Schema>;

export const KdfParamsSchema = z.object({
  algorithm: z.literal('argon2id-v1'),
  salt: HexString.refine((s) => s.length === 64, 'KDF salt must be 32 bytes (64 hex chars)'),
  memoryKiB: z.number().int().min(8192).max(1048576),
  iterations: z.number().int().min(1).max(32),
  parallelism: z.number().int().min(1).max(16),
});

export type KdfParams = z.infer<typeof KdfParamsSchema>;

export const DEFAULT_PRODUCTION_KDF_PARAMS: Omit<KdfParams, 'salt'> = {
  algorithm: 'argon2id-v1',
  memoryKiB: 65536, // 64 MiB per RFC 9106 / OWASP guidance
  iterations: 3,
  parallelism: 1,
};

export const ECDHGrantEnvelopeSchema = z.object({
  v: z.literal(1),
  alg: z.literal('ECDH-P256-HKDF-A256GCM'),
  ephemeralPublicKey: Base64UrlString,
  iv: Base64UrlString,
  ct: Base64UrlString,
  aad: z.string().min(1).max(512),
  senderSignature: Base64UrlString,
  senderSigningPublicKey: Base64UrlString,
});

export type ECDHGrantEnvelope = z.infer<typeof ECDHGrantEnvelopeSchema>;

// ============================================================================
// 2. Decrypted Vault Entry Schemas (Client-Side Plaintext Only!)
//    Server NEVER sees or validates these; server only sees CipherEnvelopeV1.
// ============================================================================

export const VaultItemTypeSchema = z.enum([
  'login',
  'note',
  'card',
  'identity',
  'document',
  'wifi',
  'license',
  'ssh',
  'api',
  'totp',
  'custom',
]);

export type VaultItemType = z.infer<typeof VaultItemTypeSchema>;

export const CustomFieldSchema = z.object({
  id: z.string().min(1).max(64),
  label: z.string().min(1).max(120),
  value: z.string().max(10000),
  kind: z.enum(['text', 'hidden', 'url', 'boolean', 'date']).default('text'),
});

export type CustomField = z.infer<typeof CustomFieldSchema>;

export const PasswordHistoryEntrySchema = z.object({
  value: z.string().max(4096),
  changedAt: z.string().datetime(),
});

export type PasswordHistoryEntry = z.infer<typeof PasswordHistoryEntrySchema>;

export const NoteRevisionEntrySchema = z.object({
  content: z.string().max(200_000),
  savedAt: z.string().datetime(),
});

export type NoteRevisionEntry = z.infer<typeof NoteRevisionEntrySchema>;

export const LoginDetailsSchema = z.object({
  username: z.string().max(512).default(''),
  email: z.string().max(512).default(''),
  password: z.string().max(4096).default(''),
  urls: z.array(z.string().max(2048)).max(25).default([]),
  totpUri: z.string().max(1024).optional(),
  passwordUpdatedAt: z.string().datetime().optional(),
  passwordHistory: z.array(PasswordHistoryEntrySchema).max(50).default([]),
});

export const SecureNoteDetailsSchema = z.object({
  content: z.string().max(200_000).default(''),
  format: z.enum(['markdown', 'plaintext', 'code']).default('markdown'),
  codeLanguage: z.string().max(64).optional(),
  templateName: z.string().max(64).optional(),
  revisions: z.array(NoteRevisionEntrySchema).max(30).default([]),
});

export const PaymentCardDetailsSchema = z.object({
  cardholderName: z.string().max(256).default(''),
  brand: z.string().max(64).default(''),
  cardNumber: z.string().max(64).default(''),
  expiryMonth: z.string().max(4).default(''),
  expiryYear: z.string().max(6).default(''),
  cvv: z.string().max(10).default(''),
  pin: z.string().max(16).default(''),
  billingAddress: z.string().max(1024).default(''),
  bankAccountIban: z.string().max(128).default(''),
  routingNumber: z.string().max(64).default(''),
});

export const IdentityDetailsSchema = z.object({
  firstName: z.string().max(128).default(''),
  middleName: z.string().max(128).default(''),
  lastName: z.string().max(128).default(''),
  dateOfBirth: z.string().max(32).default(''),
  email: z.string().max(320).default(''),
  phone: z.string().max(64).default(''),
  addressLine1: z.string().max(256).default(''),
  addressLine2: z.string().max(256).default(''),
  city: z.string().max(128).default(''),
  stateOrProvince: z.string().max(128).default(''),
  postalCode: z.string().max(32).default(''),
  country: z.string().max(128).default(''),
  nationalIdNumber: z.string().max(128).default(''),
  passportNumber: z.string().max(128).default(''),
  driversLicense: z.string().max(128).default(''),
  insurancePolicyNumber: z.string().max(128).default(''),
  membershipId: z.string().max(128).default(''),
});

export const DocumentDetailsSchema = z.object({
  documentType: z.string().max(128).default(''),
  documentNumber: z.string().max(128).default(''),
  issuingAuthority: z.string().max(256).default(''),
  issueDate: z.string().max(32).default(''),
  expiryDate: z.string().max(32).default(''),
  sensitiveText: z.string().max(200_000).default(''),
});

export const WifiDetailsSchema = z.object({
  ssid: z.string().max(256).default(''),
  password: z.string().max(512).default(''),
  securityType: z.enum(['WPA3', 'WPA2', 'WPA', 'WEP', 'Enterprise', 'Open']).default('WPA2'),
  hiddenSsid: z.boolean().default(false),
  routerAdminUrl: z.string().max(512).default(''),
});

export const LicenseDetailsSchema = z.object({
  softwareName: z.string().max(256).default(''),
  licenseKey: z.string().max(4096).default(''),
  licensedTo: z.string().max(256).default(''),
  vendorUrl: z.string().max(1024).default(''),
  purchaseDate: z.string().max(32).default(''),
  expiryDate: z.string().max(32).default(''),
  seatCount: z.number().int().nonnegative().optional(),
});

export const SshDetailsSchema = z.object({
  privateKey: z.string().max(65536).default(''),
  publicKey: z.string().max(16384).default(''),
  passphrase: z.string().max(1024).default(''),
  keyType: z.string().max(64).default('ed25519'),
  fingerprint: z.string().max(256).default(''),
  host: z.string().max(512).default(''),
  port: z.string().max(16).default('22'),
  username: z.string().max(256).default(''),
});

export const ApiCredentialDetailsSchema = z.object({
  provider: z.string().max(256).default(''),
  apiKey: z.string().max(8192).default(''),
  apiSecret: z.string().max(8192).default(''),
  endpointUrl: z.string().max(1024).default(''),
  environment: z.enum(['production', 'staging', 'development', 'testing']).default('production'),
  scopes: z.array(z.string().max(128)).max(50).default([]),
  expiresAt: z.string().max(64).default(''),
});

export const TotpEntryDetailsSchema = z.object({
  issuer: z.string().max(256).default(''),
  accountName: z.string().max(256).default(''),
  secret: z.string().min(1).max(512),
  algorithm: z.enum(['SHA1', 'SHA256', 'SHA512']).default('SHA1'),
  digits: z.union([z.literal(6), z.literal(8)]).default(6),
  period: z.number().int().min(15).max(120).default(30),
});

export const CustomRecordDetailsSchema = z.object({
  recordSchemaName: z.string().max(128).default('Custom Record'),
  summary: z.string().max(2048).default(''),
});

export const DecryptedVaultItemPayloadSchema = z.object({
  schemaVersion: z.literal(1),
  type: VaultItemTypeSchema,
  title: z.string().min(1).max(300),
  category: z.string().max(100).default('General'),
  tags: z.array(z.string().min(1).max(64)).max(30).default([]),
  notes: z.string().max(50_000).default(''),
  customFields: z.array(CustomFieldSchema).max(50).default([]),
  login: LoginDetailsSchema.optional(),
  note: SecureNoteDetailsSchema.optional(),
  card: PaymentCardDetailsSchema.optional(),
  identity: IdentityDetailsSchema.optional(),
  document: DocumentDetailsSchema.optional(),
  wifi: WifiDetailsSchema.optional(),
  license: LicenseDetailsSchema.optional(),
  ssh: SshDetailsSchema.optional(),
  api: ApiCredentialDetailsSchema.optional(),
  totp: TotpEntryDetailsSchema.optional(),
  custom: CustomRecordDetailsSchema.optional(),
  breachCheck: z
    .object({
      checkedAt: z.string().datetime(),
      exposureCount: z.number().int().nonnegative(),
      source: z.enum(['hibp-live', 'offline-corpus']),
      passwordSha1Prefix: z.string().length(5),
    })
    .optional(),
});

export type DecryptedVaultItemPayload = z.infer<typeof DecryptedVaultItemPayloadSchema>;

export const DecryptedVaultMetadataSchema = z.object({
  name: z.string().min(1).max(120),
  description: z.string().max(500).default(''),
  icon: z.string().max(64).default('shield'),
  accent: z.string().max(32).default('emerald'),
});

export type DecryptedVaultMetadata = z.infer<typeof DecryptedVaultMetadataSchema>;

export const DecryptedFolderMetadataSchema = z.object({
  name: z.string().min(1).max(120),
  icon: z.string().max(64).optional(),
});

export type DecryptedFolderMetadata = z.infer<typeof DecryptedFolderMetadataSchema>;

export const DecryptedAttachmentMetadataSchema = z.object({
  filename: z.string().min(1).max(255),
  mimeType: z.string().min(1).max(128),
  originalSizeBytes: z.number().int().nonnegative(),
  sha256Hex: HexString,
});

export type DecryptedAttachmentMetadata = z.infer<typeof DecryptedAttachmentMetadataSchema>;

// ============================================================================
// 3. API Request & Response Schemas (Zero-Knowledge Server Boundary)
// ============================================================================

export const EmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .email()
  .max(320);

export const KdfChallengeRequestSchema = z.object({
  email: EmailSchema,
});

export const RegisterRequestSchema = z.object({
  email: EmailSchema,
  displayName: z.string().trim().min(1).max(120),
  kdfParams: KdfParamsSchema,
  authKeyHex: HexString.refine((s) => s.length === 64, 'AuthKey must be 32 bytes (64 hex chars)'),
  encryptedUmk: CipherEnvelopeV1Schema,
  publicEncryptionKey: Base64UrlString,
  encryptedPrivateEncryptionKey: CipherEnvelopeV1Schema,
  publicSigningKey: Base64UrlString,
  encryptedPrivateSigningKey: CipherEnvelopeV1Schema,
  recoveryWrappedUmk: CipherEnvelopeV1Schema.optional(),
  initialVault: z.object({
    id: z.string().uuid(),
    vaultType: z.enum(['personal', 'work', 'family', 'project']).default('personal'),
    encryptedMetadata: CipherEnvelopeV1Schema,
    wrappedVaultKey: CipherEnvelopeV1Schema,
  }),
});

export type RegisterRequest = z.infer<typeof RegisterRequestSchema>;

export const LoginRequestSchema = z.object({
  email: EmailSchema,
  authKeyHex: HexString.refine((s) => s.length === 64),
  deviceName: z.string().trim().max(120).optional(),
  deviceFingerprint: z.string().max(256).optional(),
  rememberDevice: z.boolean().default(false),
});

export type LoginRequest = z.infer<typeof LoginRequestSchema>;

export const MfaVerifyLoginRequestSchema = z.object({
  mfaChallengeToken: z.string().min(16).max(512),
  code: z.string().trim().min(6).max(32),
  useRecoveryCode: z.boolean().default(false),
  rememberDevice: z.boolean().default(false),
});

export type MfaVerifyLoginRequest = z.infer<typeof MfaVerifyLoginRequestSchema>;

export const ChangeMasterPasswordRequestSchema = z.object({
  currentAuthKeyHex: HexString.refine((s) => s.length === 64),
  newKdfParams: KdfParamsSchema,
  newAuthKeyHex: HexString.refine((s) => s.length === 64),
  reEncryptedUmk: CipherEnvelopeV1Schema,
  revokeOtherSessions: z.boolean().default(true),
});

export type ChangeMasterPasswordRequest = z.infer<typeof ChangeMasterPasswordRequestSchema>;

export const SetupRecoveryKeyRequestSchema = z.object({
  currentAuthKeyHex: HexString.refine((s) => s.length === 64),
  recoveryWrappedUmk: CipherEnvelopeV1Schema,
  recoveryVerifierHex: HexString.refine((s) => s.length === 64),
});

export const RecoverAccountRequestSchema = z.object({
  email: EmailSchema,
  recoveryVerifierHex: HexString.refine((s) => s.length === 64),
  newKdfParams: KdfParamsSchema,
  newAuthKeyHex: HexString.refine((s) => s.length === 64),
  reEncryptedUmk: CipherEnvelopeV1Schema,
});

export type RecoverAccountRequest = z.infer<typeof RecoverAccountRequestSchema>;

export const CreateVaultRequestSchema = z.object({
  id: z.string().uuid(),
  vaultType: z.enum(['personal', 'work', 'family', 'project']),
  encryptedMetadata: CipherEnvelopeV1Schema,
  wrappedVaultKey: CipherEnvelopeV1Schema,
  autoLockMinutes: z.number().int().min(1).max(1440).default(15),
});

export type CreateVaultRequest = z.infer<typeof CreateVaultRequestSchema>;

export const UpdateVaultRequestSchema = z.object({
  encryptedMetadata: CipherEnvelopeV1Schema.optional(),
  autoLockMinutes: z.number().int().min(1).max(1440).optional(),
});

export const InviteVaultMemberRequestSchema = z.object({
  recipientEmail: EmailSchema,
  role: z.enum(['admin', 'editor', 'viewer']),
  ecdhWrappedVaultKey: ECDHGrantEnvelopeSchema,
});

export const CreateFolderRequestSchema = z.object({
  id: z.string().uuid(),
  parentFolderId: z.string().uuid().nullable().default(null),
  encryptedMetadata: CipherEnvelopeV1Schema,
});

export const CreateVaultItemRequestSchema = z.object({
  id: z.string().uuid(),
  folderId: z.string().uuid().nullable().default(null),
  encryptedPayload: CipherEnvelopeV1Schema,
  wrappedItemKey: CipherEnvelopeV1Schema,
  isFavorite: z.boolean().default(false),
  isPinned: z.boolean().default(false),
  clientUpdatedAt: z.string().datetime(),
  idempotencyKey: z.string().max(128).optional(),
});

export type CreateVaultItemRequest = z.infer<typeof CreateVaultItemRequestSchema>;

export const UpdateVaultItemRequestSchema = z.object({
  expectedRevision: z.number().int().positive(),
  folderId: z.string().uuid().nullable().optional(),
  encryptedPayload: CipherEnvelopeV1Schema,
  wrappedItemKey: CipherEnvelopeV1Schema,
  isFavorite: z.boolean().optional(),
  isPinned: z.boolean().optional(),
  clientUpdatedAt: z.string().datetime(),
});

export type UpdateVaultItemRequest = z.infer<typeof UpdateVaultItemRequestSchema>;

export const BulkItemsOperationRequestSchema = z.object({
  itemIds: z.array(z.string().uuid()).min(1).max(200),
  action: z.enum(['soft_delete', 'restore', 'permanent_delete', 'favorite', 'unfavorite', 'move_folder']),
  targetFolderId: z.string().uuid().nullable().optional(),
});

export type BulkItemsOperationRequest = z.infer<typeof BulkItemsOperationRequestSchema>;

export const UploadAttachmentRequestSchema = z.object({
  id: z.string().uuid(),
  itemId: z.string().uuid(),
  encryptedMetadata: CipherEnvelopeV1Schema,
  encryptedBlob: CipherEnvelopeV1Schema,
  wrappedFileKey: CipherEnvelopeV1Schema,
  sizeBytes: z.number().int().positive().max(10 * 1024 * 1024), // 10 MiB limit per attachment
});

export type UploadAttachmentRequest = z.infer<typeof UploadAttachmentRequestSchema>;

export const CreateShareLinkRequestSchema = z.object({
  vaultId: z.string().uuid(),
  itemId: z.string().uuid(),
  encryptedSharePayload: CipherEnvelopeV1Schema,
  tokenId: Base64UrlString.refine((s) => s.length >= 20 && s.length <= 64),
  recipientEmail: EmailSchema.optional(),
  permissions: z.enum(['view', 'copy_once']).default('view'),
  maxViews: z.number().int().min(1).max(100).nullable().default(null),
  expiresInHours: z.number().min(0.1).max(720).default(24),
  passcodeVerifierHex: HexString.optional(),
});

export type CreateShareLinkRequest = z.infer<typeof CreateShareLinkRequestSchema>;

export const CreateEmergencyContactRequestSchema = z.object({
  granteeEmail: EmailSchema,
  accessLevel: z.enum(['view', 'takeover']).default('view'),
  waitDays: z.number().int().min(1).max(90).default(7),
  ecdhWrappedUmk: ECDHGrantEnvelopeSchema,
});

export type CreateEmergencyContactRequest = z.infer<typeof CreateEmergencyContactRequestSchema>;

export const RecordHealthSnapshotRequestSchema = z.object({
  vaultId: z.string().uuid(),
  score: z.number().int().min(0).max(100),
  totalItems: z.number().int().nonnegative(),
  weakCount: z.number().int().nonnegative(),
  reusedCount: z.number().int().nonnegative(),
  exposedCount: z.number().int().nonnegative(),
  oldCount: z.number().int().nonnegative(),
  incompleteCount: z.number().int().nonnegative(),
});

export const UserPreferencesSchema = z.object({
  theme: z.enum(['dark', 'light', 'system']).default('dark'),
  accentColor: z.enum(['emerald', 'amber', 'sky', 'slate', 'rose']).default('emerald'),
  density: z.enum(['comfortable', 'compact']).default('comfortable'),
  vaultLayout: z.enum(['split', 'table']).default('split'),
  autoLockMinutes: z.number().int().min(1).max(1440).default(15),
  clipboardClearSeconds: z.number().int().min(5).max(300).default(30),
  hibpCheckEnabled: z.boolean().default(false),
  auditFrequency: z.enum(['manual', 'daily', 'weekly']).default('weekly'),
  locale: z.string().min(2).max(16).default('en-US'),
  reducedMotion: z.boolean().default(false),
  notifications: z
    .object({
      suspiciousLogin: z.boolean().default(true),
      newDevice: z.boolean().default(true),
      emergencyRequests: z.boolean().default(true),
      weakPasswordAlerts: z.boolean().default(true),
      shareAccessAlerts: z.boolean().default(true),
    })
    .default({
      suspiciousLogin: true,
      newDevice: true,
      emergencyRequests: true,
      weakPasswordAlerts: true,
      shareAccessAlerts: true,
    }),
});

export type UserPreferences = z.infer<typeof UserPreferencesSchema>;
