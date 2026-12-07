import {
  AAD,
  bytesToBase64Url,
  computePublicKeyFingerprint,
  createEcdhSignedGrant,
  createKdfParams,
  decryptBytes,
  decryptJson,
  deriveMasterSecrets,
  deriveRecoverySecrets,
  deriveSubkeyHkdf,
  encryptBytes,
  encryptJson,
  generateRecoveryKey,
  generateSymmetricKey,
  generateUserIdentityKeys,
  openEcdhSignedGrant,
  randomBytes,
  sha256Hex,
  unwrapSymmetricKey,
  utf8ToBytes,
  wrapSymmetricKey,
  zeroize,
} from '@rampart/crypto';
import type {
  CipherEnvelopeV1,
  DecryptedAttachmentMetadata,
  DecryptedFolderMetadata,
  DecryptedVaultItemPayload,
  DecryptedVaultMetadata,
  KdfParams,
} from '@rampart/shared';
import type {
  ServerFolderRecord,
  ServerUserProfile,
  ServerVaultItemRecord,
  ServerVaultRecord,
} from '../api/client.js';

export interface UnlockedVaultItem {
  id: string;
  vaultId: string;
  folderId: string | null;
  isFavorite: boolean;
  isPinned: boolean;
  revision: number;
  clientUpdatedAt: string;
  lastAccessedAt: string | null;
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
  itemKey: Uint8Array;
  payload: DecryptedVaultItemPayload;
}

export interface UnlockedVault {
  id: string;
  ownerId: string;
  vaultType: 'personal' | 'work' | 'family' | 'project';
  role: 'owner' | 'admin' | 'editor' | 'viewer';
  keyVersion: number;
  revision: number;
  autoLockMinutes: number;
  isDefault: boolean;
  isLocked: boolean;
  metadata: DecryptedVaultMetadata;
  vaultKey: Uint8Array | null;
}

export interface UnlockedFolder {
  id: string;
  vaultId: string;
  parentFolderId: string | null;
  metadata: DecryptedFolderMetadata;
}

/**
 * Isolated client-memory keyring.
 * Holds UMK, ECDH/ECDSA private keys, and per-vault VaultKeys strictly in JS heap Uint8Arrays.
 * NEVER writes plaintext secrets or decrypted keys to localStorage, sessionStorage, URLs, or cookies.
 */
export class ClientKeyringSession {
  private umk: Uint8Array | null = null;
  private privateEncPkcs8: Uint8Array | null = null;
  private privateSigPkcs8: Uint8Array | null = null;
  private publicEncB64 = '';
  private publicSigB64 = '';
  private canonicalEmail = '';
  private vaultKeys = new Map<string, Uint8Array>();

  get isUnlocked(): boolean {
    return this.umk !== null;
  }

  get safetyFingerprint(): string {
    if (!this.publicEncB64 || !this.publicSigB64) return '';
    return computePublicKeyFingerprint(this.publicEncB64, this.publicSigB64);
  }

  /**
   * Builds zero-knowledge registration cryptographic bundle on the client.
   * Uses interactive browser Argon2id parameters (`m=32768 KiB, t=2` or `m=65536, t=3`) so UI stays responsive while maintaining strong memory-hard protection.
   */
  static async createRegistrationBundle(params: {
    email: string;
    displayName: string;
    masterPassword: string;
    kdfMemoryKiB?: number;
    kdfIterations?: number;
  }) {
    const email = params.email.trim().toLowerCase();
    const kdfParams = createKdfParams({
      memoryKiB: params.kdfMemoryKiB ?? 32768, // 32 MiB interactive browser profile
      iterations: params.kdfIterations ?? 2,
      parallelism: 1,
    });

    const { kek, authKeyHex } = deriveMasterSecrets(params.masterPassword, kdfParams);
    const umk = generateSymmetricKey();
    const identityKeys = await generateUserIdentityKeys();
    const initialVaultId = globalThis.crypto.randomUUID();
    const initialVaultKey = generateSymmetricKey();

    const encryptedUmk = await wrapSymmetricKey(kek, umk, AAD.umk(email));
    zeroize(kek);

    const encryptedPrivateEncryptionKey = await encryptBytes(
      umk,
      identityKeys.privateEncryptionKeyPkcs8,
      AAD.ecdhPrivateKey(email)
    );
    const encryptedPrivateSigningKey = await encryptBytes(
      umk,
      identityKeys.privateSigningKeyPkcs8,
      AAD.ecdsaPrivateKey(email)
    );

    const encryptedMetadata = await encryptJson<DecryptedVaultMetadata>(
      initialVaultKey,
      {
        name: 'Personal Vault',
        description: 'Primary end-to-end encrypted vault',
        icon: 'shield',
        accent: 'emerald',
      },
      AAD.vaultMetadata(initialVaultId)
    );

    const wrappedVaultKey = await wrapSymmetricKey(
      umk,
      initialVaultKey,
      AAD.vaultKey(initialVaultId, 1)
    );

    return {
      requestBody: {
        email,
        displayName: params.displayName.trim(),
        kdfParams,
        authKeyHex,
        encryptedUmk,
        publicEncryptionKey: identityKeys.publicEncryptionKey,
        encryptedPrivateEncryptionKey,
        publicSigningKey: identityKeys.publicSigningKey,
        encryptedPrivateSigningKey,
        initialVault: {
          id: initialVaultId,
          vaultType: 'personal' as const,
          encryptedMetadata,
          wrappedVaultKey,
        },
      },
      umk,
      identityKeys,
      initialVaultId,
      initialVaultKey,
    };
  }

  /**
   * Unlocks the keyring from the server profile using Master Password -> Argon2id -> KEK -> UMK.
   */
  async unlockWithMasterPassword(
    masterPassword: string,
    profile: ServerUserProfile
  ): Promise<{ authKeyHex: string }> {
    const email = profile.email.trim().toLowerCase();
    const { kek, authKeyHex } = deriveMasterSecrets(masterPassword, profile.kdfParams);
    try {
      const unwrappedUmk = await unwrapSymmetricKey(
        kek,
        profile.keyring.encryptedUmk,
        AAD.umk(email)
      );
      const privEnc = await decryptBytes(
        unwrappedUmk,
        profile.keyring.encryptedPrivateEncryptionKey,
        AAD.ecdhPrivateKey(email)
      );
      const privSig = await decryptBytes(
        unwrappedUmk,
        profile.keyring.encryptedPrivateSigningKey,
        AAD.ecdsaPrivateKey(email)
      );

      this.umk = unwrappedUmk;
      this.privateEncPkcs8 = privEnc;
      this.privateSigPkcs8 = privSig;
      this.publicEncB64 = profile.keyring.publicEncryptionKey;
      this.publicSigB64 = profile.keyring.publicSigningKey;
      this.canonicalEmail = email;

      return { authKeyHex };
    } finally {
      zeroize(kek);
    }
  }

  hydrateFromRegistration(params: {
    email: string;
    umk: Uint8Array;
    privateEncPkcs8: Uint8Array;
    privateSigPkcs8: Uint8Array;
    publicEncB64: string;
    publicSigB64: string;
    initialVaultId: string;
    initialVaultKey: Uint8Array;
  }) {
    this.canonicalEmail = params.email.trim().toLowerCase();
    this.umk = params.umk;
    this.privateEncPkcs8 = params.privateEncPkcs8;
    this.privateSigPkcs8 = params.privateSigPkcs8;
    this.publicEncB64 = params.publicEncB64;
    this.publicSigB64 = params.publicSigB64;
    this.vaultKeys.set(params.initialVaultId, params.initialVaultKey);
  }

  /**
   * Immediately zeroizes UMK, private keys, and all unwrapped VaultKeys in memory.
   */
  lockAll(): void {
    zeroize(this.umk, this.privateEncPkcs8, this.privateSigPkcs8);
    for (const vk of this.vaultKeys.values()) {
      zeroize(vk);
    }
    this.vaultKeys.clear();
    this.umk = null;
    this.privateEncPkcs8 = null;
    this.privateSigPkcs8 = null;
  }

  /**
   * Locks an individual vault without locking the entire account keyring.
   */
  lockSingleVault(vaultId: string): void {
    const vk = this.vaultKeys.get(vaultId);
    if (vk) {
      zeroize(vk);
      this.vaultKeys.delete(vaultId);
    }
  }

  isVaultUnlocked(vaultId: string): boolean {
    return this.vaultKeys.has(vaultId);
  }

  async unlockVaultRecord(record: ServerVaultRecord): Promise<UnlockedVault> {
    if (!this.umk || !this.privateEncPkcs8) {
      throw new Error('Master keyring is locked');
    }

    let vk = this.vaultKeys.get(record.id) ?? null;
    if (!vk) {
      if (record.wrappedVaultKey) {
        vk = await unwrapSymmetricKey(
          this.umk,
          record.wrappedVaultKey,
          AAD.vaultKey(record.id, record.keyVersion)
        );
      } else if (record.ecdhVaultKeyGrant) {
        vk = await openEcdhSignedGrant({
          grant: record.ecdhVaultKeyGrant,
          recipientPrivateEncryptionKeyPkcs8: this.privateEncPkcs8,
          expectedAad: AAD.ecdhGrant('vault', record.id, this.canonicalEmail),
        });
      } else {
        throw new Error('No key grant available for vault');
      }
      this.vaultKeys.set(record.id, vk);
    }

    const metadata = await decryptJson<DecryptedVaultMetadata>(
      vk,
      record.encryptedMetadata,
      AAD.vaultMetadata(record.id)
    );

    return {
      id: record.id,
      ownerId: record.ownerId,
      vaultType: record.vaultType,
      role: record.role,
      keyVersion: record.keyVersion,
      revision: record.revision,
      autoLockMinutes: record.autoLockMinutes,
      isDefault: record.isDefault,
      isLocked: false,
      metadata,
      vaultKey: vk,
    };
  }

  async createEncryptedVaultPayload(params: {
    name: string;
    description: string;
    vaultType: 'personal' | 'work' | 'family' | 'project';
    accent: string;
    autoLockMinutes: number;
  }) {
    if (!this.umk) throw new Error('Keyring locked');
    const id = globalThis.crypto.randomUUID();
    const vk = generateSymmetricKey();
    const encryptedMetadata = await encryptJson<DecryptedVaultMetadata>(
      vk,
      {
        name: params.name,
        description: params.description,
        icon: 'shield',
        accent: params.accent,
      },
      AAD.vaultMetadata(id)
    );
    const wrappedVaultKey = await wrapSymmetricKey(this.umk, vk, AAD.vaultKey(id, 1));
    this.vaultKeys.set(id, vk);
    return {
      id,
      vaultType: params.vaultType,
      encryptedMetadata,
      wrappedVaultKey,
      autoLockMinutes: params.autoLockMinutes,
    };
  }

  async createVaultMemberGrant(params: {
    vaultId: string;
    recipientEmail: string;
    recipientPublicEncryptionKey: string;
  }) {
    const vk = this.vaultKeys.get(params.vaultId);
    if (!vk || !this.privateSigPkcs8) throw new Error('Vault or signing key locked');
    return createEcdhSignedGrant({
      secretToGrant: vk,
      recipientPublicEncryptionKeyB64: params.recipientPublicEncryptionKey,
      senderPrivateSigningKeyPkcs8: this.privateSigPkcs8,
      senderPublicSigningKeyB64: this.publicSigB64,
      aad: AAD.ecdhGrant('vault', params.vaultId, params.recipientEmail),
    });
  }

  async createEmergencyUmkGrant(params: {
    userId: string;
    granteeEmail: string;
    granteePublicEncryptionKey: string;
  }) {
    if (!this.umk || !this.privateSigPkcs8) throw new Error('Keyring locked');
    return createEcdhSignedGrant({
      secretToGrant: this.umk,
      recipientPublicEncryptionKeyB64: params.granteePublicEncryptionKey,
      senderPrivateSigningKeyPkcs8: this.privateSigPkcs8,
      senderPublicSigningKeyB64: this.publicSigB64,
      aad: AAD.ecdhGrant('emergency', params.userId, params.granteeEmail),
    });
  }

  async verifyClaimedEmergencyGrant(params: {
    grantorId: string;
    grantorPublicSigningKey: string;
    ecdhWrappedUmk: Parameters<typeof openEcdhSignedGrant>[0]['grant'];
  }): Promise<string> {
    if (!this.privateEncPkcs8) throw new Error('Keyring locked');
    const unwrapped = await openEcdhSignedGrant({
      grant: params.ecdhWrappedUmk,
      recipientPrivateEncryptionKeyPkcs8: this.privateEncPkcs8,
      expectedAad: AAD.ecdhGrant('emergency', params.grantorId, this.canonicalEmail),
      expectedSenderPublicSigningKeyB64: params.grantorPublicSigningKey,
    });
    const digest = sha256Hex(unwrapped).slice(0, 16).toUpperCase();
    zeroize(unwrapped);
    return digest;
  }

  async decryptFolder(vaultId: string, record: ServerFolderRecord): Promise<UnlockedFolder> {
    const vk = this.vaultKeys.get(vaultId);
    if (!vk) throw new Error('Vault is locked');
    const metadata = await decryptJson<DecryptedFolderMetadata>(
      vk,
      record.encryptedMetadata,
      AAD.folderMetadata(vaultId, record.id)
    );
    return {
      id: record.id,
      vaultId,
      parentFolderId: record.parentFolderId,
      metadata,
    };
  }

  async encryptNewFolder(vaultId: string, name: string, parentFolderId: string | null) {
    const vk = this.vaultKeys.get(vaultId);
    if (!vk) throw new Error('Vault is locked');
    const id = globalThis.crypto.randomUUID();
    const encryptedMetadata = await encryptJson<DecryptedFolderMetadata>(
      vk,
      { name },
      AAD.folderMetadata(vaultId, id)
    );
    return { id, parentFolderId, encryptedMetadata };
  }

  async decryptItem(vaultId: string, record: ServerVaultItemRecord): Promise<UnlockedVaultItem> {
    const vk = this.vaultKeys.get(vaultId);
    if (!vk) throw new Error('Vault is locked');
    const itemKey = await unwrapSymmetricKey(
      vk,
      record.wrappedItemKey,
      AAD.itemKey(vaultId, record.id)
    );
    const payload = await decryptJson<DecryptedVaultItemPayload>(
      itemKey,
      record.encryptedPayload,
      AAD.itemPayload(vaultId, record.id, record.revision)
    );
    return {
      id: record.id,
      vaultId: record.vaultId,
      folderId: record.folderId,
      isFavorite: record.isFavorite,
      isPinned: record.isPinned,
      revision: record.revision,
      clientUpdatedAt: record.clientUpdatedAt,
      lastAccessedAt: record.lastAccessedAt,
      deletedAt: record.deletedAt,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
      itemKey,
      payload,
    };
  }

  async encryptNewItem(
    vaultId: string,
    payload: DecryptedVaultItemPayload,
    options?: { folderId?: string | null; isFavorite?: boolean; isPinned?: boolean }
  ) {
    const vk = this.vaultKeys.get(vaultId);
    if (!vk) throw new Error('Vault is locked');
    const id = globalThis.crypto.randomUUID();
    const itemKey = generateSymmetricKey();
    const wrappedItemKey = await wrapSymmetricKey(vk, itemKey, AAD.itemKey(vaultId, id));
    const encryptedPayload = await encryptJson(
      itemKey,
      payload,
      AAD.itemPayload(vaultId, id, 1)
    );
    return {
      id,
      folderId: options?.folderId ?? null,
      encryptedPayload,
      wrappedItemKey,
      isFavorite: options?.isFavorite ?? false,
      isPinned: options?.isPinned ?? false,
      clientUpdatedAt: new Date().toISOString(),
      idempotencyKey: `${id}:v1`,
    };
  }

  async encryptUpdatedItem(
    existing: UnlockedVaultItem,
    nextPayload: DecryptedVaultItemPayload,
    overrides?: { folderId?: string | null; isFavorite?: boolean; isPinned?: boolean; baseRevision?: number }
  ) {
    const vk = this.vaultKeys.get(existing.vaultId);
    if (!vk) throw new Error('Vault is locked');
    const expectedRevision = overrides?.baseRevision ?? existing.revision;
    const nextRevision = expectedRevision + 1;
    const wrappedItemKey = await wrapSymmetricKey(
      vk,
      existing.itemKey,
      AAD.itemKey(existing.vaultId, existing.id)
    );
    const encryptedPayload = await encryptJson(
      existing.itemKey,
      nextPayload,
      AAD.itemPayload(existing.vaultId, existing.id, nextRevision)
    );
    return {
      expectedRevision,
      folderId: overrides?.folderId !== undefined ? overrides.folderId : existing.folderId,
      encryptedPayload,
      wrappedItemKey,
      isFavorite: overrides?.isFavorite !== undefined ? overrides.isFavorite : existing.isFavorite,
      isPinned: overrides?.isPinned !== undefined ? overrides.isPinned : existing.isPinned,
      clientUpdatedAt: new Date().toISOString(),
    };
  }

  async encryptAttachment(item: UnlockedVaultItem, file: File) {
    const buffer = new Uint8Array(await file.arrayBuffer());
    const sha256 = sha256Hex(buffer);
    const attachmentId = globalThis.crypto.randomUUID();
    const fileKey = generateSymmetricKey();

    const encryptedMetadata = await encryptJson<DecryptedAttachmentMetadata>(
      fileKey,
      {
        filename: file.name,
        mimeType: file.type || 'application/octet-stream',
        originalSizeBytes: buffer.byteLength,
        sha256Hex: sha256,
      },
      AAD.attachmentMetadata(item.vaultId, item.id, attachmentId)
    );

    const encryptedBlob = await encryptBytes(
      fileKey,
      buffer,
      AAD.attachmentBlob(item.vaultId, item.id, attachmentId)
    );

    const wrappedFileKey = await wrapSymmetricKey(
      item.itemKey,
      fileKey,
      AAD.attachmentKey(item.vaultId, item.id, attachmentId)
    );

    zeroize(fileKey);

    return {
      id: attachmentId,
      itemId: item.id,
      encryptedMetadata,
      encryptedBlob,
      wrappedFileKey,
      sizeBytes: buffer.byteLength,
    };
  }

  async decryptAttachmentMetadata(
    item: UnlockedVaultItem,
    attachmentRecord: {
      id: string;
      encryptedMetadata: CipherEnvelopeV1;
      wrappedFileKey: CipherEnvelopeV1;
    }
  ): Promise<DecryptedAttachmentMetadata> {
    const fk = await unwrapSymmetricKey(
      item.itemKey,
      attachmentRecord.wrappedFileKey,
      AAD.attachmentKey(item.vaultId, item.id, attachmentRecord.id)
    );
    try {
      return await decryptJson<DecryptedAttachmentMetadata>(
        fk,
        attachmentRecord.encryptedMetadata,
        AAD.attachmentMetadata(item.vaultId, item.id, attachmentRecord.id)
      );
    } finally {
      zeroize(fk);
    }
  }

  async decryptAttachmentBlob(
    item: UnlockedVaultItem,
    fullAttachment: {
      id: string;
      encryptedMetadata: CipherEnvelopeV1;
      encryptedBlob: CipherEnvelopeV1;
      wrappedFileKey: CipherEnvelopeV1;
    }
  ): Promise<{ metadata: DecryptedAttachmentMetadata; bytes: Uint8Array }> {
    const fk = await unwrapSymmetricKey(
      item.itemKey,
      fullAttachment.wrappedFileKey,
      AAD.attachmentKey(item.vaultId, item.id, fullAttachment.id)
    );
    try {
      const metadata = await decryptJson<DecryptedAttachmentMetadata>(
        fk,
        fullAttachment.encryptedMetadata,
        AAD.attachmentMetadata(item.vaultId, item.id, fullAttachment.id)
      );
      const bytes = await decryptBytes(
        fk,
        fullAttachment.encryptedBlob,
        AAD.attachmentBlob(item.vaultId, item.id, fullAttachment.id)
      );
      if (sha256Hex(bytes) !== metadata.sha256Hex.toLowerCase()) {
        throw new Error('Attachment SHA-256 integrity verification failed!');
      }
      return { metadata, bytes };
    } finally {
      zeroize(fk);
    }
  }

  /**
   * Builds a zero-knowledge #fragment share link.
   * Server receives ONLY `tokenId` and `encryptedSharePayload` (plus optional passcode verifier).
   * The `shareKey` stays strictly inside `#share=<tokenId>.<shareKeyB64>`.
   */
  async createZeroKnowledgeShareBundle(params: {
    payload: DecryptedVaultItemPayload;
    passcode?: string;
  }): Promise<{
    tokenId: string;
    shareKeyB64: string;
    encryptedSharePayload: CipherEnvelopeV1;
    passcodeVerifierHex?: string;
  }> {
    const tokenId = bytesToBase64Url(randomBytes(20));
    const rawShareKey = generateSymmetricKey();
    const shareKeyB64 = bytesToBase64Url(rawShareKey);

    let effectiveEncryptionKey = rawShareKey;
    let passcodeVerifierHex: string | undefined;

    if (params.passcode && params.passcode.trim().length > 0) {
      const passBytes = utf8ToBytes(params.passcode.trim().normalize('NFKC'));
      const salt = utf8ToBytes(`rampart.v1.share-passcode:${tokenId}`);
      effectiveEncryptionKey = deriveSubkeyHkdf(
        new Uint8Array([...rawShareKey, ...passBytes]),
        salt,
        'rampart.v1.share-enc',
        32
      );
      passcodeVerifierHex = sha256Hex(`rampart.v1.share-auth:${tokenId}:${params.passcode.trim()}`);
      zeroize(passBytes);
    }

    const encryptedSharePayload = await encryptJson(
      effectiveEncryptionKey,
      params.payload,
      AAD.shareLink(tokenId)
    );

    if (effectiveEncryptionKey !== rawShareKey) {
      zeroize(effectiveEncryptionKey);
    }
    zeroize(rawShareKey);

    return {
      tokenId,
      shareKeyB64,
      encryptedSharePayload,
      passcodeVerifierHex,
    };
  }

  async prepareMasterPasswordRotation(params: {
    currentPassword: string;
    currentKdfParams: KdfParams;
    newPassword: string;
  }) {
    if (!this.umk) throw new Error('Keyring locked');
    const currentDerived = deriveMasterSecrets(params.currentPassword, params.currentKdfParams);
    zeroize(currentDerived.kek);

    const newKdfParams = createKdfParams({
      memoryKiB: params.currentKdfParams.memoryKiB,
      iterations: params.currentKdfParams.iterations,
      parallelism: params.currentKdfParams.parallelism,
    });
    const nextDerived = deriveMasterSecrets(params.newPassword, newKdfParams);
    const reEncryptedUmk = await wrapSymmetricKey(
      nextDerived.kek,
      this.umk,
      AAD.umk(this.canonicalEmail)
    );
    zeroize(nextDerived.kek);

    return {
      currentAuthKeyHex: currentDerived.authKeyHex,
      newKdfParams,
      newAuthKeyHex: nextDerived.authKeyHex,
      reEncryptedUmk,
    };
  }

  async prepareRecoveryKeyEnrollment(params: {
    userId: string;
    currentPassword: string;
    currentKdfParams: KdfParams;
  }) {
    if (!this.umk) throw new Error('Keyring locked');
    const currentDerived = deriveMasterSecrets(params.currentPassword, params.currentKdfParams);
    zeroize(currentDerived.kek);

    const formattedRecoveryKey = generateRecoveryKey();
    const { recoveryKek, recoveryVerifierHex } = deriveRecoverySecrets(
      formattedRecoveryKey,
      params.userId
    );
    const recoveryWrappedUmk = await wrapSymmetricKey(
      recoveryKek,
      this.umk,
      AAD.recoveryUmk(params.userId)
    );
    zeroize(recoveryKek);

    return {
      formattedRecoveryKey,
      currentAuthKeyHex: currentDerived.authKeyHex,
      recoveryWrappedUmk,
      recoveryVerifierHex,
    };
  }
}

export const clientKeyring = new ClientKeyringSession();
