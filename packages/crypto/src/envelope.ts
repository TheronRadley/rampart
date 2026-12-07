import { CipherEnvelopeV1Schema, type CipherEnvelopeV1, type ECDHGrantEnvelope } from '@rampart/shared';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './encoding.js';
import { deriveSubkeyHkdf, sha256Hex } from './kdf.js';

export class RampartCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RampartCryptoError';
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Generates a fresh 256-bit symmetric key (UMK, VaultKey, ItemKey, FileKey, ShareKey).
 */
export function generateSymmetricKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * Authenticated Encryption with Associated Data (AES-256-GCM, 96-bit IV, 128-bit Tag).
 * Binds `expectedAad` into GCM authentication tag to prevent ciphertext transplant/rollback.
 */
export async function encryptBytes(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad: string,
  keyVersion = 1
): Promise<CipherEnvelopeV1> {
  if (keyBytes.length !== 32) {
    throw new RampartCryptoError('AES-256-GCM requires a 32-byte key');
  }
  if (!aad || aad.length < 1) {
    throw new RampartCryptoError('AAD context string is mandatory for all envelopes');
  }

  const iv = randomBytes(12);
  const aadBytes = utf8ToBytes(aad);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  const encryptedBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aadBytes),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBuffer(plaintext)
  );

  return {
    v: 1,
    alg: 'A256GCM',
    iv: bytesToBase64Url(iv),
    ct: bytesToBase64Url(new Uint8Array(encryptedBuf)),
    aad,
    kv: keyVersion,
  };
}

/**
 * Decrypts and authenticates a CipherEnvelopeV1, strictly verifying that `envelope.aad === expectedAad`.
 */
export async function decryptBytes(
  keyBytes: Uint8Array,
  envelope: CipherEnvelopeV1,
  expectedAad: string
): Promise<Uint8Array> {
  if (keyBytes.length !== 32) {
    throw new RampartCryptoError('AES-256-GCM requires a 32-byte key');
  }

  const parsed = CipherEnvelopeV1Schema.safeParse(envelope);
  if (!parsed.success) {
    throw new RampartCryptoError('Malformed ciphertext envelope');
  }

  if (envelope.aad !== expectedAad) {
    throw new RampartCryptoError(
      `AAD context mismatch: expected "${expectedAad}" but envelope had "${envelope.aad}"`
    );
  }

  const iv = base64UrlToBytes(envelope.iv);
  const ct = base64UrlToBytes(envelope.ct);
  if (iv.length !== 12 || ct.length < 16) {
    throw new RampartCryptoError('Invalid IV or authentication tag length');
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  try {
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(utf8ToBytes(expectedAad)),
        tagLength: 128,
      },
      cryptoKey,
      toArrayBuffer(ct)
    );
    return new Uint8Array(plainBuf);
  } catch {
    throw new RampartCryptoError('Authenticated decryption failed: invalid key or tampered ciphertext');
  }
}

/**
 * JSON typed object encryption & decryption helpers.
 */
export async function encryptJson<T>(
  keyBytes: Uint8Array,
  payload: T,
  aad: string,
  keyVersion = 1
): Promise<CipherEnvelopeV1> {
  const bytes = utf8ToBytes(JSON.stringify(payload));
  return encryptBytes(keyBytes, bytes, aad, keyVersion);
}

export async function decryptJson<T>(
  keyBytes: Uint8Array,
  envelope: CipherEnvelopeV1,
  expectedAad: string
): Promise<T> {
  const bytes = await decryptBytes(keyBytes, envelope, expectedAad);
  const text = bytesToUtf8(bytes);
  zeroize(bytes);
  return JSON.parse(text) as T;
}

/**
 * Key wrapping & unwrapping helpers across the Rampart Envelope Hierarchy.
 */
export async function wrapSymmetricKey(
  wrappingKey: Uint8Array,
  targetKey: Uint8Array,
  aad: string,
  keyVersion = 1
): Promise<CipherEnvelopeV1> {
  return encryptBytes(wrappingKey, targetKey, aad, keyVersion);
}

export async function unwrapSymmetricKey(
  wrappingKey: Uint8Array,
  envelope: CipherEnvelopeV1,
  expectedAad: string
): Promise<Uint8Array> {
  const unwrapped = await decryptBytes(wrappingKey, envelope, expectedAad);
  if (unwrapped.length !== 32) {
    zeroize(unwrapped);
    throw new RampartCryptoError('Unwrapped symmetric key has invalid length');
  }
  return unwrapped;
}

// ============================================================================
// Standard AAD Builders (Single Canonical Format Across Client & Tests)
// ============================================================================

export const AAD = {
  umk: (canonicalEmail: string) => `rampart:v1:umk:${canonicalEmail.trim().toLowerCase()}`,
  recoveryUmk: (userId: string) => `rampart:v1:recovery:${userId}`,
  ecdhPrivateKey: (userId: string) => `rampart:v1:ecdh-priv:${userId}`,
  ecdsaPrivateKey: (userId: string) => `rampart:v1:ecdsa-priv:${userId}`,
  vaultKey: (vaultId: string, keyVersion = 1) => `rampart:v1:vk:${vaultId}:v${keyVersion}`,
  vaultMetadata: (vaultId: string) => `rampart:v1:vault-meta:${vaultId}`,
  folderMetadata: (vaultId: string, folderId: string) => `rampart:v1:folder:${vaultId}:${folderId}`,
  itemKey: (vaultId: string, itemId: string) => `rampart:v1:ik:${vaultId}:${itemId}`,
  itemPayload: (vaultId: string, itemId: string, revision: number) =>
    `rampart:v1:item:${vaultId}:${itemId}:rev${revision}`,
  attachmentKey: (vaultId: string, itemId: string, attachmentId: string) =>
    `rampart:v1:fk:${vaultId}:${itemId}:${attachmentId}`,
  attachmentMetadata: (vaultId: string, itemId: string, attachmentId: string) =>
    `rampart:v1:att-meta:${vaultId}:${itemId}:${attachmentId}`,
  attachmentBlob: (vaultId: string, itemId: string, attachmentId: string) =>
    `rampart:v1:att-blob:${vaultId}:${itemId}:${attachmentId}`,
  shareLink: (tokenId: string) => `rampart:v1:share:${tokenId}`,
  ecdhGrant: (targetType: 'vault' | 'emergency', targetId: string, recipientEmail: string) =>
    `rampart:v1:grant:${targetType}:${targetId}:${recipientEmail.trim().toLowerCase()}`,
};

// ============================================================================
// Asymmetric Identity Keypairs (ECDH P-256 + ECDSA P-256 via Web Crypto API)
// ============================================================================

export interface UserIdentityKeyBundle {
  publicEncryptionKey: string; // base64url SPKI
  privateEncryptionKeyPkcs8: Uint8Array;
  publicSigningKey: string; // base64url SPKI
  privateSigningKeyPkcs8: Uint8Array;
  safetyFingerprint: string; // formatted SHA-256 fingerprint of public keys
}

export function computePublicKeyFingerprint(publicEncKeyB64: string, publicSigKeyB64: string): string {
  const digest = sha256Hex(`${publicEncKeyB64}.${publicSigKeyB64}`).toUpperCase();
  return digest.slice(0, 32).match(/.{1,4}/g)!.join('-');
}

export async function generateUserIdentityKeys(): Promise<UserIdentityKeyBundle> {
  const ecdhPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const ecdsaPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const pubEncSpki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', ecdhPair.publicKey));
  const privEncPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', ecdhPair.privateKey));

  const pubSigSpki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', ecdsaPair.publicKey));
  const privSigPkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', ecdsaPair.privateKey));

  const publicEncryptionKey = bytesToBase64Url(pubEncSpki);
  const publicSigningKey = bytesToBase64Url(pubSigSpki);

  return {
    publicEncryptionKey,
    privateEncryptionKeyPkcs8: privEncPkcs8,
    publicSigningKey,
    privateSigningKeyPkcs8: privSigPkcs8,
    safetyFingerprint: computePublicKeyFingerprint(publicEncryptionKey, publicSigningKey),
  };
}

/**
 * Seals a 32-byte secret key (VaultKey or UMK) to a recipient's ECDH P-256 public key
 * using an ephemeral ECDH keypair + HKDF-SHA256 + AES-256-GCM, signed by the sender's ECDSA P-256 key.
 */
export async function createEcdhSignedGrant(params: {
  secretToGrant: Uint8Array;
  recipientPublicEncryptionKeyB64: string;
  senderPrivateSigningKeyPkcs8: Uint8Array;
  senderPublicSigningKeyB64: string;
  aad: string;
}): Promise<ECDHGrantEnvelope> {
  const recipientPubSpki = base64UrlToBytes(params.recipientPublicEncryptionKeyB64);
  const recipientPubKey = await globalThis.crypto.subtle.importKey(
    'spki',
    toArrayBuffer(recipientPubSpki),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const ephemeralPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: recipientPubKey },
    ephemeralPair.privateKey,
    256
  );

  const ephemeralPubSpki = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('spki', ephemeralPair.publicKey)
  );
  const ephemeralPublicKey = bytesToBase64Url(ephemeralPubSpki);

  const sharedSecret = new Uint8Array(sharedBits);
  const wrapKey = deriveSubkeyHkdf(sharedSecret, ephemeralPubSpki, 'rampart.v1.ecdh-wrap', 32);
  zeroize(sharedSecret);

  const innerEnvelope = await encryptBytes(wrapKey, params.secretToGrant, params.aad, 1);
  zeroize(wrapKey);

  const signingKey = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    toArrayBuffer(params.senderPrivateSigningKeyPkcs8),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  const signedTranscript = utf8ToBytes(
    `${ephemeralPublicKey}.${innerEnvelope.iv}.${innerEnvelope.ct}.${params.aad}`
  );
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signingKey,
    toArrayBuffer(signedTranscript)
  );

  return {
    v: 1,
    alg: 'ECDH-P256-HKDF-A256GCM',
    ephemeralPublicKey,
    iv: innerEnvelope.iv,
    ct: innerEnvelope.ct,
    aad: params.aad,
    senderSignature: bytesToBase64Url(new Uint8Array(sigBuf)),
    senderSigningPublicKey: params.senderPublicSigningKeyB64,
  };
}

/**
 * Verifies the sender's ECDSA signature and unwraps the granted 32-byte secret key using recipient's ECDH private key.
 */
export async function openEcdhSignedGrant(params: {
  grant: ECDHGrantEnvelope;
  recipientPrivateEncryptionKeyPkcs8: Uint8Array;
  expectedAad: string;
  expectedSenderPublicSigningKeyB64?: string;
}): Promise<Uint8Array> {
  const { grant } = params;
  if (grant.aad !== params.expectedAad) {
    throw new RampartCryptoError('ECDH grant AAD context mismatch');
  }
  if (
    params.expectedSenderPublicSigningKeyB64 &&
    grant.senderSigningPublicKey !== params.expectedSenderPublicSigningKeyB64
  ) {
    throw new RampartCryptoError('ECDH grant sender public key does not match expected grantor');
  }

  const verifyKey = await globalThis.crypto.subtle.importKey(
    'spki',
    toArrayBuffer(base64UrlToBytes(grant.senderSigningPublicKey)),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  const signedTranscript = utf8ToBytes(
    `${grant.ephemeralPublicKey}.${grant.iv}.${grant.ct}.${grant.aad}`
  );
  const sigValid = await globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    verifyKey,
    toArrayBuffer(base64UrlToBytes(grant.senderSignature)),
    toArrayBuffer(signedTranscript)
  );

  if (!sigValid) {
    throw new RampartCryptoError('Invalid ECDSA signature on key grant');
  }

  const ephemPubBytes = base64UrlToBytes(grant.ephemeralPublicKey);
  const ephemPubKey = await globalThis.crypto.subtle.importKey(
    'spki',
    toArrayBuffer(ephemPubBytes),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const recipientPrivKey = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    toArrayBuffer(params.recipientPrivateEncryptionKeyPkcs8),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: ephemPubKey },
    recipientPrivKey,
    256
  );

  const sharedSecret = new Uint8Array(sharedBits);
  const wrapKey = deriveSubkeyHkdf(sharedSecret, ephemPubBytes, 'rampart.v1.ecdh-wrap', 32);
  zeroize(sharedSecret);

  try {
    return await decryptBytes(
      wrapKey,
      {
        v: 1,
        alg: 'A256GCM',
        iv: grant.iv,
        ct: grant.ct,
        aad: grant.aad,
        kv: 1,
      },
      params.expectedAad
    );
  } finally {
    zeroize(wrapKey);
  }
}
