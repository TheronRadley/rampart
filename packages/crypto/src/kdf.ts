import { argon2id } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha1 } from '@noble/hashes/sha1';
import { DEFAULT_PRODUCTION_KDF_PARAMS, type KdfParams } from '@rampart/shared';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes, zeroize } from './encoding.js';

export interface DerivedMasterSecrets {
  /** 32-byte Key Encryption Key — stays strictly in client memory; wraps UMK */
  kek: Uint8Array;
  /** 32-byte Auth Key — hex-encoded for server authentication; server hashes again with Argon2id */
  authKeyHex: string;
}

/**
 * Normalizes a Master Password using Unicode NFKC per NIST SP 800-63B before KDF processing.
 */
export function normalizeMasterPassword(password: string): Uint8Array {
  if (!password || password.length < 1) {
    throw new Error('Master password must not be empty');
  }
  return utf8ToBytes(password.normalize('NFKC'));
}

/**
 * Generates fresh KDF parameters with a 256-bit CSPRNG salt.
 */
export function createKdfParams(overrides?: Partial<Omit<KdfParams, 'algorithm' | 'salt'>>): KdfParams {
  return {
    algorithm: 'argon2id-v1',
    salt: bytesToHex(randomBytes(32)),
    memoryKiB: overrides?.memoryKiB ?? DEFAULT_PRODUCTION_KDF_PARAMS.memoryKiB,
    iterations: overrides?.iterations ?? DEFAULT_PRODUCTION_KDF_PARAMS.iterations,
    parallelism: overrides?.parallelism ?? DEFAULT_PRODUCTION_KDF_PARAMS.parallelism,
  };
}

/**
 * Derives cryptographically separated KEK and AuthKey from the user's Master Password + KDF salt.
 * Immediately zeroizes intermediate MasterRootKey and AuthKey bytes.
 */
export function deriveMasterSecrets(masterPassword: string, params: KdfParams): DerivedMasterSecrets {
  const passwordBytes = normalizeMasterPassword(masterPassword);
  const saltBytes = hexToBytes(params.salt);

  if (saltBytes.length !== 32) {
    zeroize(passwordBytes);
    throw new Error('KDF salt must be exactly 32 bytes');
  }

  const masterRootKey = argon2id(passwordBytes, saltBytes, {
    m: params.memoryKiB,
    t: params.iterations,
    p: params.parallelism,
    dkLen: 32,
  });

  zeroize(passwordBytes);

  const kek = hkdf(sha256, masterRootKey, saltBytes, utf8ToBytes('rampart.v1.kek'), 32);
  const authKey = hkdf(sha256, masterRootKey, saltBytes, utf8ToBytes('rampart.v1.auth'), 32);
  const authKeyHex = bytesToHex(authKey);

  zeroize(masterRootKey, authKey);

  return { kek, authKeyHex };
}

/**
 * Generates a formatted 256-bit human-readable Recovery Key (e.g., RAMP-XXXX-XXXX-...)
 * and derives orthogonal RecoveryKEK (client-only) and RecoveryVerifier (server auth).
 */
export function generateRecoveryKey(): string {
  const raw = randomBytes(32);
  const hex = bytesToHex(raw).toUpperCase();
  zeroize(raw);
  const groups: string[] = [];
  for (let i = 0; i < hex.length; i += 4) {
    groups.push(hex.slice(i, i + 4));
  }
  return `RK1-${groups.join('-')}`;
}

export function deriveRecoverySecrets(recoveryKeyFormatted: string, userId: string): {
  recoveryKek: Uint8Array;
  recoveryVerifierHex: string;
} {
  const normalized = recoveryKeyFormatted.trim().toUpperCase().replace(/^RK1-/, '').replace(/-/g, '');
  if (normalized.length !== 64 || !/^[0-9A-F]+$/.test(normalized)) {
    throw new Error('Invalid Recovery Key format');
  }
  const ikm = hexToBytes(normalized);
  const salt = utf8ToBytes(`rampart.v1.recovery.salt:${userId}`);
  const recoveryKek = hkdf(sha256, ikm, salt, utf8ToBytes('rampart.v1.recovery-kek'), 32);
  const verifier = hkdf(sha256, ikm, salt, utf8ToBytes('rampart.v1.recovery-verifier'), 32);
  const recoveryVerifierHex = bytesToHex(verifier);
  zeroize(ikm, verifier);
  return { recoveryKek, recoveryVerifierHex };
}

/**
 * Server-side verifier hashing: hashes client AuthKey with an independent server salt using Argon2id.
 */
export function hashServerAuthVerifier(
  authKeyHex: string,
  options?: { memoryKiB?: number; iterations?: number }
): string {
  const authBytes = hexToBytes(authKeyHex);
  const serverSalt = randomBytes(16);
  const m = options?.memoryKiB ?? 19456; // 19 MiB OWASP server-side minimum
  const t = options?.iterations ?? 2;
  const p = 1;
  const digest = argon2id(authBytes, serverSalt, { m, t, p, dkLen: 32 });
  zeroize(authBytes);
  return `$argon2id$v=19$m=${m},t=${t},p=${p}$${bytesToHex(serverSalt)}$${bytesToHex(digest)}`;
}

export function verifyServerAuthVerifier(authKeyHex: string, encodedHash: string): boolean {
  const parts = encodedHash.split('$');
  // ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', saltHex, digestHex]
  if (parts.length !== 6 || parts[1] !== 'argon2id') {
    return false;
  }
  const paramMap = Object.fromEntries(
    parts[3]!.split(',').map((kv) => {
      const [k, v] = kv.split('=');
      return [k, Number(v)];
    })
  );
  const salt = hexToBytes(parts[4]!);
  const expected = hexToBytes(parts[5]!);
  const authBytes = hexToBytes(authKeyHex);
  const computed = argon2id(authBytes, salt, {
    m: paramMap['m']!,
    t: paramMap['t']!,
    p: paramMap['p']!,
    dkLen: expected.length,
  });
  zeroize(authBytes);
  if (computed.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < computed.length; i++) {
    diff |= computed[i]! ^ expected[i]!;
  }
  zeroize(computed);
  return diff === 0;
}

/**
 * Computes SHA-256 hex digest (used for session token hashing, file integrity, etc.).
 */
export function sha256Hex(input: string | Uint8Array): string {
  const bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
  return bytesToHex(sha256(bytes));
}

/**
 * Computes uppercase SHA-1 hex digest strictly for RFC k-anonymity HIBP Pwned Passwords range lookups.
 * Never used for password storage or signatures.
 */
export function sha1UpperHexForHibp(password: string): { prefix: string; suffix: string; full: string } {
  const full = bytesToHex(sha1(utf8ToBytes(password))).toUpperCase();
  return {
    prefix: full.slice(0, 5),
    suffix: full.slice(5),
    full,
  };
}

/**
 * HKDF-SHA256 helper for deriving subkeys (e.g., passcode-protected share keys or ECDH wrap keys).
 */
export function deriveSubkeyHkdf(ikm: Uint8Array, salt: Uint8Array, info: string, length = 32): Uint8Array {
  return hkdf(sha256, ikm, salt, utf8ToBytes(info), length);
}
