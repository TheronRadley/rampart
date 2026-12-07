import { describe, expect, it } from 'vitest';
import {
  AAD,
  analyzeVaultHealth,
  base32ToBytes,
  base64UrlToBytes,
  buildOtpAuthUri,
  bytesToBase32,
  bytesToBase64Url,
  bytesToHex,
  createEcdhSignedGrant,
  createKdfParams,
  decryptJson,
  deriveMasterSecrets,
  deriveRecoverySecrets,
  encryptJson,
  evaluatePasswordStrength,
  generateRecoveryKey,
  generateSecret,
  generateSymmetricKey,
  generateTotpCode,
  generateUserIdentityKeys,
  hashServerAuthVerifier,
  hexToBytes,
  matchHibpRangeResponse,
  openEcdhSignedGrant,
  parseOtpAuthUri,
  queryOfflineBreachRange,
  RampartCryptoError,
  sha1UpperHexForHibp,
  unwrapSymmetricKey,
  verifyServerAuthVerifier,
  verifyTotpCode,
  wrapSymmetricKey,
  zeroize,
} from '../src/index.js';
import type { DecryptedVaultItemPayload } from '@rampart/shared';

const FAST_TEST_KDF = {
  memoryKiB: 8192,
  iterations: 2,
  parallelism: 1,
};

describe('@rampart/crypto — Encoding & Memory Hygiene', () => {
  it('round-trips hex, base64url, and base32 cleanly', () => {
    const sample = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
    expect(hexToBytes(bytesToHex(sample))).toEqual(sample);
    expect(base64UrlToBytes(bytesToBase64Url(sample))).toEqual(sample);
    expect(base32ToBytes(bytesToBase32(sample))).toEqual(sample);
  });

  it('zeroizes buffers in place', () => {
    const secret = new Uint8Array([9, 8, 7, 6]);
    zeroize(secret);
    expect(Array.from(secret)).toEqual([0, 0, 0, 0]);
  });
});

describe('@rampart/crypto — Argon2id + HKDF Orthogonal Domain Separation', () => {
  it('derives deterministic, distinct KEK and AuthKey and verifies server Argon2id verifier', () => {
    const params = createKdfParams(FAST_TEST_KDF);
    const derived1 = deriveMasterSecrets('Correct-Horse-Battery-Staple-99!', params);
    const derived2 = deriveMasterSecrets('Correct-Horse-Battery-Staple-99!', params);

    expect(derived1.authKeyHex).toBe(derived2.authKeyHex);
    expect(bytesToHex(derived1.kek)).toBe(bytesToHex(derived2.kek));
    // KEK and AuthKey MUST NEVER be equal
    expect(bytesToHex(derived1.kek)).not.toBe(derived1.authKeyHex);

    const serverVerifier = hashServerAuthVerifier(derived1.authKeyHex, { memoryKiB: 8192, iterations: 1 });
    expect(verifyServerAuthVerifier(derived1.authKeyHex, serverVerifier)).toBe(true);

    const wrongDerived = deriveMasterSecrets('Wrong-Master-Password-99!', params);
    expect(verifyServerAuthVerifier(wrongDerived.authKeyHex, serverVerifier)).toBe(false);
  });

  it('derives orthogonal RecoveryKEK and RecoveryVerifier from RecoveryKey', () => {
    const rk = generateRecoveryKey();
    expect(rk.startsWith('RK1-')).toBe(true);
    const s1 = deriveRecoverySecrets(rk, 'user-123');
    const s2 = deriveRecoverySecrets(rk, 'user-123');
    const sOtherUser = deriveRecoverySecrets(rk, 'user-999');

    expect(s1.recoveryVerifierHex).toBe(s2.recoveryVerifierHex);
    expect(bytesToHex(s1.recoveryKek)).not.toBe(s1.recoveryVerifierHex);
    expect(s1.recoveryVerifierHex).not.toBe(sOtherUser.recoveryVerifierHex);
  });
});

describe('@rampart/crypto — AES-256-GCM Authenticated Envelope & Key Hierarchy', () => {
  it('encrypts, wraps keys across hierarchy, and blocks tampering or AAD transplant', async () => {
    const umk = generateSymmetricKey();
    const vaultKey = generateSymmetricKey();
    const itemKey = generateSymmetricKey();

    const vaultId = '11111111-1111-4111-8111-111111111111';
    const itemId = '22222222-2222-4222-8222-222222222222';

    const wrappedVk = await wrapSymmetricKey(umk, vaultKey, AAD.vaultKey(vaultId, 1));
    const wrappedIk = await wrapSymmetricKey(vaultKey, itemKey, AAD.itemKey(vaultId, itemId));

    const payload = { title: 'Production DB', secret: 's3cr3t-v@lue!' };
    const encryptedItem = await encryptJson(itemKey, payload, AAD.itemPayload(vaultId, itemId, 1));

    // Unwrap hierarchy and decrypt
    const unwrappedVk = await unwrapSymmetricKey(umk, wrappedVk, AAD.vaultKey(vaultId, 1));
    const unwrappedIk = await unwrapSymmetricKey(unwrappedVk, wrappedIk, AAD.itemKey(vaultId, itemId));
    const decrypted = await decryptJson<typeof payload>(
      unwrappedIk,
      encryptedItem,
      AAD.itemPayload(vaultId, itemId, 1)
    );
    expect(decrypted).toEqual(payload);

    // Reject AAD transplant (e.g., server tries to move ciphertext to another item or older revision)
    await expect(
      decryptJson(unwrappedIk, encryptedItem, AAD.itemPayload(vaultId, itemId, 2))
    ).rejects.toThrow(RampartCryptoError);

    // Reject tampered ciphertext byte
    const tamperedCtBytes = base64UrlToBytes(encryptedItem.ct);
    tamperedCtBytes[0] ^= 0xff;
    await expect(
      decryptJson(
        unwrappedIk,
        { ...encryptedItem, ct: bytesToBase64Url(tamperedCtBytes) },
        AAD.itemPayload(vaultId, itemId, 1)
      )
    ).rejects.toThrow(RampartCryptoError);
  });

  it('seals and opens ECDH P-256 + ECDSA P-256 signed grants and detects signature spoofing', async () => {
    const alice = await generateUserIdentityKeys();
    const bob = await generateUserIdentityKeys();
    const mallory = await generateUserIdentityKeys();

    const sharedVaultKey = generateSymmetricKey();
    const aad = AAD.ecdhGrant('vault', 'vault-abc', 'bob@example.com');

    const grant = await createEcdhSignedGrant({
      secretToGrant: sharedVaultKey,
      recipientPublicEncryptionKeyB64: bob.publicEncryptionKey,
      senderPrivateSigningKeyPkcs8: alice.privateSigningKeyPkcs8,
      senderPublicSigningKeyB64: alice.publicSigningKey,
      aad,
    });

    const opened = await openEcdhSignedGrant({
      grant,
      recipientPrivateEncryptionKeyPkcs8: bob.privateEncryptionKeyPkcs8,
      expectedAad: aad,
      expectedSenderPublicSigningKeyB64: alice.publicSigningKey,
    });
    expect(opened).toEqual(sharedVaultKey);

    // Mallory cannot open grant intended for Bob
    await expect(
      openEcdhSignedGrant({
        grant,
        recipientPrivateEncryptionKeyPkcs8: mallory.privateEncryptionKeyPkcs8,
        expectedAad: aad,
      })
    ).rejects.toThrow(RampartCryptoError);

    // Spoofed expected sender signing key fails verification
    await expect(
      openEcdhSignedGrant({
        grant,
        recipientPrivateEncryptionKeyPkcs8: bob.privateEncryptionKeyPkcs8,
        expectedAad: aad,
        expectedSenderPublicSigningKeyB64: mallory.publicSigningKey,
      })
    ).rejects.toThrow(RampartCryptoError);
  });
});

describe('@rampart/crypto — RFC 6238 TOTP Standard Vectors & Provisioning URIs', () => {
  // RFC 6238 Appendix B ASCII secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  const rfcSecretBase32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  it('matches RFC 6238 SHA1 test vector at T=59s and T=1111111109s', () => {
    const r1 = generateTotpCode(
      { secret: rfcSecretBase32, algorithm: 'SHA1', digits: 8, period: 30 },
      59 * 1000
    );
    expect(r1.code).toBe('94287082');

    const r2 = generateTotpCode(
      { secret: rfcSecretBase32, algorithm: 'SHA1', digits: 8, period: 30 },
      1111111109 * 1000
    );
    expect(r2.code).toBe('07081804');

    expect(
      verifyTotpCode(
        { secret: rfcSecretBase32, algorithm: 'SHA1', digits: 8, period: 30 },
        '07081804',
        1111111109 * 1000
      ).valid
    ).toBe(true);
  });

  it('builds and parses otpauth://totp URIs accurately', () => {
    const uri = buildOtpAuthUri({
      secret: 'JBSWY3DPEHPK3PXP',
      issuer: 'GitHub',
      accountName: 'dev@rampart.security',
      algorithm: 'SHA256',
      digits: 6,
      period: 30,
    });
    const parsed = parseOtpAuthUri(uri);
    expect(parsed).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      issuer: 'GitHub',
      accountName: 'dev@rampart.security',
      algorithm: 'SHA256',
      digits: 6,
      period: 30,
    });
  });
});

describe('@rampart/crypto — Password Generator & Health Center + k-Anonymity Breach Matching', () => {
  it('generates character passwords, passphrases, and memorable secrets respecting constraints', () => {
    const charSecret = generateSecret({
      mode: 'characters',
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      avoidAmbiguous: true,
      excludedCharacters: '@#',
    });
    expect(charSecret.value).toHaveLength(24);
    expect(/[0O1lI|@#]/.test(charSecret.value)).toBe(false);
    expect(charSecret.entropyBits).toBeGreaterThan(120);
    expect(charSecret.strengthLabel).toBe('fortress');

    const phrase = generateSecret({
      mode: 'passphrase',
      wordCount: 5,
      separator: '-',
      capitalizeWords: true,
      includeNumber: true,
    });
    expect(phrase.value.split('-')).toHaveLength(5);
    expect(/\d/.test(phrase.value)).toBe(true);
  });

  it('evaluates k-anonymity HIBP range payloads and deterministic vault health scores', () => {
    const { prefix, suffix } = sha1UpperHexForHibp('password123');
    expect(prefix).toHaveLength(5);
    expect(suffix).toHaveLength(35);

    const rangeText = queryOfflineBreachRange(prefix);
    expect(matchHibpRangeResponse(rangeText, suffix)).toBeGreaterThan(1_000_000);

    const nowIso = new Date().toISOString();
    const staleIso = new Date(Date.now() - 250 * 86400 * 1000).toISOString();

    const makeLogin = (id: string, title: string, password: string, updatedAt = nowIso): {
      id: string;
      updatedAt: string;
      createdAt: string;
      payload: DecryptedVaultItemPayload;
    } => ({
      id,
      updatedAt,
      createdAt: updatedAt,
      payload: {
        schemaVersion: 1,
        type: 'login',
        title,
        category: 'Engineering',
        tags: [],
        notes: '',
        customFields: [],
        login: {
          username: 'alice',
          email: 'alice@example.com',
          password,
          urls: id === '1' ? [] : ['https://example.com'],
          passwordUpdatedAt: updatedAt,
          passwordHistory: [],
        },
      },
    });

    const strongUnique = generateSecret({
      mode: 'characters',
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      avoidAmbiguous: true,
    }).value;

    const report = analyzeVaultHealth([
      makeLogin('1', 'Legacy Portal', 'password123', staleIso),
      makeLogin('2', 'Staging Portal', 'password123', nowIso),
      makeLogin('3', 'Production Bastion', strongUnique, nowIso),
    ]);

    expect(report.counts.compromised).toBe(2);
    expect(report.counts.reused).toBe(2);
    expect(report.counts.weak).toBe(2);
    expect(report.counts.old).toBe(1);
    expect(report.counts.missingUrl).toBe(1);
    expect(report.overallScore).toBeGreaterThanOrEqual(0);
    expect(report.overallScore).toBeLessThan(50);

    const strengthWeak = evaluatePasswordStrength('alice2024', ['alice']);
    expect(strengthWeak.warnings.length).toBeGreaterThan(0);
  });
});
