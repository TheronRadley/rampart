import { describe, expect, it } from 'vitest';
import {
  CipherEnvelopeV1Schema,
  DecryptedVaultItemPayloadSchema,
  EmailSchema,
  KdfParamsSchema,
  UserPreferencesSchema,
} from '../src/index.js';

describe('@rampart/shared — Strict Trust Boundary Zod Schemas', () => {
  it('validates canonical emails and rejects SQL injection / malformed addresses', () => {
    expect(EmailSchema.parse('  Alice@Rampart.Security ')).toBe('alice@rampart.security');
    expect(EmailSchema.safeParse("' OR 1=1 --").success).toBe(false);
    expect(EmailSchema.safeParse('not-an-email').success).toBe(false);
  });

  it('enforces 12-byte (16 base64url char) AES-GCM IV and AAD presence on CipherEnvelopeV1', () => {
    expect(
      CipherEnvelopeV1Schema.safeParse({
        v: 1,
        alg: 'A256GCM',
        iv: 'AAAAAAAAAAAAAAAA', // 16 base64url chars = 12 bytes
        ct: 'BBBBBBBBBBBBBBBBBBBBBBBB',
        aad: 'rampart:v1:item:v1:i1:rev1',
        kv: 1,
      }).success
    ).toBe(true);

    // Reject short IV
    expect(
      CipherEnvelopeV1Schema.safeParse({
        v: 1,
        alg: 'A256GCM',
        iv: 'SHORT',
        ct: 'BBBBBBBBBBBBBBBBBBBBBBBB',
        aad: 'rampart:v1:item:v1:i1:rev1',
      }).success
    ).toBe(false);
  });

  it('enforces Argon2id KDF parameter bounds and defaults user preferences safely', () => {
    expect(
      KdfParamsSchema.safeParse({
        algorithm: 'argon2id-v1',
        salt: 'a'.repeat(64),
        memoryKiB: 1024, // Too low (< 8192 KiB)
        iterations: 3,
        parallelism: 1,
      }).success
    ).toBe(false);

    const prefs = UserPreferencesSchema.parse({});
    expect(prefs.hibpCheckEnabled).toBe(false); // Privacy-first opt-in default
    expect(prefs.theme).toBe('dark');

    const item = DecryptedVaultItemPayloadSchema.parse({
      schemaVersion: 1,
      type: 'note',
      title: 'Recovery Playbook',
      note: { content: '# Top Secret', format: 'markdown' },
    });
    expect(item.title).toBe('Recovery Playbook');
  });
});
