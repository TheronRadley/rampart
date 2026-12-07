import 'reflect-metadata';
import crypto from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import supertest from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AAD,
  bytesToBase64Url,
  createEcdhSignedGrant,
  createKdfParams,
  decryptBytes,
  decryptJson,
  deriveMasterSecrets,
  deriveRecoverySecrets,
  encryptBytes,
  encryptJson,
  generateRecoveryKey,
  generateSecret,
  generateSymmetricKey,
  generateTotpCode,
  generateUserIdentityKeys,
  matchHibpRangeResponse,
  openEcdhSignedGrant,
  randomBytes,
  sha1UpperHexForHibp,
  sha256Hex,
  unwrapSymmetricKey,
  utf8ToBytes,
  wrapSymmetricKey,
} from '@rampart/crypto';
import type { DecryptedVaultItemPayload } from '@rampart/shared';
import { createConfiguredApp } from '../src/main.js';
import { DB_HANDLE_TOKEN } from '../src/db/database.module.js';
import type { DatabaseConnectionHandle } from '../src/db/database.js';
import { RateLimiterService, SESSION_COOKIE_NAME } from '../src/common/security.js';

const FAST_KDF = { memoryKiB: 8192, iterations: 1, parallelism: 1 };

async function buildClientRegistrationBundle(email: string, displayName: string, masterPassword: string) {
  const kdfParams = createKdfParams(FAST_KDF);
  const { kek, authKeyHex } = deriveMasterSecrets(masterPassword, kdfParams);
  const umk = generateSymmetricKey();
  const identityKeys = await generateUserIdentityKeys();
  const initialVaultId = crypto.randomUUID();
  const initialVaultKey = generateSymmetricKey();

  const encryptedUmk = await wrapSymmetricKey(kek, umk, AAD.umk(email));
  // Note: During registration, userId is not yet assigned, so identity private keys bind canonical email in AAD
  const encryptedPrivateEncryptionKey = await encryptBytes(
    umk,
    identityKeys.privateEncryptionKeyPkcs8,
    AAD.ecdhPrivateKey(email.toLowerCase())
  );
  const encryptedPrivateSigningKey = await encryptBytes(
    umk,
    identityKeys.privateSigningKeyPkcs8,
    AAD.ecdsaPrivateKey(email.toLowerCase())
  );

  const encryptedMetadata = await encryptJson(
    initialVaultKey,
    { name: 'Personal Vault', description: 'Primary zero-knowledge vault', icon: 'shield', accent: 'emerald' },
    AAD.vaultMetadata(initialVaultId)
  );
  const wrappedVaultKey = await wrapSymmetricKey(umk, initialVaultKey, AAD.vaultKey(initialVaultId, 1));

  return {
    requestBody: {
      email,
      displayName,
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
    clientSecrets: {
      kdfParams,
      kek,
      authKeyHex,
      umk,
      identityKeys,
      initialVaultId,
      initialVaultKey,
    },
  };
}

describe('Rampart API — Comprehensive Integration, Security & End-to-End Journeys', () => {
  let app: INestApplication;
  let dbHandle: DatabaseConnectionHandle;
  let rateLimiter: RateLimiterService;

  beforeAll(async () => {
    process.env['NODE_ENV'] = 'test';
    app = await createConfiguredApp();
    await app.init();
    dbHandle = app.get<DatabaseConnectionHandle>(DB_HANDLE_TOKEN);
    rateLimiter = app.get(RateLimiterService);
  });

  afterAll(async () => {
    await dbHandle.close();
    await app.close();
  });

  it('1. Health check & OpenAPI specification availability', async () => {
    const res = await supertest(app.getHttpServer()).get('/api/v1/health').expect(200);
    expect(res.body.status).toBe('ok');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
  });

  it('2. Complete Zero-Knowledge User Journey (Register -> Vault -> Items -> Sync Conflict -> Share -> Attachments -> HIBP -> Export -> Delete)', async () => {
    rateLimiter.resetAll();
    const server = app.getHttpServer();

    // Step A: Register Alice
    const aliceBundle = await buildClientRegistrationBundle(
      'alice@rampart.security',
      'Alice Cryptography',
      'Ultra-Strong-Master-Phrase-2026!'
    );

    const regRes = await supertest(server)
      .post('/api/v1/auth/register')
      .send(aliceBundle.requestBody)
      .expect(201);

    expect(regRes.body.user.email).toBe('alice@rampart.security');
    expect(regRes.body.sessionToken).toBeDefined();
    expect(regRes.body.csrfToken).toBeDefined();
    const aliceToken: string = regRes.body.sessionToken;
    const aliceUserId: string = regRes.body.user.id;

    // Verify email
    await supertest(server)
      .post('/api/v1/auth/verify-email')
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ token: regRes.body.emailVerificationToken })
      .expect(200);

    // Step B: Anti-enumeration check on /auth/kdf-params
    const kdfReal = await supertest(server)
      .post('/api/v1/auth/kdf-params')
      .send({ email: 'alice@rampart.security' })
      .expect(200);
    const kdfFake = await supertest(server)
      .post('/api/v1/auth/kdf-params')
      .send({ email: 'nobody-exists@rampart.security' })
      .expect(200);
    expect(kdfReal.body.salt).toBe(aliceBundle.clientSecrets.kdfParams.salt);
    expect(kdfFake.body.salt).toHaveLength(64);
    expect(kdfFake.body.algorithm).toBe('argon2id-v1');
    // Calling twice for unknown user returns deterministic identical salt (blocks timing/randomness enumeration!)
    const kdfFake2 = await supertest(server)
      .post('/api/v1/auth/kdf-params')
      .send({ email: 'nobody-exists@rampart.security' })
      .expect(200);
    expect(kdfFake2.body.salt).toBe(kdfFake.body.salt);

    // Step C: Create Encrypted Folder & Encrypted Login Entry
    const vaultId = aliceBundle.clientSecrets.initialVaultId;
    const vaultKey = aliceBundle.clientSecrets.initialVaultKey;

    const folderId = crypto.randomUUID();
    const encryptedFolderMeta = await encryptJson(
      vaultKey,
      { name: 'Production Infrastructure', icon: 'server' },
      AAD.folderMetadata(vaultId, folderId)
    );

    await supertest(server)
      .post(`/api/v1/vaults/${vaultId}/folders`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        id: folderId,
        parentFolderId: null,
        encryptedMetadata: encryptedFolderMeta,
      })
      .expect(201);

    const itemId = crypto.randomUUID();
    const itemKey = generateSymmetricKey();
    const generatedPassword = generateSecret({
      mode: 'characters',
      length: 28,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      avoidAmbiguous: true,
    }).value;

    const secretPayload: DecryptedVaultItemPayload = {
      schemaVersion: 1,
      type: 'login',
      title: 'AWS Root Production Account',
      category: 'Cloud',
      tags: ['aws', 'critical', 'prod'],
      notes: 'Super sensitive root account notes — must never appear in PostgreSQL plaintext!',
      customFields: [{ id: 'cf1', label: 'Account ID', value: '998877665544', kind: 'hidden' }],
      login: {
        username: 'aws-root-ops',
        email: 'aws-root@rampart.security',
        password: generatedPassword,
        urls: ['https://console.aws.amazon.com'],
        passwordUpdatedAt: new Date().toISOString(),
        passwordHistory: [],
      },
    };

    const encryptedPayloadR1 = await encryptJson(
      itemKey,
      secretPayload,
      AAD.itemPayload(vaultId, itemId, 1)
    );
    const wrappedItemKey = await wrapSymmetricKey(vaultKey, itemKey, AAD.itemKey(vaultId, itemId));

    const createItemRes = await supertest(server)
      .post(`/api/v1/vaults/${vaultId}/items`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        id: itemId,
        folderId,
        encryptedPayload: encryptedPayloadR1,
        wrappedItemKey,
        isFavorite: true,
        isPinned: true,
        clientUpdatedAt: new Date().toISOString(),
        idempotencyKey: 'idem-create-aws-1',
      })
      .expect(201);

    expect(createItemRes.body.revision).toBe(1);

    // Verify Idempotency Retry does NOT duplicate item
    const retryRes = await supertest(server)
      .post(`/api/v1/vaults/${vaultId}/items`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        id: crypto.randomUUID(),
        folderId,
        encryptedPayload: encryptedPayloadR1,
        wrappedItemKey,
        isFavorite: true,
        isPinned: true,
        clientUpdatedAt: new Date().toISOString(),
        idempotencyKey: 'idem-create-aws-1',
      })
      .expect(201);
    expect(retryRes.body.id).toBe(itemId);

    // Step D: ZERO-KNOWLEDGE DATABASE VERIFICATION — Assert raw SQL contains ZERO plaintext secrets!
    const rawItemsDump = await dbHandle.rawQuery('SELECT * FROM vault_items WHERE id = $1', [itemId]);
    const serializedDbRow = JSON.stringify(rawItemsDump.rows[0]);
    expect(serializedDbRow).not.toContain('AWS Root Production Account');
    expect(serializedDbRow).not.toContain(generatedPassword);
    expect(serializedDbRow).not.toContain('aws-root-ops');
    expect(serializedDbRow).not.toContain('998877665544');

    // Step E: Optimistic Concurrency Control & Revision Archival
    const rotatedPayload: DecryptedVaultItemPayload = {
      ...secretPayload,
      login: {
        ...secretPayload.login!,
        password: 'NewRotatedStrongPassword!2026#99',
        passwordHistory: [{ value: generatedPassword, changedAt: new Date().toISOString() }],
      },
    };
    const encryptedPayloadR2 = await encryptJson(
      itemKey,
      rotatedPayload,
      AAD.itemPayload(vaultId, itemId, 2)
    );

    const updateRes = await supertest(server)
      .patch(`/api/v1/vaults/${vaultId}/items/${itemId}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        expectedRevision: 1,
        encryptedPayload: encryptedPayloadR2,
        wrappedItemKey,
        clientUpdatedAt: new Date().toISOString(),
      })
      .expect(200);
    expect(updateRes.body.revision).toBe(2);

    // Stale revision update MUST return 409 Conflict with current server item (preventing silent overwrite!)
    const conflictRes = await supertest(server)
      .patch(`/api/v1/vaults/${vaultId}/items/${itemId}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        expectedRevision: 1,
        encryptedPayload: encryptedPayloadR2,
        wrappedItemKey,
        clientUpdatedAt: new Date().toISOString(),
      })
      .expect(409);
    expect(conflictRes.body.code).toBe('SYNC_REVISION_CONFLICT');
    expect(conflictRes.body.serverItem.revision).toBe(2);

    // Historical revision 1 is preserved encrypted
    const revisionsRes = await supertest(server)
      .get(`/api/v1/vaults/${vaultId}/items/${itemId}/revisions`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(200);
    expect(revisionsRes.body).toHaveLength(1);
    expect(revisionsRes.body[0].revisionNumber).toBe(1);

    // Step F: Encrypted File Attachment Upload, Integrity Check & Download
    const attachmentId = crypto.randomUUID();
    const fileKey = generateSymmetricKey();
    const samplePdfBytes = utf8ToBytes('%PDF-1.7-confidential-recovery-codes-document');
    const fileSha256 = sha256Hex(samplePdfBytes);

    const encryptedAttMeta = await encryptJson(
      fileKey,
      {
        filename: 'aws-root-recovery.pdf',
        mimeType: 'application/pdf',
        originalSizeBytes: samplePdfBytes.length,
        sha256Hex: fileSha256,
      },
      AAD.attachmentMetadata(vaultId, itemId, attachmentId)
    );
    const encryptedAttBlob = await encryptBytes(
      fileKey,
      samplePdfBytes,
      AAD.attachmentBlob(vaultId, itemId, attachmentId)
    );
    const wrappedFileKey = await wrapSymmetricKey(
      itemKey,
      fileKey,
      AAD.attachmentKey(vaultId, itemId, attachmentId)
    );

    await supertest(server)
      .post(`/api/v1/attachments/vault/${vaultId}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        id: attachmentId,
        itemId,
        encryptedMetadata: encryptedAttMeta,
        encryptedBlob: encryptedAttBlob,
        wrappedFileKey,
        sizeBytes: samplePdfBytes.length,
      })
      .expect(201);

    const downloadedAtt = await supertest(server)
      .get(`/api/v1/attachments/vault/${vaultId}/${attachmentId}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(200);

    const unwrappedFk = await unwrapSymmetricKey(
      itemKey,
      downloadedAtt.body.wrappedFileKey,
      AAD.attachmentKey(vaultId, itemId, attachmentId)
    );
    const decryptedFileBytes = await decryptBytes(
      unwrappedFk,
      downloadedAtt.body.encryptedBlob,
      AAD.attachmentBlob(vaultId, itemId, attachmentId)
    );
    expect(sha256Hex(decryptedFileBytes)).toBe(fileSha256);

    // Step G: Zero-Knowledge Burn-After-Reading Share Link (maxViews = 1)
    const shareTokenId = bytesToBase64Url(randomBytes(20));
    const shareKey = generateSymmetricKey(); // Never sent to server! Kept in client #fragment
    const encryptedSharePayload = await encryptJson(
      shareKey,
      rotatedPayload,
      AAD.shareLink(shareTokenId)
    );

    const createdShare = await supertest(server)
      .post('/api/v1/sharing/links')
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        vaultId,
        itemId,
        tokenId: shareTokenId,
        encryptedSharePayload,
        permissions: 'copy_once',
        maxViews: 1,
        expiresInHours: 12,
      })
      .expect(201);

    // 1st consumption succeeds
    const consume1 = await supertest(server)
      .post(`/api/v1/sharing/public/${shareTokenId}/consume`)
      .send({})
      .expect(200);
    const decryptedShare = await decryptJson<DecryptedVaultItemPayload>(
      shareKey,
      consume1.body.encryptedSharePayload,
      AAD.shareLink(shareTokenId)
    );
    expect(decryptedShare.title).toBe('AWS Root Production Account');

    // 2nd consumption fails with 404 SHARE_LINK_EXHAUSTED because maxViews=1
    await supertest(server)
      .post(`/api/v1/sharing/public/${shareTokenId}/consume`)
      .send({})
      .expect(404);
    expect(createdShare.body.tokenId).toBe(shareTokenId);

    // Step H: HIBP k-Anonymity Range Check
    const { prefix, suffix } = sha1UpperHexForHibp('password123');
    const hibpRes = await supertest(server)
      .get(`/api/v1/security/hibp/range/${prefix}`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(200);
    expect(hibpRes.body.prefix).toBe(prefix);
    expect(matchHibpRangeResponse(hibpRes.body.rangeText, suffix)).toBeGreaterThan(1_000_000);

    // Reject full SHA-1 hash or plaintext sent to HIBP endpoint
    await supertest(server)
      .get('/api/v1/security/hibp/range/CBF001122334455')
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(400);

    // Step I: Zero-Knowledge Recovery Key Setup & Account Recovery Flow
    const recoveryKey = generateRecoveryKey();
    const { recoveryKek, recoveryVerifierHex } = deriveRecoverySecrets(recoveryKey, aliceUserId);
    const recoveryWrappedUmk = await wrapSymmetricKey(
      recoveryKek,
      aliceBundle.clientSecrets.umk,
      AAD.recoveryUmk(aliceUserId)
    );

    await supertest(server)
      .post('/api/v1/auth/recovery/setup')
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({
        currentAuthKeyHex: aliceBundle.clientSecrets.authKeyHex,
        recoveryWrappedUmk,
        recoveryVerifierHex,
      })
      .expect(200);

    const lookupCtx = await supertest(server)
      .post('/api/v1/auth/recovery/lookup-user')
      .send({ email: 'alice@rampart.security' })
      .expect(200);
    expect(lookupCtx.body.recoverySaltContext).toBe(aliceUserId);

    const challengeRes = await supertest(server)
      .post('/api/v1/auth/recovery/challenge')
      .send({ email: 'alice@rampart.security', recoveryVerifierHex })
      .expect(200);

    const recoveredUmk = await unwrapSymmetricKey(
      recoveryKek,
      challengeRes.body.recoveryWrappedUmk,
      AAD.recoveryUmk(aliceUserId)
    );
    expect(recoveredUmk).toEqual(aliceBundle.clientSecrets.umk);

    const newKdfParams = createKdfParams(FAST_KDF);
    const newSecrets = deriveMasterSecrets('Recovered-New-Master-Password-2026!', newKdfParams);
    const reEncryptedUmk = await wrapSymmetricKey(
      newSecrets.kek,
      recoveredUmk,
      AAD.umk('alice@rampart.security')
    );

    await supertest(server)
      .post('/api/v1/auth/recovery/complete')
      .send({
        email: 'alice@rampart.security',
        recoveryVerifierHex,
        newKdfParams,
        newAuthKeyHex: newSecrets.authKeyHex,
        reEncryptedUmk,
      })
      .expect(200);

    // Previous session token must now be revoked!
    await supertest(server)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${aliceToken}`)
      .expect(401);

    // Login with new Master Password succeeds
    const reloginRes = await supertest(server)
      .post('/api/v1/auth/login')
      .send({
        email: 'alice@rampart.security',
        authKeyHex: newSecrets.authKeyHex,
        deviceName: 'Recovery Workstation',
      })
      .expect(200);
    const freshAliceToken: string = reloginRes.body.sessionToken;

    // Step J: Export Encrypted Account Archive & Delete Account
    const exportRes = await supertest(server)
      .get('/api/v1/users/export')
      .set('Authorization', `Bearer ${freshAliceToken}`)
      .expect(200);
    expect(exportRes.body.format).toBe('rampart-encrypted-backup-v1');
    expect(exportRes.body.vaults).toHaveLength(1);

    await supertest(server)
      .post('/api/v1/users/delete-account')
      .set('Authorization', `Bearer ${freshAliceToken}`)
      .send({ currentAuthKeyHex: newSecrets.authKeyHex })
      .expect(200);

    await supertest(server)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${freshAliceToken}`)
      .expect(401);
  });

  it('3. Security Controls: MFA (TOTP + Replay Defense), CSRF Enforcement, Cross-User IDOR Blocking, Shared Vault ECDH & Emergency Waiting Period', async () => {
    rateLimiter.resetAll();
    const server = app.getHttpServer();

    const ownerBundle = await buildClientRegistrationBundle(
      'owner@rampart.security',
      'Vault Owner',
      'Owner-Master-Passphrase-9988!'
    );
    const attackerBundle = await buildClientRegistrationBundle(
      'intruder@rampart.security',
      'Other Tenant',
      'Intruder-Master-Passphrase-7766!'
    );

    const ownerReg = await supertest(server).post('/api/v1/auth/register').send(ownerBundle.requestBody).expect(201);
    const attackerReg = await supertest(server).post('/api/v1/auth/register').send(attackerBundle.requestBody).expect(201);

    const ownerToken: string = ownerReg.body.sessionToken;
    const ownerCsrf: string = ownerReg.body.csrfToken;
    const attackerToken: string = attackerReg.body.sessionToken;
    const ownerVaultId = ownerBundle.clientSecrets.initialVaultId;

    // A. CSRF Protection Test: Cookie-authenticated state-changing request WITHOUT X-CSRF-Token MUST fail 403
    await supertest(server)
      .patch('/api/v1/users/profile')
      .set('Cookie', [`${SESSION_COOKIE_NAME}=${ownerToken}`])
      .send({ displayName: 'CSRF Forged Name' })
      .expect(403);

    // Cookie-authenticated state-changing request WITH valid X-CSRF-Token succeeds 200
    await supertest(server)
      .patch('/api/v1/users/profile')
      .set('Cookie', [`${SESSION_COOKIE_NAME}=${ownerToken}`])
      .set('X-CSRF-Token', ownerCsrf)
      .send({ displayName: 'Verified Owner Name' })
      .expect(200);

    // B. Cross-User IDOR Defense: Attacker cannot read, modify, delete, or list items in Owner's vault
    await supertest(server)
      .get(`/api/v1/vaults/${ownerVaultId}/items`)
      .set('Authorization', `Bearer ${attackerToken}`)
      .expect(404);

    await supertest(server)
      .delete(`/api/v1/vaults/${ownerVaultId}`)
      .set('Authorization', `Bearer ${attackerToken}`)
      .expect(404);

    // C. Account Login MFA (TOTP Enrollment, Challenge, and Replay Blocking)
    const enrollRes = await supertest(server)
      .post('/api/v1/auth/mfa/enroll')
      .set('Authorization', `Bearer ${ownerToken}`)
      .expect(201);

    const totpNow = generateTotpCode({ secret: enrollRes.body.secret });
    const confirmRes = await supertest(server)
      .post('/api/v1/auth/mfa/confirm')
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ code: totpNow.code })
      .expect(200);
    expect(confirmRes.body.recoveryCodes).toHaveLength(8);

    // Login now requires MFA second factor
    const loginStep1 = await supertest(server)
      .post('/api/v1/auth/login')
      .send({
        email: 'owner@rampart.security',
        authKeyHex: ownerBundle.clientSecrets.authKeyHex,
        deviceName: 'Untrusted Laptop',
        deviceFingerprint: 'untrusted-fp-1',
      })
      .expect(200);
    expect(loginStep1.body.mfaRequired).toBe(true);

    // Replaying the exact same TOTP counter step used during confirm MUST be rejected!
    await supertest(server)
      .post('/api/v1/auth/mfa/verify')
      .send({
        mfaChallengeToken: loginStep1.body.mfaChallengeToken,
        code: totpNow.code,
        useRecoveryCode: false,
      })
      .expect(401);

    // Using one of the 8 single-use recovery codes succeeds
    const recoveryCode = confirmRes.body.recoveryCodes[0] as string;
    const mfaSuccess = await supertest(server)
      .post('/api/v1/auth/mfa/verify')
      .send({
        mfaChallengeToken: loginStep1.body.mfaChallengeToken,
        code: recoveryCode,
        useRecoveryCode: true,
      })
      .expect(200);
    expect(mfaSuccess.body.sessionToken).toBeDefined();

    // D. Emergency Access Waiting Period Enforcement & Explicit Approval
    const emergencyGrant = await createEcdhSignedGrant({
      secretToGrant: ownerBundle.clientSecrets.umk,
      recipientPublicEncryptionKeyB64: attackerBundle.clientSecrets.identityKeys.publicEncryptionKey,
      senderPrivateSigningKeyPkcs8: ownerBundle.clientSecrets.identityKeys.privateSigningKeyPkcs8,
      senderPublicSigningKeyB64: ownerBundle.clientSecrets.identityKeys.publicSigningKey,
      aad: AAD.ecdhGrant('emergency', ownerReg.body.user.id, 'intruder@rampart.security'),
    });

    const createdEmergency = await supertest(server)
      .post('/api/v1/emergency/contacts')
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({
        granteeEmail: 'intruder@rampart.security',
        accessLevel: 'view',
        waitDays: 7,
        ecdhWrappedUmk: emergencyGrant,
      })
      .expect(201);

    // Grantee initiates emergency request
    await supertest(server)
      .post(`/api/v1/emergency/contacts/${createdEmergency.body.id}/request`)
      .set('Authorization', `Bearer ${attackerToken}`)
      .send({ reason: 'Testing premature claim blocking' })
      .expect(200);

    // Premature claim during active 7-day waiting period MUST be blocked with 403!
    const prematureClaim = await supertest(server)
      .get(`/api/v1/emergency/contacts/${createdEmergency.body.id}/claim`)
      .set('Authorization', `Bearer ${attackerToken}`)
      .expect(403);
    expect(prematureClaim.body.code).toBe('EMERGENCY_WAITING_PERIOD_ACTIVE');

    // Grantor explicitly approves -> Grantee can now claim and cryptographically verify + unwrap
    await supertest(server)
      .post(`/api/v1/emergency/contacts/${createdEmergency.body.id}/decision`)
      .set('Authorization', `Bearer ${ownerToken}`)
      .send({ decision: 'approve' })
      .expect(200);

    const approvedClaim = await supertest(server)
      .get(`/api/v1/emergency/contacts/${createdEmergency.body.id}/claim`)
      .set('Authorization', `Bearer ${attackerToken}`)
      .expect(200);

    const unwrappedEmergencyUmk = await openEcdhSignedGrant({
      grant: approvedClaim.body.ecdhWrappedUmk,
      recipientPrivateEncryptionKeyPkcs8: attackerBundle.clientSecrets.identityKeys.privateEncryptionKeyPkcs8,
      expectedAad: AAD.ecdhGrant('emergency', ownerReg.body.user.id, 'intruder@rampart.security'),
      expectedSenderPublicSigningKeyB64: ownerBundle.clientSecrets.identityKeys.publicSigningKey,
    });
    expect(unwrappedEmergencyUmk).toEqual(ownerBundle.clientSecrets.umk);

    // E. SQL Injection & Rate Limit Protection Verification
    await supertest(server)
      .post('/api/v1/auth/kdf-params')
      .send({ email: "' OR 1=1 --" })
      .expect(400);

    // Trigger rate limiter on login endpoint (>15 attempts/min)
    let rateLimitedHit = false;
    for (let i = 0; i < 20; i++) {
      const r = await supertest(server)
        .post('/api/v1/auth/login')
        .send({ email: 'nonexistent@rampart.security', authKeyHex: 'a'.repeat(64) });
      if (r.status === 429) {
        rateLimitedHit = true;
        break;
      }
    }
    expect(rateLimitedHit).toBe(true);
  });
});
