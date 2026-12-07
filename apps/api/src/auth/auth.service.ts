import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import {
  AAD,
  buildOtpAuthUri,
  bytesToBase64Url,
  bytesToHex,
  bytesToUtf8,
  decryptBytes,
  encryptBytes,
  generateTotpSecret,
  hashServerAuthVerifier,
  randomBytes,
  sha256Hex,
  utf8ToBytes,
  verifyServerAuthVerifier,
  verifyTotpCode,
} from '@rampart/crypto';
import {
  DEFAULT_PRODUCTION_KDF_PARAMS,
  UserPreferencesSchema,
  type ChangeMasterPasswordRequest,
  type KdfParams,
  type LoginRequest,
  type MfaVerifyLoginRequest,
  type RecoverAccountRequest,
  type RegisterRequest,
} from '@rampart/shared';
import { and, desc, eq, gt, isNull, ne } from 'drizzle-orm';
import { DB_TOKEN, type RampartDatabase } from '../db/database.js';
import { devices, mfaConfigs, securityEvents, sessions, users, vaultMembers, vaults } from '../db/schema.js';

interface PendingMfaChallenge {
  userId: string;
  deviceName: string;
  deviceFingerprint: string;
  ipHash: string;
  userAgent: string;
  expiresAtMs: number;
}

@Injectable()
export class AuthService {
  private readonly mfaChallenges = new Map<string, PendingMfaChallenge>();
  private readonly serverMfaKey: Uint8Array;
  private readonly enumerationSecret: Uint8Array;

  constructor(@Inject(DB_TOKEN) private readonly db: RampartDatabase) {
    const rawEnvSecret =
      process.env['SERVER_MFA_SECRET'] ?? 'rampart-server-mfa-encryption-secret-change-in-prod-v1';
    this.serverMfaKey = sha256(utf8ToBytes(rawEnvSecret));
    this.enumerationSecret = sha256(utf8ToBytes(`${rawEnvSecret}:kdf-anti-enumeration`));
  }

  private getServerArgonOptions() {
    return process.env['NODE_ENV'] === 'test'
      ? { memoryKiB: 8192, iterations: 1 }
      : { memoryKiB: 19456, iterations: 2 };
  }

  /**
   * Returns KDF parameters for an email address.
   * For unknown emails, deterministically synthesizes a 32-byte salt via HMAC-SHA256
   * so attackers cannot enumerate registered accounts via `/auth/kdf-params`.
   */
  async getKdfParamsForEmail(rawEmail: string): Promise<KdfParams> {
    const email = rawEmail.trim().toLowerCase();
    const found = await this.db
      .select({
        algorithm: users.kdfAlgorithm,
        salt: users.kdfSalt,
        memoryKiB: users.kdfMemoryKiB,
        iterations: users.kdfIterations,
        parallelism: users.kdfParallelism,
      })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (found[0]) {
      return {
        algorithm: 'argon2id-v1',
        salt: found[0].salt,
        memoryKiB: found[0].memoryKiB,
        iterations: found[0].iterations,
        parallelism: found[0].parallelism,
      };
    }

    const fakeSalt = bytesToHex(hmac(sha256, this.enumerationSecret, utf8ToBytes(email)));
    return {
      algorithm: 'argon2id-v1',
      salt: fakeSalt,
      memoryKiB: DEFAULT_PRODUCTION_KDF_PARAMS.memoryKiB,
      iterations: DEFAULT_PRODUCTION_KDF_PARAMS.iterations,
      parallelism: DEFAULT_PRODUCTION_KDF_PARAMS.parallelism,
    };
  }

  async register(
    payload: RegisterRequest,
    meta: { ipHash: string; userAgent: string }
  ): Promise<{
    user: Record<string, unknown>;
    sessionToken: string;
    csrfToken: string;
    emailVerificationToken: string;
  }> {
    const email = payload.email.trim().toLowerCase();

    const existing = await this.db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (existing[0]) {
      throw new ConflictException({
        code: 'ACCOUNT_ALREADY_EXISTS',
        message: 'An account with this email address already exists',
      });
    }

    const authVerifierHash = hashServerAuthVerifier(payload.authKeyHex, this.getServerArgonOptions());
    const emailVerificationToken = bytesToBase64Url(randomBytes(24));
    const emailVerificationTokenHash = sha256Hex(emailVerificationToken);
    const defaultPreferences = UserPreferencesSchema.parse({});

    const [createdUser] = await this.db
      .insert(users)
      .values({
        email,
        displayName: payload.displayName.trim(),
        kdfAlgorithm: payload.kdfParams.algorithm,
        kdfSalt: payload.kdfParams.salt.toLowerCase(),
        kdfMemoryKiB: payload.kdfParams.memoryKiB,
        kdfIterations: payload.kdfParams.iterations,
        kdfParallelism: payload.kdfParams.parallelism,
        authVerifierHash,
        encryptedUmk: payload.encryptedUmk,
        publicEncryptionKey: payload.publicEncryptionKey,
        encryptedPrivateEncryptionKey: payload.encryptedPrivateEncryptionKey,
        publicSigningKey: payload.publicSigningKey,
        encryptedPrivateSigningKey: payload.encryptedPrivateSigningKey,
        recoveryWrappedUmk: payload.recoveryWrappedUmk ?? null,
        emailVerificationTokenHash,
        preferences: defaultPreferences,
      })
      .returning();

    if (!createdUser) {
      throw new BadRequestException('Failed to create user record');
    }

    // Create initial default personal vault + owner membership
    await this.db.insert(vaults).values({
      id: payload.initialVault.id,
      ownerId: createdUser.id,
      vaultType: payload.initialVault.vaultType,
      encryptedMetadata: payload.initialVault.encryptedMetadata,
      keyVersion: 1,
      revision: 1,
      autoLockMinutes: 15,
      isDefault: true,
    });

    await this.db.insert(vaultMembers).values({
      vaultId: payload.initialVault.id,
      userId: createdUser.id,
      role: 'owner',
      wrappedVaultKey: payload.initialVault.wrappedVaultKey,
      keyVersion: 1,
    });

    const sessionBundle = await this.issueSession({
      userId: createdUser.id,
      deviceName: 'Initial Registration Device',
      deviceFingerprint: meta.userAgent || 'default',
      ipHash: meta.ipHash,
      userAgent: meta.userAgent,
      rememberDevice: false,
    });

    await this.recordSecurityEvent({
      userId: createdUser.id,
      eventType: 'account.registered',
      severity: 'info',
      description: 'Account created and zero-knowledge master keyring initialized.',
      ipHash: meta.ipHash,
      userAgent: meta.userAgent,
    });

    return {
      user: this.serializeUserKeyring(createdUser, false),
      sessionToken: sessionBundle.sessionToken,
      csrfToken: sessionBundle.csrfToken,
      emailVerificationToken,
    };
  }

  async verifyEmail(userId: string, token: string): Promise<{ verified: boolean }> {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || !user.emailVerificationTokenHash) {
      throw new BadRequestException({ code: 'INVALID_VERIFICATION', message: 'Verification token invalid' });
    }
    if (sha256Hex(token.trim()) !== user.emailVerificationTokenHash) {
      throw new BadRequestException({ code: 'INVALID_VERIFICATION', message: 'Verification token mismatch' });
    }
    await this.db
      .update(users)
      .set({ emailVerifiedAt: new Date(), emailVerificationTokenHash: null, updatedAt: new Date() })
      .where(eq(users.id, userId));

    await this.recordSecurityEvent({
      userId,
      eventType: 'account.email_verified',
      severity: 'info',
      description: 'Account email address verified.',
      ipHash: '',
      userAgent: '',
    });

    return { verified: true };
  }

  async login(
    payload: LoginRequest,
    meta: { ipHash: string; userAgent: string }
  ): Promise<
    | {
        mfaRequired: true;
        mfaChallengeToken: string;
      }
    | {
        mfaRequired: false;
        user: Record<string, unknown>;
        sessionToken: string;
        csrfToken: string;
      }
  > {
    const email = payload.email.trim().toLowerCase();
    const [user] = await this.db.select().from(users).where(eq(users.email, email)).limit(1);

    if (!user) {
      // Mitigate timing oracle by running a dummy verification pass
      hashServerAuthVerifier('0'.repeat(64), { memoryKiB: 8192, iterations: 1 });
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Invalid email or master password',
      });
    }

    if (user.lockedUntil && user.lockedUntil > new Date()) {
      throw new ForbiddenException({
        code: 'ACCOUNT_TEMPORARILY_LOCKED',
        message: 'Account temporarily locked due to repeated failed login attempts. Try again shortly.',
      });
    }

    const validVerifier = verifyServerAuthVerifier(payload.authKeyHex, user.authVerifierHash);
    if (!validVerifier) {
      const nextFailed = user.failedLoginCount + 1;
      const lockUntil = nextFailed >= 5 ? new Date(Date.now() + 5 * 60 * 1000) : null;
      await this.db
        .update(users)
        .set({
          failedLoginCount: nextFailed,
          lockedUntil: lockUntil,
          updatedAt: new Date(),
        })
        .where(eq(users.id, user.id));

      await this.recordSecurityEvent({
        userId: user.id,
        eventType: 'auth.login_failed',
        severity: nextFailed >= 3 ? 'warning' : 'info',
        description: `Failed login attempt #${nextFailed}.`,
        ipHash: meta.ipHash,
        userAgent: meta.userAgent,
      });

      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Invalid email or master password',
      });
    }

    // Reset failed counter on valid authentication
    if (user.failedLoginCount > 0 || user.lockedUntil) {
      await this.db
        .update(users)
        .set({ failedLoginCount: 0, lockedUntil: null })
        .where(eq(users.id, user.id));
    }

    // Check if MFA is enabled and whether device is currently trusted
    const [mfa] = await this.db
      .select()
      .from(mfaConfigs)
      .where(and(eq(mfaConfigs.userId, user.id), eq(mfaConfigs.totpEnabled, true)))
      .limit(1);

    const fpRaw = payload.deviceFingerprint || meta.userAgent || 'default';
    const fpHash = sha256Hex(`${user.id}:${fpRaw}`);

    if (mfa) {
      const [trustedDevice] = await this.db
        .select()
        .from(devices)
        .where(
          and(
            eq(devices.userId, user.id),
            eq(devices.fingerprintHash, fpHash),
            gt(devices.trustedUntil, new Date())
          )
        )
        .limit(1);

      if (!trustedDevice) {
        const challengeToken = bytesToBase64Url(randomBytes(32));
        this.mfaChallenges.set(challengeToken, {
          userId: user.id,
          deviceName: payload.deviceName || 'Browser Session',
          deviceFingerprint: fpRaw,
          ipHash: meta.ipHash,
          userAgent: meta.userAgent,
          expiresAtMs: Date.now() + 5 * 60 * 1000,
        });

        return {
          mfaRequired: true,
          mfaChallengeToken: challengeToken,
        };
      }
    }

    const sessionBundle = await this.issueSession({
      userId: user.id,
      deviceName: payload.deviceName || 'Browser Session',
      deviceFingerprint: fpRaw,
      ipHash: meta.ipHash,
      userAgent: meta.userAgent,
      rememberDevice: payload.rememberDevice,
    });

    return {
      mfaRequired: false,
      user: this.serializeUserKeyring(user, Boolean(mfa)),
      sessionToken: sessionBundle.sessionToken,
      csrfToken: sessionBundle.csrfToken,
    };
  }

  async verifyMfaChallenge(payload: MfaVerifyLoginRequest): Promise<{
    user: Record<string, unknown>;
    sessionToken: string;
    csrfToken: string;
  }> {
    const challenge = this.mfaChallenges.get(payload.mfaChallengeToken);
    if (!challenge || challenge.expiresAtMs < Date.now()) {
      this.mfaChallenges.delete(payload.mfaChallengeToken);
      throw new UnauthorizedException({
        code: 'MFA_CHALLENGE_EXPIRED',
        message: 'MFA login challenge has expired. Please sign in again.',
      });
    }

    const [user] = await this.db.select().from(users).where(eq(users.id, challenge.userId)).limit(1);
    const [mfa] = await this.db
      .select()
      .from(mfaConfigs)
      .where(and(eq(mfaConfigs.userId, challenge.userId), eq(mfaConfigs.totpEnabled, true)))
      .limit(1);

    if (!user || !mfa) {
      this.mfaChallenges.delete(payload.mfaChallengeToken);
      throw new UnauthorizedException({ code: 'MFA_INVALID_STATE', message: 'MFA configuration missing' });
    }

    if (payload.useRecoveryCode) {
      const normalizedCode = payload.code.trim().toUpperCase();
      const candidateHash = sha256Hex(`rampart-mfa-rc:${user.id}:${normalizedCode}`);
      const remaining = mfa.recoveryCodeHashes.filter((h) => h !== candidateHash);
      if (remaining.length === mfa.recoveryCodeHashes.length) {
        await this.recordSecurityEvent({
          userId: user.id,
          eventType: 'auth.mfa_failed',
          severity: 'warning',
          description: 'Invalid MFA recovery code presented during login.',
          ipHash: challenge.ipHash,
          userAgent: challenge.userAgent,
        });
        throw new UnauthorizedException({ code: 'INVALID_MFA_CODE', message: 'Invalid recovery code' });
      }
      await this.db
        .update(mfaConfigs)
        .set({ recoveryCodeHashes: remaining })
        .where(eq(mfaConfigs.id, mfa.id));
    } else {
      const secretPlain = await this.decryptServerTotpSecret(user.id, mfa.totpSecretEncrypted);
      const verification = verifyTotpCode({ secret: secretPlain }, payload.code);
      if (!verification.valid) {
        await this.recordSecurityEvent({
          userId: user.id,
          eventType: 'auth.mfa_failed',
          severity: 'warning',
          description: 'Invalid TOTP code entered during login.',
          ipHash: challenge.ipHash,
          userAgent: challenge.userAgent,
        });
        throw new UnauthorizedException({ code: 'INVALID_MFA_CODE', message: 'Invalid authenticator code' });
      }
      // Prevent TOTP replay within the same 30s counter step
      if (
        mfa.lastUsedTotpCounter !== null &&
        verification.matchedCounter !== undefined &&
        verification.matchedCounter <= mfa.lastUsedTotpCounter
      ) {
        throw new UnauthorizedException({
          code: 'MFA_CODE_REPLAYED',
          message: 'This authenticator code was already used. Wait for the next 30-second code.',
        });
      }
      if (verification.matchedCounter !== undefined) {
        await this.db
          .update(mfaConfigs)
          .set({ lastUsedTotpCounter: verification.matchedCounter })
          .where(eq(mfaConfigs.id, mfa.id));
      }
    }

    this.mfaChallenges.delete(payload.mfaChallengeToken);

    const sessionBundle = await this.issueSession({
      userId: user.id,
      deviceName: challenge.deviceName,
      deviceFingerprint: challenge.deviceFingerprint,
      ipHash: challenge.ipHash,
      userAgent: challenge.userAgent,
      rememberDevice: payload.rememberDevice,
    });

    return {
      user: this.serializeUserKeyring(user, true),
      sessionToken: sessionBundle.sessionToken,
      csrfToken: sessionBundle.csrfToken,
    };
  }

  async beginMfaEnrollment(userId: string): Promise<{
    secret: string;
    otpauthUri: string;
  }> {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user) throw new UnauthorizedException();

    const secret = generateTotpSecret(20);
    const encryptedSecret = await this.encryptServerTotpSecret(userId, secret);
    const otpauthUri = buildOtpAuthUri({
      secret,
      issuer: 'Rampart Security',
      accountName: user.email,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });

    const existing = await this.db.select().from(mfaConfigs).where(eq(mfaConfigs.userId, userId)).limit(1);
    if (existing[0]) {
      await this.db
        .update(mfaConfigs)
        .set({
          totpEnabled: false,
          totpSecretEncrypted: encryptedSecret,
          recoveryCodeHashes: [],
          verifiedAt: null,
        })
        .where(eq(mfaConfigs.userId, userId));
    } else {
      await this.db.insert(mfaConfigs).values({
        userId,
        totpEnabled: false,
        totpSecretEncrypted: encryptedSecret,
        recoveryCodeHashes: [],
      });
    }

    return { secret, otpauthUri };
  }

  async confirmMfaEnrollment(userId: string, code: string): Promise<{ recoveryCodes: string[] }> {
    const [mfa] = await this.db.select().from(mfaConfigs).where(eq(mfaConfigs.userId, userId)).limit(1);
    if (!mfa) {
      throw new BadRequestException({ code: 'MFA_NOT_INITIALIZED', message: 'Start MFA enrollment first' });
    }

    const secret = await this.decryptServerTotpSecret(userId, mfa.totpSecretEncrypted);
    const check = verifyTotpCode({ secret }, code);
    if (!check.valid) {
      throw new BadRequestException({ code: 'INVALID_MFA_CODE', message: 'Verification code did not match' });
    }

    const recoveryCodes: string[] = [];
    const recoveryHashes: string[] = [];
    for (let i = 0; i < 8; i++) {
      const raw = bytesToHex(randomBytes(5)).toUpperCase();
      const formatted = `${raw.slice(0, 5)}-${raw.slice(5)}`;
      recoveryCodes.push(formatted);
      recoveryHashes.push(sha256Hex(`rampart-mfa-rc:${userId}:${formatted}`));
    }

    await this.db
      .update(mfaConfigs)
      .set({
        totpEnabled: true,
        lastUsedTotpCounter: check.matchedCounter ?? null,
        recoveryCodeHashes: recoveryHashes,
        verifiedAt: new Date(),
      })
      .where(eq(mfaConfigs.id, mfa.id));

    await this.recordSecurityEvent({
      userId,
      eventType: 'security.mfa_enabled',
      severity: 'info',
      description: 'Two-factor authentication (TOTP) enabled for Rampart account login.',
      ipHash: '',
      userAgent: '',
    });

    return { recoveryCodes };
  }

  async disableMfa(userId: string, currentAuthKeyHex: string): Promise<void> {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || !verifyServerAuthVerifier(currentAuthKeyHex, user.authVerifierHash)) {
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Current master password verification failed',
      });
    }
    await this.db.delete(mfaConfigs).where(eq(mfaConfigs.userId, userId));
    await this.recordSecurityEvent({
      userId,
      eventType: 'security.mfa_disabled',
      severity: 'warning',
      description: 'Account login two-factor authentication was disabled.',
      ipHash: '',
      userAgent: '',
    });
  }

  async changeMasterPassword(
    userId: string,
    currentSessionId: string,
    payload: ChangeMasterPasswordRequest
  ): Promise<void> {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || !verifyServerAuthVerifier(payload.currentAuthKeyHex, user.authVerifierHash)) {
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Current master password is incorrect',
      });
    }

    const newVerifier = hashServerAuthVerifier(payload.newAuthKeyHex, this.getServerArgonOptions());
    await this.db
      .update(users)
      .set({
        kdfAlgorithm: payload.newKdfParams.algorithm,
        kdfSalt: payload.newKdfParams.salt.toLowerCase(),
        kdfMemoryKiB: payload.newKdfParams.memoryKiB,
        kdfIterations: payload.newKdfParams.iterations,
        kdfParallelism: payload.newKdfParams.parallelism,
        authVerifierHash: newVerifier,
        encryptedUmk: payload.reEncryptedUmk,
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId));

    if (payload.revokeOtherSessions) {
      await this.db
        .update(sessions)
        .set({ revokedAt: new Date() })
        .where(and(eq(sessions.userId, userId), ne(sessions.id, currentSessionId), isNull(sessions.revokedAt)));
    }

    await this.recordSecurityEvent({
      userId,
      eventType: 'security.master_password_changed',
      severity: 'warning',
      description: 'Master password and KDF parameters rotated; UMK re-wrapped.',
      ipHash: '',
      userAgent: '',
    });
  }

  async configureRecoveryKey(
    userId: string,
    currentAuthKeyHex: string,
    recoveryWrappedUmk: RegisterRequest['encryptedUmk'],
    recoveryVerifierHex: string
  ): Promise<void> {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || !verifyServerAuthVerifier(currentAuthKeyHex, user.authVerifierHash)) {
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Master password verification failed',
      });
    }

    const recoveryVerifierHash = hashServerAuthVerifier(recoveryVerifierHex, this.getServerArgonOptions());
    await this.db
      .update(users)
      .set({
        recoveryWrappedUmk,
        recoveryVerifierHash,
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId));

    await this.recordSecurityEvent({
      userId,
      eventType: 'security.recovery_key_configured',
      severity: 'info',
      description: 'Zero-knowledge Recovery Key envelope configured.',
      ipHash: '',
      userAgent: '',
    });
  }

  async lookupRecoveryContext(emailRaw: string): Promise<{ recoverySaltContext: string }> {
    const email = emailRaw.trim().toLowerCase();
    const [user] = await this.db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (user) {
      return { recoverySaltContext: user.id };
    }
    // Enumeration-resistant deterministic UUID-shaped pseudoidentifier
    const h = bytesToHex(hmac(sha256, this.enumerationSecret, utf8ToBytes(`recovery:${email}`)));
    const fakeUuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
    return { recoverySaltContext: fakeUuid };
  }

  async getRecoveryChallenge(emailRaw: string, recoveryVerifierHex: string) {
    const email = emailRaw.trim().toLowerCase();
    const [user] = await this.db.select().from(users).where(eq(users.email, email)).limit(1);
    if (
      !user ||
      !user.recoveryWrappedUmk ||
      !user.recoveryVerifierHash ||
      !verifyServerAuthVerifier(recoveryVerifierHex, user.recoveryVerifierHash)
    ) {
      throw new UnauthorizedException({
        code: 'INVALID_RECOVERY_KEY',
        message: 'Invalid email or Recovery Key',
      });
    }
    return {
      userId: user.id,
      email: user.email,
      recoveryWrappedUmk: user.recoveryWrappedUmk,
    };
  }

  async completeAccountRecovery(payload: RecoverAccountRequest, meta: { ipHash: string; userAgent: string }) {
    const email = payload.email.trim().toLowerCase();
    const [user] = await this.db.select().from(users).where(eq(users.email, email)).limit(1);
    if (
      !user ||
      !user.recoveryWrappedUmk ||
      !user.recoveryVerifierHash ||
      !verifyServerAuthVerifier(payload.recoveryVerifierHex, user.recoveryVerifierHash)
    ) {
      throw new UnauthorizedException({
        code: 'INVALID_RECOVERY_KEY',
        message: 'Invalid email or Recovery Key',
      });
    }

    const newVerifier = hashServerAuthVerifier(payload.newAuthKeyHex, this.getServerArgonOptions());
    await this.db
      .update(users)
      .set({
        kdfAlgorithm: payload.newKdfParams.algorithm,
        kdfSalt: payload.newKdfParams.salt.toLowerCase(),
        kdfMemoryKiB: payload.newKdfParams.memoryKiB,
        kdfIterations: payload.newKdfParams.iterations,
        kdfParallelism: payload.newKdfParams.parallelism,
        authVerifierHash: newVerifier,
        encryptedUmk: payload.reEncryptedUmk,
        failedLoginCount: 0,
        lockedUntil: null,
        updatedAt: new Date(),
      })
      .where(eq(users.id, user.id));

    // Revoke all previous sessions upon recovery
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.userId, user.id), isNull(sessions.revokedAt)));

    await this.recordSecurityEvent({
      userId: user.id,
      eventType: 'security.account_recovered',
      severity: 'critical',
      description: 'Account recovered using zero-knowledge Recovery Key; all prior sessions revoked.',
      ipHash: meta.ipHash,
      userAgent: meta.userAgent,
    });

    return { recovered: true };
  }

  async getCurrentProfile(userId: string) {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user) throw new UnauthorizedException();
    const [mfa] = await this.db
      .select({ enabled: mfaConfigs.totpEnabled })
      .from(mfaConfigs)
      .where(eq(mfaConfigs.userId, userId))
      .limit(1);
    return this.serializeUserKeyring(user, Boolean(mfa?.enabled));
  }

  async listSessions(userId: string, currentSessionId: string) {
    const rows = await this.db
      .select({
        id: sessions.id,
        deviceId: sessions.deviceId,
        ipHash: sessions.ipHash,
        userAgent: sessions.userAgent,
        isSuspicious: sessions.isSuspicious,
        createdAt: sessions.createdAt,
        lastActiveAt: sessions.lastActiveAt,
        expiresAt: sessions.expiresAt,
      })
      .from(sessions)
      .where(and(eq(sessions.userId, userId), isNull(sessions.revokedAt), gt(sessions.expiresAt, new Date())))
      .orderBy(desc(sessions.lastActiveAt));

    return rows.map((r) => ({
      ...r,
      isCurrent: r.id === currentSessionId,
    }));
  }

  async listDevices(userId: string) {
    return this.db
      .select()
      .from(devices)
      .where(eq(devices.userId, userId))
      .orderBy(desc(devices.lastSeenAt));
  }

  async revokeSession(userId: string, targetSessionId: string): Promise<void> {
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.id, targetSessionId), eq(sessions.userId, userId)));

    await this.recordSecurityEvent({
      userId,
      eventType: 'auth.session_revoked',
      severity: 'info',
      description: `Session ${targetSessionId.slice(0, 8)} revoked.`,
      ipHash: '',
      userAgent: '',
    });
  }

  async revokeAllOtherSessions(userId: string, currentSessionId: string): Promise<void> {
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.userId, userId), ne(sessions.id, currentSessionId), isNull(sessions.revokedAt)));
  }

  async revokeDevice(userId: string, deviceId: string): Promise<void> {
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.userId, userId), eq(sessions.deviceId, deviceId)));
    await this.db.delete(devices).where(and(eq(devices.id, deviceId), eq(devices.userId, userId)));
  }

  private async issueSession(params: {
    userId: string;
    deviceName: string;
    deviceFingerprint: string;
    ipHash: string;
    userAgent: string;
    rememberDevice: boolean;
  }): Promise<{ sessionToken: string; csrfToken: string }> {
    const fpHash = sha256Hex(`${params.userId}:${params.deviceFingerprint}`);
    const existingDevices = await this.db
      .select()
      .from(devices)
      .where(eq(devices.userId, params.userId));

    const matchingDevice = existingDevices.find((d) => d.fingerprintHash === fpHash);
    const isNewDevice = existingDevices.length > 0 && !matchingDevice;

    let deviceId: string;
    const trustedUntil = params.rememberDevice ? new Date(Date.now() + 30 * 86400 * 1000) : null;

    if (matchingDevice) {
      deviceId = matchingDevice.id;
      await this.db
        .update(devices)
        .set({
          lastSeenAt: new Date(),
          ipHash: params.ipHash,
          userAgent: params.userAgent,
          trustedUntil: trustedUntil ?? matchingDevice.trustedUntil,
        })
        .where(eq(devices.id, matchingDevice.id));
    } else {
      const [inserted] = await this.db
        .insert(devices)
        .values({
          userId: params.userId,
          fingerprintHash: fpHash,
          deviceName: params.deviceName,
          userAgent: params.userAgent,
          ipHash: params.ipHash,
          trustedUntil,
        })
        .returning();
      deviceId = inserted!.id;
    }

    const sessionToken = bytesToBase64Url(randomBytes(32));
    const csrfToken = bytesToBase64Url(randomBytes(24));
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days

    await this.db.insert(sessions).values({
      userId: params.userId,
      deviceId,
      tokenHash: sha256Hex(sessionToken),
      csrfTokenHash: sha256Hex(csrfToken),
      ipHash: params.ipHash,
      userAgent: params.userAgent,
      isSuspicious: isNewDevice,
      expiresAt,
    });

    await this.recordSecurityEvent({
      userId: params.userId,
      eventType: isNewDevice ? 'auth.new_device_login' : 'auth.login_success',
      severity: isNewDevice ? 'warning' : 'info',
      description: isNewDevice
        ? `Sign-in from unrecognized device (${params.deviceName}).`
        : `Authenticated session started (${params.deviceName}).`,
      ipHash: params.ipHash,
      userAgent: params.userAgent,
    });

    return { sessionToken, csrfToken };
  }

  async recordSecurityEvent(params: {
    userId: string;
    eventType: string;
    severity: 'info' | 'warning' | 'critical';
    description: string;
    ipHash: string;
    userAgent: string;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    await this.db.insert(securityEvents).values({
      userId: params.userId,
      eventType: params.eventType,
      severity: params.severity,
      description: params.description,
      ipHash: params.ipHash,
      userAgent: params.userAgent,
      metadata: params.metadata ?? {},
    });
  }

  private async encryptServerTotpSecret(userId: string, secret: string): Promise<string> {
    const env = await encryptBytes(
      this.serverMfaKey,
      utf8ToBytes(secret),
      `rampart:server-mfa:${userId}`,
      1
    );
    return JSON.stringify(env);
  }

  private async decryptServerTotpSecret(userId: string, serializedEnv: string): Promise<string> {
    const env = JSON.parse(serializedEnv);
    const plain = await decryptBytes(this.serverMfaKey, env, `rampart:server-mfa:${userId}`);
    return bytesToUtf8(plain);
  }

  private serializeUserKeyring(user: typeof users.$inferSelect, mfaEnabled: boolean) {
    return {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      emailVerified: Boolean(user.emailVerifiedAt),
      mfaEnabled,
      hasRecoveryKey: Boolean(user.recoveryWrappedUmk),
      storageQuotaBytes: user.storageQuotaBytes,
      preferences: user.preferences,
      kdfParams: {
        algorithm: user.kdfAlgorithm,
        salt: user.kdfSalt,
        memoryKiB: user.kdfMemoryKiB,
        iterations: user.kdfIterations,
        parallelism: user.kdfParallelism,
      },
      keyring: {
        encryptedUmk: user.encryptedUmk,
        publicEncryptionKey: user.publicEncryptionKey,
        encryptedPrivateEncryptionKey: user.encryptedPrivateEncryptionKey,
        publicSigningKey: user.publicSigningKey,
        encryptedPrivateSigningKey: user.encryptedPrivateSigningKey,
      },
      createdAt: user.createdAt,
    };
  }
}
