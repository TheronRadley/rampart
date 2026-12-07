import React, { useState } from 'react';
import {
  AAD,
  base64UrlToBytes,
  createKdfParams,
  decryptJson,
  deriveMasterSecrets,
  deriveRecoverySecrets,
  deriveSubkeyHkdf,
  evaluatePasswordStrength,
  sha256Hex,
  unwrapSymmetricKey,
  utf8ToBytes,
  wrapSymmetricKey,
  zeroize,
} from '@rampart/crypto';
import type { CipherEnvelopeV1, DecryptedVaultItemPayload, KdfParams } from '@rampart/shared';
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { ApiClientError, apiClient, type ServerUserProfile } from '../api/client.js';
import { ClientKeyringSession, clientKeyring } from '../crypto/keyring.js';
import { copySecretWithAutoClear } from '../utils/security-ui.js';

interface AuthPortalProps {
  onAuthenticatedAndUnlocked: (profile: ServerUserProfile) => Promise<void>;
}

export function AuthPortal({ onAuthenticatedAndUnlocked }: AuthPortalProps) {
  const [mode, setMode] = useState<'login' | 'register' | 'recover'>('login');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberDevice, setRememberDevice] = useState(false);

  // MFA challenge state
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [cachedPasswordForMfa, setCachedPasswordForMfa] = useState('');

  const [busy, setBusy] = useState(false);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const strength = evaluatePasswordStrength(masterPassword, [
    email.split('@')[0] ?? '',
    displayName,
  ]);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (masterPassword.length < 12) {
      setError('Master password must be at least 12 characters long.');
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError('Master password confirmation does not match.');
      return;
    }

    setBusy(true);
    setStatusNote('Deriving Argon2id master keys & generating P-256 identity keypairs locally...');
    try {
      const bundle = await ClientKeyringSession.createRegistrationBundle({
        email,
        displayName: displayName || email.split('@')[0] || 'User',
        masterPassword,
      });

      setStatusNote('Transmitting encrypted zero-knowledge envelopes...');
      const res = await apiClient.request<{
        user: ServerUserProfile;
        sessionToken: string;
        csrfToken: string;
        emailVerificationToken: string;
      }>('/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify(bundle.requestBody),
      });

      apiClient.setSessionTokens(res.sessionToken, res.csrfToken);

      // Hydrate in-memory keyring immediately
      clientKeyring.hydrateFromRegistration({
        email: res.user.email,
        umk: bundle.umk,
        privateEncPkcs8: bundle.identityKeys.privateEncryptionKeyPkcs8,
        privateSigPkcs8: bundle.identityKeys.privateSigningKeyPkcs8,
        publicEncB64: bundle.identityKeys.publicEncryptionKey,
        publicSigB64: bundle.identityKeys.publicSigningKey,
        initialVaultId: bundle.initialVaultId,
        initialVaultKey: bundle.initialVaultKey,
      });

      // Store email verification token on window session context for easy 1-click verification in Account Settings
      sessionStorage.setItem('rampart_pending_verify_token', res.emailVerificationToken);

      await onAuthenticatedAndUnlocked(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
      setStatusNote(null);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    setStatusNote('Fetching KDF parameters & running local Argon2id key derivation...');

    try {
      const kdfParams = await apiClient.request<KdfParams>('/api/v1/auth/kdf-params', {
        method: 'POST',
        body: JSON.stringify({ email }),
      });

      const { kek, authKeyHex } = deriveMasterSecrets(masterPassword, kdfParams);
      zeroize(kek);

      setStatusNote('Verifying HKDF-separated authentication verifier...');
      const loginRes = await apiClient.request<
        | { mfaRequired: true; mfaChallengeToken: string }
        | {
            mfaRequired: false;
            user: ServerUserProfile;
            sessionToken: string;
            csrfToken: string;
          }
      >('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email,
          authKeyHex,
          deviceName: navigator.platform || 'Web Client',
          deviceFingerprint: navigator.userAgent,
          rememberDevice,
        }),
      });

      if (loginRes.mfaRequired) {
        setMfaChallengeToken(loginRes.mfaChallengeToken);
        setCachedPasswordForMfa(masterPassword);
        setBusy(false);
        setStatusNote(null);
        return;
      }

      apiClient.setSessionTokens(loginRes.sessionToken, loginRes.csrfToken);
      setStatusNote('Unwrapping encrypted master keyring locally...');
      await clientKeyring.unlockWithMasterPassword(masterPassword, loginRes.user);
      await onAuthenticatedAndUnlocked(loginRes.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
      setStatusNote(null);
    }
  }

  async function handleVerifyMfa(e: React.FormEvent) {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    setError(null);
    setBusy(true);
    try {
      const res = await apiClient.request<{
        user: ServerUserProfile;
        sessionToken: string;
        csrfToken: string;
      }>('/api/v1/auth/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({
          mfaChallengeToken,
          code: mfaCode,
          useRecoveryCode,
          rememberDevice,
        }),
      });

      apiClient.setSessionTokens(res.sessionToken, res.csrfToken);
      await clientKeyring.unlockWithMasterPassword(cachedPasswordForMfa, res.user);
      setCachedPasswordForMfa('');
      await onAuthenticatedAndUnlocked(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoverAccount(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (masterPassword.length < 12 || masterPassword !== confirmPassword) {
      setError('New Master Password must be at least 12 characters and match confirmation.');
      return;
    }

    setBusy(true);
    setStatusNote('Unwrapping UMK using your zero-knowledge Recovery Key...');
    try {
      const lookup = await apiClient.request<{ recoverySaltContext: string }>(
        '/api/v1/auth/recovery/lookup-user',
        {
          method: 'POST',
          body: JSON.stringify({ email }),
        }
      );

      const { recoveryKek, recoveryVerifierHex } = deriveRecoverySecrets(
        recoveryKeyInput,
        lookup.recoverySaltContext
      );

      const challenge = await apiClient.request<{
        userId: string;
        email: string;
        recoveryWrappedUmk: CipherEnvelopeV1;
      }>('/api/v1/auth/recovery/challenge', {
        method: 'POST',
        body: JSON.stringify({ email, recoveryVerifierHex }),
      });

      const unwrappedUmk = await unwrapSymmetricKey(
        recoveryKek,
        challenge.recoveryWrappedUmk,
        AAD.recoveryUmk(challenge.userId)
      );
      zeroize(recoveryKek);

      const newKdfParams = createKdfParams({ memoryKiB: 32768, iterations: 2, parallelism: 1 });
      const nextSecrets = deriveMasterSecrets(masterPassword, newKdfParams);
      const reEncryptedUmk = await wrapSymmetricKey(
        nextSecrets.kek,
        unwrappedUmk,
        AAD.umk(challenge.email)
      );
      zeroize(nextSecrets.kek, unwrappedUmk);

      await apiClient.request('/api/v1/auth/recovery/complete', {
        method: 'POST',
        body: JSON.stringify({
          email: challenge.email,
          recoveryVerifierHex,
          newKdfParams,
          newAuthKeyHex: nextSecrets.authKeyHex,
          reEncryptedUmk,
        }),
      });

      setMode('login');
      setRecoveryKeyInput('');
      setConfirmPassword('');
      setStatusNote(null);
      setError(null);
      alert('Account recovered and re-encrypted under your new Master Password. Please sign in.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Account recovery failed');
    } finally {
      setBusy(false);
      setStatusNote(null);
    }
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex flex-col lg:flex-row">
      {/* Left Architectural Security Brief Panel */}
      <div className="lg:w-[44%] border-b lg:border-b-0 lg:border-r border-zinc-800/80 p-8 lg:p-14 flex flex-col justify-between bg-zinc-950">
        <div>
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-md bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <span className="font-semibold tracking-tight text-lg text-zinc-100">Rampart</span>
              <span className="ml-2 text-[11px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
                Zero-Knowledge v1
              </span>
            </div>
          </div>

          <h1 className="mt-10 text-2xl lg:text-3xl font-semibold tracking-tight text-zinc-100 leading-snug">
            Your digital life.
            <br />
            <span className="text-zinc-400">Under your cryptographic control.</span>
          </h1>

          <p className="mt-4 text-sm text-zinc-400 leading-relaxed max-w-md">
            Rampart derives orthogonal authentication and encryption keys locally in your browser using
            RFC 9106 Argon2id and HKDF-SHA256. Plaintext passwords, notes, TOTP seeds, and files never
            leave your device unencrypted.
          </p>

          <div className="mt-8 space-y-4 max-w-md">
            <div className="flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
              <div className="text-xs text-zinc-400 leading-relaxed">
                <strong className="text-zinc-200 font-medium">Authenticated AES-256-GCM Envelopes:</strong>{' '}
                Contextual AAD binds every vault, item ID, and revision number to prevent ciphertext
                transplantation or rollback.
              </div>
            </div>
            <div className="flex items-start gap-3">
              <KeyRound className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
              <div className="text-xs text-zinc-400 leading-relaxed">
                <strong className="text-zinc-200 font-medium">Zero Recovery Backdoors:</strong>{' '}
                Servers hold only Argon2id verifiers and sealed ciphertext. Optional 256-bit Recovery Keys
                and waiting-period Emergency Access keep you in control.
              </div>
            </div>
          </div>
        </div>

        <div className="mt-10 pt-6 border-t border-zinc-900 flex items-center justify-between text-xs text-zinc-500 font-mono">
          <span>AGPL-3.0 Open Source</span>
          <span>Argon2id · AES-256-GCM · ECDH P-256</span>
        </div>
      </div>

      {/* Right Authentication Form Panel */}
      <div className="flex-1 flex items-center justify-center p-6 lg:p-14">
        <div className="w-full max-w-md">
          {mfaChallengeToken ? (
            <div className="border border-zinc-800 bg-zinc-900/40 rounded-lg p-7">
              <div className="flex items-center gap-2.5 text-zinc-100 font-medium">
                <Lock className="w-4 h-4 text-emerald-400" />
                <span>Two-Factor Verification Required</span>
              </div>
              <p className="mt-1.5 text-xs text-zinc-400">
                Enter the 6-digit RFC 6238 code from your authenticator app or a single-use recovery code.
              </p>

              {error && (
                <div className="mt-4 p-3 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              <form onSubmit={handleVerifyMfa} className="mt-5 space-y-4">
                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                    {useRecoveryCode ? 'Recovery Code (XXXXX-XXXXX)' : 'Authenticator Code'}
                  </label>
                  <input
                    type="text"
                    required
                    autoFocus
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder={useRecoveryCode ? 'A1B2C-D3E4F' : '000000'}
                    className="w-full px-3 py-2 text-sm font-mono tracking-widest bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500"
                  />
                </div>

                <div className="flex items-center justify-between text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setUseRecoveryCode(!useRecoveryCode);
                      setMfaCode('');
                    }}
                    className="text-emerald-400 hover:underline"
                  >
                    {useRecoveryCode ? 'Use 6-digit authenticator code' : 'Use a recovery code instead'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMfaChallengeToken(null);
                      setCachedPasswordForMfa('');
                    }}
                    className="text-zinc-400 hover:text-zinc-200"
                  >
                    Cancel
                  </button>
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-medium text-zinc-950 transition-colors"
                >
                  {busy ? 'Verifying...' : 'Verify & Unlock Vault'}
                </button>
              </form>
            </div>
          ) : (
            <div className="border border-zinc-800/90 bg-zinc-900/30 rounded-lg p-7">
              <div className="flex border-b border-zinc-800 mb-6 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setMode('login');
                    setError(null);
                  }}
                  className={`pb-2.5 px-3 -mb-px border-b-2 transition-colors ${
                    mode === 'login'
                      ? 'border-emerald-500 text-zinc-100'
                      : 'border-transparent text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setError(null);
                  }}
                  className={`pb-2.5 px-3 -mb-px border-b-2 transition-colors ${
                    mode === 'register'
                      ? 'border-emerald-500 text-zinc-100'
                      : 'border-transparent text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Create Vault
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('recover');
                    setError(null);
                  }}
                  className={`pb-2.5 px-3 -mb-px border-b-2 transition-colors ${
                    mode === 'recover'
                      ? 'border-emerald-500 text-zinc-100'
                      : 'border-transparent text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Recovery Key
                </button>
              </div>

              {error && (
                <div
                  role="alert"
                  className="mb-4 p-3 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300 flex items-start gap-2"
                >
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {statusNote && (
                <div className="mb-4 p-3 rounded border border-emerald-500/25 bg-emerald-500/10 text-xs text-emerald-300 font-mono">
                  {statusNote}
                </div>
              )}

              <form
                onSubmit={
                  mode === 'login'
                    ? handleLogin
                    : mode === 'register'
                    ? handleRegister
                    : handleRecoverAccount
                }
                className="space-y-4"
              >
                <div>
                  <label htmlFor="auth-email" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    Email Address
                  </label>
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="username"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@domain.com"
                    className="w-full px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500 text-zinc-100"
                  />
                </div>

                {mode === 'register' && (
                  <div>
                    <label htmlFor="auth-name" className="block text-xs font-medium text-zinc-300 mb-1.5">
                      Display Name
                    </label>
                    <input
                      id="auth-name"
                      type="text"
                      required
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500 text-zinc-100"
                    />
                  </div>
                )}

                {mode === 'recover' && (
                  <div>
                    <label htmlFor="auth-rk" className="block text-xs font-medium text-zinc-300 mb-1.5">
                      256-Bit Recovery Key
                    </label>
                    <input
                      id="auth-rk"
                      type="text"
                      required
                      value={recoveryKeyInput}
                      onChange={(e) => setRecoveryKeyInput(e.target.value)}
                      placeholder="RK1-XXXX-XXXX-..."
                      className="w-full px-3 py-2 text-xs font-mono bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500 text-zinc-100"
                    />
                  </div>
                )}

                <div>
                  <label htmlFor="auth-password" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    {mode === 'recover' ? 'New Master Password' : 'Master Password'}
                  </label>
                  <div className="relative">
                    <input
                      id="auth-password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                      value={masterPassword}
                      onChange={(e) => setMasterPassword(e.target.value)}
                      placeholder="Minimum 12 characters"
                      className="w-full pl-3 pr-9 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500 text-zinc-100"
                    />
                    <button
                      type="button"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-2.5 top-2.5 text-zinc-400 hover:text-zinc-200"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>

                  {mode !== 'login' && masterPassword.length > 0 && (
                    <div className="mt-2 space-y-1">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="text-zinc-400">
                          Estimated resistance: <span className="font-mono">{strength.estimatedEntropyBits} bits</span>
                        </span>
                        <span
                          className={
                            strength.classification === 'strong'
                              ? 'text-emerald-400'
                              : strength.classification === 'moderate'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                          }
                        >
                          {strength.classification.toUpperCase()}
                        </span>
                      </div>
                      <div className="h-1 bg-zinc-800 rounded overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            strength.classification === 'strong'
                              ? 'bg-emerald-500'
                              : strength.classification === 'moderate'
                              ? 'bg-amber-500'
                              : 'bg-rose-500'
                          }`}
                          style={{ width: `${Math.max(8, strength.score)}%` }}
                        />
                      </div>
                      {strength.warnings[0] && (
                        <p className="text-[11px] text-amber-300/90">{strength.warnings[0]}</p>
                      )}
                    </div>
                  )}
                </div>

                {mode !== 'login' && (
                  <div>
                    <label
                      htmlFor="auth-confirm-password"
                      className="block text-xs font-medium text-zinc-300 mb-1.5"
                    >
                      Confirm Master Password
                    </label>
                    <input
                      id="auth-confirm-password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter Master Password"
                      className="w-full px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500 text-zinc-100"
                    />
                    <p className="mt-2 text-[11px] text-zinc-400 leading-relaxed">
                      Important: Rampart cannot reset a forgotten Master Password without your 256-bit
                      Recovery Key. Store your Master Password safely.
                    </p>
                  </div>
                )}

                {mode === 'login' && (
                  <label className="flex items-center gap-2 text-xs text-zinc-400 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={rememberDevice}
                      onChange={(e) => setRememberDevice(e.target.checked)}
                      className="rounded border-zinc-700 bg-zinc-950 text-emerald-500"
                    />
                    <span>Trust this device for 30 days on 2FA prompts</span>
                  </label>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-medium text-zinc-950 transition-colors cursor-pointer"
                >
                  {busy
                    ? 'Processing Cryptography...'
                    : mode === 'login'
                    ? 'Unlock Vault'
                    : mode === 'register'
                    ? 'Initialize Encrypted Vault'
                    : 'Recover & Re-Encrypt Account'}
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/**
 * Public recipient view for zero-knowledge `#share=<tokenId>.<shareKeyB64>` links.
 * Decryption happens 100% locally using the URL fragment key that never touched the server.
 */
export function PublicShareViewer({
  tokenId,
  shareKeyB64,
  onExitShareView,
}: {
  tokenId: string;
  shareKeyB64: string;
  onExitShareView: () => void;
}) {
  const [passcode, setPasscode] = useState('');
  const [needsPasscode, setNeedsPasscode] = useState(false);
  const [decryptedItem, setDecryptedItem] = useState<DecryptedVaultItemPayload | null>(null);
  const [meta, setMeta] = useState<{
    permissions: string;
    viewCount: number;
    maxViews: number | null;
    expiresAt: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [revealed, setRevealed] = useState(false);

  async function attemptConsume(providedPasscode?: string) {
    setBusy(true);
    setError(null);
    try {
      const passcodeVerifierHex = providedPasscode
        ? sha256Hex(`rampart.v1.share-auth:${tokenId}:${providedPasscode.trim()}`)
        : undefined;

      const res = await apiClient.request<
        | { requiresPasscode: true; tokenId: string }
        | {
            requiresPasscode: false;
            tokenId: string;
            permissions: string;
            encryptedSharePayload: CipherEnvelopeV1;
            viewCount: number;
            maxViews: number | null;
            expiresAt: string;
          }
      >(`/api/v1/sharing/public/${encodeURIComponent(tokenId)}/consume`, {
        method: 'POST',
        body: JSON.stringify({ passcodeVerifierHex }),
      });

      if (res.requiresPasscode) {
        setNeedsPasscode(true);
        return;
      }

      const rawKey = base64UrlToBytes(shareKeyB64);
      let effectiveKey = rawKey;
      if (providedPasscode && providedPasscode.trim().length > 0) {
        const passBytes = utf8ToBytes(providedPasscode.trim().normalize('NFKC'));
        effectiveKey = deriveSubkeyHkdf(
          new Uint8Array([...rawKey, ...passBytes]),
          utf8ToBytes(`rampart.v1.share-passcode:${tokenId}`),
          'rampart.v1.share-enc',
          32
        );
        zeroize(passBytes);
      }

      const payload = await decryptJson<DecryptedVaultItemPayload>(
        effectiveKey,
        res.encryptedSharePayload,
        AAD.shareLink(tokenId)
      );
      zeroize(rawKey, effectiveKey);

      setDecryptedItem(payload);
      setMeta({
        permissions: res.permissions,
        viewCount: res.viewCount,
        maxViews: res.maxViews,
        expiresAt: res.expiresAt,
      });
      setNeedsPasscode(false);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
          ? err.message
          : 'Failed to decrypt shared secret'
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex items-center justify-center p-6">
      <div className="w-full max-w-lg border border-zinc-800 bg-zinc-900/40 rounded-lg p-7">
        <div className="flex items-center justify-between pb-4 border-b border-zinc-800">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-emerald-400" />
            <span className="font-semibold text-sm">Rampart Encrypted Share</span>
          </div>
          <button
            onClick={onExitShareView}
            className="text-xs text-zinc-400 hover:text-zinc-200"
          >
            Return to Rampart
          </button>
        </div>

        {error && (
          <div className="mt-4 p-3 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300">
            {error}
          </div>
        )}

        {!decryptedItem ? (
          <div className="mt-5 space-y-4">
            <p className="text-xs text-zinc-400 leading-relaxed">
              This credential or note was encrypted end-to-end. The decryption key is held in your browser
              URL fragment (<code className="text-zinc-300">#share=...</code>) and is never transmitted to
              the server. Accessing this link will count toward its allowed view limit.
            </p>

            {needsPasscode && (
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1">
                  Recipient Passcode Required
                </label>
                <input
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter sender-provided passcode"
                  className="w-full px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded"
                />
              </div>
            )}

            <button
              onClick={() => attemptConsume(needsPasscode ? passcode : undefined)}
              disabled={busy}
              className="w-full py-2.5 px-4 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-sm font-medium"
            >
              {busy ? 'Decrypting Locally...' : 'Retrieve & Decrypt Shared Record'}
            </button>
          </div>
        ) : (
          <div className="mt-5 space-y-4">
            <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400 bg-zinc-950 px-3 py-2 rounded border border-zinc-800">
              <span>
                Views: {meta?.viewCount}
                {meta?.maxViews ? ` / ${meta.maxViews}` : ' (unlimited)'}
              </span>
              <span>Expires: {new Date(meta?.expiresAt ?? '').toLocaleString()}</span>
            </div>

            <div>
              <div className="text-xs text-zinc-400 uppercase tracking-wider">{decryptedItem.type}</div>
              <h2 className="text-lg font-semibold text-zinc-100 mt-0.5">{decryptedItem.title}</h2>
            </div>

            {decryptedItem.login && (
              <div className="space-y-3 border-t border-zinc-800 pt-3 text-sm">
                {decryptedItem.login.username && (
                  <div>
                    <div className="text-xs text-zinc-400">Username</div>
                    <div className="font-mono text-zinc-200">{decryptedItem.login.username}</div>
                  </div>
                )}
                {decryptedItem.login.password && (
                  <div>
                    <div className="text-xs text-zinc-400">Password</div>
                    <div className="flex items-center gap-2 mt-1">
                      <code className="flex-1 px-3 py-2 rounded bg-zinc-950 border border-zinc-800 font-mono text-xs break-all">
                        {revealed ? decryptedItem.login.password : '••••••••••••••••••••'}
                      </code>
                      <button
                        onClick={() => setRevealed(!revealed)}
                        className="px-2.5 py-2 rounded border border-zinc-800 hover:bg-zinc-800 text-xs"
                      >
                        {revealed ? 'Hide' : 'Reveal'}
                      </button>
                      <button
                        onClick={async () => {
                          await copySecretWithAutoClear(decryptedItem.login!.password, 20);
                          setCopied(true);
                          setTimeout(() => setCopied(false), 2000);
                        }}
                        className="px-2.5 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium flex items-center gap-1"
                      >
                        {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        {copied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {decryptedItem.note?.content && (
              <div className="border-t border-zinc-800 pt-3">
                <div className="text-xs text-zinc-400 mb-1">Secure Note Content</div>
                <pre className="p-3 rounded bg-zinc-950 border border-zinc-800 text-xs font-mono whitespace-pre-wrap text-zinc-200">
                  {decryptedItem.note.content}
                </pre>
              </div>
            )}

            {decryptedItem.notes && (
              <div className="border-t border-zinc-800 pt-3">
                <div className="text-xs text-zinc-400 mb-1">Notes</div>
                <p className="text-xs text-zinc-300 whitespace-pre-wrap">{decryptedItem.notes}</p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Vault Lock Screen — appears after manual lock or inactivity timeout while keeping the server session alive.
 * Requires Master Password to re-derive Argon2id KEK and unwrap UMK in browser memory.
 */
export function VaultLockScreen({
  profile,
  onUnlocked,
  onFullLogout,
}: {
  profile: ServerUserProfile;
  onUnlocked: () => Promise<void>;
  onFullLogout: () => Promise<void>;
}) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await clientKeyring.unlockWithMasterPassword(password, profile);
      setPassword('');
      await onUnlocked();
    } catch {
      setError('Incorrect Master Password — unable to unwrap User Master Key.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md border border-zinc-800 bg-zinc-900/40 rounded-lg p-7">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded bg-zinc-900 border border-zinc-800 flex items-center justify-center text-emerald-400">
            <Lock className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-zinc-100">Vault Locked</h1>
            <p className="text-xs text-zinc-400 font-mono">{profile.email}</p>
          </div>
        </div>

        <p className="mt-4 text-xs text-zinc-400 leading-relaxed">
          Decryption keys have been zeroized from browser memory. Enter your Master Password to re-derive
          your KEK locally.
        </p>

        {error && (
          <div className="mt-4 p-2.5 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleUnlock} className="mt-4 space-y-4">
          <input
            type="password"
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter Master Password"
            className="w-full px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500"
          />
          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={busy}
              className="flex-1 py-2 px-4 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-zinc-950 text-sm font-medium"
            >
              {busy ? 'Deriving Keys...' : 'Unlock Vault'}
            </button>
            <button
              type="button"
              onClick={onFullLogout}
              className="py-2 px-3 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-300"
            >
              Sign Out
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
