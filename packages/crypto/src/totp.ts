import { hmac } from '@noble/hashes/hmac';
import { sha1 } from '@noble/hashes/sha1';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { base32ToBytes, bytesToBase32, constantTimeEqual, randomBytes, utf8ToBytes, zeroize } from './encoding.js';

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

export interface TotpConfig {
  secret: string; // Base32 secret
  issuer?: string;
  accountName?: string;
  algorithm?: TotpAlgorithm;
  digits?: 6 | 8;
  period?: number;
}

export interface TotpCodeResult {
  code: string;
  remainingSeconds: number;
  period: number;
  counter: number;
}

export function generateTotpSecret(byteLength = 20): string {
  const raw = randomBytes(byteLength);
  const b32 = bytesToBase32(raw);
  zeroize(raw);
  return b32;
}

function getHashFn(alg: TotpAlgorithm) {
  switch (alg) {
    case 'SHA256':
      return sha256;
    case 'SHA512':
      return sha512;
    case 'SHA1':
    default:
      return sha1;
  }
}

/**
 * Generates an RFC 6238 / RFC 4226 compliant TOTP code at `timestampMs`.
 */
export function generateTotpCode(config: TotpConfig, timestampMs: number = Date.now()): TotpCodeResult {
  const period = config.period ?? 30;
  const digits = config.digits ?? 6;
  const algorithm = config.algorithm ?? 'SHA1';

  if (period < 15 || period > 300) {
    throw new Error('TOTP period must be between 15 and 300 seconds');
  }

  const keyBytes = base32ToBytes(config.secret);
  const epochSeconds = Math.floor(timestampMs / 1000);
  const counter = Math.floor(epochSeconds / period);
  const remainingSeconds = period - (epochSeconds % period);

  const counterBuf = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    counterBuf[i] = c & 0xff;
    c = Math.floor(c / 256);
  }

  const digest = hmac(getHashFn(algorithm), keyBytes, counterBuf);
  zeroize(keyBytes);

  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);

  const mod = digits === 8 ? 100_000_000 : 1_000_000;
  const code = String(binary % mod).padStart(digits, '0');

  return {
    code,
    remainingSeconds,
    period,
    counter,
  };
}

/**
 * Verifies a TOTP code with configurable clock-drift window (`windowSteps = 1` => ±1 time step).
 * Uses constant-time string comparison.
 */
export function verifyTotpCode(
  config: TotpConfig,
  candidateCode: string,
  timestampMs: number = Date.now(),
  windowSteps = 1
): { valid: boolean; matchedCounter?: number } {
  const cleaned = candidateCode.replace(/\s+/g, '');
  const digits = config.digits ?? 6;
  if (cleaned.length !== digits || !/^\d+$/.test(cleaned)) {
    return { valid: false };
  }

  const period = config.period ?? 30;
  const candidateBytes = utf8ToBytes(cleaned);

  for (let step = -windowSteps; step <= windowSteps; step++) {
    const checkTs = timestampMs + step * period * 1000;
    const generated = generateTotpCode(config, checkTs);
    const expectedBytes = utf8ToBytes(generated.code);
    if (constantTimeEqual(candidateBytes, expectedBytes)) {
      return { valid: true, matchedCounter: generated.counter };
    }
  }

  return { valid: false };
}

/**
 * Builds a standard `otpauth://totp/...` provisioning URI for QR codes.
 */
export function buildOtpAuthUri(config: Required<Pick<TotpConfig, 'secret'>> & TotpConfig): string {
  const issuer = (config.issuer ?? 'Rampart').trim();
  const account = (config.accountName ?? 'user').trim();
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret: config.secret.replace(/\s+/g, '').toUpperCase(),
    issuer,
    algorithm: config.algorithm ?? 'SHA1',
    digits: String(config.digits ?? 6),
    period: String(config.period ?? 30),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Parses an `otpauth://totp/...` URI from a QR code or manual paste.
 */
export function parseOtpAuthUri(uri: string): TotpConfig {
  let parsed: URL;
  try {
    parsed = new URL(uri.trim());
  } catch {
    throw new Error('Invalid otpauth:// URI');
  }
  if (parsed.protocol !== 'otpauth:' || parsed.hostname.toLowerCase() !== 'totp') {
    throw new Error('Only otpauth://totp/ URIs are supported');
  }

  const rawPath = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''));
  let issuerFromLabel = '';
  let accountName = rawPath;
  if (rawPath.includes(':')) {
    const idx = rawPath.indexOf(':');
    issuerFromLabel = rawPath.slice(0, idx).trim();
    accountName = rawPath.slice(idx + 1).trim();
  }

  const secret = parsed.searchParams.get('secret')?.replace(/\s+/g, '').toUpperCase();
  if (!secret) {
    throw new Error('Missing TOTP secret parameter in URI');
  }
  // Validate base32 decoding
  base32ToBytes(secret);

  const issuer = parsed.searchParams.get('issuer')?.trim() || issuerFromLabel || 'Unknown';
  const algRaw = (parsed.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
  const algorithm: TotpAlgorithm =
    algRaw === 'SHA256' || algRaw === 'SHA512' ? algRaw : 'SHA1';
  const digitsRaw = Number(parsed.searchParams.get('digits') ?? '6');
  const digits: 6 | 8 = digitsRaw === 8 ? 8 : 6;
  const period = Math.min(120, Math.max(15, Number(parsed.searchParams.get('period') ?? '30') || 30));

  return {
    secret,
    issuer,
    accountName,
    algorithm,
    digits,
    period,
  };
}
