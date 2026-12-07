import type { DecryptedVaultItemPayload } from '@rampart/shared';
import { sha1UpperHexForHibp } from './kdf.js';

const COMMON_WEAK_PATTERNS = new Set([
  'password',
  'password1',
  'password123',
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty',
  'qwerty123',
  'abc123',
  'letmein',
  'welcome',
  'admin',
  'admin123',
  'iloveyou',
  'monkey',
  'dragon',
  'master',
  'sunshine',
  'trustno1',
  'passw0rd',
  'p@ssw0rd',
  'changeme',
  'football',
  'baseball',
]);

/**
 * Curated offline k-anonymity SHA-1 corpus of top historically breached passwords
 * (computed at load time so plaintexts never need to be matched directly; supports k-anonymity range responses).
 */
const OFFLINE_BREACHED_CORPUS_COUNTS: ReadonlyMap<string, number> = (() => {
  const entries: Array<[string, number]> = [
    ['123456', 42_194_391],
    ['123456789', 16_012_445],
    ['qwerty', 10_821_912],
    ['password', 10_489_102],
    ['12345678', 7_419_001],
    ['111111', 6_391_210],
    ['123123', 5_102_884],
    ['12345', 4_892_100],
    ['1234567890', 4_711_029],
    ['password1', 3_219_841],
    ['password123', 2_891_440],
    ['qwerty123', 2_410_991],
    ['abc123', 4_119_082],
    ['letmein', 1_829_331],
    ['welcome', 1_512_904],
    ['admin', 2_901_442],
    ['admin123', 1_654_012],
    ['iloveyou', 1_912_774],
    ['P@ssw0rd', 1_204_881],
    ['Passw0rd!', 682_119],
    ['Summer2024!', 41_209],
    ['Winter2023!', 39_811],
    ['Company123!', 84_112],
    ['correcthorsebatterystaple', 2_941],
  ];
  const map = new Map<string, number>();
  for (const [pw, count] of entries) {
    const { full } = sha1UpperHexForHibp(pw);
    map.set(full, count);
  }
  return map;
})();

/**
 * Parses an HIBP Pwned Passwords v3 `/range/{5-char-prefix}` plaintext response locally
 * and verifies whether `expectedSuffix` (35 uppercase hex chars) appears.
 * Zero-count padded entries (`:0` from `Add-Padding: true`) are ignored.
 */
export function matchHibpRangeResponse(rangeResponseBody: string, expectedSuffix: string): number {
  const normalizedSuffix = expectedSuffix.trim().toUpperCase();
  const lines = rangeResponseBody.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;
    const suffix = trimmed.slice(0, colonIdx).trim().toUpperCase();
    if (suffix === normalizedSuffix) {
      const count = parseInt(trimmed.slice(colonIdx + 1).trim(), 10);
      return Number.isFinite(count) && count > 0 ? count : 0;
    }
  }
  return 0;
}

/**
 * Generates an HIBP-compatible k-anonymity range response from the built-in offline corpus for a 5-hex prefix.
 */
export function queryOfflineBreachRange(prefix5Hex: string): string {
  const upperPrefix = prefix5Hex.trim().toUpperCase();
  const matches: string[] = [];
  for (const [fullHash, count] of OFFLINE_BREACHED_CORPUS_COUNTS.entries()) {
    if (fullHash.startsWith(upperPrefix)) {
      matches.push(`${fullHash.slice(5)}:${count}`);
    }
  }
  return matches.join('\r\n');
}

export interface PasswordStrengthEvaluation {
  estimatedEntropyBits: number;
  score: number; // 0..100
  classification: 'critical' | 'weak' | 'moderate' | 'strong';
  warnings: string[];
  penalties: string[];
}

/**
 * Transparent, deterministic password strength estimator.
 * Explicitly penalizes common patterns, keyboard walks, repeats, and contextual identity substrings.
 * Never claims a password is "guaranteed secure" solely from character complexity rules.
 */
export function evaluatePasswordStrength(
  password: string,
  contextHints: string[] = []
): PasswordStrengthEvaluation {
  const warnings: string[] = [];
  const penalties: string[] = [];

  if (!password) {
    return {
      estimatedEntropyBits: 0,
      score: 0,
      classification: 'critical',
      warnings: ['Password is empty.'],
      penalties: ['Empty password (-100)'],
    };
  }

  const lower = password.toLowerCase();
  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/\d/.test(password)) charsetSize += 10;
  if (/[^A-Za-z0-9]/.test(password)) charsetSize += 32;

  // Unique character ratio dampens repetitive strings like "aaaaaaaaaaaa"
  const uniqueChars = new Set(password.split('')).size;
  const uniquenessFactor = Math.min(1, (uniqueChars / Math.max(1, password.length)) * 1.35);

  let effectiveBits = password.length * Math.log2(Math.max(2, charsetSize)) * uniquenessFactor;

  if (COMMON_WEAK_PATTERNS.has(lower) || COMMON_WEAK_PATTERNS.has(lower.replace(/[!@#$%^&*0-9]+$/, ''))) {
    effectiveBits = Math.min(effectiveBits, 14);
    warnings.push('Matches a widely known common password pattern.');
    penalties.push('Common dictionary/breach pattern cap');
  }

  if (/(.)\1{2,}/.test(password)) {
    effectiveBits -= 10;
    warnings.push('Contains 3 or more identical consecutive characters.');
    penalties.push('Repeated character sequence (-10 bits)');
  }

  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwerty|asdfgh|zxcvbn)/i.test(password)) {
    effectiveBits -= 14;
    warnings.push('Contains predictable sequential or keyboard-walk characters.');
    penalties.push('Sequential/keyboard pattern (-14 bits)');
  }

  for (const rawHint of contextHints) {
    const cleanHint = rawHint.trim().toLowerCase();
    if (cleanHint.length >= 4 && lower.includes(cleanHint)) {
      effectiveBits -= 18;
      warnings.push('Contains account username, domain, or title substring.');
      penalties.push('Contextual identifier inclusion (-18 bits)');
      break;
    }
  }

  if (password.length < 10) {
    warnings.push('Shorter than 10 characters; vulnerable to rapid GPU cracking.');
  }

  effectiveBits = Math.max(0, Math.round(effectiveBits * 10) / 10);
  const score = Math.max(0, Math.min(100, Math.round((effectiveBits / 85) * 100)));

  let classification: PasswordStrengthEvaluation['classification'] = 'strong';
  if (effectiveBits < 32 || password.length < 8) {
    classification = 'critical';
  } else if (effectiveBits < 52 || password.length < 11) {
    classification = 'weak';
  } else if (effectiveBits < 72) {
    classification = 'moderate';
  }

  return {
    estimatedEntropyBits: effectiveBits,
    score,
    classification,
    warnings,
    penalties,
  };
}

export type HealthIssueSeverity = 'critical' | 'high' | 'medium' | 'low';
export type HealthIssueKind =
  | 'compromised'
  | 'weak'
  | 'reused'
  | 'old'
  | 'missing_url'
  | 'incomplete';

export interface VaultHealthIssue {
  id: string;
  itemId: string;
  itemTitle: string;
  kind: HealthIssueKind;
  severity: HealthIssueSeverity;
  summary: string;
  remediation: string;
  deductionPoints: number;
}

export interface VaultHealthReport {
  overallScore: number; // 0..100 deterministic & explainable
  scoreFormulaExplanation: string;
  analyzedCredentialCount: number;
  totalVaultItems: number;
  counts: {
    compromised: number;
    weak: number;
    reused: number;
    old: number;
    missingUrl: number;
    incomplete: number;
  };
  issues: VaultHealthIssue[];
}

export interface VaultItemForHealth {
  id: string;
  updatedAt: string;
  createdAt: string;
  payload: DecryptedVaultItemPayload;
}

const STALE_PASSWORD_DAYS = 180;

/**
 * Deterministic, transparent vault health analyzer across decrypted items in client memory.
 */
export function analyzeVaultHealth(
  items: VaultItemForHealth[],
  nowMs: number = Date.now()
): VaultHealthReport {
  const credentialItems = items.filter(
    (it) => it.payload.type === 'login' || it.payload.type === 'wifi' || it.payload.type === 'api'
  );

  if (credentialItems.length === 0) {
    return {
      overallScore: 100,
      scoreFormulaExplanation:
        'No credential entries require remediation yet. Add login, Wi-Fi, or API entries to evaluate vault posture.',
      analyzedCredentialCount: 0,
      totalVaultItems: items.length,
      counts: {
        compromised: 0,
        weak: 0,
        reused: 0,
        old: 0,
        missingUrl: 0,
        incomplete: 0,
      },
      issues: [],
    };
  }

  const secretFrequency = new Map<string, string[]>();
  for (const item of credentialItems) {
    const secret = extractPrimarySecret(item.payload);
    if (secret.length > 0) {
      const list = secretFrequency.get(secret) ?? [];
      list.push(item.id);
      secretFrequency.set(secret, list);
    }
  }

  const issues: VaultHealthIssue[] = [];
  let compromised = 0;
  let weak = 0;
  let reused = 0;
  let old = 0;
  let missingUrl = 0;
  let incomplete = 0;

  let totalItemScores = 0;

  for (const item of credentialItems) {
    let itemScore = 100;
    const secret = extractPrimarySecret(item.payload);
    const title = item.payload.title;

    if (!secret) {
      incomplete++;
      itemScore -= 35;
      issues.push({
        id: `${item.id}:incomplete`,
        itemId: item.id,
        itemTitle: title,
        kind: 'incomplete',
        severity: 'medium',
        summary: 'Entry is missing its primary password or secret.',
        remediation: 'Open the entry and generate or enter the missing secret.',
        deductionPoints: 35,
      });
    } else {
      // 1. Check known breach exposure (either cached from HIBP check or offline k-anonymity corpus)
      const { prefix, suffix } = sha1UpperHexForHibp(secret);
      const offlineHits = matchHibpRangeResponse(queryOfflineBreachRange(prefix), suffix);
      const recordedHits =
        item.payload.breachCheck && item.payload.breachCheck.passwordSha1Prefix === prefix
          ? item.payload.breachCheck.exposureCount
          : 0;
      const exposureCount = Math.max(offlineHits, recordedHits);

      if (exposureCount > 0) {
        compromised++;
        itemScore -= 65;
        issues.push({
          id: `${item.id}:compromised`,
          itemId: item.id,
          itemTitle: title,
          kind: 'compromised',
          severity: 'critical',
          summary: `Password appeared ${exposureCount.toLocaleString()} times in known breach datasets.`,
          remediation:
            'Generate a unique replacement password immediately on the target service and update this vault entry.',
          deductionPoints: 65,
        });
      }

      // 2. Check password strength
      const contextHints = [
        title,
        item.payload.login?.username ?? '',
        item.payload.login?.email?.split('@')[0] ?? '',
      ].filter(Boolean);
      const strength = evaluatePasswordStrength(secret, contextHints);
      if (strength.classification === 'critical' || strength.classification === 'weak') {
        weak++;
        const deduction = strength.classification === 'critical' ? 45 : 25;
        itemScore -= deduction;
        issues.push({
          id: `${item.id}:weak`,
          itemId: item.id,
          itemTitle: title,
          kind: 'weak',
          severity: strength.classification === 'critical' ? 'critical' : 'high',
          summary: `Password has low resistance (${strength.estimatedEntropyBits} bits estimated). ${strength.warnings[0] ?? ''}`.trim(),
          remediation: 'Replace with a 20+ character random password or 5+ word passphrase.',
          deductionPoints: deduction,
        });
      }

      // 3. Check password reuse across multiple entries
      const sharedIds = secretFrequency.get(secret) ?? [];
      if (sharedIds.length > 1) {
        reused++;
        itemScore -= 35;
        issues.push({
          id: `${item.id}:reused`,
          itemId: item.id,
          itemTitle: title,
          kind: 'reused',
          severity: 'high',
          summary: `Identical secret is reused across ${sharedIds.length} vault entries.`,
          remediation:
            'Assign a distinct generated password to every service so a breach on one site cannot compromise others.',
          deductionPoints: 35,
        });
      }

      // 4. Check password age
      const pwChangedIso = item.payload.login?.passwordUpdatedAt ?? item.updatedAt ?? item.createdAt;
      const ageDays = (nowMs - new Date(pwChangedIso).getTime()) / (1000 * 60 * 60 * 24);
      if (Number.isFinite(ageDays) && ageDays > STALE_PASSWORD_DAYS) {
        old++;
        itemScore -= 10;
        issues.push({
          id: `${item.id}:old`,
          itemId: item.id,
          itemTitle: title,
          kind: 'old',
          severity: 'low',
          summary: `Credential has not been rotated in ${Math.floor(ageDays)} days.`,
          remediation: 'Review whether this service warrants periodic credential rotation or MFA enrollment.',
          deductionPoints: 10,
        });
      }
    }

    // 5. Missing URL / username completeness for logins
    if (item.payload.type === 'login') {
      const urls = (item.payload.login?.urls ?? []).filter((u) => u.trim().length > 0);
      if (urls.length === 0) {
        missingUrl++;
        itemScore -= 5;
        issues.push({
          id: `${item.id}:missing_url`,
          itemId: item.id,
          itemTitle: title,
          kind: 'missing_url',
          severity: 'low',
          summary: 'Login entry has no associated website URL.',
          remediation: 'Add the canonical HTTPS origin URL to verify domain authenticity before signing in.',
          deductionPoints: 5,
        });
      }
      if (!item.payload.login?.username?.trim() && !item.payload.login?.email?.trim()) {
        incomplete++;
        itemScore -= 10;
        issues.push({
          id: `${item.id}:missing_identifier`,
          itemId: item.id,
          itemTitle: title,
          kind: 'incomplete',
          severity: 'low',
          summary: 'Login entry has neither username nor email recorded.',
          remediation: 'Record the account username or email address.',
          deductionPoints: 10,
        });
      }
    }

    totalItemScores += Math.max(0, itemScore);
  }

  const severityOrder: Record<HealthIssueSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  issues.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const overallScore = Math.round(totalItemScores / credentialItems.length);

  return {
    overallScore,
    scoreFormulaExplanation:
      'Each credential starts at 100 points and deducts deterministic risk weights: Compromised (-65), Critical Weak (-45), Reused (-35), Weak (-25), Incomplete (-10..-35), Stale >180d (-10), Missing URL (-5), floored at 0 and averaged across all credential entries.',
    analyzedCredentialCount: credentialItems.length,
    totalVaultItems: items.length,
    counts: {
      compromised,
      weak,
      reused,
      old,
      missingUrl,
      incomplete,
    },
    issues,
  };
}

function extractPrimarySecret(payload: DecryptedVaultItemPayload): string {
  if (payload.type === 'login') return payload.login?.password ?? '';
  if (payload.type === 'wifi') return payload.wifi?.password ?? '';
  if (payload.type === 'api') return payload.api?.apiSecret || payload.api?.apiKey || '';
  return '';
}
