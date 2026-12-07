import React, { useEffect, useState } from 'react';
import {
  analyzeVaultHealth,
  buildOtpAuthUri,
  generateSecret,
  generateTotpCode,
  matchHibpRangeResponse,
  parseOtpAuthUri,
  sha1UpperHexForHibp,
  type PasswordGeneratorOptions,
} from '@rampart/crypto';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  KeyRound,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import QRCode from 'qrcode';
import { apiClient } from '../api/client.js';
import type { UnlockedVaultItem } from '../crypto/keyring.js';
import { copySecretWithAutoClear } from '../utils/security-ui.js';

// ============================================================================
// 1. Advanced Cryptographic Password & Passphrase Generator View
// ============================================================================

export function PasswordGeneratorView({
  clipboardSeconds,
  onSaveToVault,
}: {
  clipboardSeconds: number;
  onSaveToVault: (generatedValue: string) => void;
}) {
  const [mode, setMode] = useState<'characters' | 'passphrase' | 'memorable'>('characters');

  // Character options
  const [length, setLength] = useState(24);
  const [uppercase, setUppercase] = useState(true);
  const [lowercase, setLowercase] = useState(true);
  const [numbers, setNumbers] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [avoidAmbiguous, setAvoidAmbiguous] = useState(true);
  const [excludedCharacters, setExcludedCharacters] = useState('');

  // Passphrase options
  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState('-');
  const [capitalizeWords, setCapitalizeWords] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  // Memorable options
  const [syllablePairs, setSyllablePairs] = useState(4);
  const [includeDigits, setIncludeDigits] = useState(true);
  const [includeSymbol, setIncludeSymbol] = useState(true);

  // In-memory-only generation history (wiped automatically on vault lock or Clear)
  const [history, setHistory] = useState<Array<{ value: string; bits: number; at: string }>>([]);
  const [copied, setCopied] = useState(false);
  const [regenNonce, setRegenNonce] = useState(0);

  let currentResult = {
    value: '',
    entropyBits: 0,
    strengthLabel: 'weak' as 'critical' | 'weak' | 'moderate' | 'strong' | 'fortress',
    explanation: '',
  };

  try {
    const opts: PasswordGeneratorOptions =
      mode === 'characters'
        ? {
            mode: 'characters',
            length,
            uppercase,
            lowercase,
            numbers,
            symbols,
            avoidAmbiguous,
            excludedCharacters,
          }
        : mode === 'passphrase'
        ? {
            mode: 'passphrase',
            wordCount,
            separator,
            capitalizeWords,
            includeNumber,
          }
        : {
            mode: 'memorable',
            syllablePairs,
            includeDigits,
            includeSymbol,
          };
    currentResult = generateSecret(opts);
  } catch (err) {
    currentResult.explanation = err instanceof Error ? err.message : 'Invalid generator configuration';
  }

  // Track non-empty generations into ephemeral in-memory history
  useEffect(() => {
    if (!currentResult.value) return;
    setHistory((prev) => {
      if (prev[0]?.value === currentResult.value) return prev;
      return [
        {
          value: currentResult.value,
          bits: currentResult.entropyBits,
          at: new Date().toLocaleTimeString(),
        },
        ...prev.slice(0, 14),
      ];
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [regenNonce, mode, length, uppercase, lowercase, numbers, symbols, avoidAmbiguous, wordCount, separator, capitalizeWords, includeNumber, syllablePairs]);

  async function handleCopy(val: string) {
    if (!val) return;
    await copySecretWithAutoClear(val, clipboardSeconds);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Cryptographic Secret Generator</h1>
        <p className="text-xs text-zinc-400 mt-1">
          Uses Web Crypto <code className="text-zinc-300">crypto.getRandomValues()</code> with unbiased
          rejection sampling. Generation history stays strictly in volatile memory and is wiped on lock.
        </p>
      </div>

      {/* Output Box */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/40 space-y-4">
        <div className="p-4 rounded bg-zinc-950 border border-zinc-800 font-mono text-base sm:text-lg text-emerald-300 break-all select-all">
          {currentResult.value || 'Select at least one valid character class'}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 uppercase">
              {currentResult.strengthLabel}
            </span>
            <span className="text-zinc-400">{currentResult.entropyBits} bits entropy</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setRegenNonce((n) => n + 1)}
              className="px-3 py-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-200 flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Regenerate</span>
            </button>
            <button
              onClick={() => handleCopy(currentResult.value)}
              disabled={!currentResult.value}
              className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy Secret'}</span>
            </button>
            <button
              onClick={() => onSaveToVault(currentResult.value)}
              disabled={!currentResult.value}
              className="px-3 py-1.5 rounded border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/10 text-xs font-medium"
            >
              Save to Vault
            </button>
          </div>
        </div>

        <p className="text-[11px] text-zinc-500">{currentResult.explanation}</p>
      </div>

      {/* Mode Switcher & Configuration */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/25 space-y-5">
        <div className="flex gap-2 border-b border-zinc-800 pb-3">
          {(['characters', 'passphrase', 'memorable'] as const).map((m) => (
            <button
              key={m}
              onClick={() => setMode(m)}
              className={`px-3 py-1.5 rounded text-xs font-medium capitalize ${
                mode === m
                  ? 'bg-zinc-100 text-zinc-950'
                  : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900'
              }`}
            >
              {m === 'characters' ? 'Random Characters' : m === 'passphrase' ? 'Diceware Passphrase' : 'Pronounceable'}
            </button>
          ))}
        </div>

        {mode === 'characters' && (
          <div className="space-y-4">
            <div>
              <div className="flex justify-between text-xs mb-1.5">
                <span className="text-zinc-300">Password Length</span>
                <span className="font-mono text-emerald-400">{length} characters</span>
              </div>
              <input
                type="range"
                min={8}
                max={128}
                value={length}
                onChange={(e) => setLength(Number(e.target.value))}
                className="w-full accent-emerald-500"
              />
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
              <label className="flex items-center gap-2 p-2.5 rounded border border-zinc-800 bg-zinc-950 cursor-pointer">
                <input
                  type="checkbox"
                  checked={uppercase}
                  onChange={(e) => setUppercase(e.target.checked)}
                />
                <span>Uppercase (A–Z)</span>
              </label>
              <label className="flex items-center gap-2 p-2.5 rounded border border-zinc-800 bg-zinc-950 cursor-pointer">
                <input
                  type="checkbox"
                  checked={lowercase}
                  onChange={(e) => setLowercase(e.target.checked)}
                />
                <span>Lowercase (a–z)</span>
              </label>
              <label className="flex items-center gap-2 p-2.5 rounded border border-zinc-800 bg-zinc-950 cursor-pointer">
                <input
                  type="checkbox"
                  checked={numbers}
                  onChange={(e) => setNumbers(e.target.checked)}
                />
                <span>Digits (0–9)</span>
              </label>
              <label className="flex items-center gap-2 p-2.5 rounded border border-zinc-800 bg-zinc-950 cursor-pointer">
                <input
                  type="checkbox"
                  checked={symbols}
                  onChange={(e) => setSymbols(e.target.checked)}
                />
                <span>Symbols (!@#$…)</span>
              </label>
              <label className="flex items-center gap-2 p-2.5 rounded border border-zinc-800 bg-zinc-950 cursor-pointer sm:col-span-2">
                <input
                  type="checkbox"
                  checked={avoidAmbiguous}
                  onChange={(e) => setAvoidAmbiguous(e.target.checked)}
                />
                <span>Avoid ambiguous characters (0, O, 1, l, I, |)</span>
              </label>
            </div>

            <div>
              <label className="block text-xs text-zinc-400 mb-1">
                Explicitly Excluded Characters
              </label>
              <input
                type="text"
                value={excludedCharacters}
                onChange={(e) => setExcludedCharacters(e.target.value)}
                placeholder="e.g., ^~<>/"
                className="w-full max-w-xs px-3 py-1.5 text-xs font-mono bg-zinc-950 border border-zinc-800 rounded"
              />
            </div>
          </div>
        )}

        {mode === 'passphrase' && (
          <div className="space-y-4">
            <div>
              <div className="flex justify-between text-xs mb-1.5">
                <span className="text-zinc-300">Word Count</span>
                <span className="font-mono text-emerald-400">{wordCount} words</span>
              </div>
              <input
                type="range"
                min={3}
                max={12}
                value={wordCount}
                onChange={(e) => setWordCount(Number(e.target.value))}
                className="w-full accent-emerald-500"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-zinc-400 mb-1">Word Separator</label>
                <input
                  type="text"
                  maxLength={3}
                  value={separator}
                  onChange={(e) => setSeparator(e.target.value)}
                  className="w-full px-3 py-1.5 font-mono bg-zinc-950 border border-zinc-800 rounded"
                />
              </div>
              <label className="flex items-center gap-2 pt-5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={capitalizeWords}
                  onChange={(e) => setCapitalizeWords(e.target.checked)}
                />
                <span>Capitalize Words</span>
              </label>
              <label className="flex items-center gap-2 pt-5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeNumber}
                  onChange={(e) => setIncludeNumber(e.target.checked)}
                />
                <span>Append Random Number</span>
              </label>
            </div>
          </div>
        )}

        {mode === 'memorable' && (
          <div className="space-y-4">
            <div>
              <div className="flex justify-between text-xs mb-1.5">
                <span className="text-zinc-300">Syllable Blocks</span>
                <span className="font-mono text-emerald-400">{syllablePairs} blocks</span>
              </div>
              <input
                type="range"
                min={2}
                max={8}
                value={syllablePairs}
                onChange={(e) => setSyllablePairs(Number(e.target.value))}
                className="w-full accent-emerald-500"
              />
            </div>
            <div className="flex gap-4 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeDigits}
                  onChange={(e) => setIncludeDigits(e.target.checked)}
                />
                <span>Include Digits</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeSymbol}
                  onChange={(e) => setIncludeSymbol(e.target.checked)}
                />
                <span>Include Symbol</span>
              </label>
            </div>
          </div>
        )}
      </div>

      {/* Volatile Session History */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/20">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-xs font-medium text-zinc-300">
            Session Generation History ({history.length} — Volatile Memory Only)
          </h3>
          {history.length > 0 && (
            <button
              onClick={() => setHistory([])}
              className="text-xs text-zinc-400 hover:text-rose-400"
            >
              Clear History
            </button>
          )}
        </div>
        <div className="space-y-1.5">
          {history.map((h, i) => (
            <div
              key={i}
              className="flex items-center justify-between gap-3 text-xs font-mono py-1.5 px-2.5 rounded bg-zinc-950 border border-zinc-800/70"
            >
              <span className="truncate text-zinc-300">{h.value}</span>
              <div className="flex items-center gap-3 shrink-0 text-zinc-500">
                <span>{h.bits}b</span>
                <span>{h.at}</span>
                <button
                  onClick={() => handleCopy(h.value)}
                  className="text-emerald-400 hover:underline"
                >
                  Copy
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 2. Password Health Center + Historical Security Trends
// ============================================================================

export function PasswordHealthCenterView({
  activeVaultId,
  items,
  onInspectItem,
}: {
  activeVaultId: string;
  items: UnlockedVaultItem[];
  onInspectItem: (itemId: string) => void;
}) {
  const activeItems = items.filter((i) => !i.deletedAt);
  const report = analyzeVaultHealth(
    activeItems.map((i) => ({
      id: i.id,
      createdAt: i.createdAt,
      updatedAt: i.updatedAt,
      payload: i.payload,
    }))
  );

  const [snapshots, setSnapshots] = useState<
    Array<{ id: string; score: number; recordedAt: string; weakCount: number; exposedCount: number }>
  >([]);
  const [savingSnapshot, setSavingSnapshot] = useState(false);

  useEffect(() => {
    apiClient
      .request<typeof snapshots>('/api/v1/security/health-snapshots')
      .then(setSnapshots)
      .catch(() => {});
  }, []);

  async function recordSnapshot() {
    setSavingSnapshot(true);
    try {
      await apiClient.request('/api/v1/security/health-snapshots', {
        method: 'POST',
        body: JSON.stringify({
          vaultId: activeVaultId,
          score: report.overallScore,
          totalItems: report.analyzedCredentialCount,
          weakCount: report.counts.weak,
          reusedCount: report.counts.reused,
          exposedCount: report.counts.compromised,
          oldCount: report.counts.old,
          incompleteCount: report.counts.incomplete,
        }),
      });
      const updated = await apiClient.request<typeof snapshots>('/api/v1/security/health-snapshots');
      setSnapshots(updated);
    } finally {
      setSavingSnapshot(false);
    }
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Password Health Center</h1>
          <p className="text-xs text-zinc-400 mt-1">
            Deterministic client-side evaluation of entropy, password reuse, breach exposure, age, and URL
            hygiene.
          </p>
        </div>
        <button
          onClick={recordSnapshot}
          disabled={savingSnapshot}
          className="px-3 py-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-200 flex items-center gap-1.5"
        >
          <Activity className="w-3.5 h-3.5 text-emerald-400" />
          <span>{savingSnapshot ? 'Recording...' : 'Record Trend Snapshot'}</span>
        </button>
      </div>

      {/* Score & Breakdown */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="md:col-span-1 p-5 rounded-lg border border-zinc-800 bg-zinc-900/40 flex flex-col justify-between">
          <div className="text-xs text-zinc-400">Overall Vault Score</div>
          <div className="my-3 flex items-baseline gap-2">
            <span
              className={`text-4xl font-semibold font-mono ${
                report.overallScore >= 85
                  ? 'text-emerald-400'
                  : report.overallScore >= 60
                  ? 'text-amber-400'
                  : 'text-rose-400'
              }`}
            >
              {report.overallScore}
            </span>
            <span className="text-sm text-zinc-500">/ 100</span>
          </div>
          <div className="text-[11px] text-zinc-500">
            Analyzed {report.analyzedCredentialCount} credential entries
          </div>
        </div>

        <div className="md:col-span-3 grid grid-cols-2 sm:grid-cols-3 gap-3">
          <MetricStat label="Compromised" value={report.counts.compromised} danger={report.counts.compromised > 0} />
          <MetricStat label="Weak Resistance" value={report.counts.weak} danger={report.counts.weak > 0} />
          <MetricStat label="Reused Secrets" value={report.counts.reused} warning={report.counts.reused > 0} />
          <MetricStat label="Older than 180d" value={report.counts.old} />
          <MetricStat label="Missing URL" value={report.counts.missingUrl} />
          <MetricStat label="Incomplete" value={report.counts.incomplete} />
        </div>
      </div>

      <div className="p-3.5 rounded border border-zinc-800/80 bg-zinc-900/20 text-xs text-zinc-400">
        <strong className="text-zinc-200">Scoring Methodology:</strong> {report.scoreFormulaExplanation}{' '}
        Passing complexity rules never guarantees immunity if a credential was phished or leaked.
      </div>

      {/* Prioritized Remediation Queue */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-zinc-200">
          Prioritized Remediation Queue ({report.issues.length})
        </h2>
        {report.issues.length === 0 ? (
          <div className="p-6 rounded border border-zinc-800 bg-zinc-900/20 text-center text-xs text-zinc-400 flex flex-col items-center gap-2">
            <CheckCircle2 className="w-6 h-6 text-emerald-400" />
            <span>No weak, reused, or known-exposed credentials detected in this vault.</span>
          </div>
        ) : (
          <div className="space-y-2">
            {report.issues.map((issue) => (
              <div
                key={issue.id}
                className="p-4 rounded border border-zinc-800 bg-zinc-900/30 flex flex-wrap items-center justify-between gap-4"
              >
                <div className="space-y-1 max-w-2xl">
                  <div className="flex items-center gap-2">
                    <span
                      className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border ${
                        issue.severity === 'critical'
                          ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                          : issue.severity === 'high'
                          ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          : 'border-zinc-700 bg-zinc-800 text-zinc-300'
                      }`}
                    >
                      {issue.severity} · -{issue.deductionPoints} pts
                    </span>
                    <span className="text-sm font-medium text-zinc-100">{issue.itemTitle}</span>
                  </div>
                  <p className="text-xs text-zinc-300">{issue.summary}</p>
                  <p className="text-[11px] text-zinc-500">Action: {issue.remediation}</p>
                </div>
                <button
                  onClick={() => onInspectItem(issue.itemId)}
                  className="px-3 py-1.5 rounded border border-zinc-700 hover:bg-zinc-800 text-xs text-zinc-200"
                >
                  Open & Remediate
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Historical Trend */}
      {snapshots.length > 0 && (
        <div className="border-t border-zinc-800 pt-5">
          <h3 className="text-xs font-medium text-zinc-300 mb-3">Historical Security Posture Trend</h3>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            {snapshots.slice(0, 5).map((s) => (
              <div key={s.id} className="p-2.5 rounded border border-zinc-800 bg-zinc-950 text-xs">
                <div className="font-mono text-base font-semibold text-zinc-100">{s.score}/100</div>
                <div className="text-[11px] text-zinc-500">
                  {new Date(s.recordedAt).toLocaleDateString()}
                </div>
                <div className="text-[10px] text-zinc-400 mt-1">
                  {s.exposedCount} exposed · {s.weakCount} weak
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function MetricStat({
  label,
  value,
  danger,
  warning,
}: {
  label: string;
  value: number;
  danger?: boolean;
  warning?: boolean;
}) {
  return (
    <div className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-900/30">
      <div className="text-[11px] text-zinc-400">{label}</div>
      <div
        className={`text-2xl font-mono font-semibold mt-1 ${
          danger ? 'text-rose-400' : warning ? 'text-amber-400' : 'text-zinc-100'
        }`}
      >
        {value}
      </div>
    </div>
  );
}

// ============================================================================
// 3. Have I Been Pwned k-Anonymity Breach Monitoring View
// ============================================================================

export function BreachMonitoringView({
  items,
  hibpOptIn,
  onToggleHibpOptIn,
  onPersistBreachCheckResult,
}: {
  items: UnlockedVaultItem[];
  hibpOptIn: boolean;
  onToggleHibpOptIn: (enabled: boolean) => Promise<void>;
  onPersistBreachCheckResult: (
    item: UnlockedVaultItem,
    result: { exposureCount: number; source: 'hibp-live' | 'offline-corpus'; prefix: string }
  ) => Promise<void>;
}) {
  const [adHocPassword, setAdHocPassword] = useState('');
  const [adHocResult, setAdHocResult] = useState<{
    count: number;
    prefix: string;
    source: string;
  } | null>(null);
  const [scanningVault, setScanningVault] = useState(false);
  const [scanSummary, setScanSummary] = useState<{
    checked: number;
    exposed: number;
    source: string;
  } | null>(null);

  async function checkSinglePasswordKAnonymity(pw: string) {
    const { prefix, suffix } = sha1UpperHexForHibp(pw);
    const rangeRes = await apiClient.request<{
      prefix: string;
      source: 'hibp-live' | 'offline-corpus';
      rangeText: string;
    }>(`/api/v1/security/hibp/range/${prefix}`);
    const count = matchHibpRangeResponse(rangeRes.rangeText, suffix);
    return { count, prefix, source: rangeRes.source };
  }

  async function handleAdHocCheck(e: React.FormEvent) {
    e.preventDefault();
    if (!adHocPassword) return;
    const res = await checkSinglePasswordKAnonymity(adHocPassword);
    setAdHocResult(res);
  }

  async function handleAuditVaultPasswords() {
    setScanningVault(true);
    let checked = 0;
    let exposed = 0;
    let lastSource = 'offline-corpus';

    try {
      const logins = items.filter((i) => !i.deletedAt && i.payload.type === 'login' && i.payload.login?.password);
      for (const item of logins) {
        const pw = item.payload.login!.password;
        const res = await checkSinglePasswordKAnonymity(pw);
        checked++;
        lastSource = res.source;
        if (res.count > 0) exposed++;
        await onPersistBreachCheckResult(item, {
          exposureCount: res.count,
          source: res.source,
          prefix: res.prefix,
        });
      }
      setScanSummary({ checked, exposed, source: lastSource });
    } finally {
      setScanningVault(false);
    }
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">
          Breach Exposure Check (k-Anonymity Range Protocol)
        </h1>
        <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
          Rampart hashes passwords locally using SHA-1 and sends only the first{' '}
          <strong className="text-zinc-200">5 hexadecimal characters</strong> of the hash. Neither your
          password nor its full hash is ever transmitted. Returned 35-character hash suffixes are matched
          exclusively in your browser.
        </p>
      </div>

      {/* Explicit Privacy Consent Card */}
      <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/35 flex items-center justify-between gap-4">
        <div>
          <div className="text-xs font-medium text-zinc-200">
            Explicit Consent for Prefix Range Queries
          </div>
          <div className="text-[11px] text-zinc-400 mt-0.5">
            Enable k-anonymity range lookups across your vault credentials. In air-gapped or firewall-restricted
            environments, Rampart transparently evaluates against its local k-anonymity breach corpus.
          </div>
        </div>
        <button
          onClick={() => onToggleHibpOptIn(!hibpOptIn)}
          className={`px-3 py-1.5 rounded text-xs font-medium shrink-0 ${
            hibpOptIn
              ? 'bg-emerald-600 text-zinc-950'
              : 'border border-zinc-700 text-zinc-300 hover:bg-zinc-800'
          }`}
        >
          {hibpOptIn ? 'Enabled' : 'Enable Checks'}
        </button>
      </div>

      {/* Vault-wide K-Anonymity Scan */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-medium text-zinc-100">Audit Stored Login Passwords</h2>
            <p className="text-xs text-zinc-400">
              Checks all unlocked login entries in the active vault and updates Password Health indicators.
            </p>
          </div>
          <button
            disabled={!hibpOptIn || scanningVault}
            onClick={handleAuditVaultPasswords}
            className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
          >
            <ShieldAlert className="w-4 h-4" />
            <span>{scanningVault ? 'Scanning k-Anonymity Ranges...' : 'Run Vault Exposure Check'}</span>
          </button>
        </div>

        {scanSummary && (
          <div className="p-3.5 rounded bg-zinc-950 border border-zinc-800 text-xs flex flex-wrap items-center justify-between gap-2">
            <div>
              Checked <strong>{scanSummary.checked}</strong> credentials:{' '}
              <strong className={scanSummary.exposed > 0 ? 'text-rose-400' : 'text-emerald-400'}>
                {scanSummary.exposed} found in known breaches
              </strong>
              .
            </div>
            <span className="font-mono text-[11px] text-zinc-400">
              Data source: {scanSummary.source === 'hibp-live' ? 'Live HIBP v3 API' : 'Local Offline Breach Corpus'}
            </span>
          </div>
        )}
      </div>

      {/* Standalone Interactive K-Anonymity Verifier */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/20 space-y-4">
        <h2 className="text-sm font-medium text-zinc-100">Test Any Candidate Password</h2>
        <form onSubmit={handleAdHocCheck} className="flex gap-2">
          <input
            type="password"
            value={adHocPassword}
            onChange={(e) => setAdHocPassword(e.target.value)}
            placeholder="Enter a candidate password to verify exposure..."
            className="flex-1 px-3 py-2 text-sm bg-zinc-950 border border-zinc-800 rounded"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded border border-zinc-700 hover:bg-zinc-800 text-xs font-medium text-zinc-100"
          >
            Verify Prefix
          </button>
        </form>

        {adHocResult && (
          <div
            className={`p-3.5 rounded border text-xs flex items-start gap-2.5 ${
              adHocResult.count > 0
                ? 'border-rose-500/35 bg-rose-500/10 text-rose-200'
                : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
            }`}
          >
            {adHocResult.count > 0 ? (
              <AlertOctagon className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            )}
            <div>
              {adHocResult.count > 0 ? (
                <p>
                  <strong>Compromised:</strong> Appeared{' '}
                  <strong>{adHocResult.count.toLocaleString()}</strong> times in breach corpora (SHA-1
                  prefix <code className="font-mono">{adHocResult.prefix}</code>, source:{' '}
                  <code className="font-mono">{adHocResult.source}</code>). Never use this password.
                </p>
              ) : (
                <p>
                  No matches found for SHA-1 prefix <code className="font-mono">{adHocResult.prefix}</code>{' '}
                  (source: <code className="font-mono">{adHocResult.source}</code>).
                </p>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ============================================================================
// 4. Dedicated Two-Factor Authenticator (RFC 6238 TOTP Vault Manager)
// ============================================================================

export function AuthenticatorManagerView({
  items,
  clipboardSeconds,
  canEdit,
  onAddTotpEntry,
  onDeleteTotpEntry,
}: {
  items: UnlockedVaultItem[];
  clipboardSeconds: number;
  canEdit: boolean;
  onAddTotpEntry: (params: {
    issuer: string;
    accountName: string;
    secret: string;
  }) => Promise<void>;
  onDeleteTotpEntry: (itemId: string) => Promise<void>;
}) {
  const [search, setSearch] = useState('');
  const [tick, setTick] = useState(Date.now());
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [qrModalUri, setQrModalUri] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');

  const [adding, setAdding] = useState(false);
  const [issuer, setIssuer] = useState('');
  const [accountName, setAccountName] = useState('');
  const [secretOrUri, setSecretOrUri] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    const t = setInterval(() => setTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!qrModalUri) {
      setQrDataUrl('');
      return;
    }
    QRCode.toDataURL(qrModalUri, { width: 220, margin: 1 }).then(setQrDataUrl).catch(() => {});
  }, [qrModalUri]);

  const totpItems = items.filter(
    (it) =>
      !it.deletedAt &&
      (it.payload.type === 'totp' || Boolean(it.payload.login?.totpUri)) &&
      (it.payload.title.toLowerCase().includes(search.toLowerCase()) ||
        (it.payload.totp?.issuer ?? '').toLowerCase().includes(search.toLowerCase()))
  );

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    try {
      let finalIssuer = issuer.trim();
      let finalAccount = accountName.trim();
      let finalSecret = secretOrUri.trim();

      if (finalSecret.startsWith('otpauth://')) {
        const parsed = parseOtpAuthUri(finalSecret);
        finalIssuer = finalIssuer || parsed.issuer || 'Service';
        finalAccount = finalAccount || parsed.accountName || 'account';
        finalSecret = parsed.secret;
      }

      // Validate RFC 6238 generation before encrypting
      generateTotpCode({ secret: finalSecret });

      await onAddTotpEntry({
        issuer: finalIssuer || 'Authenticator',
        accountName: finalAccount || 'user',
        secret: finalSecret,
      });
      setAdding(false);
      setIssuer('');
      setAccountName('');
      setSecretOrUri('');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Invalid Base32 TOTP secret or otpauth URI');
    }
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">RFC 6238 Authenticator Vault</h1>
          <p className="text-xs text-zinc-400 mt-1">
            End-to-end encrypted TOTP seeds for your external accounts (distinct from Rampart’s own login
            MFA in Security Settings).
          </p>
        </div>
        {canEdit && (
          <button
            onClick={() => setAdding(!adding)}
            className="px-3.5 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Authenticator Seed</span>
          </button>
        )}
      </div>

      {adding && (
        <form
          onSubmit={handleCreate}
          className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/40 space-y-4"
        >
          <div className="text-xs font-medium text-zinc-200">
            Provision New Encrypted TOTP Account
          </div>
          {formError && (
            <div className="p-2.5 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300">
              {formError}
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              type="text"
              placeholder="Issuer (e.g., GitHub)"
              value={issuer}
              onChange={(e) => setIssuer(e.target.value)}
              className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            />
            <input
              type="text"
              placeholder="Account (e.g., dev@org.com)"
              value={accountName}
              onChange={(e) => setAccountName(e.target.value)}
              className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            />
            <input
              type="text"
              required
              placeholder="Base32 Secret or otpauth://totp/..."
              value={secretOrUri}
              onChange={(e) => setSecretOrUri(e.target.value)}
              className="px-3 py-2 text-xs font-mono bg-zinc-950 border border-zinc-800 rounded"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setAdding(false)}
              className="px-3 py-1.5 rounded border border-zinc-800 text-xs text-zinc-400"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-3.5 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium"
            >
              Encrypt & Store Seed
            </button>
          </div>
        </form>
      )}

      <div className="relative max-w-sm">
        <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-2.5" />
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter authenticators..."
          className="w-full pl-8 pr-3 py-1.5 text-xs bg-zinc-900 border border-zinc-800 rounded"
        />
      </div>

      {totpItems.length === 0 ? (
        <div className="p-8 rounded-lg border border-zinc-800/80 bg-zinc-900/20 text-center text-xs text-zinc-400">
          No TOTP seeds stored in this vault yet. Add a Base32 secret or <code className="text-zinc-300">otpauth://</code> URI above.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {totpItems.map((item) => {
            let codeRes: { code: string; remainingSeconds: number; period: number } | null = null;
            let uriForQr = '';
            try {
              if (item.payload.totp) {
                codeRes = generateTotpCode(item.payload.totp, tick);
                uriForQr = buildOtpAuthUri(item.payload.totp);
              } else if (item.payload.login?.totpUri) {
                const parsed = parseOtpAuthUri(item.payload.login.totpUri);
                codeRes = generateTotpCode(parsed, tick);
                uriForQr = item.payload.login.totpUri;
              }
            } catch {
              codeRes = null;
            }

            if (!codeRes) return null;

            return (
              <div
                key={item.id}
                className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/35 flex items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <div className="text-xs font-medium text-zinc-200 truncate">{item.payload.title}</div>
                  <div className="text-[11px] text-zinc-500 truncate">
                    {item.payload.totp?.accountName || item.payload.login?.username || ''}
                  </div>
                  <div className="text-2xl font-mono font-semibold tracking-widest text-emerald-400 mt-2">
                    {codeRes.code.slice(0, 3)} {codeRes.code.slice(3)}
                  </div>
                </div>

                <div className="flex flex-col items-end gap-2 shrink-0">
                  <div className="flex items-center gap-1 text-xs font-mono text-zinc-400">
                    <Clock className="w-3.5 h-3.5 text-emerald-400" />
                    <span>{codeRes.remainingSeconds}s</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={async () => {
                        await copySecretWithAutoClear(codeRes!.code, clipboardSeconds);
                        setCopiedId(item.id);
                        setTimeout(() => setCopiedId(null), 1500);
                      }}
                      className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-100 flex items-center gap-1"
                    >
                      {copiedId === item.id ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                      <span>{copiedId === item.id ? 'Copied' : 'Copy'}</span>
                    </button>
                    {uriForQr && (
                      <button
                        onClick={() => setQrModalUri(uriForQr)}
                        title="Show Provisioning QR"
                        className="p-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-zinc-300"
                      >
                        <QrCode className="w-3.5 h-3.5" />
                      </button>
                    )}
                    {canEdit && item.payload.type === 'totp' && (
                      <button
                        onClick={() => onDeleteTotpEntry(item.id)}
                        title="Move to Trash"
                        className="p-1.5 rounded border border-zinc-800 hover:text-rose-400 text-zinc-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {qrModalUri && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="p-6 rounded-lg border border-zinc-800 bg-zinc-950 max-w-xs w-full text-center space-y-4">
            <h3 className="text-sm font-semibold text-zinc-100">Scan Provisioning QR</h3>
            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt="TOTP Provisioning QR"
                className="mx-auto rounded border border-zinc-800"
              />
            )}
            <p className="text-[11px] text-zinc-400">
              Contains your secret key. Ensure no bystanders or cameras can view your screen.
            </p>
            <button
              onClick={() => setQrModalUri(null)}
              className="w-full py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-100"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
