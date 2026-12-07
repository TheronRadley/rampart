import React, { useEffect, useState } from 'react';
import {
  evaluatePasswordStrength,
  generateSecret,
  generateTotpCode,
  parseOtpAuthUri,
} from '@rampart/crypto';
import type {
  CustomField,
  DecryptedVaultItemPayload,
  VaultItemType,
} from '@rampart/shared';
import {
  Check,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  History,
  Key,
  Paperclip,
  Pin,
  Plus,
  RefreshCw,
  Share2,
  Star,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type { UnlockedFolder, UnlockedVaultItem } from '../crypto/keyring.js';
import { copySecretWithAutoClear, formatBytes, formatRelativeDate, getSafeExternalUrl } from '../utils/security-ui.js';

export const ITEM_TYPE_LABELS: Record<VaultItemType, string> = {
  login: 'Login Credential',
  note: 'Secure Note',
  card: 'Payment Card',
  identity: 'Personal Identity',
  document: 'Sensitive Document',
  wifi: 'Wi-Fi Network',
  license: 'Software License',
  ssh: 'SSH Keypair',
  api: 'API Credential',
  totp: 'TOTP Authenticator',
  custom: 'Custom Record',
};

export function createEmptyPayloadForType(type: VaultItemType): DecryptedVaultItemPayload {
  const base: DecryptedVaultItemPayload = {
    schemaVersion: 1,
    type,
    title: '',
    category: 'General',
    tags: [],
    notes: '',
    customFields: [],
  };

  switch (type) {
    case 'login':
      base.login = {
        username: '',
        email: '',
        password: '',
        urls: [''],
        passwordUpdatedAt: new Date().toISOString(),
        passwordHistory: [],
      };
      break;
    case 'note':
      base.note = {
        content: '',
        format: 'markdown',
        revisions: [],
      };
      break;
    case 'card':
      base.card = {
        cardholderName: '',
        brand: '',
        cardNumber: '',
        expiryMonth: '',
        expiryYear: '',
        cvv: '',
        pin: '',
        billingAddress: '',
        bankAccountIban: '',
        routingNumber: '',
      };
      break;
    case 'identity':
      base.identity = {
        firstName: '',
        middleName: '',
        lastName: '',
        dateOfBirth: '',
        email: '',
        phone: '',
        addressLine1: '',
        addressLine2: '',
        city: '',
        stateOrProvince: '',
        postalCode: '',
        country: '',
        nationalIdNumber: '',
        passportNumber: '',
        driversLicense: '',
        insurancePolicyNumber: '',
        membershipId: '',
      };
      break;
    case 'document':
      base.document = {
        documentType: '',
        documentNumber: '',
        issuingAuthority: '',
        issueDate: '',
        expiryDate: '',
        sensitiveText: '',
      };
      break;
    case 'wifi':
      base.wifi = {
        ssid: '',
        password: '',
        securityType: 'WPA3',
        hiddenSsid: false,
        routerAdminUrl: '',
      };
      break;
    case 'license':
      base.license = {
        softwareName: '',
        licenseKey: '',
        licensedTo: '',
        vendorUrl: '',
        purchaseDate: '',
        expiryDate: '',
      };
      break;
    case 'ssh':
      base.ssh = {
        privateKey: '',
        publicKey: '',
        passphrase: '',
        keyType: 'ed25519',
        fingerprint: '',
        host: '',
        port: '22',
        username: '',
      };
      break;
    case 'api':
      base.api = {
        provider: '',
        apiKey: '',
        apiSecret: '',
        endpointUrl: '',
        environment: 'production',
        scopes: [],
        expiresAt: '',
      };
      break;
    case 'totp':
      base.totp = {
        issuer: '',
        accountName: '',
        secret: '',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
      };
      break;
    case 'custom':
      base.custom = {
        recordSchemaName: 'Custom Record',
        summary: '',
      };
      break;
  }
  return base;
}

export interface DecryptedAttachmentSummary {
  id: string;
  sizeBytes: number;
  createdAt: string;
  filename: string;
  mimeType: string;
  sha256Hex: string;
}

export function VaultItemInspector({
  item,
  folders,
  canEdit,
  clipboardSeconds,
  attachments,
  onEdit,
  onToggleFavorite,
  onTogglePin,
  onShare,
  onSoftDelete,
  onRestore,
  onPermanentDelete,
  onUploadAttachment,
  onDownloadAttachment,
  onDeleteAttachment,
}: {
  item: UnlockedVaultItem;
  folders: UnlockedFolder[];
  canEdit: boolean;
  clipboardSeconds: number;
  attachments: DecryptedAttachmentSummary[];
  onEdit: () => void;
  onToggleFavorite: () => void;
  onTogglePin: () => void;
  onShare: () => void;
  onSoftDelete: () => void;
  onRestore: () => void;
  onPermanentDelete: () => void;
  onUploadAttachment: (file: File) => Promise<void>;
  onDownloadAttachment: (attachmentId: string) => Promise<void>;
  onDeleteAttachment: (attachmentId: string) => Promise<void>;
}) {
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [uploadingFile, setUploadingFile] = useState(false);
  const [tick, setTick] = useState(Date.now());

  const { payload } = item;

  useEffect(() => {
    setRevealedSecrets({});
    setShowHistory(false);
  }, [item.id]);

  // Live 1s timer for TOTP codes
  const hasTotp = Boolean(payload.totp?.secret || payload.login?.totpUri);
  useEffect(() => {
    if (!hasTotp) return;
    const t = setInterval(() => setTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, [hasTotp]);

  async function handleCopy(key: string, value: string) {
    await copySecretWithAutoClear(value, clipboardSeconds);
    setCopiedField(key);
    setTimeout(() => setCopiedField(null), 1800);
  }

  function toggleReveal(key: string) {
    setRevealedSecrets((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  const folderName = folders.find((f) => f.id === item.folderId)?.metadata.name ?? 'Unfiled';

  // Compute live TOTP if configured
  let liveTotp: { code: string; remainingSeconds: number; period: number } | null = null;
  try {
    if (payload.totp?.secret) {
      liveTotp = generateTotpCode(payload.totp, tick);
    } else if (payload.login?.totpUri) {
      const cfg = parseOtpAuthUri(payload.login.totpUri);
      liveTotp = generateTotpCode(cfg, tick);
    }
  } catch {
    liveTotp = null;
  }

  return (
    <div className="h-full flex flex-col bg-zinc-950">
      {/* Top Action Bar */}
      <div className="px-6 py-4 border-b border-zinc-800/80 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-400 uppercase tracking-wider">
            <span>{ITEM_TYPE_LABELS[payload.type]}</span>
            <span>·</span>
            <span>Rev {item.revision}</span>
            <span>·</span>
            <span>{folderName}</span>
          </div>
          <h2 className="text-lg font-semibold text-zinc-100 mt-0.5 flex items-center gap-2">
            <span>{payload.title}</span>
            {item.deletedAt && (
              <span className="text-[11px] px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                In Trash
              </span>
            )}
          </h2>
        </div>

        <div className="flex items-center gap-1.5">
          {!item.deletedAt ? (
            <>
              <button
                onClick={onToggleFavorite}
                title="Toggle Favorite"
                className={`p-2 rounded border transition-colors ${
                  item.isFavorite
                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-400'
                    : 'border-zinc-800 hover:bg-zinc-900 text-zinc-400'
                }`}
              >
                <Star className="w-4 h-4" />
              </button>
              <button
                onClick={onTogglePin}
                title="Pin to top"
                className={`p-2 rounded border transition-colors ${
                  item.isPinned
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                    : 'border-zinc-800 hover:bg-zinc-900 text-zinc-400'
                }`}
              >
                <Pin className="w-4 h-4" />
              </button>
              {canEdit && (
                <button
                  onClick={onShare}
                  className="px-3 py-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-200 flex items-center gap-1.5"
                >
                  <Share2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Share</span>
                </button>
              )}
              {canEdit && (
                <button
                  onClick={onEdit}
                  className="px-3 py-1.5 rounded bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-medium"
                >
                  Edit
                </button>
              )}
              {canEdit && (
                <button
                  onClick={onSoftDelete}
                  title="Move to Trash"
                  className="p-2 rounded border border-zinc-800 hover:border-rose-500/40 hover:text-rose-400 text-zinc-400"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </>
          ) : (
            <>
              <button
                onClick={onRestore}
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium"
              >
                Restore Entry
              </button>
              <button
                onClick={() => {
                  if (window.confirm('Permanently destroy this encrypted entry? This cannot be undone.')) {
                    onPermanentDelete();
                  }
                }}
                className="px-3 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white text-xs font-medium"
              >
                Erase Permanently
              </button>
            </>
          )}
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-6 space-y-6">
        {/* Live TOTP Widget if present */}
        {liveTotp && (
          <div className="p-4 rounded-md border border-emerald-500/25 bg-emerald-500/5 flex items-center justify-between">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
                RFC 6238 One-Time Code
              </div>
              <div className="text-2xl font-mono tracking-widest font-semibold text-zinc-100 mt-0.5">
                {liveTotp.code.slice(0, 3)} {liveTotp.code.slice(3)}
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="text-xs font-mono text-zinc-400 flex items-center gap-1">
                <Clock className="w-3.5 h-3.5 text-emerald-400" />
                <span>{liveTotp.remainingSeconds}s</span>
              </div>
              <button
                onClick={() => handleCopy('totp', liveTotp!.code)}
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium flex items-center gap-1"
              >
                {copiedField === 'totp' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedField === 'totp' ? 'Copied' : 'Copy Code'}</span>
              </button>
            </div>
          </div>
        )}

        {/* Type-specific structured fields */}
        <div className="space-y-3">
          {payload.type === 'login' && payload.login && (
            <>
              {payload.login.username && (
                <FieldRow
                  label="Username"
                  value={payload.login.username}
                  copied={copiedField === 'username'}
                  onCopy={() => handleCopy('username', payload.login!.username)}
                />
              )}
              {payload.login.email && (
                <FieldRow
                  label="Email"
                  value={payload.login.email}
                  copied={copiedField === 'email'}
                  onCopy={() => handleCopy('email', payload.login!.email)}
                />
              )}
              {payload.login.password && (
                <SecretFieldRow
                  label="Password"
                  value={payload.login.password}
                  revealed={Boolean(revealedSecrets['pw'])}
                  onToggleReveal={() => toggleReveal('pw')}
                  copied={copiedField === 'pw'}
                  onCopy={() => handleCopy('pw', payload.login!.password)}
                />
              )}
              {payload.login.urls.filter(Boolean).map((u, idx) => {
                const safeHref = getSafeExternalUrl(u);
                return (
                  <div
                    key={idx}
                    className="p-3 rounded border border-zinc-800/90 bg-zinc-900/30 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-[11px] text-zinc-400">Website URL #{idx + 1}</div>
                      <div className="text-sm font-mono text-zinc-200 truncate">{u}</div>
                    </div>
                    {safeHref && (
                      <a
                        href={safeHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-2.5 py-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-300 flex items-center gap-1 shrink-0"
                      >
                        <span>Open</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                );
              })}

              {payload.login.passwordHistory.length > 0 && (
                <div className="border border-zinc-800/80 rounded p-3 bg-zinc-900/20">
                  <button
                    type="button"
                    onClick={() => setShowHistory(!showHistory)}
                    className="flex items-center gap-2 text-xs text-zinc-300 hover:text-zinc-100"
                  >
                    <History className="w-3.5 h-3.5 text-zinc-400" />
                    <span>
                      Previous Password History ({payload.login.passwordHistory.length})
                    </span>
                  </button>
                  {showHistory && (
                    <div className="mt-3 space-y-2 border-t border-zinc-800 pt-2">
                      {payload.login.passwordHistory.map((h, i) => (
                        <div
                          key={i}
                          className="flex items-center justify-between text-xs font-mono text-zinc-400"
                        >
                          <span>
                            {revealedSecrets[`hist_${i}`] ? h.value : '••••••••••••••••'} (
                            {new Date(h.changedAt).toLocaleDateString()})
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              onClick={() => toggleReveal(`hist_${i}`)}
                              className="px-2 py-0.5 rounded border border-zinc-800 hover:text-zinc-200"
                            >
                              {revealedSecrets[`hist_${i}`] ? 'Hide' : 'Show'}
                            </button>
                            <button
                              onClick={() => handleCopy(`hist_${i}`, h.value)}
                              className="px-2 py-0.5 rounded border border-zinc-800 hover:text-zinc-200"
                            >
                              {copiedField === `hist_${i}` ? 'Copied' : 'Copy'}
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {payload.type === 'note' && payload.note && (
            <div className="border border-zinc-800 rounded-md bg-zinc-900/30 p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-mono uppercase text-zinc-400">
                  Format: {payload.note.format}
                </span>
                <button
                  onClick={() => handleCopy('note_body', payload.note!.content)}
                  className="text-xs text-emerald-400 hover:underline"
                >
                  {copiedField === 'note_body' ? 'Copied Note' : 'Copy Content'}
                </button>
              </div>
              <pre className="text-sm font-mono text-zinc-200 whitespace-pre-wrap leading-relaxed">
                {payload.note.content || '(Empty note)'}
              </pre>
            </div>
          )}

          {payload.type === 'card' && payload.card && (
            <>
              {payload.card.cardholderName && (
                <FieldRow
                  label="Cardholder Name"
                  value={payload.card.cardholderName}
                  copied={copiedField === 'ch'}
                  onCopy={() => handleCopy('ch', payload.card!.cardholderName)}
                />
              )}
              {payload.card.cardNumber && (
                <SecretFieldRow
                  label={`Card Number (${payload.card.brand || 'Card'})`}
                  value={payload.card.cardNumber}
                  revealed={Boolean(revealedSecrets['card_num'])}
                  onToggleReveal={() => toggleReveal('card_num')}
                  copied={copiedField === 'card_num'}
                  onCopy={() => handleCopy('card_num', payload.card!.cardNumber)}
                />
              )}
              {(payload.card.expiryMonth || payload.card.expiryYear) && (
                <FieldRow
                  label="Expiration"
                  value={`${payload.card.expiryMonth}/${payload.card.expiryYear}`}
                  copied={copiedField === 'exp'}
                  onCopy={() =>
                    handleCopy('exp', `${payload.card!.expiryMonth}/${payload.card!.expiryYear}`)
                  }
                />
              )}
              {payload.card.cvv && (
                <SecretFieldRow
                  label="Security Code (CVV)"
                  value={payload.card.cvv}
                  revealed={Boolean(revealedSecrets['cvv'])}
                  onToggleReveal={() => toggleReveal('cvv')}
                  copied={copiedField === 'cvv'}
                  onCopy={() => handleCopy('cvv', payload.card!.cvv)}
                />
              )}
              {payload.card.bankAccountIban && (
                <SecretFieldRow
                  label="IBAN / Account Number"
                  value={payload.card.bankAccountIban}
                  revealed={Boolean(revealedSecrets['iban'])}
                  onToggleReveal={() => toggleReveal('iban')}
                  copied={copiedField === 'iban'}
                  onCopy={() => handleCopy('iban', payload.card!.bankAccountIban)}
                />
              )}
            </>
          )}

          {payload.type === 'identity' && payload.identity && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <FieldRow
                label="Full Name"
                value={[
                  payload.identity.firstName,
                  payload.identity.middleName,
                  payload.identity.lastName,
                ]
                  .filter(Boolean)
                  .join(' ')}
                copied={copiedField === 'id_name'}
                onCopy={() =>
                  handleCopy(
                    'id_name',
                    [payload.identity!.firstName, payload.identity!.lastName]
                      .filter(Boolean)
                      .join(' ')
                  )
                }
              />
              {payload.identity.email && (
                <FieldRow
                  label="Email"
                  value={payload.identity.email}
                  copied={copiedField === 'id_email'}
                  onCopy={() => handleCopy('id_email', payload.identity!.email)}
                />
              )}
              {payload.identity.phone && (
                <FieldRow
                  label="Phone"
                  value={payload.identity.phone}
                  copied={copiedField === 'id_phone'}
                  onCopy={() => handleCopy('id_phone', payload.identity!.phone)}
                />
              )}
              {payload.identity.passportNumber && (
                <SecretFieldRow
                  label="Passport Number"
                  value={payload.identity.passportNumber}
                  revealed={Boolean(revealedSecrets['passport'])}
                  onToggleReveal={() => toggleReveal('passport')}
                  copied={copiedField === 'passport'}
                  onCopy={() => handleCopy('passport', payload.identity!.passportNumber)}
                />
              )}
              {payload.identity.nationalIdNumber && (
                <SecretFieldRow
                  label="National ID / SSN"
                  value={payload.identity.nationalIdNumber}
                  revealed={Boolean(revealedSecrets['nid'])}
                  onToggleReveal={() => toggleReveal('nid')}
                  copied={copiedField === 'nid'}
                  onCopy={() => handleCopy('nid', payload.identity!.nationalIdNumber)}
                />
              )}
              {payload.identity.addressLine1 && (
                <FieldRow
                  label="Address"
                  value={`${payload.identity.addressLine1}, ${payload.identity.city} ${payload.identity.postalCode} ${payload.identity.country}`}
                  copied={copiedField === 'addr'}
                  onCopy={() => handleCopy('addr', payload.identity!.addressLine1)}
                />
              )}
            </div>
          )}

          {payload.type === 'wifi' && payload.wifi && (
            <>
              <FieldRow
                label={`Network SSID (${payload.wifi.securityType})`}
                value={payload.wifi.ssid}
                copied={copiedField === 'ssid'}
                onCopy={() => handleCopy('ssid', payload.wifi!.ssid)}
              />
              <SecretFieldRow
                label="Wi-Fi Pre-Shared Key"
                value={payload.wifi.password}
                revealed={Boolean(revealedSecrets['wifi_pw'])}
                onToggleReveal={() => toggleReveal('wifi_pw')}
                copied={copiedField === 'wifi_pw'}
                onCopy={() => handleCopy('wifi_pw', payload.wifi!.password)}
              />
            </>
          )}

          {payload.type === 'ssh' && payload.ssh && (
            <>
              <FieldRow
                label="SSH Target"
                value={`${payload.ssh.username || 'root'}@${payload.ssh.host}:${payload.ssh.port}`}
                copied={copiedField === 'ssh_host'}
                onCopy={() =>
                  handleCopy(
                    'ssh_host',
                    `ssh -p ${payload.ssh!.port} ${payload.ssh!.username}@${payload.ssh!.host}`
                  )
                }
              />
              {payload.ssh.publicKey && (
                <FieldRow
                  label="Public Key"
                  value={payload.ssh.publicKey}
                  copied={copiedField === 'ssh_pub'}
                  onCopy={() => handleCopy('ssh_pub', payload.ssh!.publicKey)}
                />
              )}
              {payload.ssh.privateKey && (
                <SecretFieldRow
                  label="Private Key (PEM / OpenSSH)"
                  value={payload.ssh.privateKey}
                  revealed={Boolean(revealedSecrets['ssh_priv'])}
                  onToggleReveal={() => toggleReveal('ssh_priv')}
                  copied={copiedField === 'ssh_priv'}
                  onCopy={() => handleCopy('ssh_priv', payload.ssh!.privateKey)}
                />
              )}
            </>
          )}

          {payload.type === 'api' && payload.api && (
            <>
              <FieldRow
                label={`Provider (${payload.api.environment})`}
                value={payload.api.provider}
                copied={copiedField === 'api_prov'}
                onCopy={() => handleCopy('api_prov', payload.api!.provider)}
              />
              {payload.api.apiKey && (
                <SecretFieldRow
                  label="API Key / Client ID"
                  value={payload.api.apiKey}
                  revealed={Boolean(revealedSecrets['api_k'])}
                  onToggleReveal={() => toggleReveal('api_k')}
                  copied={copiedField === 'api_k'}
                  onCopy={() => handleCopy('api_k', payload.api!.apiKey)}
                />
              )}
              {payload.api.apiSecret && (
                <SecretFieldRow
                  label="API Secret / Bearer Token"
                  value={payload.api.apiSecret}
                  revealed={Boolean(revealedSecrets['api_s'])}
                  onToggleReveal={() => toggleReveal('api_s')}
                  copied={copiedField === 'api_s'}
                  onCopy={() => handleCopy('api_s', payload.api!.apiSecret)}
                />
              )}
            </>
          )}

          {payload.type === 'license' && payload.license && (
            <>
              <FieldRow
                label="Software"
                value={payload.license.softwareName}
                copied={copiedField === 'lic_sw'}
                onCopy={() => handleCopy('lic_sw', payload.license!.softwareName)}
              />
              <SecretFieldRow
                label="Product / License Key"
                value={payload.license.licenseKey}
                revealed={Boolean(revealedSecrets['lic_k'])}
                onToggleReveal={() => toggleReveal('lic_k')}
                copied={copiedField === 'lic_k'}
                onCopy={() => handleCopy('lic_k', payload.license!.licenseKey)}
              />
            </>
          )}

          {payload.type === 'document' && payload.document && (
            <>
              <FieldRow
                label="Document Type & Number"
                value={`${payload.document.documentType} — ${payload.document.documentNumber}`}
                copied={copiedField === 'doc_num'}
                onCopy={() => handleCopy('doc_num', payload.document!.documentNumber)}
              />
              {payload.document.sensitiveText && (
                <SecretFieldRow
                  label="Encrypted Document Contents"
                  value={payload.document.sensitiveText}
                  revealed={Boolean(revealedSecrets['doc_txt'])}
                  onToggleReveal={() => toggleReveal('doc_txt')}
                  copied={copiedField === 'doc_txt'}
                  onCopy={() => handleCopy('doc_txt', payload.document!.sensitiveText)}
                />
              )}
            </>
          )}

          {payload.type === 'custom' && payload.custom && (
            <FieldRow
              label={payload.custom.recordSchemaName || 'Record Summary'}
              value={payload.custom.summary}
              copied={copiedField === 'cust_sum'}
              onCopy={() => handleCopy('cust_sum', payload.custom!.summary)}
            />
          )}
        </div>

        {/* Custom Fields */}
        {payload.customFields.length > 0 && (
          <div className="space-y-2 border-t border-zinc-800/80 pt-4">
            <div className="text-xs font-medium text-zinc-400">Custom Fields</div>
            {payload.customFields.map((cf) =>
              cf.kind === 'hidden' ? (
                <SecretFieldRow
                  key={cf.id}
                  label={cf.label}
                  value={cf.value}
                  revealed={Boolean(revealedSecrets[`cf_${cf.id}`])}
                  onToggleReveal={() => toggleReveal(`cf_${cf.id}`)}
                  copied={copiedField === `cf_${cf.id}`}
                  onCopy={() => handleCopy(`cf_${cf.id}`, cf.value)}
                />
              ) : (
                <FieldRow
                  key={cf.id}
                  label={cf.label}
                  value={cf.value}
                  copied={copiedField === `cf_${cf.id}`}
                  onCopy={() => handleCopy(`cf_${cf.id}`, cf.value)}
                />
              )
            )}
          </div>
        )}

        {/* Notes */}
        {payload.notes && (
          <div className="border-t border-zinc-800/80 pt-4">
            <div className="text-xs font-medium text-zinc-400 mb-1.5">Notes</div>
            <p className="text-sm text-zinc-300 whitespace-pre-wrap bg-zinc-900/30 border border-zinc-800/80 rounded p-3">
              {payload.notes}
            </p>
          </div>
        )}

        {/* Tags */}
        {payload.tags.length > 0 && (
          <div className="flex flex-wrap gap-1.5 pt-1">
            {payload.tags.map((tag) => (
              <span
                key={tag}
                className="text-[11px] font-mono px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300"
              >
                #{tag}
              </span>
            ))}
          </div>
        )}

        {/* Encrypted File Attachments Section */}
        <div className="border-t border-zinc-800/80 pt-4">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-xs font-medium text-zinc-300">
              <Paperclip className="w-3.5 h-3.5 text-emerald-400" />
              <span>End-to-End Encrypted Attachments ({attachments.length})</span>
            </div>
            {canEdit && !item.deletedAt && (
              <label className="px-2.5 py-1 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-200 cursor-pointer flex items-center gap-1.5">
                <Upload className="w-3.5 h-3.5 text-emerald-400" />
                <span>{uploadingFile ? 'Encrypting...' : 'Attach File'}</span>
                <input
                  type="file"
                  className="hidden"
                  disabled={uploadingFile}
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    setUploadingFile(true);
                    try {
                      await onUploadAttachment(f);
                    } finally {
                      setUploadingFile(false);
                      e.target.value = '';
                    }
                  }}
                />
              </label>
            )}
          </div>

          {attachments.length === 0 ? (
            <p className="text-xs text-zinc-500">
              No encrypted files attached. Files are encrypted client-side with a unique AES-256-GCM key
              and SHA-256 integrity digest before upload.
            </p>
          ) : (
            <div className="space-y-2">
              {attachments.map((att) => (
                <div
                  key={att.id}
                  className="p-2.5 rounded border border-zinc-800 bg-zinc-900/30 flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <FileText className="w-4 h-4 text-zinc-400 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-zinc-200 truncate">{att.filename}</div>
                      <div className="text-[11px] font-mono text-zinc-500 truncate">
                        {formatBytes(att.sizeBytes)} · SHA-256 {att.sha256Hex.slice(0, 12)}…
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      onClick={() => onDownloadAttachment(att.id)}
                      className="px-2.5 py-1 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-200 flex items-center gap-1"
                    >
                      <Download className="w-3 h-3" />
                      <span>Decrypt</span>
                    </button>
                    {canEdit && (
                      <button
                        onClick={() => onDeleteAttachment(att.id)}
                        className="p-1 rounded text-zinc-500 hover:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Metadata Timestamps */}
        <div className="border-t border-zinc-800/80 pt-4 text-[11px] font-mono text-zinc-500 flex flex-wrap gap-x-6 gap-y-1">
          <span>Created: {new Date(item.createdAt).toLocaleString()}</span>
          <span>Updated: {new Date(item.updatedAt).toLocaleString()}</span>
          <span>Last Accessed: {formatRelativeDate(item.lastAccessedAt)}</span>
        </div>
      </div>
    </div>
  );
}

function FieldRow({
  label,
  value,
  copied,
  onCopy,
}: {
  label: string;
  value: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="p-3 rounded border border-zinc-800/90 bg-zinc-900/30 flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-[11px] text-zinc-400">{label}</div>
        <div className="text-sm text-zinc-100 font-mono break-all mt-0.5">{value}</div>
      </div>
      <button
        type="button"
        onClick={onCopy}
        className="px-2.5 py-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-300 flex items-center gap-1 shrink-0"
      >
        {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
        <span>{copied ? 'Copied' : 'Copy'}</span>
      </button>
    </div>
  );
}

function SecretFieldRow({
  label,
  value,
  revealed,
  onToggleReveal,
  copied,
  onCopy,
}: {
  label: string;
  value: string;
  revealed: boolean;
  onToggleReveal: () => void;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="p-3 rounded border border-zinc-800/90 bg-zinc-900/30 flex items-center justify-between gap-3">
      <div className="min-w-0 flex-1">
        <div className="text-[11px] text-zinc-400">{label}</div>
        <div className="text-sm text-zinc-100 font-mono break-all mt-0.5">
          {revealed ? value : '••••••••••••••••••••••••'}
        </div>
      </div>
      <div className="flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          onClick={onToggleReveal}
          className="p-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-zinc-300"
          aria-label={revealed ? 'Hide secret' : 'Reveal secret'}
        >
          {revealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          onClick={onCopy}
          className="px-2.5 py-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-xs text-zinc-300 flex items-center gap-1"
        >
          {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
    </div>
  );
}

/**
 * Modal / Drawer for Creating or Editing any of the 11 Encrypted Vault Item Types.
 */
export function VaultItemEditorModal({
  initialItem,
  initialType,
  folders,
  onSave,
  onCancel,
}: {
  initialItem: UnlockedVaultItem | null;
  initialType?: VaultItemType;
  folders: UnlockedFolder[];
  onSave: (
    payload: DecryptedVaultItemPayload,
    folderId: string | null,
    isFavorite: boolean
  ) => Promise<void>;
  onCancel: () => void;
}) {
  const [draft, setDraft] = useState<DecryptedVaultItemPayload>(() =>
    initialItem
      ? structuredClone(initialItem.payload)
      : createEmptyPayloadForType(initialType ?? 'login')
  );
  const [folderId, setFolderId] = useState<string | null>(initialItem?.folderId ?? null);
  const [isFavorite, setIsFavorite] = useState<boolean>(initialItem?.isFavorite ?? false);
  const [tagsText, setTagsText] = useState<string>((initialItem?.payload.tags ?? []).join(', '));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function switchType(nextType: VaultItemType) {
    const fresh = createEmptyPayloadForType(nextType);
    fresh.title = draft.title;
    fresh.category = draft.category;
    fresh.notes = draft.notes;
    fresh.customFields = draft.customFields;
    setDraft(fresh);
  }

  function handleQuickGeneratePassword() {
    const generated = generateSecret({
      mode: 'characters',
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      avoidAmbiguous: true,
    }).value;

    if (draft.type === 'login' && draft.login) {
      setDraft({
        ...draft,
        login: { ...draft.login, password: generated },
      });
    } else if (draft.type === 'wifi' && draft.wifi) {
      setDraft({
        ...draft,
        wifi: { ...draft.wifi, password: generated },
      });
    } else if (draft.type === 'api' && draft.api) {
      setDraft({
        ...draft,
        api: { ...draft.api, apiSecret: generated },
      });
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!draft.title.trim()) {
      setError('Title is required.');
      return;
    }

    setSaving(true);
    setError(null);
    try {
      const nextPayload: DecryptedVaultItemPayload = {
        ...draft,
        title: draft.title.trim(),
        tags: tagsText
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
      };

      // Automatically record password history & timestamp when rotating a login password
      if (
        initialItem &&
        initialItem.payload.type === 'login' &&
        nextPayload.type === 'login' &&
        initialItem.payload.login?.password &&
        nextPayload.login &&
        initialItem.payload.login.password !== nextPayload.login.password
      ) {
        nextPayload.login.passwordHistory = [
          {
            value: initialItem.payload.login.password,
            changedAt: new Date().toISOString(),
          },
          ...(initialItem.payload.login.passwordHistory ?? []).slice(0, 29),
        ];
        nextPayload.login.passwordUpdatedAt = new Date().toISOString();
      }

      // Automatically record note revision history when editing a secure note
      if (
        initialItem &&
        initialItem.payload.type === 'note' &&
        nextPayload.type === 'note' &&
        initialItem.payload.note?.content &&
        nextPayload.note &&
        initialItem.payload.note.content !== nextPayload.note.content
      ) {
        nextPayload.note.revisions = [
          {
            content: initialItem.payload.note.content,
            savedAt: new Date().toISOString(),
          },
          ...(initialItem.payload.note.revisions ?? []).slice(0, 19),
        ];
      }

      await onSave(nextPayload, folderId, isFavorite);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to encrypt and save entry');
    } finally {
      setSaving(false);
    }
  }

  const pwStrength =
    draft.type === 'login' && draft.login?.password
      ? evaluatePasswordStrength(draft.login.password, [draft.title, draft.login.username])
      : null;

  return (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl max-h-[90vh] flex flex-col rounded-lg border border-zinc-800 bg-zinc-950 text-zinc-100 shadow-2xl">
        <div className="px-6 py-4 border-b border-zinc-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Key className="w-4 h-4 text-emerald-400" />
            <h3 className="font-semibold text-sm">
              {initialItem ? 'Edit Encrypted Vault Entry' : 'New Encrypted Vault Entry'}
            </h3>
          </div>
          <button onClick={onCancel} className="text-zinc-400 hover:text-zinc-100">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-6 space-y-4">
          {error && (
            <div className="p-3 rounded border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {!initialItem && (
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Entry Type</label>
                <select
                  value={draft.type}
                  onChange={(e) => switchType(e.target.value as VaultItemType)}
                  className="w-full px-3 py-2 text-xs bg-zinc-900 border border-zinc-800 rounded"
                >
                  {(Object.keys(ITEM_TYPE_LABELS) as VaultItemType[]).map((t) => (
                    <option key={t} value={t}>
                      {ITEM_TYPE_LABELS[t]}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className={initialItem ? 'sm:col-span-2' : 'sm:col-span-1'}>
              <label className="block text-xs text-zinc-400 mb-1">Folder</label>
              <select
                value={folderId ?? ''}
                onChange={(e) => setFolderId(e.target.value || null)}
                className="w-full px-3 py-2 text-xs bg-zinc-900 border border-zinc-800 rounded"
              >
                <option value="">No Folder</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.metadata.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs text-zinc-400 mb-1">Category</label>
              <input
                type="text"
                value={draft.category}
                onChange={(e) => setDraft({ ...draft, category: e.target.value })}
                className="w-full px-3 py-2 text-xs bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">Title *</label>
            <input
              type="text"
              required
              autoFocus
              value={draft.title}
              onChange={(e) => setDraft({ ...draft, title: e.target.value })}
              placeholder="e.g., GitHub Production Organization"
              className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500"
            />
          </div>

          {/* Type-specific inputs */}
          {draft.type === 'login' && draft.login && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Username</label>
                  <input
                    type="text"
                    value={draft.login.username}
                    onChange={(e) =>
                      setDraft({ ...draft, login: { ...draft.login!, username: e.target.value } })
                    }
                    className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Email</label>
                  <input
                    type="text"
                    value={draft.login.email}
                    onChange={(e) =>
                      setDraft({ ...draft, login: { ...draft.login!, email: e.target.value } })
                    }
                    className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs text-zinc-400">Password</label>
                  <button
                    type="button"
                    onClick={handleQuickGeneratePassword}
                    className="text-xs text-emerald-400 hover:underline flex items-center gap-1"
                  >
                    <RefreshCw className="w-3 h-3" />
                    <span>Generate Strong 24-Char Secret</span>
                  </button>
                </div>
                <input
                  type="text"
                  value={draft.login.password}
                  onChange={(e) =>
                    setDraft({ ...draft, login: { ...draft.login!, password: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
                {pwStrength && (
                  <div className="mt-1 text-[11px] font-mono text-zinc-400 flex justify-between">
                    <span>{pwStrength.estimatedEntropyBits} bits</span>
                    <span className="uppercase">{pwStrength.classification}</span>
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs text-zinc-400 mb-1">Website URL</label>
                <input
                  type="text"
                  value={draft.login.urls[0] ?? ''}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      login: { ...draft.login!, urls: [e.target.value] },
                    })
                  }
                  placeholder="https://example.com"
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>

              <div>
                <label className="block text-xs text-zinc-400 mb-1">
                  Optional TOTP Provisioning URI (otpauth://totp/...)
                </label>
                <input
                  type="text"
                  value={draft.login.totpUri ?? ''}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      login: { ...draft.login!, totpUri: e.target.value || undefined },
                    })
                  }
                  placeholder="otpauth://totp/Issuer:user?secret=BASE32..."
                  className="w-full px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
            </div>
          )}

          {draft.type === 'note' && draft.note && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="flex items-center justify-between">
                <label className="text-xs text-zinc-400">Encrypted Note Body</label>
                <select
                  value={draft.note.format}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      note: {
                        ...draft.note!,
                        format: e.target.value as 'markdown' | 'plaintext' | 'code',
                      },
                    })
                  }
                  className="px-2 py-1 text-xs bg-zinc-900 border border-zinc-800 rounded"
                >
                  <option value="markdown">Markdown</option>
                  <option value="plaintext">Plaintext</option>
                  <option value="code">Code Snippet</option>
                </select>
              </div>
              <textarea
                rows={8}
                value={draft.note.content}
                onChange={(e) =>
                  setDraft({ ...draft, note: { ...draft.note!, content: e.target.value } })
                }
                placeholder="Write recovery phrases, incident playbooks, or private configurations..."
                className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {draft.type === 'totp' && draft.totp && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Issuer</label>
                  <input
                    type="text"
                    value={draft.totp.issuer}
                    onChange={(e) =>
                      setDraft({ ...draft, totp: { ...draft.totp!, issuer: e.target.value } })
                    }
                    placeholder="Cloudflare"
                    className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Account Name</label>
                  <input
                    type="text"
                    value={draft.totp.accountName}
                    onChange={(e) =>
                      setDraft({ ...draft, totp: { ...draft.totp!, accountName: e.target.value } })
                    }
                    placeholder="ops@company.com"
                    className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">
                  Base32 Secret or Paste otpauth:// URI
                </label>
                <input
                  type="text"
                  required
                  value={draft.totp.secret}
                  onChange={(e) => {
                    const val = e.target.value.trim();
                    if (val.startsWith('otpauth://')) {
                      try {
                        const parsed = parseOtpAuthUri(val);
                        setDraft({
                          ...draft,
                          title: draft.title || `${parsed.issuer} (${parsed.accountName})`,
                          totp: {
                            issuer: parsed.issuer ?? '',
                            accountName: parsed.accountName ?? '',
                            secret: parsed.secret,
                            algorithm: parsed.algorithm ?? 'SHA1',
                            digits: parsed.digits ?? 6,
                            period: parsed.period ?? 30,
                          },
                        });
                        return;
                      } catch {
                        // Continue editing raw input
                      }
                    }
                    setDraft({ ...draft, totp: { ...draft.totp!, secret: val } });
                  }}
                  placeholder="JBSWY3DPEHPK3PXP"
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
            </div>
          )}

          {draft.type === 'card' && draft.card && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 border-t border-zinc-800/80 pt-3">
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Cardholder Name</label>
                <input
                  type="text"
                  value={draft.card.cardholderName}
                  onChange={(e) =>
                    setDraft({ ...draft, card: { ...draft.card!, cardholderName: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Brand (Visa / Mastercard)</label>
                <input
                  type="text"
                  value={draft.card.brand}
                  onChange={(e) =>
                    setDraft({ ...draft, card: { ...draft.card!, brand: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-xs text-zinc-400 mb-1">Card Number</label>
                <input
                  type="text"
                  value={draft.card.cardNumber}
                  onChange={(e) =>
                    setDraft({ ...draft, card: { ...draft.card!, cardNumber: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div className="grid grid-cols-3 gap-2 sm:col-span-2">
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Exp MM</label>
                  <input
                    type="text"
                    value={draft.card.expiryMonth}
                    onChange={(e) =>
                      setDraft({ ...draft, card: { ...draft.card!, expiryMonth: e.target.value } })
                    }
                    className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Exp YYYY</label>
                  <input
                    type="text"
                    value={draft.card.expiryYear}
                    onChange={(e) =>
                      setDraft({ ...draft, card: { ...draft.card!, expiryYear: e.target.value } })
                    }
                    className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">CVV</label>
                  <input
                    type="text"
                    value={draft.card.cvv}
                    onChange={(e) =>
                      setDraft({ ...draft, card: { ...draft.card!, cvv: e.target.value } })
                    }
                    className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                  />
                </div>
              </div>
            </div>
          )}

          {draft.type === 'identity' && draft.identity && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 border-t border-zinc-800/80 pt-3">
              <div>
                <label className="block text-xs text-zinc-400 mb-1">First Name</label>
                <input
                  type="text"
                  value={draft.identity.firstName}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      identity: { ...draft.identity!, firstName: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Last Name</label>
                <input
                  type="text"
                  value={draft.identity.lastName}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      identity: { ...draft.identity!, lastName: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Passport Number</label>
                <input
                  type="text"
                  value={draft.identity.passportNumber}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      identity: { ...draft.identity!, passportNumber: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">National ID / Tax ID</label>
                <input
                  type="text"
                  value={draft.identity.nationalIdNumber}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      identity: { ...draft.identity!, nationalIdNumber: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
            </div>
          )}

          {draft.type === 'wifi' && draft.wifi && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Network SSID</label>
                <input
                  type="text"
                  value={draft.wifi.ssid}
                  onChange={(e) =>
                    setDraft({ ...draft, wifi: { ...draft.wifi!, ssid: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <div>
                <div className="flex justify-between mb-1">
                  <label className="text-xs text-zinc-400">Wi-Fi Password</label>
                  <button
                    type="button"
                    onClick={handleQuickGeneratePassword}
                    className="text-xs text-emerald-400 hover:underline"
                  >
                    Generate WPA3 Key
                  </button>
                </div>
                <input
                  type="text"
                  value={draft.wifi.password}
                  onChange={(e) =>
                    setDraft({ ...draft, wifi: { ...draft.wifi!, password: e.target.value } })
                  }
                  className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
            </div>
          )}

          {draft.type === 'ssh' && draft.ssh && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="grid grid-cols-3 gap-2">
                <input
                  type="text"
                  placeholder="Username"
                  value={draft.ssh.username}
                  onChange={(e) =>
                    setDraft({ ...draft, ssh: { ...draft.ssh!, username: e.target.value } })
                  }
                  className="px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
                <input
                  type="text"
                  placeholder="Host (10.0.0.5)"
                  value={draft.ssh.host}
                  onChange={(e) =>
                    setDraft({ ...draft, ssh: { ...draft.ssh!, host: e.target.value } })
                  }
                  className="px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
                <input
                  type="text"
                  placeholder="Port (22)"
                  value={draft.ssh.port}
                  onChange={(e) =>
                    setDraft({ ...draft, ssh: { ...draft.ssh!, port: e.target.value } })
                  }
                  className="px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <textarea
                rows={4}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                value={draft.ssh.privateKey}
                onChange={(e) =>
                  setDraft({ ...draft, ssh: { ...draft.ssh!, privateKey: e.target.value } })
                }
                className="w-full px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {draft.type === 'api' && draft.api && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <input
                type="text"
                placeholder="Service / Cloud Provider"
                value={draft.api.provider}
                onChange={(e) =>
                  setDraft({ ...draft, api: { ...draft.api!, provider: e.target.value } })
                }
                className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
              />
              <input
                type="text"
                placeholder="API Key / Access Key ID"
                value={draft.api.apiKey}
                onChange={(e) =>
                  setDraft({ ...draft, api: { ...draft.api!, apiKey: e.target.value } })
                }
                className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
              <input
                type="text"
                placeholder="API Secret / Bearer Token"
                value={draft.api.apiSecret}
                onChange={(e) =>
                  setDraft({ ...draft, api: { ...draft.api!, apiSecret: e.target.value } })
                }
                className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {draft.type === 'license' && draft.license && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <input
                type="text"
                placeholder="Software Name"
                value={draft.license.softwareName}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    license: { ...draft.license!, softwareName: e.target.value },
                  })
                }
                className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
              />
              <input
                type="text"
                placeholder="XXXX-XXXX-XXXX-XXXX"
                value={draft.license.licenseKey}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    license: { ...draft.license!, licenseKey: e.target.value },
                  })
                }
                className="w-full px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {draft.type === 'document' && draft.document && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  placeholder="Document Type"
                  value={draft.document.documentType}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      document: { ...draft.document!, documentType: e.target.value },
                    })
                  }
                  className="px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
                />
                <input
                  type="text"
                  placeholder="Document ID / Serial"
                  value={draft.document.documentNumber}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      document: { ...draft.document!, documentNumber: e.target.value },
                    })
                  }
                  className="px-3 py-2 text-sm font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
              </div>
              <textarea
                rows={4}
                placeholder="Sensitive document text..."
                value={draft.document.sensitiveText}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    document: { ...draft.document!, sensitiveText: e.target.value },
                  })
                }
                className="w-full px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {draft.type === 'custom' && draft.custom && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <input
                type="text"
                placeholder="Record Schema Name"
                value={draft.custom.recordSchemaName}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    custom: { ...draft.custom!, recordSchemaName: e.target.value },
                  })
                }
                className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
              />
              <textarea
                rows={3}
                placeholder="Summary"
                value={draft.custom.summary}
                onChange={(e) =>
                  setDraft({ ...draft, custom: { ...draft.custom!, summary: e.target.value } })
                }
                className="w-full px-3 py-2 text-sm bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
          )}

          {/* Custom Fields Builder */}
          <div className="border-t border-zinc-800/80 pt-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs text-zinc-400">Encrypted Custom Fields</span>
              <button
                type="button"
                onClick={() =>
                  setDraft({
                    ...draft,
                    customFields: [
                      ...draft.customFields,
                      {
                        id: globalThis.crypto.randomUUID().slice(0, 8),
                        label: 'PIN / Secret Question',
                        value: '',
                        kind: 'hidden',
                      },
                    ],
                  })
                }
                className="text-xs text-emerald-400 hover:underline flex items-center gap-1"
              >
                <Plus className="w-3 h-3" />
                <span>Add Custom Field</span>
              </button>
            </div>
            {draft.customFields.map((cf, idx) => (
              <div key={cf.id} className="flex items-center gap-2">
                <input
                  type="text"
                  value={cf.label}
                  onChange={(e) => {
                    const copy = [...draft.customFields];
                    copy[idx] = { ...cf, label: e.target.value };
                    setDraft({ ...draft, customFields: copy });
                  }}
                  placeholder="Label"
                  className="w-1/3 px-2.5 py-1.5 text-xs bg-zinc-900 border border-zinc-800 rounded"
                />
                <input
                  type="text"
                  value={cf.value}
                  onChange={(e) => {
                    const copy = [...draft.customFields];
                    copy[idx] = { ...cf, value: e.target.value };
                    setDraft({ ...draft, customFields: copy });
                  }}
                  placeholder="Value"
                  className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
                />
                <select
                  value={cf.kind}
                  onChange={(e) => {
                    const copy = [...draft.customFields];
                    copy[idx] = { ...cf, kind: e.target.value as CustomField['kind'] };
                    setDraft({ ...draft, customFields: copy });
                  }}
                  className="px-2 py-1.5 text-xs bg-zinc-900 border border-zinc-800 rounded"
                >
                  <option value="hidden">Hidden</option>
                  <option value="text">Text</option>
                </select>
                <button
                  type="button"
                  onClick={() =>
                    setDraft({
                      ...draft,
                      customFields: draft.customFields.filter((_, i) => i !== idx),
                    })
                  }
                  className="text-zinc-500 hover:text-rose-400"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 border-t border-zinc-800/80 pt-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Tags (comma-separated)</label>
              <input
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="production, finance, mfa"
                className="w-full px-3 py-2 text-xs font-mono bg-zinc-900 border border-zinc-800 rounded"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isFavorite}
                  onChange={(e) => setIsFavorite(e.target.checked)}
                />
                <span>Mark as Favorite</span>
              </label>
            </div>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">Encrypted Notes</label>
            <textarea
              rows={2}
              value={draft.notes}
              onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
              className="w-full px-3 py-2 text-xs bg-zinc-900 border border-zinc-800 rounded"
            />
          </div>

          <div className="pt-3 border-t border-zinc-800 flex justify-end gap-2">
            <button
              type="button"
              onClick={onCancel}
              className="px-4 py-2 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-zinc-950 text-xs font-medium"
            >
              {saving ? 'Encrypting Envelope...' : 'Encrypt & Save'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
