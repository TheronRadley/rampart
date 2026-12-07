import React, { useEffect, useState } from 'react';
import { deriveMasterSecrets, zeroize } from '@rampart/crypto';
import type {
  CipherEnvelopeV1,
  ECDHGrantEnvelope,
  UserPreferences,
} from '@rampart/shared';
import {
  AlertTriangle,
  BookOpen,
  Check,
  Copy,
  Download,
  FileText,
  FolderLock,
  HeartHandshake,
  KeyRound,
  Lock,
  Plus,
  QrCode,
  Share2,
  Shield,
  Trash2,
  Unlock,
  Users,
} from 'lucide-react';
import QRCode from 'qrcode';
import { apiClient, type ServerUserProfile } from '../api/client.js';
import { clientKeyring, type UnlockedVault, type UnlockedVaultItem } from '../crypto/keyring.js';
import { copySecretWithAutoClear, formatBytes, formatRelativeDate } from '../utils/security-ui.js';

// ============================================================================
// 1. Secure Sharing Center (Zero-Knowledge #fragment Links + Activity Audit)
// ============================================================================

export function SecureSharingCenterView({
  activeVaultId,
  items,
  preselectedItemId,
}: {
  activeVaultId: string;
  items: UnlockedVaultItem[];
  preselectedItemId?: string | null;
}) {
  const shareableItems = items.filter((i) => !i.deletedAt);
  const [selectedItemId, setSelectedItemId] = useState<string>(
    preselectedItemId || shareableItems[0]?.id || ''
  );
  const [expiresInHours, setExpiresInHours] = useState(24);
  const [maxViews, setMaxViews] = useState<string>('1');
  const [passcode, setPasscode] = useState('');
  const [recipientEmail, setRecipientEmail] = useState('');
  const [creating, setCreating] = useState(false);
  const [generatedShareUrl, setGeneratedShareUrl] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const [links, setLinks] = useState<
    Array<{
      id: string;
      tokenId: string;
      itemId: string;
      recipientEmail: string | null;
      permissions: string;
      maxViews: number | null;
      viewCount: number;
      expiresAt: string;
      revokedAt: string | null;
      createdAt: string;
    }>
  >([]);

  async function refreshLinks() {
    try {
      const data = await apiClient.request<typeof links>('/api/v1/sharing/links');
      setLinks(data);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    refreshLinks();
  }, []);

  useEffect(() => {
    if (preselectedItemId) setSelectedItemId(preselectedItemId);
  }, [preselectedItemId]);

  async function handleCreateShare(e: React.FormEvent) {
    e.preventDefault();
    const item = shareableItems.find((i) => i.id === selectedItemId);
    if (!item) return;

    setCreating(true);
    try {
      const bundle = await clientKeyring.createZeroKnowledgeShareBundle({
        payload: item.payload,
        passcode: passcode || undefined,
      });

      await apiClient.request('/api/v1/sharing/links', {
        method: 'POST',
        body: JSON.stringify({
          vaultId: activeVaultId,
          itemId: item.id,
          tokenId: bundle.tokenId,
          encryptedSharePayload: bundle.encryptedSharePayload,
          recipientEmail: recipientEmail.trim() || undefined,
          permissions: maxViews === '1' ? 'copy_once' : 'view',
          maxViews: maxViews ? Number(maxViews) : null,
          expiresInHours,
          passcodeVerifierHex: bundle.passcodeVerifierHex,
        }),
      });

      // ShareKey stays strictly after `#` so browsers never send it in HTTP requests!
      const url = `${window.location.origin}${window.location.pathname}#share=${bundle.tokenId}.${bundle.shareKeyB64}`;
      setGeneratedShareUrl(url);
      setPasscode('');
      await refreshLinks();
    } finally {
      setCreating(false);
    }
  }

  async function handleRevoke(id: string) {
    await apiClient.request(`/api/v1/sharing/links/${id}`, { method: 'DELETE' });
    await refreshLinks();
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Zero-Knowledge Credential Sharing</h1>
        <p className="text-xs text-zinc-400 mt-1">
          Generates an ephemeral 256-bit <code className="text-zinc-300">ShareKey</code> placed inside the
          URL <code className="text-zinc-300">#fragment</code>. Per RFC 3986, browsers never transmit URL
          fragments to servers, while the server strictly enforces expiration, view limits, and instant
          revocation.
        </p>
      </div>

      {/* Create Share Link Form */}
      <form
        onSubmit={handleCreateShare}
        className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/35 space-y-4"
      >
        <h2 className="text-sm font-medium text-zinc-200">Create Encrypted Share Link</h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-zinc-400 mb-1">Vault Entry to Snapshot</label>
            <select
              value={selectedItemId}
              onChange={(e) => setSelectedItemId(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            >
              {shareableItems.map((it) => (
                <option key={it.id} value={it.id}>
                  {it.payload.title} ({it.payload.type})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">Expiration Window</label>
            <select
              value={expiresInHours}
              onChange={(e) => setExpiresInHours(Number(e.target.value))}
              className="w-full px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            >
              <option value={1}>1 Hour</option>
              <option value={24}>24 Hours</option>
              <option value={72}>3 Days</option>
              <option value={168}>7 Days</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">Maximum Allowed Views</label>
            <select
              value={maxViews}
              onChange={(e) => setMaxViews(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            >
              <option value="1">1 View (Burn After Reading)</option>
              <option value="3">3 Views</option>
              <option value="10">10 Views</option>
              <option value="">Unlimited until expiration</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">
              Optional Second-Factor Passcode
            </label>
            <input
              type="password"
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              placeholder="Mixes passcode into HKDF ShareKey"
              className="w-full px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
            />
          </div>
        </div>

        <div className="flex items-center justify-between pt-2">
          <input
            type="email"
            value={recipientEmail}
            onChange={(e) => setRecipientEmail(e.target.value)}
            placeholder="Optional audit note: recipient@company.com"
            className="w-64 px-3 py-1.5 text-xs bg-zinc-950 border border-zinc-800 rounded"
          />
          <button
            type="submit"
            disabled={!selectedItemId || creating}
            className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>{creating ? 'Encrypting Snapshot...' : 'Generate Encrypted Link'}</span>
          </button>
        </div>

        {generatedShareUrl && (
          <div className="mt-4 p-4 rounded border border-emerald-500/35 bg-emerald-500/10 space-y-2">
            <div className="text-xs font-medium text-emerald-300">
              One-Time Zero-Knowledge Share Link Ready (Save now — server does not have the #fragment key):
            </div>
            <div className="flex items-center gap-2">
              <input
                readOnly
                value={generatedShareUrl}
                className="flex-1 px-3 py-1.5 text-xs font-mono bg-zinc-950 border border-zinc-800 rounded text-zinc-200"
              />
              <button
                type="button"
                onClick={async () => {
                  await copySecretWithAutoClear(generatedShareUrl, 60);
                  setCopiedUrl(true);
                  setTimeout(() => setCopiedUrl(false), 2000);
                }}
                className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium flex items-center gap-1"
              >
                {copiedUrl ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedUrl ? 'Copied' : 'Copy URL'}</span>
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Active & Historical Share Links */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-zinc-200">Sharing Audit & Active Links ({links.length})</h2>
        {links.length === 0 ? (
          <p className="text-xs text-zinc-500">No share links created yet.</p>
        ) : (
          <div className="space-y-2">
            {links.map((l) => {
              const expired = new Date(l.expiresAt) <= new Date();
              const exhausted = l.maxViews !== null && l.viewCount >= l.maxViews;
              const itemTitle = items.find((i) => i.id === l.itemId)?.payload.title ?? 'Vault Entry';
              const status = l.revokedAt
                ? 'Revoked'
                : expired
                ? 'Expired'
                : exhausted
                ? 'Consumed'
                : 'Active';

              return (
                <div
                  key={l.id}
                  className="p-3.5 rounded border border-zinc-800 bg-zinc-900/25 flex flex-wrap items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-zinc-100">{itemTitle}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase ${
                          status === 'Active'
                            ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                            : 'bg-zinc-800 text-zinc-400'
                        }`}
                      >
                        {status}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-zinc-500 mt-1">
                      Token {l.tokenId.slice(0, 10)}… · Views: {l.viewCount}
                      {l.maxViews ? `/${l.maxViews}` : ''} · Expires:{' '}
                      {new Date(l.expiresAt).toLocaleString()}
                    </div>
                  </div>
                  {status === 'Active' && (
                    <button
                      onClick={() => handleRevoke(l.id)}
                      className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-300 hover:bg-rose-500/10"
                    >
                      Revoke Immediately
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

// ============================================================================
// 2. Multiple Vaults & ECDH Team/Family Member Grants
// ============================================================================

export function MultiVaultsManagerView({
  vaults,
  activeVaultId,
  onSelectVault,
  onCreateVault,
  onLockSingleVault,
  onDeleteVault,
  onRefreshVaults,
}: {
  vaults: UnlockedVault[];
  activeVaultId: string;
  onSelectVault: (id: string) => void;
  onCreateVault: (params: {
    name: string;
    description: string;
    vaultType: 'personal' | 'work' | 'family' | 'project';
    autoLockMinutes: number;
  }) => Promise<void>;
  onLockSingleVault: (id: string) => void;
  onDeleteVault: (id: string) => Promise<void>;
  onRefreshVaults: () => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [vaultType, setVaultType] = useState<'personal' | 'work' | 'family' | 'project'>('work');
  const [autoLockMinutes, setAutoLockMinutes] = useState(15);
  const [creating, setCreating] = useState(false);

  const [shareTargetVaultId, setShareTargetVaultId] = useState<string | null>(null);
  const [memberEmail, setMemberEmail] = useState('');
  const [memberRole, setMemberRole] = useState<'admin' | 'editor' | 'viewer'>('viewer');
  const [shareMsg, setShareMsg] = useState<string | null>(null);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    try {
      await onCreateVault({
        name: name.trim(),
        description: description.trim(),
        vaultType,
        autoLockMinutes,
      });
      setName('');
      setDescription('');
    } finally {
      setCreating(false);
    }
  }

  async function handleGrantMember(e: React.FormEvent) {
    e.preventDefault();
    if (!shareTargetVaultId || !memberEmail.trim()) return;
    setShareMsg(null);
    try {
      const recipient = await apiClient.request<{
        id: string;
        email: string;
        publicEncryptionKey: string;
        safetyFingerprint: string;
      }>(`/api/v1/vaults/recipients/lookup?email=${encodeURIComponent(memberEmail.trim())}`);

      const ecdhWrappedVaultKey = await clientKeyring.createVaultMemberGrant({
        vaultId: shareTargetVaultId,
        recipientEmail: recipient.email,
        recipientPublicEncryptionKey: recipient.publicEncryptionKey,
      });

      await apiClient.request(`/api/v1/vaults/${shareTargetVaultId}/members`, {
        method: 'POST',
        body: JSON.stringify({
          recipientEmail: recipient.email,
          role: memberRole,
          ecdhWrappedVaultKey,
        }),
      });

      setShareMsg(
        `Sealed VaultKey via ECDH P-256 + ECDSA signature to ${recipient.email} (Fingerprint: ${recipient.safetyFingerprint.slice(0, 14)}…).`
      );
      setMemberEmail('');
      await onRefreshVaults();
    } catch (err) {
      setShareMsg(err instanceof Error ? err.message : 'Failed to grant vault access');
    }
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Isolated Encrypted Vaults</h1>
        <p className="text-xs text-zinc-400 mt-1">
          Each vault uses an independent 256-bit <code className="text-zinc-300">VaultKey</code>, separate
          permissions, independent locking, and signed ECDH P-256 key grants for family or team members.
        </p>
      </div>

      {/* Existing Vaults List */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {vaults.map((v) => (
          <div
            key={v.id}
            className={`p-5 rounded-lg border transition-colors ${
              v.id === activeVaultId
                ? 'border-emerald-500/50 bg-emerald-500/5'
                : 'border-zinc-800 bg-zinc-900/30'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="flex items-center gap-2">
                  <FolderLock className="w-4 h-4 text-emerald-400" />
                  <h3 className="font-semibold text-sm text-zinc-100">{v.metadata.name}</h3>
                  <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300">
                    {v.vaultType}
                  </span>
                </div>
                <p className="text-xs text-zinc-400 mt-1">
                  {v.metadata.description || 'Isolated AES-256-GCM cryptographic boundary'}
                </p>
              </div>
              <span className="text-[11px] font-mono text-zinc-400 uppercase">{v.role}</span>
            </div>

            <div className="mt-4 pt-3 border-t border-zinc-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-[11px] font-mono text-zinc-500">
                Rev {v.revision} · Auto-lock {v.autoLockMinutes}m
              </span>
              <div className="flex items-center gap-1.5">
                {v.id !== activeVaultId && (
                  <button
                    onClick={() => onSelectVault(v.id)}
                    className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-100"
                  >
                    Switch To Vault
                  </button>
                )}
                {(v.role === 'owner' || v.role === 'admin') && (
                  <button
                    onClick={() =>
                      setShareTargetVaultId(shareTargetVaultId === v.id ? null : v.id)
                    }
                    className="px-2.5 py-1 rounded border border-zinc-700 hover:bg-zinc-800 text-zinc-200 flex items-center gap-1"
                  >
                    <Users className="w-3 h-3" />
                    <span>Members</span>
                  </button>
                )}
                <button
                  onClick={() => onLockSingleVault(v.id)}
                  title="Zeroize this VaultKey from memory"
                  className="p-1.5 rounded border border-zinc-800 hover:bg-zinc-800 text-zinc-400"
                >
                  <Lock className="w-3.5 h-3.5" />
                </button>
                {!v.isDefault && v.role === 'owner' && (
                  <button
                    onClick={() => {
                      if (window.confirm(`Delete vault "${v.metadata.name}" and all items inside?`)) {
                        onDeleteVault(v.id);
                      }
                    }}
                    className="p-1.5 rounded border border-zinc-800 hover:text-rose-400 text-zinc-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>

            {shareTargetVaultId === v.id && (
              <form onSubmit={handleGrantMember} className="mt-3 pt-3 border-t border-zinc-800 space-y-2">
                <div className="text-xs font-medium text-zinc-300">
                  Invite Registered Rampart User via ECDH P-256 Key Agreement
                </div>
                <div className="flex gap-2">
                  <input
                    type="email"
                    required
                    value={memberEmail}
                    onChange={(e) => setMemberEmail(e.target.value)}
                    placeholder="teammate@domain.com"
                    className="flex-1 px-2.5 py-1.5 text-xs bg-zinc-950 border border-zinc-800 rounded"
                  />
                  <select
                    value={memberRole}
                    onChange={(e) => setMemberRole(e.target.value as 'admin' | 'editor' | 'viewer')}
                    className="px-2 py-1.5 text-xs bg-zinc-950 border border-zinc-800 rounded"
                  >
                    <option value="viewer">Viewer</option>
                    <option value="editor">Editor</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button
                    type="submit"
                    className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium"
                  >
                    Grant
                  </button>
                </div>
                {shareMsg && <p className="text-[11px] font-mono text-emerald-300">{shareMsg}</p>}
              </form>
            )}
          </div>
        ))}
      </div>

      {/* Create New Vault */}
      <form
        onSubmit={handleCreate}
        className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/25 space-y-4"
      >
        <h2 className="text-sm font-medium text-zinc-200 flex items-center gap-2">
          <Plus className="w-4 h-4 text-emerald-400" />
          <span>Create New Isolated Vault</span>
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Vault Name (e.g., Production Ops)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="sm:col-span-2 px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          />
          <select
            value={vaultType}
            onChange={(e) =>
              setVaultType(e.target.value as 'personal' | 'work' | 'family' | 'project')
            }
            className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value="work">Work Vault</option>
            <option value="family">Family Vault</option>
            <option value="project">Project Vault</option>
            <option value="personal">Personal Vault</option>
          </select>
          <select
            value={autoLockMinutes}
            onChange={(e) => setAutoLockMinutes(Number(e.target.value))}
            className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value={5}>Lock after 5m</option>
            <option value={15}>Lock after 15m</option>
            <option value={60}>Lock after 60m</option>
          </select>
        </div>
        <div className="flex gap-3">
          <input
            type="text"
            placeholder="Optional description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="flex-1 px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          />
          <button
            type="submit"
            disabled={creating}
            className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium"
          >
            {creating ? 'Generating VaultKey...' : 'Create Vault'}
          </button>
        </div>
      </form>
    </div>
  );
}

// ============================================================================
// 3. Emergency Access Waiting-Period Escrow View + Encrypted Attachments Browser
// ============================================================================

export function EmergencyAccessView({ profile }: { profile: ServerUserProfile }) {
  const [granteeEmail, setGranteeEmail] = useState('');
  const [waitDays, setWaitDays] = useState(7);
  const [accessLevel, setAccessLevel] = useState<'view' | 'takeover'>('view');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [relationships, setRelationships] = useState<{
    grantedByMe: Array<{
      id: string;
      granteeEmail: string;
      accessLevel: string;
      waitDays: number;
      status: string;
      requestedAt: string | null;
      unlocksAt: string | null;
    }>;
    grantedToMe: Array<{
      id: string;
      grantorId: string;
      grantorEmail: string;
      grantorPublicSigningKey: string;
      accessLevel: string;
      waitDays: number;
      status: string;
      unlocksAt: string | null;
    }>;
  }>({ grantedByMe: [], grantedToMe: [] });

  async function refresh() {
    try {
      const res = await apiClient.request<typeof relationships>('/api/v1/emergency');
      setRelationships(res);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function handleDesignate(e: React.FormEvent) {
    e.preventDefault();
    setStatusMessage(null);
    try {
      const recipient = await apiClient.request<{
        email: string;
        publicEncryptionKey: string;
        safetyFingerprint: string;
      }>(`/api/v1/vaults/recipients/lookup?email=${encodeURIComponent(granteeEmail.trim())}`);

      const ecdhWrappedUmk = await clientKeyring.createEmergencyUmkGrant({
        userId: profile.id,
        granteeEmail: recipient.email,
        granteePublicEncryptionKey: recipient.publicEncryptionKey,
      });

      await apiClient.request('/api/v1/emergency/contacts', {
        method: 'POST',
        body: JSON.stringify({
          granteeEmail: recipient.email,
          accessLevel,
          waitDays,
          ecdhWrappedUmk,
        }),
      });

      setGranteeEmail('');
      setStatusMessage(
        `Designated ${recipient.email} with ${waitDays}-day waiting period (Safety Fingerprint: ${recipient.safetyFingerprint.slice(0, 14)}…).`
      );
      await refresh();
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Failed to designate emergency contact');
    }
  }

  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100 flex items-center gap-2">
          <HeartHandshake className="w-5 h-5 text-emerald-400" />
          <span>Trusted Emergency Access</span>
        </h1>
        <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
          Seals an emergency grant to a trusted contact’s <code className="text-zinc-300">ECDH P-256</code>{' '}
          public key. The server enforces your configured waiting period ({waitDays} days) before releasing
          the ciphertext, giving you full opportunity to reject unauthorized requests.
        </p>
      </div>

      <form
        onSubmit={handleDesignate}
        className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-4"
      >
        <h2 className="text-sm font-medium text-zinc-200">Designate Trusted Emergency Contact</h2>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <input
            type="email"
            required
            placeholder="trusted-contact@domain.com"
            value={granteeEmail}
            onChange={(e) => setGranteeEmail(e.target.value)}
            className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          />
          <select
            value={waitDays}
            onChange={(e) => setWaitDays(Number(e.target.value))}
            className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value={1}>1-Day Waiting Period</option>
            <option value={3}>3-Day Waiting Period</option>
            <option value={7}>7-Day Waiting Period</option>
            <option value={14}>14-Day Waiting Period</option>
            <option value={30}>30-Day Waiting Period</option>
          </select>
          <select
            value={accessLevel}
            onChange={(e) => setAccessLevel(e.target.value as 'view' | 'takeover')}
            className="px-3 py-2 text-xs bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value="view">Read-Only Emergency View</option>
            <option value="takeover">Full Recovery Takeover</option>
          </select>
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium"
        >
          Seal & Register Emergency Grant
        </button>
        {statusMessage && <p className="text-xs font-mono text-emerald-300">{statusMessage}</p>}
      </form>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/20 space-y-3">
          <h3 className="text-xs font-medium text-zinc-300">Contacts Designated By You</h3>
          {relationships.grantedByMe.length === 0 ? (
            <p className="text-xs text-zinc-500">None configured.</p>
          ) : (
            relationships.grantedByMe.map((g) => (
              <div key={g.id} className="p-3 rounded border border-zinc-800 bg-zinc-950 text-xs space-y-2">
                <div className="flex justify-between">
                  <span className="font-mono text-zinc-200">{g.granteeEmail}</span>
                  <span className="uppercase font-mono text-[10px] text-amber-300">{g.status}</span>
                </div>
                <div className="text-[11px] text-zinc-500">
                  Wait: {g.waitDays}d · Level: {g.accessLevel}
                </div>
                <div className="flex gap-2">
                  {g.status === 'requested' && (
                    <>
                      <button
                        onClick={async () => {
                          await apiClient.request(`/api/v1/emergency/contacts/${g.id}/decision`, {
                            method: 'POST',
                            body: JSON.stringify({ decision: 'approve' }),
                          });
                          await refresh();
                        }}
                        className="px-2 py-1 rounded bg-emerald-600 text-zinc-950 font-medium"
                      >
                        Approve Now
                      </button>
                      <button
                        onClick={async () => {
                          await apiClient.request(`/api/v1/emergency/contacts/${g.id}/decision`, {
                            method: 'POST',
                            body: JSON.stringify({ decision: 'reject' }),
                          });
                          await refresh();
                        }}
                        className="px-2 py-1 rounded bg-rose-600 text-white font-medium"
                      >
                        Reject Request
                      </button>
                    </>
                  )}
                  {g.status !== 'revoked' && (
                    <button
                      onClick={async () => {
                        await apiClient.request(`/api/v1/emergency/contacts/${g.id}/decision`, {
                          method: 'POST',
                          body: JSON.stringify({ decision: 'revoke' }),
                        });
                        await refresh();
                      }}
                      className="px-2 py-1 rounded border border-zinc-700 text-zinc-400 hover:text-rose-400"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/20 space-y-3">
          <h3 className="text-xs font-medium text-zinc-300">Accounts Where You Are Trusted Contact</h3>
          {relationships.grantedToMe.length === 0 ? (
            <p className="text-xs text-zinc-500">No one has designated you yet.</p>
          ) : (
            relationships.grantedToMe.map((g) => (
              <div key={g.id} className="p-3 rounded border border-zinc-800 bg-zinc-950 text-xs space-y-2">
                <div className="flex justify-between">
                  <span className="font-mono text-zinc-200">{g.grantorEmail}</span>
                  <span className="uppercase font-mono text-[10px] text-emerald-300">{g.status}</span>
                </div>
                {g.status === 'active' && (
                  <button
                    onClick={async () => {
                      await apiClient.request(`/api/v1/emergency/contacts/${g.id}/request`, {
                        method: 'POST',
                        body: JSON.stringify({ reason: 'Emergency recovery initiated' }),
                      });
                      await refresh();
                    }}
                    className="px-2.5 py-1 rounded border border-amber-500/40 text-amber-300 hover:bg-amber-500/10"
                  >
                    Initiate {g.waitDays}-Day Emergency Request
                  </button>
                )}
                {(g.status === 'approved' || g.status === 'requested') && (
                  <button
                    onClick={async () => {
                      try {
                        const claim = await apiClient.request<{
                          grantorId: string;
                          grantorPublicSigningKey: string;
                          ecdhWrappedUmk: ECDHGrantEnvelope;
                        }>(`/api/v1/emergency/contacts/${g.id}/claim`);
                        const keyDigest = await clientKeyring.verifyClaimedEmergencyGrant(claim);
                        setStatusMessage(
                          `Verified ECDSA signature & unwrapped emergency key envelope (Key Digest: ${keyDigest}).`
                        );
                      } catch (err) {
                        setStatusMessage(err instanceof Error ? err.message : 'Waiting period still active');
                      }
                    }}
                    className="px-2.5 py-1 rounded bg-emerald-600 text-zinc-950 font-medium flex items-center gap-1"
                  >
                    <Unlock className="w-3 h-3" />
                    <span>Claim & Verify Grant</span>
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 4. Security Activity, Account, Security & Notification Settings, Import/Export & Docs
// ============================================================================

export function SecurityActivityView() {
  const [events, setEvents] = useState<
    Array<{
      id: string;
      eventType: string;
      severity: string;
      description: string;
      ipHash: string;
      userAgent: string;
      createdAt: string;
    }>
  >([]);

  useEffect(() => {
    apiClient.request<typeof events>('/api/v1/security/events?limit=100').then(setEvents).catch(() => {});
  }, []);

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Security Event Audit Trail</h1>
        <p className="text-xs text-zinc-400 mt-1">
          Tamper-evident operational log of authentication, MFA, device logins, key rotations, sharing, and
          emergency requests. IP addresses are pseudonymized with SHA-256; secrets are never logged.
        </p>
      </div>

      <div className="border border-zinc-800 rounded-lg overflow-hidden divide-y divide-zinc-800/80 bg-zinc-900/20">
        {events.map((ev) => (
          <div key={ev.id} className="p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2">
                <span
                  className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded ${
                    ev.severity === 'critical'
                      ? 'bg-rose-500/20 text-rose-300'
                      : ev.severity === 'warning'
                      ? 'bg-amber-500/20 text-amber-300'
                      : 'bg-zinc-800 text-zinc-300'
                  }`}
                >
                  {ev.severity}
                </span>
                <code className="font-mono text-emerald-400">{ev.eventType}</code>
              </div>
              <p className="text-zinc-200">{ev.description}</p>
            </div>
            <div className="text-right font-mono text-[11px] text-zinc-500">
              <div>{new Date(ev.createdAt).toLocaleString()}</div>
              {ev.ipHash && <div>IP Hash: {ev.ipHash.slice(0, 10)}…</div>}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SecurityAndAccountSettingsView({
  tab,
  profile,
  items,
  onProfileReload,
  onImportDecryptedItems,
  onAccountDeleted,
}: {
  tab: 'account' | 'security' | 'notifications' | 'attachments' | 'docs';
  profile: ServerUserProfile;
  items: UnlockedVaultItem[];
  onProfileReload: () => Promise<void>;
  onImportDecryptedItems: (imported: Array<{ title: string; username: string; password: string; url: string; notes: string }>) => Promise<number>;
  onAccountDeleted: () => void;
}) {
  // Account & Preferences state
  const [displayName, setDisplayName] = useState(profile.displayName);
  const [prefs, setPrefs] = useState<UserPreferences>(profile.preferences);
  const [feedback, setFeedback] = useState<string | null>(null);

  // MFA enrollment state
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauthUri: string; qr: string } | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState('');
  const [issuedRecoveryCodes, setIssuedRecoveryCodes] = useState<string[] | null>(null);

  // Recovery Key state
  const [rkPassword, setRkPassword] = useState('');
  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState<string | null>(null);

  // Master password change state
  const [currentMasterPw, setCurrentMasterPw] = useState('');
  const [newMasterPw, setNewMasterPw] = useState('');

  // Sessions & Devices
  const [sessionsList, setSessionsList] = useState<
    Array<{ id: string; userAgent: string; lastActiveAt: string; isCurrent: boolean; isSuspicious: boolean }>
  >([]);
  const [quota, setQuota] = useState<{ usedBytes: number; quotaBytes: number }>({
    usedBytes: 0,
    quotaBytes: profile.storageQuotaBytes,
  });

  // Delete account state
  const [deleteConfirmPw, setDeleteConfirmPw] = useState('');

  const pendingVerifyToken = sessionStorage.getItem('rampart_pending_verify_token');

  useEffect(() => {
    if (tab === 'security') {
      apiClient.request<typeof sessionsList>('/api/v1/auth/sessions').then(setSessionsList).catch(() => {});
    }
    if (tab === 'attachments' || tab === 'account') {
      apiClient.request<typeof quota>('/api/v1/attachments/quota').then(setQuota).catch(() => {});
    }
  }, [tab]);

  async function savePreferences(next: Partial<UserPreferences>) {
    const updated = await apiClient.request<UserPreferences>('/api/v1/users/preferences', {
      method: 'PATCH',
      body: JSON.stringify(next),
    });
    setPrefs(updated);
    // Apply theme immediately to root document
    const root = document.documentElement;
    if (updated.theme === 'light') {
      root.classList.remove('dark');
      root.classList.add('light');
    } else {
      root.classList.remove('light');
      root.classList.add('dark');
    }
    await onProfileReload();
    setFeedback('Preferences saved.');
  }

  async function handleExportEncryptedBackup() {
    const data = await apiClient.request('/api/v1/users/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rampart-encrypted-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleExportPlaintextJsonWithWarning() {
    if (
      !window.confirm(
        'SECURITY WARNING: Exporting decrypted JSON writes plaintext passwords to your disk. Anyone with access to that file can read every secret. Proceed?'
      )
    ) {
      return;
    }
    const clean = items
      .filter((i) => !i.deletedAt)
      .map((i) => i.payload);
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), items: clean }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rampart-PLAINTEXT-UNENCRYPTED-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleImportFile(file: File) {
    const text = await file.text();
    const parsedEntries: Array<{ title: string; username: string; password: string; url: string; notes: string }> = [];

    if (file.name.endsWith('.json')) {
      const json = JSON.parse(text);
      const arr = Array.isArray(json) ? json : Array.isArray(json.items) ? json.items : [];
      for (const row of arr) {
        parsedEntries.push({
          title: String(row.title || row.name || 'Imported Credential'),
          username: String(row.login?.username || row.username || ''),
          password: String(row.login?.password || row.password || ''),
          url: String(row.login?.urls?.[0] || row.url || ''),
          notes: String(row.notes || ''),
        });
      }
    } else {
      // Standard CSV (name/title,url,username,password,note)
      const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length > 1) {
        const headers = lines[0]!.toLowerCase().split(',').map((h) => h.trim());
        const idxTitle = headers.findIndex((h) => h.includes('name') || h.includes('title'));
        const idxUrl = headers.findIndex((h) => h.includes('url') || h.includes('website'));
        const idxUser = headers.findIndex((h) => h.includes('user') || h.includes('login'));
        const idxPass = headers.findIndex((h) => h.includes('pass'));
        for (let i = 1; i < lines.length; i++) {
          const cols = lines[i]!.split(',');
          parsedEntries.push({
            title: (idxTitle >= 0 ? cols[idxTitle] : undefined) || `Imported #${i}`,
            url: (idxUrl >= 0 ? cols[idxUrl] : '') || '',
            username: (idxUser >= 0 ? cols[idxUser] : '') || '',
            password: (idxPass >= 0 ? cols[idxPass] : '') || '',
            notes: '',
          });
        }
      }
    }

    const count = await onImportDecryptedItems(parsedEntries);
    setFeedback(`Encrypted and imported ${count} vault entries. Delete your unencrypted import file from disk!`);
  }

  if (tab === 'docs') {
    return (
      <div className="p-6 max-w-4xl mx-auto space-y-6">
        <div className="flex items-center gap-2.5">
          <BookOpen className="w-5 h-5 text-emerald-400" />
          <h1 className="text-xl font-semibold text-zinc-100">
            Rampart Security Architecture & Documentation
          </h1>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs leading-relaxed text-zinc-300">
          <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-2">
            <h3 className="font-semibold text-zinc-100">1. Zero-Knowledge Key Hierarchy</h3>
            <p className="text-zinc-400">
              Your Master Password never leaves this device. Rampart runs RFC 9106{' '}
              <code className="text-zinc-200">Argon2id</code> locally to derive a root key, then splits it
              via <code className="text-zinc-200">HKDF-SHA256</code> into orthogonal{' '}
              <code className="text-zinc-200">KEK</code> (client-only encryption) and{' '}
              <code className="text-zinc-200">AuthKey</code> (double-hashed on server with Argon2id).
            </p>
          </div>

          <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-2">
            <h3 className="font-semibold text-zinc-100">2. Authenticated Envelope Encryption</h3>
            <p className="text-zinc-400">
              Every vault, folder, item, TOTP seed, and file attachment uses an independent 256-bit
              symmetric key with <code className="text-zinc-200">AES-256-GCM</code> (96-bit CSPRNG IV,
              128-bit tag) and contextual Additional Authenticated Data (AAD) binding item IDs and revision
              numbers.
            </p>
          </div>

          <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-2">
            <h3 className="font-semibold text-zinc-100">3. Keyboard Shortcuts</h3>
            <ul className="space-y-1 font-mono text-[11px] text-zinc-400">
              <li>
                <strong className="text-zinc-200">/ or Ctrl+K:</strong> Focus instant vault search
              </li>
              <li>
                <strong className="text-zinc-200">Alt+N:</strong> Create new encrypted vault entry
              </li>
              <li>
                <strong className="text-zinc-200">Alt+L:</strong> Lock vault & zeroize memory keys immediately
              </li>
            </ul>
          </div>

          <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-2">
            <h3 className="font-semibold text-zinc-100">4. Public Safety Fingerprint</h3>
            <p className="text-zinc-400">
              Verify this SHA-256 identity key fingerprint out-of-band before sharing vaults or designating
              emergency contacts:
            </p>
            <code className="block p-2 rounded bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-emerald-400 break-all">
              {clientKeyring.safetyFingerprint}
            </code>
          </div>
        </div>
      </div>
    );
  }

  if (tab === 'attachments') {
    const pct = Math.min(100, Math.round((quota.usedBytes / Math.max(1, quota.quotaBytes)) * 100));
    return (
      <div className="p-6 max-w-4xl mx-auto space-y-6">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Encrypted File Storage</h1>
          <p className="text-xs text-zinc-400 mt-1">
            Files are encrypted in browser memory with per-file AES-256-GCM keys and verified against
            SHA-256 digests upon download. Attach files directly inside any vault item inspector.
          </p>
        </div>

        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-3">
          <div className="flex justify-between text-xs">
            <span className="text-zinc-300">Encrypted Blob Storage Quota</span>
            <span className="font-mono text-zinc-200">
              {formatBytes(quota.usedBytes)} / {formatBytes(quota.quotaBytes)} ({pct}%)
            </span>
          </div>
          <div className="h-2 rounded bg-zinc-950 border border-zinc-800 overflow-hidden">
            <div className="h-full bg-emerald-500" style={{ width: `${Math.max(2, pct)}%` }} />
          </div>
          <p className="text-[11px] text-zinc-500">
            Maximum per-attachment size: 10 MiB. No public attachment URLs exist; blobs require active
            authenticated session + local ItemKey unwrap.
          </p>
        </div>
      </div>
    );
  }

  if (tab === 'notifications') {
    return (
      <div className="p-6 max-w-3xl mx-auto space-y-6">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Alert & Audit Automation Controls</h1>
          <p className="text-xs text-zinc-400 mt-1">
            Configure security monitoring alerts and scheduled local vault posture checks.
          </p>
        </div>

        {feedback && (
          <div className="p-3 rounded border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-300">
            {feedback}
          </div>
        )}

        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-4 text-xs">
          <div>
            <label className="block text-zinc-300 font-medium mb-1">
              Automated Password Health Assessment Cadence
            </label>
            <select
              value={prefs.auditFrequency}
              onChange={(e) =>
                savePreferences({
                  auditFrequency: e.target.value as UserPreferences['auditFrequency'],
                })
              }
              className="px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
            >
              <option value="daily">Daily Health Check</option>
              <option value="weekly">Weekly Password Audit</option>
              <option value="manual">Manual Only</option>
            </select>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-zinc-800">
            {(
              [
                ['suspiciousLogin', 'Alert on unrecognized device or suspicious login'],
                ['newDevice', 'Record new device fingerprint enrollment'],
                ['emergencyRequests', 'High-priority alert when an Emergency Contact requests access'],
                ['weakPasswordAlerts', 'Surface weak or reused credential warnings on dashboard'],
                ['shareAccessAlerts', 'Log event whenever an encrypted share link is consumed'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center justify-between py-1.5 cursor-pointer">
                <span className="text-zinc-300">{label}</span>
                <input
                  type="checkbox"
                  checked={prefs.notifications[key]}
                  onChange={(e) =>
                    savePreferences({
                      notifications: {
                        ...prefs.notifications,
                        [key]: e.target.checked,
                      },
                    })
                  }
                />
              </label>
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (tab === 'security') {
    return (
      <div className="p-6 max-w-4xl mx-auto space-y-6">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Account Security & Key Management</h1>
          <p className="text-xs text-zinc-400 mt-1">
            Manage Rampart login MFA, 256-bit Recovery Keys, Master Password rotation, inactivity auto-lock,
            and active sessions.
          </p>
        </div>

        {feedback && (
          <div className="p-3 rounded border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-300">
            {feedback}
          </div>
        )}

        {/* Auto-Lock & Clipboard Hygiene */}
        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block text-zinc-300 font-medium mb-1">
              Automatic Inactivity Vault Lock
            </label>
            <select
              value={prefs.autoLockMinutes}
              onChange={(e) => savePreferences({ autoLockMinutes: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
            >
              <option value={1}>1 Minute</option>
              <option value={5}>5 Minutes</option>
              <option value={15}>15 Minutes</option>
              <option value={30}>30 Minutes</option>
              <option value={60}>1 Hour</option>
            </select>
          </div>
          <div>
            <label className="block text-zinc-300 font-medium mb-1">
              Automatic Clipboard Wipe Timer
            </label>
            <select
              value={prefs.clipboardClearSeconds}
              onChange={(e) => savePreferences({ clipboardClearSeconds: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
            >
              <option value={10}>10 Seconds</option>
              <option value={20}>20 Seconds</option>
              <option value={30}>30 Seconds</option>
              <option value={60}>60 Seconds</option>
            </select>
          </div>
        </div>

        {/* Rampart Account Login MFA (TOTP) */}
        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-medium text-zinc-100">
                Rampart Login Two-Factor Authentication (TOTP)
              </h2>
              <p className="text-xs text-zinc-400">
                Status:{' '}
                <strong className={profile.mfaEnabled ? 'text-emerald-400' : 'text-amber-400'}>
                  {profile.mfaEnabled ? 'Enabled' : 'Not Configured'}
                </strong>
              </p>
            </div>
            {!profile.mfaEnabled && !mfaSetup && (
              <button
                onClick={async () => {
                  const res = await apiClient.request<{ secret: string; otpauthUri: string }>(
                    '/api/v1/auth/mfa/enroll',
                    { method: 'POST' }
                  );
                  const qr = await QRCode.toDataURL(res.otpauthUri, { width: 180, margin: 1 });
                  setMfaSetup({ ...res, qr });
                }}
                className="px-3.5 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
              >
                <QrCode className="w-3.5 h-3.5" />
                <span>Configure TOTP 2FA</span>
              </button>
            )}
          </div>

          {mfaSetup && (
            <div className="p-4 rounded border border-zinc-800 bg-zinc-950 space-y-3 text-xs">
              <div className="flex flex-wrap gap-4 items-center">
                <img src={mfaSetup.qr} alt="MFA QR" className="rounded border border-zinc-800" />
                <div className="space-y-2 flex-1 min-w-[200px]">
                  <div>Scan in your authenticator app or enter manual Base32 key:</div>
                  <code className="block p-2 rounded bg-zinc-900 font-mono text-emerald-300 select-all">
                    {mfaSetup.secret}
                  </code>
                  <div className="flex gap-2 pt-1">
                    <input
                      type="text"
                      placeholder="6-digit code"
                      value={mfaVerifyCode}
                      onChange={(e) => setMfaVerifyCode(e.target.value)}
                      className="px-3 py-1.5 font-mono bg-zinc-900 border border-zinc-800 rounded"
                    />
                    <button
                      onClick={async () => {
                        const res = await apiClient.request<{ recoveryCodes: string[] }>(
                          '/api/v1/auth/mfa/confirm',
                          {
                            method: 'POST',
                            body: JSON.stringify({ code: mfaVerifyCode }),
                          }
                        );
                        setIssuedRecoveryCodes(res.recoveryCodes);
                        setMfaSetup(null);
                        await onProfileReload();
                      }}
                      className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 font-medium"
                    >
                      Verify & Activate
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {issuedRecoveryCodes && (
            <div className="p-4 rounded border border-amber-500/35 bg-amber-500/10 space-y-2 text-xs">
              <div className="font-semibold text-amber-200">
                Save Your 8 Single-Use MFA Recovery Codes Now:
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-zinc-100">
                {issuedRecoveryCodes.map((c) => (
                  <div key={c} className="p-1.5 rounded bg-zinc-950 border border-zinc-800 text-center">
                    {c}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Zero-Knowledge Recovery Key Kit */}
        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-3 text-xs">
          <h2 className="text-sm font-medium text-zinc-100 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-emerald-400" />
            <span>
              256-Bit Zero-Knowledge Recovery Key ({profile.hasRecoveryKey ? 'Configured' : 'Not Set'})
            </span>
          </h2>
          <p className="text-zinc-400">
            Wraps a backup copy of your User Master Key under an independent 256-bit secret held only by
            you.
          </p>
          <div className="flex gap-2">
            <input
              type="password"
              value={rkPassword}
              onChange={(e) => setRkPassword(e.target.value)}
              placeholder="Confirm current Master Password"
              className="flex-1 max-w-xs px-3 py-1.5 bg-zinc-950 border border-zinc-800 rounded"
            />
            <button
              onClick={async () => {
                const bundle = await clientKeyring.prepareRecoveryKeyEnrollment({
                  userId: profile.id,
                  currentPassword: rkPassword,
                  currentKdfParams: profile.kdfParams,
                });
                await apiClient.request('/api/v1/auth/recovery/setup', {
                  method: 'POST',
                  body: JSON.stringify({
                    currentAuthKeyHex: bundle.currentAuthKeyHex,
                    recoveryWrappedUmk: bundle.recoveryWrappedUmk,
                    recoveryVerifierHex: bundle.recoveryVerifierHex,
                  }),
                });
                setGeneratedRecoveryKey(bundle.formattedRecoveryKey);
                setRkPassword('');
                await onProfileReload();
              }}
              className="px-3.5 py-1.5 rounded bg-zinc-100 text-zinc-950 font-medium"
            >
              Generate Recovery Key
            </button>
          </div>
          {generatedRecoveryKey && (
            <div className="p-3 rounded border border-emerald-500/40 bg-emerald-500/10 space-y-1.5">
              <div className="text-emerald-300 font-medium">
                Write down or print this Recovery Key — it is never shown again:
              </div>
              <code className="block font-mono text-zinc-100 select-all break-all">
                {generatedRecoveryKey}
              </code>
            </div>
          )}
        </div>

        {/* Master Password Rotation */}
        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-3 text-xs">
          <h2 className="text-sm font-medium text-zinc-100">Rotate Master Password & Re-Wrap UMK</h2>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="password"
              placeholder="Current Master Password"
              value={currentMasterPw}
              onChange={(e) => setCurrentMasterPw(e.target.value)}
              className="px-3 py-1.5 bg-zinc-950 border border-zinc-800 rounded"
            />
            <input
              type="password"
              placeholder="New Master Password (12+ chars)"
              value={newMasterPw}
              onChange={(e) => setNewMasterPw(e.target.value)}
              className="px-3 py-1.5 bg-zinc-950 border border-zinc-800 rounded"
            />
            <button
              onClick={async () => {
                if (newMasterPw.length < 12) {
                  setFeedback('New Master Password must be at least 12 characters.');
                  return;
                }
                const reqBody = await clientKeyring.prepareMasterPasswordRotation({
                  currentPassword: currentMasterPw,
                  currentKdfParams: profile.kdfParams,
                  newPassword: newMasterPw,
                });
                await apiClient.request('/api/v1/auth/password/change', {
                  method: 'POST',
                  body: JSON.stringify({ ...reqBody, revokeOtherSessions: true }),
                });
                setCurrentMasterPw('');
                setNewMasterPw('');
                await onProfileReload();
                setFeedback('Master Password rotated & other sessions revoked.');
              }}
              className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 font-medium"
            >
              Rotate Master Password
            </button>
          </div>
        </div>

        {/* Active Sessions */}
        <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-medium text-zinc-100">Active Authenticated Sessions</h2>
            <button
              onClick={async () => {
                await apiClient.request('/api/v1/auth/sessions/others', { method: 'DELETE' });
                const next = await apiClient.request<typeof sessionsList>('/api/v1/auth/sessions');
                setSessionsList(next);
              }}
              className="text-rose-400 hover:underline"
            >
              Revoke All Other Sessions
            </button>
          </div>
          <div className="space-y-2">
            {sessionsList.map((s) => (
              <div
                key={s.id}
                className="p-2.5 rounded border border-zinc-800 bg-zinc-950 flex items-center justify-between"
              >
                <div>
                  <div className="text-zinc-200 font-mono truncate max-w-md">
                    {s.userAgent || 'Authenticated Client'}{' '}
                    {s.isCurrent && <span className="text-emerald-400">(Current)</span>}
                  </div>
                  <div className="text-[11px] text-zinc-500">
                    Last active {formatRelativeDate(s.lastActiveAt)}
                  </div>
                </div>
                {!s.isCurrent && (
                  <button
                    onClick={async () => {
                      await apiClient.request(`/api/v1/auth/sessions/${s.id}`, { method: 'DELETE' });
                      setSessionsList((prev) => prev.filter((x) => x.id !== s.id));
                    }}
                    className="px-2 py-1 rounded border border-zinc-800 hover:text-rose-400"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  // Default tab === 'account'
  return (
    <div className="p-6 max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Account, Customization & Data Portability</h1>
        <p className="text-xs text-zinc-400 mt-1">
          Configure appearance, import/export encrypted backups, or permanently erase your account.
        </p>
      </div>

      {feedback && (
        <div className="p-3 rounded border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-300">
          {feedback}
        </div>
      )}

      {/* Profile & Email Verification */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-zinc-400">Account Email</div>
            <div className="text-sm font-mono text-zinc-100 flex items-center gap-2 mt-0.5">
              <span>{profile.email}</span>
              <span
                className={`text-[10px] px-1.5 py-0.5 rounded ${
                  profile.emailVerified
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-amber-500/15 text-amber-300'
                }`}
              >
                {profile.emailVerified ? 'Verified' : 'Unverified'}
              </span>
            </div>
          </div>

          {!profile.emailVerified && pendingVerifyToken && (
            <button
              onClick={async () => {
                await apiClient.request('/api/v1/auth/verify-email', {
                  method: 'POST',
                  body: JSON.stringify({ token: pendingVerifyToken }),
                });
                sessionStorage.removeItem('rampart_pending_verify_token');
                await onProfileReload();
                setFeedback('Email address verified.');
              }}
              className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 font-medium"
            >
              Confirm Email Verification
            </button>
          )}
        </div>

        <div className="flex gap-2 max-w-md">
          <input
            type="text"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="flex-1 px-3 py-1.5 bg-zinc-950 border border-zinc-800 rounded"
          />
          <button
            onClick={async () => {
              await apiClient.request('/api/v1/users/profile', {
                method: 'PATCH',
                body: JSON.stringify({ displayName }),
              });
              await onProfileReload();
              setFeedback('Display name updated.');
            }}
            className="px-3 py-1.5 rounded border border-zinc-700 hover:bg-zinc-800 text-zinc-100"
          >
            Update Name
          </button>
        </div>
      </div>

      {/* Interface Customization */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
        <div>
          <label className="block text-zinc-400 mb-1">Color Theme</label>
          <select
            value={prefs.theme}
            onChange={(e) => savePreferences({ theme: e.target.value as UserPreferences['theme'] })}
            className="w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value="dark">Dark Mode (Default)</option>
            <option value="light">Light Mode</option>
            <option value="system">System Preference</option>
          </select>
        </div>
        <div>
          <label className="block text-zinc-400 mb-1">Interface Density</label>
          <select
            value={prefs.density}
            onChange={(e) => savePreferences({ density: e.target.value as UserPreferences['density'] })}
            className="w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value="comfortable">Comfortable</option>
            <option value="compact">Compact</option>
          </select>
        </div>
        <div>
          <label className="block text-zinc-400 mb-1">Accent Palette</label>
          <select
            value={prefs.accentColor}
            onChange={(e) =>
              savePreferences({ accentColor: e.target.value as UserPreferences['accentColor'] })
            }
            className="w-full px-3 py-2 bg-zinc-950 border border-zinc-800 rounded"
          >
            <option value="emerald">Emerald Security</option>
            <option value="sky">Sky Slate</option>
            <option value="amber">Amber Sentinel</option>
            <option value="slate">Monochrome</option>
          </select>
        </div>
      </div>

      {/* Import & Export with Explicit Security Warnings */}
      <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/30 space-y-3 text-xs">
        <h2 className="text-sm font-medium text-zinc-100">Encrypted Backup, Export & CSV/JSON Import</h2>
        <p className="text-zinc-400">
          Prefer <strong>Encrypted Backup Archive</strong> whenever moving or backing up data. Plaintext
          exports should only be created on trusted encrypted disks and shredded immediately after migration.
        </p>
        <div className="flex flex-wrap gap-2 pt-1">
          <button
            onClick={handleExportEncryptedBackup}
            className="px-3.5 py-2 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 font-medium flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Zero-Knowledge Encrypted Archive (.json)</span>
          </button>

          <button
            onClick={handleExportPlaintextJsonWithWarning}
            className="px-3.5 py-2 rounded border border-amber-500/40 text-amber-300 hover:bg-amber-500/10 flex items-center gap-1.5"
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Export Unencrypted JSON (Danger)</span>
          </button>

          <label className="px-3.5 py-2 rounded border border-zinc-700 hover:bg-zinc-800 text-zinc-200 cursor-pointer flex items-center gap-1.5">
            <FileText className="w-3.5 h-3.5" />
            <span>Import CSV / JSON Into Active Vault</span>
            <input
              type="file"
              accept=".csv,.json"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleImportFile(f);
                e.target.value = '';
              }}
            />
          </label>
        </div>
      </div>

      {/* Permanent Account Deletion */}
      <div className="p-5 rounded-lg border border-rose-500/30 bg-rose-500/5 space-y-3 text-xs">
        <h2 className="text-sm font-medium text-rose-300">Danger Zone — Permanent Account Deletion</h2>
        <p className="text-zinc-400">
          Cryptographically verifies your Master Password and cascade-deletes all vaults, encrypted items,
          revisions, attachments, share links, and session records from PostgreSQL. Irreversible.
        </p>
        <div className="flex gap-2 max-w-md">
          <input
            type="password"
            placeholder="Enter Master Password to confirm"
            value={deleteConfirmPw}
            onChange={(e) => setDeleteConfirmPw(e.target.value)}
            className="flex-1 px-3 py-1.5 bg-zinc-950 border border-rose-500/40 rounded"
          />
          <button
            onClick={async () => {
              if (!deleteConfirmPw) return;
              if (!window.confirm('Destroy your Rampart account and all vaults permanently?')) return;
              const derived = deriveMasterSecrets(deleteConfirmPw, profile.kdfParams);
              zeroize(derived.kek);
              await apiClient.request('/api/v1/users/delete-account', {
                method: 'POST',
                body: JSON.stringify({ currentAuthKeyHex: derived.authKeyHex }),
              });
              clientKeyring.lockAll();
              apiClient.setSessionTokens(null, null);
              onAccountDeleted();
            }}
            className="px-3.5 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white font-medium"
          >
            Delete Account
          </button>
        </div>
      </div>
    </div>
  );
}
