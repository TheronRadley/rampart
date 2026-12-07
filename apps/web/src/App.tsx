import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { analyzeVaultHealth } from '@rampart/crypto';
import type {
  CipherEnvelopeV1,
  DecryptedVaultItemPayload,
  VaultItemType,
} from '@rampart/shared';
import {
  Activity,
  AlertTriangle,
  Bell,
  BookOpen,
  CheckSquare,
  Clock,
  FileText,
  Folder,
  FolderPlus,
  HeartHandshake,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Paperclip,
  Pin,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Star,
  Trash2,
  Wand2,
} from 'lucide-react';
import {
  ApiClientError,
  apiClient,
  type ServerFolderRecord,
  type ServerUserProfile,
  type ServerVaultItemRecord,
  type ServerVaultRecord,
} from './api/client.js';
import {
  clientKeyring,
  type UnlockedFolder,
  type UnlockedVault,
  type UnlockedVaultItem,
} from './crypto/keyring.js';
import { AuthPortal, PublicShareViewer, VaultLockScreen } from './features/AuthViews.js';
import {
  AuthenticatorManagerView,
  BreachMonitoringView,
  PasswordGeneratorView,
  PasswordHealthCenterView,
} from './features/IntelligenceViews.js';
import {
  EmergencyAccessView,
  MultiVaultsManagerView,
  SecureSharingCenterView,
  SecurityActivityView,
  SecurityAndAccountSettingsView,
} from './features/PlatformViews.js';
import {
  ITEM_TYPE_LABELS,
  VaultItemEditorModal,
  VaultItemInspector,
  type DecryptedAttachmentSummary,
} from './features/VaultItemViews.js';
import { formatRelativeDate } from './utils/security-ui.js';

type NavSection =
  | 'dashboard'
  | 'vault'
  | 'notes'
  | 'identities'
  | 'generator'
  | 'health'
  | 'breach'
  | 'authenticator'
  | 'sharing'
  | 'attachments'
  | 'vaults'
  | 'emergency'
  | 'activity'
  | 'account'
  | 'security'
  | 'notifications'
  | 'docs';

function parseShareFragment(): { tokenId: string; shareKeyB64: string } | null {
  const hash = window.location.hash;
  if (!hash.startsWith('#share=')) return null;
  const raw = hash.slice('#share='.length);
  const dotIdx = raw.indexOf('.');
  if (dotIdx <= 0) return null;
  return {
    tokenId: raw.slice(0, dotIdx),
    shareKeyB64: raw.slice(dotIdx + 1),
  };
}

export function App() {
  // Public zero-knowledge share link detection (#share=<token>.<key>)
  const [shareFragment, setShareFragment] = useState<{ tokenId: string; shareKeyB64: string } | null>(
    () => parseShareFragment()
  );

  useEffect(() => {
    const onHash = () => setShareFragment(parseShareFragment());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const [profile, setProfile] = useState<ServerUserProfile | null>(null);
  const [vaultLocked, setVaultLocked] = useState<boolean>(false);
  const [nav, setNav] = useState<NavSection>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Vault state
  const [vaults, setVaults] = useState<UnlockedVault[]>([]);
  const [activeVaultId, setActiveVaultId] = useState<string>('');
  const [folders, setFolders] = useState<UnlockedFolder[]>([]);
  const [items, setItems] = useState<UnlockedVaultItem[]>([]);
  const [recentEvents, setRecentEvents] = useState<
    Array<{ id: string; eventType: string; severity: string; description: string; createdAt: string }>
  >([]);

  // Vault filtering & selection
  const [searchQuery, setSearchQuery] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'favorites' | 'trash' | VaultItemType>('all');
  const [selectedFolderId, setSelectedFolderId] = useState<string | null>(null);
  const [sortBy, setSortBy] = useState<'updated' | 'title' | 'accessed'>('updated');
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [bulkSelectedIds, setBulkSelectedIds] = useState<Set<string>>(new Set());

  // Editor / Share / Sync Conflict modals
  const [editorState, setEditorState] = useState<{
    open: boolean;
    item: UnlockedVaultItem | null;
    initialType?: VaultItemType;
    prefilledPassword?: string;
  }>({ open: false, item: null });
  const [preselectedShareItemId, setPreselectedShareItemId] = useState<string | null>(null);
  const [itemAttachments, setItemAttachments] = useState<DecryptedAttachmentSummary[]>([]);
  const [syncConflict, setSyncConflict] = useState<{
    localItem: UnlockedVaultItem;
    localNextPayload: DecryptedVaultItemPayload;
    serverDecryptedItem: UnlockedVaultItem;
  } | null>(null);

  const [newFolderName, setNewFolderName] = useState('');
  const [addingFolder, setAddingFolder] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const activeVault = useMemo(
    () => vaults.find((v) => v.id === activeVaultId) ?? vaults[0] ?? null,
    [vaults, activeVaultId]
  );

  const canEditActiveVault = Boolean(
    activeVault && ['owner', 'admin', 'editor'].includes(activeVault.role)
  );

  // Load vaults and active vault contents
  const loadVaultContents = useCallback(async (targetVaultId: string) => {
    if (!targetVaultId || !clientKeyring.isVaultUnlocked(targetVaultId)) return;
    setSyncing(true);
    try {
      const [rawFolders, rawItemsRes] = await Promise.all([
        apiClient.request<ServerFolderRecord[]>(`/api/v1/vaults/${targetVaultId}/folders`),
        apiClient.request<{ items: ServerVaultItemRecord[]; syncedAt: string }>(
          `/api/v1/vaults/${targetVaultId}/items?includeTrash=true`
        ),
      ]);

      // Persist encrypted envelopes (ciphertext only, zero plaintext!) in sessionStorage offline cache
      try {
        sessionStorage.setItem(
          `rampart_cipher_cache_${targetVaultId}`,
          JSON.stringify({ folders: rawFolders, items: rawItemsRes.items })
        );
      } catch {
        // Storage quota ignored
      }

      const unlockedFolders = await Promise.all(
        rawFolders.map((f) => clientKeyring.decryptFolder(targetVaultId, f))
      );
      const unlockedItems = await Promise.all(
        rawItemsRes.items.map((it) => clientKeyring.decryptItem(targetVaultId, it))
      );

      setFolders(unlockedFolders);
      setItems(unlockedItems);
    } catch {
      // Offline fallback: decrypt from local ciphertext cache if network temporarily unreachable
      const cachedRaw = sessionStorage.getItem(`rampart_cipher_cache_${targetVaultId}`);
      if (cachedRaw) {
        const parsed = JSON.parse(cachedRaw) as {
          folders: ServerFolderRecord[];
          items: ServerVaultItemRecord[];
        };
        const unlockedFolders = await Promise.all(
          parsed.folders.map((f) => clientKeyring.decryptFolder(targetVaultId, f))
        );
        const unlockedItems = await Promise.all(
          parsed.items.map((it) => clientKeyring.decryptItem(targetVaultId, it))
        );
        setFolders(unlockedFolders);
        setItems(unlockedItems);
      }
    } finally {
      setSyncing(false);
    }
  }, []);

  const loadAllVaultsAndEvents = useCallback(async () => {
    if (!clientKeyring.isUnlocked) return;
    const [rawVaults, evs] = await Promise.all([
      apiClient.request<ServerVaultRecord[]>('/api/v1/vaults'),
      apiClient.request<typeof recentEvents>('/api/v1/security/events?limit=8'),
    ]);

    const unlockedList: UnlockedVault[] = [];
    for (const rv of rawVaults) {
      const uv = await clientKeyring.unlockVaultRecord(rv);
      unlockedList.push(uv);
    }

    setVaults(unlockedList);
    setRecentEvents(evs);

    const chosenId =
      unlockedList.find((v) => v.id === activeVaultId)?.id ?? unlockedList[0]?.id ?? '';
    setActiveVaultId(chosenId);
    if (chosenId) {
      await loadVaultContents(chosenId);
    }
  }, [activeVaultId, loadVaultContents]);

  const reloadProfile = useCallback(async () => {
    const fresh = await apiClient.request<ServerUserProfile>('/api/v1/auth/me');
    setProfile(fresh);
  }, []);

  // Lock Vault Handler
  const handleLockVault = useCallback(() => {
    clientKeyring.lockAll();
    setItems([]);
    setFolders([]);
    setVaults([]);
    setSelectedItemId(null);
    setVaultLocked(true);
  }, []);

  const handleFullLogout = useCallback(async () => {
    try {
      await apiClient.request('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    clientKeyring.lockAll();
    apiClient.setSessionTokens(null, null);
    setProfile(null);
    setItems([]);
    setFolders([]);
    setVaults([]);
    setVaultLocked(false);
  }, []);

  // Automatic Inactivity Vault Lock Timer
  useEffect(() => {
    if (!profile || vaultLocked) return;
    const lockMs = (profile.preferences?.autoLockMinutes ?? 15) * 60 * 1000;
    let timer = setTimeout(handleLockVault, lockMs);

    const resetTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(handleLockVault, lockMs);
    };

    window.addEventListener('mousemove', resetTimer);
    window.addEventListener('keydown', resetTimer);
    window.addEventListener('click', resetTimer);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('mousemove', resetTimer);
      window.removeEventListener('keydown', resetTimer);
      window.removeEventListener('click', resetTimer);
    };
  }, [profile, vaultLocked, handleLockVault]);

  // Global Keyboard Shortcuts (/ or Ctrl+K search, Alt+N new item, Alt+L lock vault)
  useEffect(() => {
    if (!profile || vaultLocked) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const targetTag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      const inInput = targetTag === 'input' || targetTag === 'textarea' || targetTag === 'select';

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setNav('vault');
        setTimeout(() => searchInputRef.current?.focus(), 40);
      } else if (!inInput && e.key === '/') {
        e.preventDefault();
        setNav('vault');
        setTimeout(() => searchInputRef.current?.focus(), 40);
      } else if (e.altKey && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        setEditorState({ open: true, item: null, initialType: 'login' });
      } else if (e.altKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        handleLockVault();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [profile, vaultLocked, handleLockVault]);

  // Load decrypted attachment metadata whenever selectedItemId changes
  const selectedItem = useMemo(
    () => items.find((i) => i.id === selectedItemId) ?? null,
    [items, selectedItemId]
  );

  const loadSelectedItemAttachments = useCallback(
    async (item: UnlockedVaultItem | null) => {
      if (!item) {
        setItemAttachments([]);
        return;
      }
      try {
        const allVaultAtts = await apiClient.request<
          Array<{
            id: string;
            itemId: string;
            sizeBytes: number;
            createdAt: string;
            encryptedMetadata: CipherEnvelopeV1;
            wrappedFileKey: CipherEnvelopeV1;
          }>
        >(`/api/v1/attachments/vault/${item.vaultId}`);

        const matching = allVaultAtts.filter((a) => a.itemId === item.id);
        const summaries: DecryptedAttachmentSummary[] = [];
        for (const m of matching) {
          const meta = await clientKeyring.decryptAttachmentMetadata(item, m);
          summaries.push({
            id: m.id,
            sizeBytes: m.sizeBytes,
            createdAt: m.createdAt,
            filename: meta.filename,
            mimeType: meta.mimeType,
            sha256Hex: meta.sha256Hex,
          });
        }
        setItemAttachments(summaries);
      } catch {
        setItemAttachments([]);
      }
    },
    []
  );

  useEffect(() => {
    loadSelectedItemAttachments(selectedItem);
  }, [selectedItem, loadSelectedItemAttachments]);

  // Health summary for Dashboard
  const healthSummary = useMemo(() => {
    const active = items.filter((i) => !i.deletedAt);
    return analyzeVaultHealth(
      active.map((i) => ({
        id: i.id,
        createdAt: i.createdAt,
        updatedAt: i.updatedAt,
        payload: i.payload,
      }))
    );
  }, [items]);

  // Filtered & sorted items for Vault / Notes / Identities views
  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const out = items.filter((it) => {
      if (nav === 'notes') {
        if (it.deletedAt || it.payload.type !== 'note') return false;
      } else if (nav === 'identities') {
        if (
          it.deletedAt ||
          !['card', 'identity', 'document'].includes(it.payload.type)
        ) {
          return false;
        }
      } else {
        if (filterMode === 'trash') {
          if (!it.deletedAt) return false;
        } else {
          if (it.deletedAt) return false;
          if (filterMode === 'favorites' && !it.isFavorite) return false;
          if (
            filterMode !== 'all' &&
            filterMode !== 'favorites' &&
            it.payload.type !== filterMode
          ) {
            return false;
          }
        }
        if (selectedFolderId && it.folderId !== selectedFolderId) {
          return false;
        }
      }

      if (!q) return true;
      return (
        it.payload.title.toLowerCase().includes(q) ||
        it.payload.category.toLowerCase().includes(q) ||
        it.payload.tags.some((t) => t.toLowerCase().includes(q)) ||
        (it.payload.login?.username ?? '').toLowerCase().includes(q) ||
        (it.payload.login?.email ?? '').toLowerCase().includes(q) ||
        (it.payload.login?.urls ?? []).some((u) => u.toLowerCase().includes(q)) ||
        (it.payload.note?.content ?? '').toLowerCase().includes(q)
      );
    });

    out.sort((a, b) => {
      if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
      if (sortBy === 'title') return a.payload.title.localeCompare(b.payload.title);
      if (sortBy === 'accessed') {
        return (
          new Date(b.lastAccessedAt ?? 0).getTime() -
          new Date(a.lastAccessedAt ?? 0).getTime()
        );
      }
      return new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime();
    });

    return out;
  }, [items, nav, filterMode, selectedFolderId, searchQuery, sortBy]);

  // Duplicate title/username+url detector in Vault
  const duplicateItemIds = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const it of items.filter((i) => !i.deletedAt && i.payload.type === 'login')) {
      const host = (it.payload.login?.urls?.[0] ?? '').trim().toLowerCase();
      const user = (it.payload.login?.username || it.payload.login?.email || '').trim().toLowerCase();
      if (host && user) {
        const k = `${host}::${user}`;
        map.set(k, [...(map.get(k) ?? []), it.id]);
      }
    }
    const dups = new Set<string>();
    for (const group of map.values()) {
      if (group.length > 1) group.forEach((id) => dups.add(id));
    }
    return dups;
  }, [items]);

  // Item Save (Create or Optimistic-Concurrency Update with 409 Conflict Resolution)
  async function handleSaveItem(
    payload: DecryptedVaultItemPayload,
    folderId: string | null,
    isFavorite: boolean
  ) {
    if (!activeVaultId) return;

    if (!editorState.item) {
      const reqBody = await clientKeyring.encryptNewItem(activeVaultId, payload, {
        folderId,
        isFavorite,
      });
      const created = await apiClient.request<ServerVaultItemRecord>(
        `/api/v1/vaults/${activeVaultId}/items`,
        {
          method: 'POST',
          body: JSON.stringify(reqBody),
        }
      );
      const unlocked = await clientKeyring.decryptItem(activeVaultId, created);
      setItems((prev) => [unlocked, ...prev]);
      setSelectedItemId(unlocked.id);
      setEditorState({ open: false, item: null });
    } else {
      const target = editorState.item;
      try {
        const reqBody = await clientKeyring.encryptUpdatedItem(target, payload, {
          folderId,
          isFavorite,
        });
        const updated = await apiClient.request<ServerVaultItemRecord>(
          `/api/v1/vaults/${activeVaultId}/items/${target.id}`,
          {
            method: 'PATCH',
            body: JSON.stringify(reqBody),
          }
        );
        const unlocked = await clientKeyring.decryptItem(activeVaultId, updated);
        setItems((prev) => prev.map((x) => (x.id === unlocked.id ? unlocked : x)));
        setEditorState({ open: false, item: null });
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 409 && err.details?.['serverItem']) {
          const serverRecord = err.details['serverItem'] as ServerVaultItemRecord;
          const serverDecrypted = await clientKeyring.decryptItem(activeVaultId, serverRecord);
          setSyncConflict({
            localItem: target,
            localNextPayload: payload,
            serverDecryptedItem: serverDecrypted,
          });
          setEditorState({ open: false, item: null });
          return;
        }
        throw err;
      }
    }
  }

  // Public #share=... route
  if (shareFragment) {
    return (
      <PublicShareViewer
        tokenId={shareFragment.tokenId}
        shareKeyB64={shareFragment.shareKeyB64}
        onExitShareView={() => {
          window.location.hash = '';
          setShareFragment(null);
        }}
      />
    );
  }

  if (!profile) {
    return (
      <AuthPortal
        onAuthenticatedAndUnlocked={async (loadedProfile) => {
          setProfile(loadedProfile);
          setVaultLocked(false);
          await loadAllVaultsAndEvents();
        }}
      />
    );
  }

  if (vaultLocked || !clientKeyring.isUnlocked) {
    return (
      <VaultLockScreen
        profile={profile}
        onUnlocked={async () => {
          setVaultLocked(false);
          await loadAllVaultsAndEvents();
        }}
        onFullLogout={handleFullLogout}
      />
    );
  }

  const clipboardSeconds = profile.preferences?.clipboardClearSeconds ?? 30;
  const isCompact = profile.preferences?.density === 'compact';

  const navGroups: Array<{
    heading: string;
    links: Array<{ id: NavSection; label: string; icon: React.ReactNode; badge?: number }>;
  }> = [
    {
      heading: 'Vault & Records',
      links: [
        { id: 'dashboard', label: 'Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
        {
          id: 'vault',
          label: 'Password Vault',
          icon: <KeyRound className="w-4 h-4" />,
          badge: items.filter((i) => !i.deletedAt).length,
        },
        { id: 'notes', label: 'Secure Notes', icon: <FileText className="w-4 h-4" /> },
        { id: 'identities', label: 'Cards & Identity', icon: <Layers className="w-4 h-4" /> },
        { id: 'authenticator', label: 'Authenticator (2FA)', icon: <Clock className="w-4 h-4" /> },
        { id: 'generator', label: 'Generator', icon: <Wand2 className="w-4 h-4" /> },
      ],
    },
    {
      heading: 'Security Intelligence',
      links: [
        {
          id: 'health',
          label: 'Password Health',
          icon: <ShieldCheck className="w-4 h-4" />,
          badge: healthSummary.issues.length || undefined,
        },
        { id: 'breach', label: 'Breach Check', icon: <ShieldAlert className="w-4 h-4" /> },
        { id: 'sharing', label: 'Secure Sharing', icon: <Share2 className="w-4 h-4" /> },
        { id: 'attachments', label: 'Encrypted Files', icon: <Paperclip className="w-4 h-4" /> },
        { id: 'vaults', label: 'Multiple Vaults', icon: <Folder className="w-4 h-4" /> },
        { id: 'emergency', label: 'Emergency Access', icon: <HeartHandshake className="w-4 h-4" /> },
        { id: 'activity', label: 'Security Activity', icon: <Activity className="w-4 h-4" /> },
      ],
    },
    {
      heading: 'Governance',
      links: [
        { id: 'security', label: 'Security Settings', icon: <Shield className="w-4 h-4" /> },
        { id: 'account', label: 'Account & Backup', icon: <Settings className="w-4 h-4" /> },
        { id: 'notifications', label: 'Alerts & Audits', icon: <Bell className="w-4 h-4" /> },
        { id: 'docs', label: 'Help & Cryptography', icon: <BookOpen className="w-4 h-4" /> },
      ],
    },
  ];

  const isVaultSplitView = nav === 'vault' || nav === 'notes' || nav === 'identities';

  return (
    <div className="h-screen overflow-hidden flex bg-zinc-950 text-zinc-100">
      {/* Left Navigation Sidebar */}
      <aside
        className={`${
          mobileMenuOpen ? 'fixed inset-y-0 left-0 z-40 flex' : 'hidden lg:flex'
        } w-64 shrink-0 flex-col border-r border-zinc-800/90 bg-zinc-950`}
      >
        {/* Brand & Vault Switcher */}
        <div className="p-4 border-b border-zinc-800/80 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                <Shield className="w-4 h-4" />
              </div>
              <span className="font-semibold tracking-tight text-sm">Rampart</span>
            </div>
            <button
              onClick={handleLockVault}
              title="Lock Vault (Alt+L)"
              className="px-2 py-1 rounded border border-zinc-800 hover:bg-zinc-900 text-[11px] font-mono text-zinc-300 flex items-center gap-1"
            >
              <Lock className="w-3 h-3 text-emerald-400" />
              <span>Lock</span>
            </button>
          </div>

          <div>
            <select
              aria-label="Active Vault"
              value={activeVaultId}
              onChange={async (e) => {
                const nextId = e.target.value;
                setActiveVaultId(nextId);
                setSelectedItemId(null);
                await loadVaultContents(nextId);
              }}
              className="w-full px-2.5 py-1.5 text-xs bg-zinc-900 border border-zinc-800 rounded text-zinc-200 font-medium"
            >
              {vaults.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.metadata.name} ({v.vaultType})
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-5">
          {navGroups.map((group) => (
            <div key={group.heading}>
              <div className="px-2 mb-1.5 text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                {group.heading}
              </div>
              <div className="space-y-0.5">
                {group.links.map((link) => {
                  const active = nav === link.id;
                  return (
                    <button
                      key={link.id}
                      onClick={() => {
                        setNav(link.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded text-xs transition-colors ${
                        active
                          ? 'bg-zinc-900 text-zinc-100 font-medium border border-zinc-800'
                          : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900/50 border border-transparent'
                      }`}
                    >
                      <span className="flex items-center gap-2.5">
                        <span className={active ? 'text-emerald-400' : 'text-zinc-500'}>
                          {link.icon}
                        </span>
                        <span>{link.label}</span>
                      </span>
                      {link.badge !== undefined && (
                        <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-zinc-800 text-zinc-300">
                          {link.badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Bottom User Bar */}
        <div className="p-3 border-t border-zinc-800/80 flex items-center justify-between gap-2 text-xs">
          <div className="min-w-0">
            <div className="font-medium text-zinc-200 truncate">{profile.displayName}</div>
            <div className="text-[11px] font-mono text-zinc-500 truncate">{profile.email}</div>
          </div>
          <button
            onClick={handleFullLogout}
            title="Sign Out"
            className="p-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-zinc-400 hover:text-rose-400 shrink-0"
          >
            <LogOut className="w-3.5 h-3.5" />
          </button>
        </div>
      </aside>

      {/* Main Application Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Utility Header */}
        <header className="h-13 shrink-0 px-4 lg:px-6 border-b border-zinc-800/80 flex items-center justify-between gap-3 bg-zinc-950">
          <div className="flex items-center gap-3 flex-1 max-w-xl">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="lg:hidden p-1.5 rounded border border-zinc-800 text-zinc-300"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-2.5" />
              <input
                ref={searchInputRef}
                type="text"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  if (!isVaultSplitView) setNav('vault');
                }}
                placeholder="Search decrypted vault locally (/ or Ctrl+K)..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-zinc-900/70 border border-zinc-800 rounded focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => activeVaultId && loadVaultContents(activeVaultId)}
              title="Synchronize Vault Ciphertext"
              className="p-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-zinc-400"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin text-emerald-400' : ''}`} />
            </button>

            {canEditActiveVault && (
              <button
                onClick={() =>
                  setEditorState({
                    open: true,
                    item: null,
                    initialType:
                      nav === 'notes' ? 'note' : nav === 'identities' ? 'card' : 'login',
                  })
                }
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-zinc-950 text-xs font-medium flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>New Entry</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Screen Router */}
        <main className="flex-1 overflow-y-auto">
          {nav === 'dashboard' && (
            <div className="p-6 max-w-6xl mx-auto space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold text-zinc-100">
                    Security Command Overview
                  </h1>
                  <p className="text-xs text-zinc-400 mt-0.5">
                    Active Vault: <strong className="text-zinc-200">{activeVault?.metadata.name}</strong> ·
                    Zero-Knowledge AES-256-GCM Session Active
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setNav('generator')}
                    className="px-3 py-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-200"
                  >
                    Generate Secret
                  </button>
                  <button
                    onClick={() => setNav('breach')}
                    className="px-3 py-1.5 rounded border border-zinc-800 hover:bg-zinc-900 text-xs text-zinc-200"
                  >
                    Run Breach Audit
                  </button>
                </div>
              </div>

              {/* Real Application Metrics Row */}
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                <DashboardMetric
                  label="Vault Entries"
                  value={items.filter((i) => !i.deletedAt).length}
                  onClick={() => setNav('vault')}
                />
                <DashboardMetric
                  label="Health Score"
                  value={`${healthSummary.overallScore}/100`}
                  tone={
                    healthSummary.overallScore >= 85
                      ? 'emerald'
                      : healthSummary.overallScore >= 60
                      ? 'amber'
                      : 'rose'
                  }
                  onClick={() => setNav('health')}
                />
                <DashboardMetric
                  label="Compromised"
                  value={healthSummary.counts.compromised}
                  tone={healthSummary.counts.compromised > 0 ? 'rose' : 'neutral'}
                  onClick={() => setNav('health')}
                />
                <DashboardMetric
                  label="Weak Secrets"
                  value={healthSummary.counts.weak}
                  tone={healthSummary.counts.weak > 0 ? 'amber' : 'neutral'}
                  onClick={() => setNav('health')}
                />
                <DashboardMetric
                  label="Reused Secrets"
                  value={healthSummary.counts.reused}
                  tone={healthSummary.counts.reused > 0 ? 'amber' : 'neutral'}
                  onClick={() => setNav('health')}
                />
              </div>

              {/* Actionable Security Posture Recommendations */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2 space-y-4">
                  <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/25 space-y-3">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-medium text-zinc-200">
                        Recently Accessed & Pinned Records
                      </h2>
                      <button
                        onClick={() => setNav('vault')}
                        className="text-xs text-emerald-400 hover:underline"
                      >
                        Open Full Vault
                      </button>
                    </div>

                    {items.filter((i) => !i.deletedAt).length === 0 ? (
                      <div className="py-8 text-center space-y-3">
                        <p className="text-xs text-zinc-400">
                          Your encrypted vault has no entries yet. Create your first credential, secure
                          note, SSH key, or TOTP seed.
                        </p>
                        <button
                          onClick={() =>
                            setEditorState({ open: true, item: null, initialType: 'login' })
                          }
                          className="px-3.5 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium"
                        >
                          Create First Vault Entry
                        </button>
                      </div>
                    ) : (
                      <div className="divide-y divide-zinc-800/80">
                        {items
                          .filter((i) => !i.deletedAt)
                          .slice(0, 6)
                          .map((it) => (
                            <button
                              key={it.id}
                              onClick={() => {
                                setSelectedItemId(it.id);
                                setNav('vault');
                              }}
                              className="w-full py-2.5 flex items-center justify-between text-left hover:bg-zinc-900/40 px-2 rounded"
                            >
                              <div>
                                <div className="text-xs font-medium text-zinc-100">
                                  {it.payload.title}
                                </div>
                                <div className="text-[11px] font-mono text-zinc-500">
                                  {ITEM_TYPE_LABELS[it.payload.type]} · Rev {it.revision}
                                </div>
                              </div>
                              <span className="text-[11px] font-mono text-zinc-500">
                                {formatRelativeDate(it.updatedAt)}
                              </span>
                            </button>
                          ))}
                      </div>
                    )}
                  </div>

                  {/* Account Posture Recommendations */}
                  <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/25 space-y-3">
                    <h2 className="text-sm font-medium text-zinc-200">
                      Actionable Security Recommendations
                    </h2>
                    <div className="space-y-2 text-xs">
                      {!profile.mfaEnabled && (
                        <div className="p-3 rounded border border-amber-500/30 bg-amber-500/5 flex items-center justify-between gap-2">
                          <span className="text-zinc-300">
                            Enable RFC 6238 Two-Factor Authentication on your Rampart account login.
                          </span>
                          <button
                            onClick={() => setNav('security')}
                            className="text-emerald-400 hover:underline shrink-0"
                          >
                            Configure MFA
                          </button>
                        </div>
                      )}
                      {!profile.hasRecoveryKey && (
                        <div className="p-3 rounded border border-zinc-800 bg-zinc-950 flex items-center justify-between gap-2">
                          <span className="text-zinc-300">
                            Generate a 256-bit zero-knowledge Recovery Key in case you forget your Master
                            Password.
                          </span>
                          <button
                            onClick={() => setNav('security')}
                            className="text-emerald-400 hover:underline shrink-0"
                          >
                            Setup Recovery Key
                          </button>
                        </div>
                      )}
                      {healthSummary.issues.slice(0, 3).map((iss) => (
                        <div
                          key={iss.id}
                          className="p-3 rounded border border-rose-500/25 bg-rose-500/5 flex items-center justify-between gap-2"
                        >
                          <span className="text-zinc-300">
                            <strong>{iss.itemTitle}:</strong> {iss.summary}
                          </span>
                          <button
                            onClick={() => {
                              setSelectedItemId(iss.itemId);
                              setNav('vault');
                            }}
                            className="text-rose-300 hover:underline shrink-0"
                          >
                            Fix Now
                          </button>
                        </div>
                      ))}
                      {profile.mfaEnabled &&
                        profile.hasRecoveryKey &&
                        healthSummary.issues.length === 0 && (
                          <p className="text-zinc-400">
                            Account MFA, zero-knowledge Recovery Key, and vault credential posture are all
                            healthy.
                          </p>
                        )}
                    </div>
                  </div>
                </div>

                {/* Recent Security Events Feed */}
                <div className="p-5 rounded-lg border border-zinc-800 bg-zinc-900/25 space-y-3 h-fit">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-medium text-zinc-200">Recent Security Activity</h2>
                    <button
                      onClick={() => setNav('activity')}
                      className="text-xs text-emerald-400 hover:underline"
                    >
                      All Events
                    </button>
                  </div>
                  <div className="space-y-2.5">
                    {recentEvents.map((ev) => (
                      <div key={ev.id} className="text-xs border-b border-zinc-800/70 pb-2 last:border-0">
                        <div className="font-mono text-[10px] text-emerald-400">{ev.eventType}</div>
                        <div className="text-zinc-300 mt-0.5">{ev.description}</div>
                        <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                          {formatRelativeDate(ev.createdAt)}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Split-Pane Encrypted Vault / Secure Notes / Cards & Identities */}
          {isVaultSplitView && (
            <div className="h-full flex flex-col md:flex-row overflow-hidden">
              {/* Left Filter & Folder Rail (on full Vault screen) */}
              {nav === 'vault' && (
                <div className="w-full md:w-52 shrink-0 border-b md:border-b-0 md:border-r border-zinc-800/80 p-3 space-y-4 overflow-y-auto bg-zinc-950">
                  <div className="space-y-0.5 text-xs">
                    {(
                      [
                        ['all', 'All Items'],
                        ['favorites', 'Favorites'],
                        ['login', 'Logins'],
                        ['ssh', 'SSH Keys'],
                        ['api', 'API Credentials'],
                        ['wifi', 'Wi-Fi Networks'],
                        ['license', 'Software Licenses'],
                        ['trash', 'Trash'],
                      ] as const
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        onClick={() => {
                          setFilterMode(id);
                          setSelectedFolderId(null);
                        }}
                        className={`w-full text-left px-2.5 py-1.5 rounded ${
                          filterMode === id && !selectedFolderId
                            ? 'bg-zinc-900 text-zinc-100 font-medium'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  {/* Encrypted Folders */}
                  <div className="border-t border-zinc-800/80 pt-3 space-y-1.5">
                    <div className="flex items-center justify-between px-2">
                      <span className="text-[10px] font-mono uppercase text-zinc-500">Folders</span>
                      {canEditActiveVault && (
                        <button
                          onClick={() => setAddingFolder(!addingFolder)}
                          title="New Encrypted Folder"
                          className="text-zinc-400 hover:text-emerald-400"
                        >
                          <FolderPlus className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>

                    {addingFolder && (
                      <form
                        onSubmit={async (e) => {
                          e.preventDefault();
                          if (!newFolderName.trim() || !activeVaultId) return;
                          const body = await clientKeyring.encryptNewFolder(
                            activeVaultId,
                            newFolderName.trim(),
                            null
                          );
                          const created = await apiClient.request<ServerFolderRecord>(
                            `/api/v1/vaults/${activeVaultId}/folders`,
                            {
                              method: 'POST',
                              body: JSON.stringify(body),
                            }
                          );
                          const unlocked = await clientKeyring.decryptFolder(activeVaultId, created);
                          setFolders((prev) => [...prev, unlocked]);
                          setNewFolderName('');
                          setAddingFolder(false);
                        }}
                        className="px-1 space-y-1"
                      >
                        <input
                          type="text"
                          autoFocus
                          value={newFolderName}
                          onChange={(e) => setNewFolderName(e.target.value)}
                          placeholder="Folder name..."
                          className="w-full px-2 py-1 text-xs bg-zinc-900 border border-zinc-800 rounded"
                        />
                      </form>
                    )}

                    {folders.map((f) => (
                      <button
                        key={f.id}
                        onClick={() => {
                          setSelectedFolderId(f.id);
                          setFilterMode('all');
                        }}
                        className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded text-xs ${
                          selectedFolderId === f.id
                            ? 'bg-zinc-900 text-emerald-300 font-medium'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <span className="truncate">{f.metadata.name}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Middle Item List Column */}
              <div className="w-full md:w-80 shrink-0 border-b md:border-b-0 md:border-r border-zinc-800/80 flex flex-col bg-zinc-950">
                <div className="px-3 py-2.5 border-b border-zinc-800/80 flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2">
                    <Sliders className="w-3.5 h-3.5 text-zinc-500" />
                    <select
                      aria-label="Sort entries"
                      value={sortBy}
                      onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
                      className="bg-transparent text-zinc-300 focus:outline-none"
                    >
                      <option value="updated">Updated</option>
                      <option value="title">Alphabetical</option>
                      <option value="accessed">Recently Accessed</option>
                    </select>
                  </div>

                  {filterMode === 'trash' && filteredItems.length > 0 && canEditActiveVault && (
                    <button
                      onClick={async () => {
                        if (!window.confirm('Permanently erase all items in Trash?')) return;
                        await apiClient.request(`/api/v1/vaults/${activeVaultId}/trash`, {
                          method: 'DELETE',
                        });
                        setItems((prev) => prev.filter((i) => !i.deletedAt));
                        setSelectedItemId(null);
                      }}
                      className="text-[11px] text-rose-400 hover:underline"
                    >
                      Empty Trash
                    </button>
                  )}
                </div>

                {/* Bulk Operations Bar */}
                {bulkSelectedIds.size > 0 && canEditActiveVault && (
                  <div className="px-3 py-2 bg-emerald-500/10 border-b border-emerald-500/30 flex items-center justify-between text-[11px]">
                    <span className="font-mono text-emerald-300">
                      {bulkSelectedIds.size} selected
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={async () => {
                          const ids = Array.from(bulkSelectedIds);
                          await apiClient.request(`/api/v1/vaults/${activeVaultId}/items/bulk`, {
                            method: 'POST',
                            body: JSON.stringify({ itemIds: ids, action: 'favorite' }),
                          });
                          setItems((prev) =>
                            prev.map((x) => (bulkSelectedIds.has(x.id) ? { ...x, isFavorite: true } : x))
                          );
                          setBulkSelectedIds(new Set());
                        }}
                        className="text-zinc-200 hover:underline"
                      >
                        Favorite
                      </button>
                      <button
                        onClick={async () => {
                          const ids = Array.from(bulkSelectedIds);
                          await apiClient.request(`/api/v1/vaults/${activeVaultId}/items/bulk`, {
                            method: 'POST',
                            body: JSON.stringify({ itemIds: ids, action: 'soft_delete' }),
                          });
                          const now = new Date().toISOString();
                          setItems((prev) =>
                            prev.map((x) => (bulkSelectedIds.has(x.id) ? { ...x, deletedAt: now } : x))
                          );
                          setBulkSelectedIds(new Set());
                        }}
                        className="text-rose-300 hover:underline"
                      >
                        Trash
                      </button>
                      <button
                        onClick={() => setBulkSelectedIds(new Set())}
                        className="text-zinc-400"
                      >
                        Clear
                      </button>
                    </div>
                  </div>
                )}

                <div className="flex-1 overflow-y-auto divide-y divide-zinc-800/60">
                  {filteredItems.length === 0 ? (
                    <div className="p-6 text-center text-xs text-zinc-500">
                      No matching encrypted records.
                    </div>
                  ) : (
                    filteredItems.map((it) => {
                      const selected = it.id === selectedItemId;
                      const isDup = duplicateItemIds.has(it.id);
                      const checked = bulkSelectedIds.has(it.id);

                      return (
                        <div
                          key={it.id}
                          onClick={async () => {
                            setSelectedItemId(it.id);
                            apiClient
                              .request(`/api/v1/vaults/${it.vaultId}/items/${it.id}/access`, {
                                method: 'POST',
                              })
                              .catch(() => {});
                          }}
                          className={`${
                            isCompact ? 'py-2 px-3' : 'py-3 px-3.5'
                          } cursor-pointer flex items-start gap-2.5 transition-colors ${
                            selected ? 'bg-zinc-900' : 'hover:bg-zinc-900/40'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onClick={(e) => e.stopPropagation()}
                            onChange={(e) => {
                              const next = new Set(bulkSelectedIds);
                              if (e.target.checked) next.add(it.id);
                              else next.delete(it.id);
                              setBulkSelectedIds(next);
                            }}
                            className="mt-1 rounded border-zinc-700 bg-zinc-950"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-1">
                              <span className="text-xs font-medium text-zinc-100 truncate">
                                {it.payload.title}
                              </span>
                              <div className="flex items-center gap-1 shrink-0">
                                {it.isPinned && <Pin className="w-3 h-3 text-emerald-400" />}
                                {it.isFavorite && <Star className="w-3 h-3 text-amber-400" />}
                              </div>
                            </div>
                            <div className="text-[11px] font-mono text-zinc-500 truncate mt-0.5">
                              {it.payload.login?.username ||
                                it.payload.login?.email ||
                                ITEM_TYPE_LABELS[it.payload.type]}
                            </div>
                            {isDup && (
                              <span className="inline-block mt-1 text-[10px] px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                Duplicate Account
                              </span>
                            )}
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Right Item Inspector Pane */}
              <div className="flex-1 min-w-0 overflow-hidden">
                {selectedItem ? (
                  <VaultItemInspector
                    item={selectedItem}
                    folders={folders}
                    canEdit={canEditActiveVault}
                    clipboardSeconds={clipboardSeconds}
                    attachments={itemAttachments}
                    onEdit={() => setEditorState({ open: true, item: selectedItem })}
                    onToggleFavorite={async () => {
                      const req = await clientKeyring.encryptUpdatedItem(
                        selectedItem,
                        selectedItem.payload,
                        { isFavorite: !selectedItem.isFavorite }
                      );
                      const updated = await apiClient.request<ServerVaultItemRecord>(
                        `/api/v1/vaults/${selectedItem.vaultId}/items/${selectedItem.id}`,
                        { method: 'PATCH', body: JSON.stringify(req) }
                      );
                      const unlocked = await clientKeyring.decryptItem(selectedItem.vaultId, updated);
                      setItems((prev) => prev.map((x) => (x.id === unlocked.id ? unlocked : x)));
                    }}
                    onTogglePin={async () => {
                      const req = await clientKeyring.encryptUpdatedItem(
                        selectedItem,
                        selectedItem.payload,
                        { isPinned: !selectedItem.isPinned }
                      );
                      const updated = await apiClient.request<ServerVaultItemRecord>(
                        `/api/v1/vaults/${selectedItem.vaultId}/items/${selectedItem.id}`,
                        { method: 'PATCH', body: JSON.stringify(req) }
                      );
                      const unlocked = await clientKeyring.decryptItem(selectedItem.vaultId, updated);
                      setItems((prev) => prev.map((x) => (x.id === unlocked.id ? unlocked : x)));
                    }}
                    onShare={() => {
                      setPreselectedShareItemId(selectedItem.id);
                      setNav('sharing');
                    }}
                    onSoftDelete={async () => {
                      await apiClient.request(
                        `/api/v1/vaults/${selectedItem.vaultId}/items/${selectedItem.id}`,
                        { method: 'DELETE' }
                      );
                      setItems((prev) =>
                        prev.map((x) =>
                          x.id === selectedItem.id
                            ? { ...x, deletedAt: new Date().toISOString() }
                            : x
                        )
                      );
                    }}
                    onRestore={async () => {
                      await apiClient.request(`/api/v1/vaults/${selectedItem.vaultId}/items/bulk`, {
                        method: 'POST',
                        body: JSON.stringify({ itemIds: [selectedItem.id], action: 'restore' }),
                      });
                      setItems((prev) =>
                        prev.map((x) => (x.id === selectedItem.id ? { ...x, deletedAt: null } : x))
                      );
                    }}
                    onPermanentDelete={async () => {
                      await apiClient.request(
                        `/api/v1/vaults/${selectedItem.vaultId}/items/${selectedItem.id}?permanent=true`,
                        { method: 'DELETE' }
                      );
                      setItems((prev) => prev.filter((x) => x.id !== selectedItem.id));
                      setSelectedItemId(null);
                    }}
                    onUploadAttachment={async (file) => {
                      const bundle = await clientKeyring.encryptAttachment(selectedItem, file);
                      await apiClient.request(`/api/v1/attachments/vault/${selectedItem.vaultId}`, {
                        method: 'POST',
                        body: JSON.stringify(bundle),
                      });
                      await loadSelectedItemAttachments(selectedItem);
                    }}
                    onDownloadAttachment={async (attachmentId) => {
                      const full = await apiClient.request<{
                        id: string;
                        encryptedMetadata: CipherEnvelopeV1;
                        encryptedBlob: CipherEnvelopeV1;
                        wrappedFileKey: CipherEnvelopeV1;
                      }>(`/api/v1/attachments/vault/${selectedItem.vaultId}/${attachmentId}`);
                      const { metadata, bytes } = await clientKeyring.decryptAttachmentBlob(
                        selectedItem,
                        full
                      );
                      const copyBuf = new Uint8Array(bytes.byteLength);
                      copyBuf.set(bytes);
                      const blob = new Blob([copyBuf.buffer], {
                        type: metadata.mimeType || 'application/octet-stream',
                      });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = metadata.filename;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    onDeleteAttachment={async (attachmentId) => {
                      await apiClient.request(
                        `/api/v1/attachments/vault/${selectedItem.vaultId}/${attachmentId}`,
                        { method: 'DELETE' }
                      );
                      await loadSelectedItemAttachments(selectedItem);
                    }}
                  />
                ) : (
                  <div className="h-full flex flex-col items-center justify-center p-8 text-center text-xs text-zinc-500 space-y-2">
                    <CheckSquare className="w-6 h-6 text-zinc-700" />
                    <p>Select a vault record to decrypt and inspect its fields locally.</p>
                  </div>
                )}
              </div>
            </div>
          )}

          {nav === 'generator' && (
            <PasswordGeneratorView
              clipboardSeconds={clipboardSeconds}
              onSaveToVault={(val) => {
                setEditorState({
                  open: true,
                  item: null,
                  initialType: 'login',
                  prefilledPassword: val,
                });
              }}
            />
          )}

          {nav === 'health' && (
            <PasswordHealthCenterView
              activeVaultId={activeVaultId}
              items={items}
              onInspectItem={(id) => {
                setSelectedItemId(id);
                setNav('vault');
              }}
            />
          )}

          {nav === 'breach' && (
            <BreachMonitoringView
              items={items}
              hibpOptIn={Boolean(profile.preferences?.hibpCheckEnabled)}
              onToggleHibpOptIn={async (enabled) => {
                await apiClient.request('/api/v1/users/preferences', {
                  method: 'PATCH',
                  body: JSON.stringify({ hibpCheckEnabled: enabled }),
                });
                await reloadProfile();
              }}
              onPersistBreachCheckResult={async (item, res) => {
                const nextPayload: DecryptedVaultItemPayload = {
                  ...item.payload,
                  breachCheck: {
                    checkedAt: new Date().toISOString(),
                    exposureCount: res.exposureCount,
                    source: res.source,
                    passwordSha1Prefix: res.prefix,
                  },
                };
                const req = await clientKeyring.encryptUpdatedItem(item, nextPayload);
                const updated = await apiClient.request<ServerVaultItemRecord>(
                  `/api/v1/vaults/${item.vaultId}/items/${item.id}`,
                  { method: 'PATCH', body: JSON.stringify(req) }
                );
                const unlocked = await clientKeyring.decryptItem(item.vaultId, updated);
                setItems((prev) => prev.map((x) => (x.id === unlocked.id ? unlocked : x)));
              }}
            />
          )}

          {nav === 'authenticator' && (
            <AuthenticatorManagerView
              items={items}
              clipboardSeconds={clipboardSeconds}
              canEdit={canEditActiveVault}
              onAddTotpEntry={async ({ issuer, accountName, secret }) => {
                const payload: DecryptedVaultItemPayload = {
                  schemaVersion: 1,
                  type: 'totp',
                  title: `${issuer} (${accountName})`,
                  category: 'Authenticator',
                  tags: ['2fa', 'totp'],
                  notes: '',
                  customFields: [],
                  totp: {
                    issuer,
                    accountName,
                    secret,
                    algorithm: 'SHA1',
                    digits: 6,
                    period: 30,
                  },
                };
                await handleSaveItem(payload, null, false);
              }}
              onDeleteTotpEntry={async (id) => {
                await apiClient.request(`/api/v1/vaults/${activeVaultId}/items/${id}`, {
                  method: 'DELETE',
                });
                setItems((prev) =>
                  prev.map((x) =>
                    x.id === id ? { ...x, deletedAt: new Date().toISOString() } : x
                  )
                );
              }}
            />
          )}

          {nav === 'sharing' && (
            <SecureSharingCenterView
              activeVaultId={activeVaultId}
              items={items}
              preselectedItemId={preselectedShareItemId}
            />
          )}

          {nav === 'vaults' && (
            <MultiVaultsManagerView
              vaults={vaults}
              activeVaultId={activeVaultId}
              onSelectVault={async (id) => {
                setActiveVaultId(id);
                setSelectedItemId(null);
                await loadVaultContents(id);
                setNav('vault');
              }}
              onCreateVault={async (params) => {
                const body = await clientKeyring.createEncryptedVaultPayload({
                  ...params,
                  accent: 'emerald',
                });
                await apiClient.request('/api/v1/vaults', {
                  method: 'POST',
                  body: JSON.stringify(body),
                });
                await loadAllVaultsAndEvents();
              }}
              onLockSingleVault={(id) => {
                clientKeyring.lockSingleVault(id);
                if (id === activeVaultId) {
                  handleLockVault();
                }
              }}
              onDeleteVault={async (id) => {
                await apiClient.request(`/api/v1/vaults/${id}`, { method: 'DELETE' });
                await loadAllVaultsAndEvents();
              }}
              onRefreshVaults={loadAllVaultsAndEvents}
            />
          )}

          {nav === 'emergency' && <EmergencyAccessView profile={profile} />}

          {nav === 'activity' && <SecurityActivityView />}

          {(nav === 'account' ||
            nav === 'security' ||
            nav === 'notifications' ||
            nav === 'attachments' ||
            nav === 'docs') && (
            <SecurityAndAccountSettingsView
              tab={nav}
              profile={profile}
              items={items}
              onProfileReload={reloadProfile}
              onImportDecryptedItems={async (rows) => {
                let imported = 0;
                for (const r of rows) {
                  const payload: DecryptedVaultItemPayload = {
                    schemaVersion: 1,
                    type: 'login',
                    title: r.title,
                    category: 'Imported',
                    tags: ['imported'],
                    notes: r.notes,
                    customFields: [],
                    login: {
                      username: r.username,
                      email: '',
                      password: r.password,
                      urls: r.url ? [r.url] : [],
                      passwordUpdatedAt: new Date().toISOString(),
                      passwordHistory: [],
                    },
                  };
                  const reqBody = await clientKeyring.encryptNewItem(activeVaultId, payload);
                  const created = await apiClient.request<ServerVaultItemRecord>(
                    `/api/v1/vaults/${activeVaultId}/items`,
                    { method: 'POST', body: JSON.stringify(reqBody) }
                  );
                  const unlocked = await clientKeyring.decryptItem(activeVaultId, created);
                  setItems((prev) => [unlocked, ...prev]);
                  imported++;
                }
                return imported;
              }}
              onAccountDeleted={() => {
                setProfile(null);
                setItems([]);
                setVaults([]);
              }}
            />
          )}
        </main>
      </div>

      {/* Create / Edit Item Modal */}
      {editorState.open && (
        <VaultItemEditorModal
          initialItem={
            editorState.prefilledPassword
              ? null
              : editorState.item
          }
          initialType={editorState.initialType}
          folders={folders}
          onCancel={() => setEditorState({ open: false, item: null })}
          onSave={async (payload, folderId, isFav) => {
            if (editorState.prefilledPassword && payload.type === 'login' && payload.login && !payload.login.password) {
              payload.login.password = editorState.prefilledPassword;
            }
            await handleSaveItem(payload, folderId, isFav);
          }}
        />
      )}

      {/* Lossless Sync Conflict Resolution Dialog */}
      {syncConflict && (
        <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4">
          <div className="max-w-lg w-full rounded-lg border border-amber-500/40 bg-zinc-950 p-6 space-y-4">
            <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
              <AlertTriangle className="w-4 h-4" />
              <span>Synchronization Revision Conflict Detected</span>
            </div>
            <p className="text-xs text-zinc-300 leading-relaxed">
              <strong>{syncConflict.serverDecryptedItem.payload.title}</strong> was updated on another
              device (Server Revision {syncConflict.serverDecryptedItem.revision}). Rampart blocked a
              silent overwrite. Choose how to resolve without losing data:
            </p>
            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <button
                onClick={() => {
                  setItems((prev) =>
                    prev.map((x) =>
                      x.id === syncConflict.serverDecryptedItem.id
                        ? syncConflict.serverDecryptedItem
                        : x
                    )
                  );
                  setSyncConflict(null);
                }}
                className="px-3 py-1.5 rounded border border-zinc-700 text-xs text-zinc-200"
              >
                Keep Server Revision ({syncConflict.serverDecryptedItem.revision})
              </button>
              <button
                onClick={async () => {
                  // Save local draft on top of latest server revision (archiving server rev in vault_item_revisions!)
                  const req = await clientKeyring.encryptUpdatedItem(
                    syncConflict.serverDecryptedItem,
                    syncConflict.localNextPayload,
                    { baseRevision: syncConflict.serverDecryptedItem.revision }
                  );
                  const updated = await apiClient.request<ServerVaultItemRecord>(
                    `/api/v1/vaults/${activeVaultId}/items/${syncConflict.serverDecryptedItem.id}`,
                    { method: 'PATCH', body: JSON.stringify(req) }
                  );
                  const unlocked = await clientKeyring.decryptItem(activeVaultId, updated);
                  setItems((prev) => prev.map((x) => (x.id === unlocked.id ? unlocked : x)));
                  setSyncConflict(null);
                }}
                className="px-3 py-1.5 rounded bg-emerald-600 text-zinc-950 text-xs font-medium"
              >
                Promote My Draft to Rev {syncConflict.serverDecryptedItem.revision + 1} (Archives Server Copy)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function DashboardMetric({
  label,
  value,
  tone = 'neutral',
  onClick,
}: {
  label: string;
  value: string | number;
  tone?: 'neutral' | 'emerald' | 'amber' | 'rose';
  onClick: () => void;
}) {
  const color =
    tone === 'emerald'
      ? 'text-emerald-400'
      : tone === 'amber'
      ? 'text-amber-400'
      : tone === 'rose'
      ? 'text-rose-400'
      : 'text-zinc-100';

  return (
    <button
      onClick={onClick}
      className="p-4 rounded-lg border border-zinc-800 hover:border-zinc-700 bg-zinc-900/30 text-left transition-colors"
    >
      <div className="text-[11px] text-zinc-400">{label}</div>
      <div className={`text-2xl font-mono font-semibold mt-1 ${color}`}>{value}</div>
    </button>
  );
}
