import type {
  CipherEnvelopeV1,
  ECDHGrantEnvelope,
  KdfParams,
  UserPreferences,
} from '@rampart/shared';

export interface ServerUserProfile {
  id: string;
  email: string;
  displayName: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
  hasRecoveryKey: boolean;
  storageQuotaBytes: number;
  preferences: UserPreferences;
  kdfParams: KdfParams;
  keyring: {
    encryptedUmk: CipherEnvelopeV1;
    publicEncryptionKey: string;
    encryptedPrivateEncryptionKey: CipherEnvelopeV1;
    publicSigningKey: string;
    encryptedPrivateSigningKey: CipherEnvelopeV1;
  };
  createdAt: string;
}

export interface ServerVaultRecord {
  id: string;
  ownerId: string;
  vaultType: 'personal' | 'work' | 'family' | 'project';
  encryptedMetadata: CipherEnvelopeV1;
  keyVersion: number;
  revision: number;
  autoLockMinutes: number;
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
  role: 'owner' | 'admin' | 'editor' | 'viewer';
  wrappedVaultKey: CipherEnvelopeV1 | null;
  ecdhVaultKeyGrant: ECDHGrantEnvelope | null;
}

export interface ServerFolderRecord {
  id: string;
  vaultId: string;
  parentFolderId: string | null;
  encryptedMetadata: CipherEnvelopeV1;
  createdAt: string;
  updatedAt: string;
}

export interface ServerVaultItemRecord {
  id: string;
  vaultId: string;
  folderId: string | null;
  encryptedPayload: CipherEnvelopeV1;
  wrappedItemKey: CipherEnvelopeV1;
  isFavorite: boolean;
  isPinned: boolean;
  revision: number;
  clientUpdatedAt: string;
  lastAccessedAt: string | null;
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export class ApiClientError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code: string,
    public readonly details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ApiClientError';
  }
}

class RampartApiClient {
  private sessionToken: string | null = null;
  private csrfToken: string | null = null;

  setSessionTokens(sessionToken: string | null, csrfToken: string | null) {
    this.sessionToken = sessionToken;
    this.csrfToken = csrfToken;
  }

  get hasActiveSession(): boolean {
    return Boolean(this.sessionToken);
  }

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    if (!headers.has('Content-Type') && init.body) {
      headers.set('Content-Type', 'application/json');
    }
    if (this.sessionToken) {
      headers.set('Authorization', `Bearer ${this.sessionToken}`);
    }
    if (this.csrfToken) {
      headers.set('X-CSRF-Token', this.csrfToken);
    }

    const res = await fetch(path, {
      ...init,
      headers,
      credentials: 'include',
    });

    const isJson = res.headers.get('content-type')?.includes('application/json');
    const body = isJson ? await res.json() : null;

    if (!res.ok) {
      throw new ApiClientError(
        (body && typeof body.message === 'string' && body.message) || `HTTP ${res.status}`,
        res.status,
        (body && typeof body.code === 'string' && body.code) || 'API_ERROR',
        body ?? undefined
      );
    }

    return body as T;
  }
}

export const apiClient = new RampartApiClient();
