import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ClientKeyringSession } from '../src/crypto/keyring.js';
import { PasswordGeneratorView } from '../src/features/IntelligenceViews.js';
import { getSafeExternalUrl } from '../src/utils/security-ui.js';

describe('@rampart/web — Security UI Guards & Client Keyring Isolation', () => {
  it('blocks XSS / dangerous URI schemes in external vault launch links', () => {
    expect(getSafeExternalUrl('javascript:alert(document.cookie)')).toBeNull();
    expect(getSafeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(getSafeExternalUrl('vbscript:msgbox(1)')).toBeNull();
    expect(getSafeExternalUrl('https://github.com/TheronRadley/rampart')).toBe(
      'https://github.com/TheronRadley/rampart'
    );
    expect(getSafeExternalUrl('example.com/login')).toBe('https://example.com/login');
  });

  it('creates zero-knowledge registration bundle, unlocks keyring, encrypts/decrypts item, and zeroizes on lock', async () => {
    const bundle = await ClientKeyringSession.createRegistrationBundle({
      email: 'client-test@rampart.security',
      displayName: 'Client Tester',
      masterPassword: 'Test-Client-Keyring-Password-2026!',
      kdfMemoryKiB: 8192,
      kdfIterations: 1,
    });

    const session = new ClientKeyringSession();
    session.hydrateFromRegistration({
      email: bundle.requestBody.email,
      umk: bundle.umk,
      privateEncPkcs8: bundle.identityKeys.privateEncryptionKeyPkcs8,
      privateSigPkcs8: bundle.identityKeys.privateSigningKeyPkcs8,
      publicEncB64: bundle.identityKeys.publicEncryptionKey,
      publicSigB64: bundle.identityKeys.publicSigningKey,
      initialVaultId: bundle.initialVaultId,
      initialVaultKey: bundle.initialVaultKey,
    });

    expect(session.isUnlocked).toBe(true);
    expect(session.safetyFingerprint.length).toBeGreaterThan(20);

    const newItemReq = await session.encryptNewItem(bundle.initialVaultId, {
      schemaVersion: 1,
      type: 'login',
      title: 'Internal Registry',
      category: 'DevOps',
      tags: ['docker'],
      notes: 'Encrypted client-side',
      customFields: [],
      login: {
        username: 'deployer',
        email: '',
        password: 'random-secret-value-123!',
        urls: ['https://registry.internal'],
        passwordHistory: [],
      },
    });

    const decrypted = await session.decryptItem(bundle.initialVaultId, {
      id: newItemReq.id,
      vaultId: bundle.initialVaultId,
      folderId: null,
      encryptedPayload: newItemReq.encryptedPayload,
      wrappedItemKey: newItemReq.wrappedItemKey,
      isFavorite: false,
      isPinned: false,
      revision: 1,
      clientUpdatedAt: newItemReq.clientUpdatedAt,
      lastAccessedAt: null,
      deletedAt: null,
      createdAt: newItemReq.clientUpdatedAt,
      updatedAt: newItemReq.clientUpdatedAt,
    });

    expect(decrypted.payload.title).toBe('Internal Registry');
    expect(decrypted.payload.login?.password).toBe('random-secret-value-123!');

    // Locking zeroizes UMK & VaultKeys immediately
    session.lockAll();
    expect(session.isUnlocked).toBe(false);
    expect(session.isVaultUnlocked(bundle.initialVaultId)).toBe(false);
    expect(Array.from(bundle.umk).every((b) => b === 0)).toBe(true);
  });

  it('renders Cryptographic Secret Generator with live entropy estimation', () => {
    render(
      <PasswordGeneratorView
        clipboardSeconds={30}
        onSaveToVault={() => {}}
      />
    );
    expect(screen.getByText('Cryptographic Secret Generator')).toBeDefined();
    expect(screen.getByText(/bits entropy/i)).toBeDefined();
  });
});
