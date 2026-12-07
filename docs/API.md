# Rampart — REST & OpenAPI Reference

Interactive Swagger / OpenAPI documentation is automatically served by `@rampart/api` at **`/api/docs`**.

All state-changing endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) require either:
- `Authorization: Bearer <sessionToken>`, OR
- `Cookie: rampart_sid=<sessionToken>` **plus** `X-CSRF-Token: <csrfToken>`.

All request bodies are strictly validated with Zod (`@rampart/shared`) and return structured errors (`{ code, message, statusCode, timestamp }`).

---

## 1. Authentication & Sessions (`/api/v1/auth`)

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/auth/kdf-params` | Fetch user KDF salt & Argon2id parameters (enumeration-resistant HMAC salt for unknown emails). |
| `POST` | `/api/v1/auth/register` | Register account, store `authVerifierHash`, wrapped `UMK`, P-256 identity keys, and initial vault. |
| `POST` | `/api/v1/auth/verify-email` | Confirm email verification token. |
| `POST` | `/api/v1/auth/login` | Verify `authKeyHex` against server Argon2id verifier; returns session or `mfaChallengeToken`. |
| `POST` | `/api/v1/auth/mfa/verify` | Complete login MFA challenge using RFC 6238 TOTP code (with replay guard) or single-use recovery code. |
| `POST` | `/api/v1/auth/logout` | Revoke active session in PostgreSQL and clear `rampart_sid` cookie. |
| `GET` | `/api/v1/auth/me` | Return authenticated profile, preferences, and encrypted keyring envelopes. |
| `POST` | `/api/v1/auth/mfa/enroll` | Provision server-encrypted TOTP secret and `otpauth://` URI for Rampart login MFA. |
| `POST` | `/api/v1/auth/mfa/confirm` | Verify TOTP code, activate login MFA, and issue 8 hashed recovery codes. |
| `POST` | `/api/v1/auth/mfa/disable` | Disable login MFA after verifying `currentAuthKeyHex`. |
| `POST` | `/api/v1/auth/password/change` | Rotate Master Password, KDF salt, `authVerifierHash`, and re-wrapped `UMK`; optionally revoke other sessions. |
| `POST` | `/api/v1/auth/recovery/setup` | Store `UMK` wrapped under user-held 256-bit Recovery Key. |
| `POST` | `/api/v1/auth/recovery/lookup-user` | Enumeration-resistant recovery salt context lookup. |
| `POST` | `/api/v1/auth/recovery/challenge` | Verify `recoveryVerifierHex` and return `recoveryWrappedUmk`. |
| `POST` | `/api/v1/auth/recovery/complete` | Complete zero-knowledge recovery with new `KdfParams`, `newAuthKeyHex`, and `reEncryptedUmk`; revokes all prior sessions. |
| `GET` | `/api/v1/auth/sessions` | List active non-expired sessions with `isCurrent` and `isSuspicious` flags. |
| `DELETE` | `/api/v1/auth/sessions/others` | Revoke all sessions except the current one. |
| `DELETE` | `/api/v1/auth/sessions/:sessionId` | Revoke a specific session. |
| `GET` | `/api/v1/auth/devices` | List enrolled device records. |
| `DELETE` | `/api/v1/auth/devices/:deviceId` | Remove device and revoke its sessions. |

---

## 2. Vaults, Folders & Encrypted Items (`/api/v1/vaults`)

| Method | Path | Minimum Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/vaults` | Member | List all vaults accessible to current user (`wrappedVaultKey` or `ecdhVaultKeyGrant`). |
| `POST` | `/api/v1/vaults` | Authenticated | Create a new isolated encrypted vault (`personal`, `work`, `family`, `project`). |
| `GET` | `/api/v1/vaults/recipients/lookup` | Authenticated | Lookup registered user's `ECDH P-256` & `ECDSA P-256` public keys + safety fingerprint. |
| `PATCH` | `/api/v1/vaults/:vaultId` | `admin` | Update encrypted vault metadata or auto-lock interval. |
| `DELETE` | `/api/v1/vaults/:vaultId` | `owner` | Delete a non-default vault and cascade-remove its contents. |
| `GET` | `/api/v1/vaults/:vaultId/members` | `viewer` | List vault members and roles. |
| `POST` | `/api/v1/vaults/:vaultId/members` | `admin` | Grant signed `ECDHGrantEnvelope` vault key access to another user. |
| `DELETE` | `/api/v1/vaults/:vaultId/members/:memberUserId` | `admin` | Revoke vault membership. |
| `GET` | `/api/v1/vaults/:vaultId/folders` | `viewer` | List encrypted folders in vault. |
| `POST` | `/api/v1/vaults/:vaultId/folders` | `editor` | Create encrypted folder. |
| `PATCH` | `/api/v1/vaults/:vaultId/folders/:folderId` | `editor` | Rename/update encrypted folder metadata. |
| `DELETE` | `/api/v1/vaults/:vaultId/folders/:folderId` | `editor` | Delete folder (`vault_items.folder_id` set to `NULL`). |
| `GET` | `/api/v1/vaults/:vaultId/items` | `viewer` | List or delta-sync (`?updatedSince=...&includeTrash=true`) encrypted items. |
| `POST` | `/api/v1/vaults/:vaultId/items` | `editor` | Create encrypted item (`idempotencyKey` prevents duplicate creation on retry). |
| `PATCH` | `/api/v1/vaults/:vaultId/items/:itemId` | `editor` | Optimistic-concurrency update (`expectedRevision`); archives prior revision; returns `409` on conflict. |
| `POST` | `/api/v1/vaults/:vaultId/items/:itemId/access` | `viewer` | Update `lastAccessedAt` timestamp. |
| `GET` | `/api/v1/vaults/:vaultId/items/:itemId/revisions` | `viewer` | Fetch encrypted historical revisions for an item. |
| `DELETE` | `/api/v1/vaults/:vaultId/items/:itemId` | `editor` | Soft-delete to Trash or permanently erase (`?permanent=true`). |
| `POST` | `/api/v1/vaults/:vaultId/items/bulk` | `editor` | Bulk favorite, unfavorite, move folder, trash, restore, or erase. |
| `DELETE` | `/api/v1/vaults/:vaultId/trash` | `editor` | Permanently empty all trashed items in vault. |

---

## 3. Attachments, Sharing, Emergency Access & Governance

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/attachments/quota` | Retrieve encrypted attachment storage usage vs. quota bytes. |
| `GET` | `/api/v1/attachments/vault/:vaultId` | List encrypted attachment metadata envelopes for a vault. |
| `POST` | `/api/v1/attachments/vault/:vaultId` | Upload client-encrypted file attachment + wrapped `FileKey` (10 MiB limit). |
| `GET` | `/api/v1/attachments/vault/:vaultId/:attachmentId` | Download encrypted attachment blob envelope for local decryption & SHA-256 verification. |
| `DELETE` | `/api/v1/attachments/vault/:vaultId/:attachmentId` | Delete encrypted attachment. |
| `POST` | `/api/v1/sharing/links` | Create revocable zero-knowledge share link (`ShareKey` stays in client `#fragment`). |
| `GET` | `/api/v1/sharing/links` | List share links created by user with view counts and status. |
| `DELETE` | `/api/v1/sharing/links/:shareId` | Immediately revoke share link. |
| `POST` | `/api/v1/sharing/public/:tokenId/consume` | Atomically verify expiration/view-cap/passcode and return ciphertext snapshot. |
| `GET` | `/api/v1/emergency` | List emergency access relationships (`grantedByMe` & `grantedToMe`). |
| `POST` | `/api/v1/emergency/contacts` | Designate trusted emergency contact with waiting period and ECDH-sealed UMK. |
| `POST` | `/api/v1/emergency/contacts/:contactId/request` | Initiate emergency waiting-period countdown and alert grantor. |
| `POST` | `/api/v1/emergency/contacts/:contactId/decision` | Grantor approves immediately, rejects, or revokes emergency contact. |
| `GET` | `/api/v1/emergency/contacts/:contactId/claim` | Claim sealed ECDH envelope (blocked with `403` until approved or waiting period elapses). |
| `GET` | `/api/v1/security/hibp/range/:prefix` | Privacy-preserving 5-hex SHA-1 k-anonymity range lookup (live HIBP v3 or offline corpus). |
| `GET` | `/api/v1/security/events` | List sanitized security audit events. |
| `POST` | `/api/v1/security/health-snapshots` | Record aggregate numeric vault health trend snapshot (counts only). |
| `GET` | `/api/v1/security/health-snapshots` | Retrieve historical health score snapshots. |
| `PATCH` | `/api/v1/users/preferences` | Update user theme, density, auto-lock, clipboard wipe, and alert preferences. |
| `GET` | `/api/v1/users/export` | Download complete zero-knowledge encrypted account archive. |
| `POST` | `/api/v1/users/delete-account` | Verify `currentAuthKeyHex` and cascade-delete account and all associated records. |
| `GET` | `/api/v1/health` | Operational liveness check. |
