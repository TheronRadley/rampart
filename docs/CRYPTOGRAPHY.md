# Rampart — Cryptographic Architecture Specification

**Document Version:** 1.0.0
**Scope:** `@rampart/crypto`, `@rampart/web`, `@rampart/api`
**Audit Status:** Internal Engineering Specification (Not yet independently audited by an external third party)

---

## 1. Cryptographic Principles & Standards Alignment

Rampart implements a strict zero-knowledge envelope encryption architecture aligned with:
- **RFC 9106** — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work (`Argon2id`)
- **NIST SP 800-38D** — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (`AES-256-GCM`)
- **RFC 5869** — HMAC-based Extract-and-Expand Key Derivation Function (`HKDF-SHA256`)
- **NIST SP 800-56A Rev. 3** — Elliptic Curve Diffie-Hellman (`ECDH P-256`) for asymmetric key agreement
- **FIPS 186-5** — Elliptic Curve Digital Signature Algorithm (`ECDSA P-256` with `SHA-256`)
- **RFC 6238 / RFC 4226** — Time-Based One-Time Password (`TOTP`) with `SHA-1`, `SHA-256`, and `SHA-512`
- **OWASP Password Storage Cheat Sheet & ASVS v4.0.3** (Level 2/3 cryptographic controls)

No custom cryptographic primitives are implemented. Rampart delegates symmetric/asymmetric primitives to the platform **Web Crypto API** (`crypto.subtle`) and password/KDF/HMAC primitives to **`@noble/hashes`** (independently audited by Cure53 et al.).

---

## 2. Key Hierarchy & Domain Separation

```text
User Master Password (UTF-8, NFKC Normalized) + User KDF Salt (32 random bytes)
        │
        ▼  Argon2id (m=65536 KiB, t=3, p=1, dkLen=32) [Client Only]
  MasterRootKey (32 bytes — immediately zeroed after HKDF expansion)
        │
        ├────► HKDF-SHA256(salt=kdfSalt, info="rampart.v1.kek", len=32)
        │             │
        │             ▼
        │      KeyEncryptionKey (KEK) [Client Memory Only — Never Transmitted]
        │             │
        │             ▼ Wraps via AES-256-GCM (AAD="rampart:v1:umk:<canonicalEmail>")
        │      UserMasterKey (UMK, 32 CSPRNG bytes)
        │             │
        │             ├──► Wraps User ECDH P-256 Private Key   (AAD="rampart:v1:ecdh-priv:<userId>")
        │             ├──► Wraps User ECDSA P-256 Private Key  (AAD="rampart:v1:ecdsa-priv:<userId>")
        │             └──► Wraps Personal/Owned VaultKey(s)    (AAD="rampart:v1:vk:<vaultId>:v<ver>")
        │                        │
        │                        ├──► Wraps Vault Folder Names (AAD="rampart:v1:folder:<vaultId>:<folderId>")
        │                        ├──► Wraps Vault Metadata     (AAD="rampart:v1:vault-meta:<vaultId>")
        │                        └──► Wraps Per-Entry ItemKey  (AAD="rampart:v1:ik:<vaultId>:<itemId>")
        │                                   │
        │                                   ├──► Encrypts Vault Item Payload (AAD="rampart:v1:item:<vaultId>:<itemId>:rev<rev>")
        │                                   └──► Wraps Attachment FileKey    (AAD="rampart:v1:fk:<vaultId>:<itemId>:<attId>")
        │                                              │
        │                                              └──► Encrypts Binary File + SHA-256 Digest
        │
        └────► HKDF-SHA256(salt=kdfSalt, info="rampart.v1.auth", len=32)
                      │
                      ▼
               AuthKey (32 bytes — Transmitted over TLS for Auth Only)
                      │
                      ▼  Server-side Argon2id(AuthKey, randomServerSalt, m=19456 KiB, t=2, p=1)
               auth_verifier_hash [Stored in PostgreSQL]
```

### Why Separate `KEK` and `AuthKey`?
1. Even if the server database is leaked, an attacker only obtains `auth_verifier_hash` (an Argon2id hash of `AuthKey`) and encrypted `UMK` (wrapped under `KEK`).
2. Even if a malicious server operator intercepts `AuthKey` during login, HKDF's one-way pseudorandomness guarantees computational infeasibility of inverting `AuthKey` to recover `MasterRootKey` or `KEK`.

---

## 3. Authenticated Ciphertext Envelope Format (`CipherEnvelopeV1`)

Every encrypted object persisted or transmitted uses a strict versioned JSON envelope validated by Zod:

```json
{
  "v": 1,
  "alg": "A256GCM",
  "iv": "<base64url 12-byte CSPRNG nonce>",
  "ct": "<base64url ciphertext || 16-byte GCM authentication tag>",
  "aad": "<utf8 context binding string>",
  "kv": 1
}
```

### Additional Authenticated Data (AAD) Context Binding
Every encryption operation binds immutable structural context into GCM's `additionalData`:
- Prevents **cut-and-paste / transplant attacks** (e.g., copying `encrypted_payload` from Item A to Item B or User X to User Y fails GCM tag verification).
- Prevents **revision rollback** on items (`rev<N>` is bound into AAD and checked against envelope metadata).

---

## 4. Secure Sharing Key Distribution Models

Rampart supports two cryptographic sharing mechanisms:

### Model A: Ephemeral Zero-Knowledge Link Sharing (`#fragment` Key)
1. Client generates a fresh 256-bit CSPRNG `ShareKey`.
2. Client encrypts a snapshot of the item payload with `ShareKey` using `AES-256-GCM` (`AAD = "rampart:v1:share:<shareTokenId>"`).
3. If optional recipient passcode protection is enabled, `ShareKey` is further derived/mixed via `HKDF-SHA256` with the passcode salt, and a separate `passcodeAuthHash` authorizes server retrieval.
4. Client uploads `encrypted_share_payload` + `token_id` + expiration + max view count to the server.
5. Client constructs the share URL: `https://<host>/#/share/<token_id>.<base64url(ShareKey)>` (or `/share/<token_id>#key=<base64url(ShareKey)>`).
6. Per RFC 3986, browser URL fragments (`#...`) are **never sent in HTTP requests** to the server. The server enforces expiration, revocation, rate limits, and `max_views` atomically in PostgreSQL, while never possessing `ShareKey`.

### Model B: Authenticated User-to-User Vault / Emergency Sharing (`ECDH P-256`)
1. Grantor fetches Recipient's `public_encryption_key` (`ECDH P-256`) and verifies key fingerprint.
2. Grantor generates an ephemeral `ECDH P-256` keypair `(ephemPriv, ephemPub)`, computes shared secret `Z = ECDH(ephemPriv, recipientPub)`, and derives `WrapKey = HKDF-SHA256(Z, salt=ephemPub, info="rampart.v1.ecdh-wrap", len=32)`.
3. Grantor wraps `VaultKey` (for shared vaults) or `UMK` (for emergency takeover/view) under `WrapKey`, and signs `(recipientUserId || ephemPub || ciphertext)` using Grantor's `ECDSA P-256` signing key.
4. For **Emergency Access**, the server holds the sealed grant in escrow and refuses to release it until either:
   - Grantor explicitly approves the request, OR
   - `status === 'requested'` AND `now() >= requested_at + wait_days` without grantor rejection/revocation.

---

## 5. Account Recovery & Master Password Rotation

### Account Recovery (Zero Backdoor)
- Rampart **does not** have a server-side password reset backdoor. If a user forgets their Master Password and has neither a `RecoveryKey` nor an approved Emergency Contact, their vault cannot be decrypted by anyone, including Rampart operators.
- At onboarding (and in Security Settings), users can generate a 256-bit **Recovery Key** (`RK`, formatted in human-readable 4-char blocks with checksum).
- Client derives `RecoveryKEK = HKDF-SHA256(RK, kdfSalt, "rampart.v1.recovery-kek", 32)` and uploads `recovery_wrapped_umk = AES-256-GCM(RecoveryKEK, UMK, AAD="rampart:v1:recovery:<userId>")`.
- During recovery, the client unwraps `UMK` locally using `RK`, prompts for a new Master Password, generates a fresh `kdfSalt`, derives new `KEK` + `AuthKey`, re-wraps `UMK`, and atomically updates the server.

### Master Password Rotation & Key Rotation
1. **Standard Master Password Change**: Client verifies current Master Password, unwraps `UMK`, derives new `(newKdfSalt, newKEK, newAuthKey)`, re-wraps `UMK`, revokes other active sessions, and commits atomically.
2. **Full Vault Key Rotation (Compromise Remediation)**: Client generates a new `VaultKey` (`keyVersion + 1`), re-wraps every `ItemKey` in the vault under the new `VaultKey`, and submits a transactional batch rotation.

---

## 6. Memory Hygiene & Randomness

- **CSPRNG Only**: All salts, IVs/nonces, keys, session tokens, CSRF tokens, and generated passwords/passphrases use `crypto.getRandomValues()` with **rejection sampling** (eliminating modulo bias in character/wordlist selection). `Math.random()` is strictly banned across security paths.
- **Buffer Zeroization**: Raw `Uint8Array` buffers holding `MasterRootKey`, `KEK`, `AuthKey`, and unwrapped keys are overwritten via `.fill(0)` on vault lock, logout, and intermediate KDF completion. (Documented JS engine limitation: V8 immutable `string` primitives cannot be forcibly zeroed before GC; therefore keys are kept as `Uint8Array` / non-extractable `CryptoKey` objects in memory wherever supported).
