# Contributing to Rampart

Thank you for helping make open-source digital security trustworthy, inspectable, and resilient.

## Engineering Non-Negotiables

1. **Zero Custom Cryptography:** Never implement custom ciphers, hashes, KDFs, or RNGs. All cryptographic changes in `packages/crypto` must cite relevant NIST / IETF RFC specifications and include deterministic test vectors.
2. **Preserve the Zero-Knowledge Boundary:** Plaintext passwords, vault item titles, notes, URLs, TOTP seeds, custom fields, folder names, and attachment contents must **never** be transmitted to `@rampart/api`, logged, or written to `localStorage`.
3. **Contextual AAD Binding:** Every `AES-256-GCM` encryption call must bind canonical Additional Authenticated Data (`AAD.*` in `packages/crypto/src/envelope.ts`) to prevent ciphertext transplant and revision rollback attacks.
4. **Mandatory Tests:** Every new endpoint, permission check, or cryptographic helper requires unit/integration tests (`npm test`).

## Development Workflow

```bash
# 1. Install workspace dependencies
npm install

# 2. Build shared contracts & crypto engine, then run full test suite
npm run build
npm test

# 3. Start API server (Port 3001) and Web App (Port 5173)
npm run dev:api
npm run dev:web
```

## Pull Request Checklist
- [ ] `npm run typecheck` passes with zero errors (`strict: true`).
- [ ] `npm test` passes across `@rampart/crypto`, `@rampart/api`, and `@rampart/web`.
- [ ] `docs/ARCHITECTURE.md`, `docs/CRYPTOGRAPHY.md`, and `docs/THREAT_MODEL.md` updated if schemas or trust boundaries changed.
- [ ] Zero secrets, credentials, or `.env` files committed.
