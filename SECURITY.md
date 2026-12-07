# Security Policy & Vulnerability Disclosure

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Supported |
| `< 1.0.0` | Unsupported |

## Reporting a Vulnerability

**Please do NOT open public GitHub issues for suspected cryptographic, authentication, authorization, or zero-knowledge boundary vulnerabilities.**

1. Use **GitHub Private Vulnerability Reporting** (`Security -> Report a vulnerability`) on `https://github.com/TheronRadley/rampart/security/advisories/new`.
2. Include:
   - Affected component (`@rampart/crypto`, `@rampart/api`, `@rampart/web`, or deployment configuration).
   - Step-by-step reproduction or proof-of-concept test case.
   - Assessment of what trust boundary or threat-model assumption (`docs/THREAT_MODEL.md`) is bypassed.

### Response Commitments
- Initial acknowledgment within **48 hours**.
- Triage and severity classification (CVSS v4.0) within **5 business days**.
- Coordinated fix and public security advisory credit upon patch release.

## Cryptographic Audit Transparency
Rampart relies on established, audited libraries (`@noble/hashes` for RFC 9106 Argon2id, HKDF-SHA256, and RFC 6238 HMAC-TOTP; platform Web Crypto API for AES-256-GCM, ECDH P-256, and ECDSA P-256). However, Rampart's overall application composition has **not yet undergone an independent third-party commercial security audit**. Do not represent Rampart as externally audited until a published audit report is linked in this repository.
