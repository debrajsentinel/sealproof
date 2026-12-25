# SealProof

Hybrid client-side cryptographic PDF signing and verification platform combining classical **PAdES PKCS#7 / ECDSA P-256** signatures with post quantum **ML-DSA-65 (FIPS 204)** proofs, optional hardware **WebAuthn** binding, multi party hash only envelopes, and a tamper evident transparency log.

## Architecture

```mermaid
flowchart LR
  subgraph Browser["Client Browser (Zero Upload Boundary)"]
    PDF["Local PDF Bytes"] --> HASH["SHA-256 Digest"]
    ID["RSA / PKCS#12 + ECDSA P-256 + ML-DSA-65"] --> SIGN["Dual Signing Engine"]
    WA["Optional WebAuthn Passkey"] --> SIGN
    PDF --> SIGN
    SIGN --> OUT["Signed PDF (/ByteRange PKCS#7 + Manifest + QR)"]
  end

  subgraph Edge["Cloudflare Worker (Hono Edge API)"]
    TSA["POST /api/v1/timestamp"]
    LOGS["POST /api/v1/logs"]
    VER["GET /api/v1/verify/:logId"]
    ENV["/api/v1/envelopes"]
  end

  subgraph Storage["Cloudflare D1 (Hash Only Schema)"]
    T1["transparency_logs"]
    T2["envelopes & envelope_signers"]
  end

  HASH -->|64 char SHA-256 only| TSA
  SIGN -->|Hashes + fingerprints only| LOGS
  LOGS --> T1
  ENV --> T2
  VER --> T1
```

## Signing Sequence

```mermaid
sequenceDiagram
  participant User as Signer Browser
  participant Engine as Dual Crypto Engine
  participant API as Edge Worker API
  participant DB as D1 Ledger

  User->>Engine: Drop PDF file (stays in RAM)
  Engine->>Engine: Compute SHA-256 + generate/unlock keys
  opt Optional Hardware Binding
    Engine->>User: WebAuthn passkey ceremony over docHash
  end
  opt Optional Log Anchoring
    Engine->>API: POST /api/v1/timestamp (docHash only)
    API-->>Engine: Internal HMAC-SHA256 timestamp receipt (qualified: false)
  end
  Engine->>Engine: Embed visible QR stamp + sealproof.manifest.json
  Engine->>Engine: Patch PDF /ByteRange + inject detached PKCS#7 DER
  opt Anchor Proof
    Engine->>API: POST /api/v1/logs (hashes + pubkey fingerprints)
    API->>DB: Append Merkle-chained row
    API-->>Engine: logId + entryHash + seq
  end
```

## Security & Threat Model

| Asset / Surface | Threat | Control |
|---|---|---|
| Raw PDF document & private keys | Cloud exposure or interception | Processed strictly in browser RAM. API Zod `.strict()` schemas reject unknown keys and binary payloads. |
| Post signature PDF tampering | Silent edit of signed content | Detached PKCS#7 `messageDigest` verified against exact `/ByteRange` slices plus ECDSA P-256 and ML-DSA-65 manifest verification. |
| Quantum adversary (harvest now, decrypt later) | Future break of RSA/ECDSA | Dual signature embeds FIPS 204 **ML-DSA-65** lattice signature over the canonical binding payload. |
| Accounts / admin surface | Unauthorized dashboard/API access | Removed completely. SealProof has zero accounts and no admin panel. |
| Brute force / abuse | Credential stuffing or log spam | Per IP sliding window rate limiter on login, anchoring, timestamp, and envelope endpoints. |
| Browser injection / clickjacking | XSS, framing, MIME sniffing | `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`. |
| SQL injection | Crafted queries against D1 | All D1 queries use parameterized `.prepare(...).bind(...)` statements. |

## Important Cryptographic Notes

- **Self signed vs CA certificates:** Ephemeral dual keypairs prove mathematical integrity and detect tampering immediately. To display a trusted authority chain inside desktop PDF readers, import a CA issued `.p12`/`.pfx` certificate locally.
- **Internal Timestamp Receipt:** The built in `/api/v1/timestamp` endpoint issues an internal HMAC-SHA256 receipt (`mode: "internal_hmac_receipt"`, `qualified: false`) for transparency log ordering. It is **not** an accredited RFC 3161 DER TSA token or legally qualified timestamp. Regulated workflows requiring statutory qualified timestamps should integrate an accredited external TSA.

## Database Schema (Cloudflare D1 / SQLite)

Schema migrations are located in [`migrations/`](migrations/):

- `0001_init.sql` — `transparency_logs`, `envelopes`, `envelope_signers` (and legacy tables).
- `0002_hardening.sql` — `idempotency_keys` for atomic retry deduplication.
- `0003_webauthn_challenges.sql` — single-use, expiring WebAuthn ceremony challenges.
- `0004_webauthn_credentials.sql` — registered WebAuthn ES256 (SPKI P-256) public keys and monotonic `sign_count`.

## API Reference

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Service health, persistence backend, and chain integrity summary |
| `GET` | `/api/v1/logs?limit=25` | Paginated transparency log entries + Merkle integrity verification |
| `POST` | `/api/v1/logs` | Anchor hash only dual signature metadata (optionally completes envelope slot) |
| `GET` | `/api/v1/verify/:logId` | Public QR verification lookup |
| `POST` | `/api/v1/timestamp` | Request internal HMAC-SHA256 timestamp receipt (`qualified: false`, requires 32+ char `TSA_SECRET`) |
| `POST` | `/api/v1/webauthn/challenge` | Issue single-use expiring WebAuthn challenge bound to `docHash`, `rpId`, and `origin` |
| `POST` | `/api/v1/webauthn/verify` | Register ES256 SPKI credential or verify ES256 assertion signature & monotonic `signCount` |
| `GET` | `/api/v1/esign/providers` | List CCA India eSign 2.1 sandbox ESP metadata (`certifiedGatewayActive: false`) |
| `POST` | `/api/v1/esign/request` | Build unsigned hash-only CCA eSign 2.1 XML preview (rejects Aadhaar/VID/OTP) |
| `GET` | `/api/v1/envelopes` | List masked multi party envelope summaries |
| `POST` | `/api/v1/envelopes` | Create hash only envelope and issue one time signer invite links |
| `GET` | `/api/v1/envelopes/invite/:token` | Resolve signer invite token |

## Local Development

```bash
npm install
npm run typecheck
npm run lint
npm test
npm run build
```

The internal HMAC timestamp secret (`TSA_SECRET`, **minimum 32 characters**) is required on Cloudflare Pages production secrets; endpoints fail closed with HTTP `503` if missing or shorter than 32 characters.

## Pages & Compliance

- `/` — Bilingual landing page (English default & Bangla toggle)
- `/sign` — Local browser-side PDF signing studio
- `/verify` & `/verify/:logId` — Local PDF ByteRange/ML-DSA verifier & QR log lookup
- `/envelopes` — Multi party hash only signing envelopes
- `/developers` — API reference & live tester
- `/esign` — CCA India Aadhaar eSign v2.1 XML bridge & device biometric passkey tester
- `/privacy-policy`, `/terms`, `/cookies`, `/.well-known/security.txt`, `/robots.txt`, `/sitemap.xml`

## Native Mobile Apps (Monorepo)

Alongside the live web app, native mobile source projects sharing the same `https://sealproof.pages.dev/api/v1/*` hash only backend are included in this repository:

- **`mobile/android/`** — Kotlin + Jetpack Compose + Material 3 (`AndroidKeyStore` StrongBox/TEE ECDSA P-256, `PDFBox-Android` + `BouncyCastle` CMS/PKCS#7 & Dilithium3/ML-DSA-65, `ZXing` QR, EN/বাংলা toggle).
- **`mobile/ios/`** — Swift 5.9 + SwiftUI iOS 17+ (`CryptoKit` + `Secure Enclave` P-256 + Face ID/Touch ID, `PDFKit` + `CoreImage` QR, `SecPKCS12Import`, pluggable `PostQuantumSigner` protocol, EN/বাংলা toggle).

## Automated Backups & Rollbacks

- **Daily Ledger Backup:** `.github/workflows/d1-backup.yml` runs daily at `03:17 UTC` (and via `workflow_dispatch`), snapshots the transparency ledger, verifies Merkle chain integrity, computes SHA-256 checksums, and uploads a 90 day artifact.
- **Instant Rollback:** Revert any commit on `main` (`git revert <sha> && git push`) or select any prior successful deployment inside **Cloudflare Dashboard → Pages → `sealproof` → Deployments → Rollback to this deployment**.
