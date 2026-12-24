# SealProof

Hybrid zero knowledge cryptographic PDF signing and verification platform combining classical **PAdES PKCS#7 / ECDSA P-256** signatures with post quantum **ML-DSA-65 (FIPS 204)** proofs, optional hardware **WebAuthn** binding, multi party hash only envelopes, and a tamper evident transparency log.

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
    ADM["/api/admin/* (HMAC HttpOnly Cookie + PBKDF2)"]
  end

  subgraph Storage["Cloudflare D1 (Hash Only Schema)"]
    T1["transparency_logs"]
    T2["envelopes & envelope_signers"]
    T3["api_keys & audit_events"]
  end

  HASH -->|64 char SHA-256 only| TSA
  SIGN -->|Hashes + fingerprints only| LOGS
  LOGS --> T1
  ENV --> T2
  ADM --> T3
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
    API-->>Engine: RFC 3161 structured edge timestamp receipt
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
| Admin URL traversal (`/admin`, `/api/admin/*`) | Unauthorized dashboard/API access | Server side HMAC-SHA256 signed `HttpOnly`, `Secure`, `SameSite=Strict` session cookies, PBKDF2-SHA256 password verification, constant time compare, fail closed when Worker secrets are unset. |
| Brute force / abuse | Credential stuffing or log spam | Per IP sliding window rate limiter on login, anchoring, timestamp, and envelope endpoints. |
| Browser injection / clickjacking | XSS, framing, MIME sniffing | `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`. |
| SQL injection | Crafted queries against D1 | All D1 queries use parameterized `.prepare(...).bind(...)` statements. |

## Important Cryptographic Notes

- **Self signed vs CA certificates:** Ephemeral dual keypairs prove mathematical integrity and detect tampering immediately. To display a trusted authority chain inside desktop PDF readers, import a CA issued `.p12`/`.pfx` certificate locally.
- **Edge Timestamp Authority:** The built in `/api/v1/timestamp` endpoint issues an edge attested receipt structured around RFC 3161 fields for transparency log ordering. Regulated legal workflows requiring statutory qualified timestamps should integrate an accredited external TSA.

## Database Schema (Cloudflare D1 / SQLite)

Schema migration is located at [`migrations/0001_init.sql`](migrations/0001_init.sql):

- `transparency_logs`: Append only chain (`seq`, `doc_hash`, `classical_sig_hash`, `pq_sig_hash`, `prev_hash`, `entry_hash`, `tsa_gen_time`, `tsa_serial`, `tsa_token_hash`).
- `envelopes` & `envelope_signers`: Hash only multi party signing coordination with unique invite tokens.
- `api_keys`: Stores only `key_prefix` and SHA-256 `key_hash` (plaintext keys are returned once on creation).
- `audit_events`: Privacy preserving admin security audit trail using salted truncated IP hashes.

## API Reference

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Service health, persistence backend, and chain integrity summary |
| `GET` | `/api/v1/logs?limit=25` | Paginated transparency log entries + Merkle integrity verification |
| `POST` | `/api/v1/logs` | Anchor hash only dual signature metadata (optionally completes envelope slot) |
| `GET` | `/api/v1/verify/:logId` | Public QR verification lookup |
| `POST` | `/api/v1/timestamp` | Request edge attested RFC 3161 structured timestamp receipt |
| `GET` | `/api/v1/envelopes` | List masked multi party envelope summaries |
| `POST` | `/api/v1/envelopes` | Create hash only envelope and issue one time signer invite links |
| `GET` | `/api/v1/envelopes/invite/:token` | Resolve signer invite token |
| `POST` | `/api/admin/login` | Admin login (rate limited, sets HttpOnly signed cookie) |
| `GET` | `/api/admin/overview` | Protected admin overview (requires valid session cookie) |
| `POST` | `/api/admin/api-keys` | Mint hashed API key (admin role required) |
| `DELETE` | `/api/admin/api-keys/:id` | Revoke API key |
| `POST` | `/api/admin/envelopes/:id/revoke` | Revoke multi party envelope |

## Local Development

```bash
npm install
npm run typecheck
npm run lint
npm test
npm run build
```

To enable the protected `/admin` console in Cloudflare Workers, configure these Worker secrets:

- `ADMIN_EMAIL`
- `ADMIN_PASSWORD_HASH` (format: `pbkdf2$<iterations>$<saltHex>$<derivedHex>`)
- `SESSION_SECRET` (random 32+ byte secret)
- `TSA_SECRET` (random 32+ byte secret for edge timestamp attestation)

## Pages & Compliance

- `/` — Bilingual landing page (English default & Bangla toggle)
- `/sign` — Zero knowledge local PDF signing studio
- `/verify` & `/verify/:logId` — Local PDF ByteRange/ML-DSA verifier & QR log lookup
- `/envelopes` — Multi party hash only signing envelopes
- `/developers` — API reference & live tester
- `/admin` — Fortress protected administrator console
- `/privacy-policy`, `/terms`, `/cookies`, `/.well-known/security.txt`, `/robots.txt`, `/sitemap.xml`
