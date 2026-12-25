import { Hono } from 'hono';
import {
  CreateEnvelopeSchema,
  EsignRequestSchema,
  LogAnchorRequestSchema,
  TimestampRequestSchema,
  WebAuthnChallengeRequestSchema,
  WebAuthnVerifyRequestSchema,
  type EnvelopeRecord,
  type TimestampReceipt,
} from '../shared/schemas';
import { ESP_PROVIDERS, buildCcaEsignV21Xml } from '../lib/crypto/aadhaarEsign';
import { randomId, sha256Hex } from '../shared/utils';
import {
  applySecurityHeaders,
  checkRateLimit,
  createRequestId,
  getLatencySnapshot,
  hmacSha256Hex,
  logStructured,
  maskEmail,
  recordApiMetric,
  resolveTraceparent,
} from './security';
import { D1SealStore, MemorySealStore, type SealStore } from './store';
import {
  generateChallengeBase64Url,
  importEcdsaP256Spki,
  verifyWebAuthnAssertionSignature,
  verifyWebAuthnEnvelope,
} from './webauthn';

export interface Env {
  ASSETS?: Fetcher;
  DB?: D1Database;
  ENVIRONMENT?: string;
  APP_NAME?: string;
  APP_ORIGIN?: string;
  TSA_ISSUER?: string;
  TSA_SECRET?: string;
  ESIGN_ASP_ID?: string;
}

export const TSA_SECRET_MIN_LENGTH = 32;

type Variables = {
  store: SealStore;
  requestId: string;
  traceId: string;
};

const app = new Hono<{ Bindings: Env; Variables: Variables }>();

// Global middleware: structured logging, W3C traceparent, request ID, p95 metrics, security headers
app.use('*', async (c, next) => {
  const start = performance.now();
  const requestId = c.req.header('x-request-id') ?? createRequestId();
  const trace = resolveTraceparent(c.req.header('traceparent'));
  const store = c.env?.DB ? new D1SealStore(c.env.DB) : new MemorySealStore();
  c.set('store', store);
  c.set('requestId', requestId);
  c.set('traceId', trace.traceId);

  await next();

  const durationMs = Math.round((performance.now() - start) * 100) / 100;
  const path = new URL(c.req.url).pathname;

  if (path.startsWith('/api/')) {
    recordApiMetric(durationMs, c.res.status);
    logStructured({
      level: c.res.status >= 500 ? 'error' : c.res.status >= 400 ? 'warn' : 'info',
      requestId,
      traceId: trace.traceId,
      method: c.req.method,
      path,
      status: c.res.status,
      durationMs,
    });
  }

  const applyAll = (headers: Headers) => {
    applySecurityHeaders(headers);
    headers.set('x-request-id', requestId);
    headers.set('traceparent', trace.traceparent);
    headers.set('x-response-time-ms', String(durationMs));
  };

  try {
    applyAll(c.res.headers);
  } catch {
    const mutableHeaders = new Headers(c.res.headers);
    applyAll(mutableHeaders);
    c.res = new Response(c.res.body, {
      status: c.res.status,
      statusText: c.res.statusText,
      headers: mutableHeaders,
    });
  }
});

function getClientIp(req: Request): string {
  return (
    req.headers.get('cf-connecting-ip') ??
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
    'local'
  );
}

function getIdempotencyKey(req: Request): string | null {
  const key = req.headers.get('idempotency-key')?.trim();
  if (!key || key.length < 8 || key.length > 128) return null;
  if (!/^[a-zA-Z0-9._:-]+$/.test(key)) return null;
  return key;
}

function sanitizeEnvelopePublic(env: EnvelopeRecord) {
  return {
    id: env.id,
    title: env.title,
    docHash: env.docHash,
    status: env.status,
    createdBy: maskEmail(env.createdBy),
    expiresAt: env.expiresAt,
    createdAt: env.createdAt,
    updatedAt: env.updatedAt,
    signers: env.signers.map((s) => ({
      id: s.id,
      slotOrder: s.slotOrder,
      name: s.name,
      email: maskEmail(s.email),
      role: s.role,
      status: s.status,
      logId: s.logId,
      signedAt: s.signedAt,
    })),
  };
}

async function issueTimestamp(
  imprint: string,
  nonce: string,
  issuer: string,
  tsaSecret: string
): Promise<TimestampReceipt> {
  const genTime = new Date().toISOString();
  const serial = randomId('tsa', 6);
  const canonical = `sealproof.hmac-ts.v1|${serial}|${genTime}|SHA-256|${imprint}|${nonce}`;
  const tokenHash = await sha256Hex(canonical);
  const attestationSignatureHex = await hmacSha256Hex(tsaSecret, canonical);

  return {
    status: 'granted',
    issuer,
    mode: 'internal_hmac_receipt',
    qualified: false,
    notice:
      'This is an internal HMAC-SHA256 timestamp receipt, NOT an accredited RFC 3161 DER TSA token or legally qualified timestamp.',
    serial,
    genTime,
    hashAlgorithm: 'SHA-256',
    messageImprint: imprint,
    nonce,
    tokenHash,
    attestationSignatureHex,
  };
}

function resolveTsaSecretOrNull(env: Env | undefined): string | null {
  const configured = env?.TSA_SECRET?.trim();
  if (configured && configured.length >= TSA_SECRET_MIN_LENGTH) return configured;
  // Fail closed whenever D1 is attached or ENVIRONMENT indicates production, or when a short TSA_SECRET is configured
  if (configured || env?.DB || env?.ENVIRONMENT === 'production') return null;
  return 'sealproof-local-test-tsa-secret-min-32-chars-only';
}

// Health check
app.get('/api/v1/health', async (c) => {
  const chain = await c.get('store').verifyChain();
  return c.json({
    ok: true,
    service: c.env?.APP_NAME ?? 'SealProof',
    persistence: c.env?.DB ? 'cloudflare_d1' : 'memory_ephemeral',
    hashOnlyBackend: true,
    documentProcessing: 'client_side_local',
    chainValid: chain.valid,
    chainTruncated: chain.truncated,
    logEntries: chain.totalEntries,
    headHash: chain.headHash,
  });
});

// Live p50 / p95 / p99 API Latency Metrics
app.get('/api/v1/metrics', (c) => {
  return c.json({
    service: c.env?.APP_NAME ?? 'SealProof',
    timestamp: new Date().toISOString(),
    latency: getLatencySnapshot(),
  });
});

// Internal HMAC-SHA256 Timestamp Receipt endpoint (NOT an accredited RFC 3161 DER TSA)
app.post('/api/v1/timestamp', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`tsa:${ip}`, 40, 60_000);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded. Retry shortly.' }, 429);
  }
  const raw = await c.req.json().catch(() => null);
  const parsed = TimestampRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid timestamp request.', issues: parsed.error.issues }, 400);
  }
  const nonce = parsed.data.nonce ?? randomId('n', 8);
  const secret = resolveTsaSecretOrNull(c.env);
  if (!secret) {
    return c.json(
      { error: `Timestamp service unavailable (TSA_SECRET missing or shorter than ${TSA_SECRET_MIN_LENGTH} characters).` },
      503
    );
  }
  const receipt = await issueTimestamp(
    parsed.data.messageImprint,
    nonce,
    c.env?.TSA_ISSUER ?? 'SealProof Internal Timestamp Service',
    secret
  );
  return c.json(receipt);
});

// Paginated + searchable Transparency log listing
app.get('/api/v1/logs', async (c) => {
  const limitParam = Number(c.req.query('limit') ?? '20');
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(1, Math.floor(limitParam)), 100) : 20;
  const cursorRaw = c.req.query('cursor');
  const cursorNum = cursorRaw ? Number(cursorRaw) : null;
  const cursor = cursorNum !== null && Number.isFinite(cursorNum) && cursorNum > 0 ? Math.floor(cursorNum) : null;
  const search = c.req.query('search')?.slice(0, 80) ?? '';

  const store = c.get('store');
  const [page, integrity] = await Promise.all([
    store.listLogsPage({ limit, cursor, search }),
    store.verifyChain(),
  ]);
  c.header('Cache-Control', 'public, max-age=10, s-maxage=15');
  return c.json({
    entries: page.entries,
    nextCursor: page.nextCursor,
    hasMore: page.hasMore,
    integrity,
  });
});

// Anchor a hash-only dual signature event (supports Idempotency-Key!)
app.post('/api/v1/logs', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`log:${ip}`, 30, 60_000);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded. Wait before anchoring again.' }, 429);
  }
  const store = c.get('store');
  const idemKey = getIdempotencyKey(c.req.raw);
  if (idemKey) {
    const cached = await store.getIdempotency(idemKey, '/api/v1/logs');
    if (cached) {
      return new Response(cached.responseJson, {
        status: cached.statusCode,
        headers: {
          'Content-Type': 'application/json',
          'x-idempotent-replay': 'true',
        },
      });
    }
  }

  const raw = await c.req.json().catch(() => null);
  const parsed = LogAnchorRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json(
      { error: 'Only cryptographic hashes and metadata are accepted. Document payloads are rejected.', issues: parsed.error.issues },
      400
    );
  }
  const secret = resolveTsaSecretOrNull(c.env);
  if (!secret) {
    return c.json(
      { error: `Timestamp service unavailable (TSA_SECRET missing or shorter than ${TSA_SECRET_MIN_LENGTH} characters).` },
      503
    );
  }
  const tsa = await issueTimestamp(
    parsed.data.docHash,
    randomId('n', 8),
    c.env?.TSA_ISSUER ?? 'SealProof Internal Timestamp Service',
    secret
  );

  // Enforce envelope authorization, expiry, document digest match, and sequential order BEFORE anchoring log
  if (parsed.data.envelopeId) {
    if (!parsed.data.inviteToken) {
      return c.json({ error: 'inviteToken is required when anchoring to a multi-party envelope.' }, 400);
    }
    const checkEnv = await store.getEnvelopeById(parsed.data.envelopeId);
    if (!checkEnv) return c.json({ error: 'Envelope not found.' }, 404);
    if (checkEnv.status === 'revoked') return c.json({ error: 'Envelope has been revoked.' }, 409);
    if (new Date(checkEnv.expiresAt).getTime() < Date.now()) {
      return c.json({ error: 'Envelope has expired.' }, 409);
    }
    const slot = checkEnv.signers.find((s) => s.inviteToken === parsed.data.inviteToken);
    if (!slot) return c.json({ error: 'Invalid signer invite token.' }, 403);
    if (slot.status === 'signed') {
      return c.json({ error: 'This invite token has already been used.' }, 409);
    }
    if (
      !parsed.data.originalDocHash ||
      parsed.data.originalDocHash.toLowerCase() !== checkEnv.docHash.toLowerCase()
    ) {
      return c.json({ error: 'Document originalDocHash does not match the envelope digest.' }, 400);
    }
    const blocking = checkEnv.signers.find((s) => s.slotOrder < slot.slotOrder && s.status !== 'signed');
    if (blocking) {
      return c.json(
        { error: `Sequential order required. Waiting for slot ${blocking.slotOrder} (${blocking.name}).` },
        409
      );
    }
  }

  const entry = await store.anchorLog({
    preferredLogId: parsed.data.preferredLogId,
    docHash: parsed.data.docHash,
    fileNameLabel: parsed.data.fileNameLabel,
    signerLabel: parsed.data.signerLabel,
    signerOrg: parsed.data.signerOrg,
    keySource: parsed.data.keySource,
    classicalAlg: parsed.data.classicalAlg,
    classicalSigHash: parsed.data.classicalSigHash,
    classicalPubKeyFp: parsed.data.classicalPubKeyFp,
    pqAlg: parsed.data.pqAlg,
    pqSigHash: parsed.data.pqSigHash,
    pqPubKeyFp: parsed.data.pqPubKeyFp,
    webauthnBound: parsed.data.webauthnBound,
    envelopeId: parsed.data.envelopeId ?? null,
    tsaGenTime: tsa.genTime,
    tsaSerial: tsa.serial,
    tsaTokenHash: tsa.tokenHash,
  });

  if (parsed.data.envelopeId && parsed.data.inviteToken) {
    const marked = await store.markSignerSigned(
      parsed.data.envelopeId,
      parsed.data.inviteToken,
      entry.id,
      parsed.data.originalDocHash
    );
    if (!marked.ok) {
      return c.json({ error: marked.error ?? 'Failed to update envelope signer slot.' }, marked.statusCode);
    }
  }

  const body = JSON.stringify({ entry, tsa });
  if (idemKey) {
    await store.saveIdempotency(idemKey, '/api/v1/logs', 201, body);
  }
  return new Response(body, {
    status: 201,
    headers: { 'Content-Type': 'application/json' },
  });
});

// Public verification lookup by log ID (Edge cached!)
app.get('/api/v1/verify/:logId', async (c) => {
  const logId = c.req.param('logId');
  if (!/^[a-zA-Z0-9_-]{6,48}$/.test(logId)) {
    return c.json({ error: 'Invalid verification ID format.' }, 400);
  }
  const store = c.get('store');
  const entry = await store.getLogById(logId);
  if (!entry) {
    return c.json({ error: 'No transparency log entry found for that identifier.' }, 404);
  }
  const integrity = await store.verifyChain();
  c.header('Cache-Control', 'public, max-age=30, s-maxage=60');
  return c.json({ entry, integrity });
});

// Multi-party envelopes (batched D1 query — no N+1!)
app.get('/api/v1/envelopes', async (c) => {
  const list = await c.get('store').listEnvelopes(50);
  return c.json({ envelopes: list.map(sanitizeEnvelopePublic) });
});

app.post('/api/v1/envelopes', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`env:${ip}`, 20, 60_000);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded.' }, 429);
  }
  const store = c.get('store');
  const idemKey = getIdempotencyKey(c.req.raw);
  if (idemKey) {
    const cached = await store.getIdempotency(idemKey, '/api/v1/envelopes');
    if (cached) {
      return new Response(cached.responseJson, {
        status: cached.statusCode,
        headers: {
          'Content-Type': 'application/json',
          'x-idempotent-replay': 'true',
        },
      });
    }
  }

  const raw = await c.req.json().catch(() => null);
  const parsed = CreateEnvelopeSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid envelope payload.', issues: parsed.error.issues }, 400);
  }
  const env = await store.createEnvelope(parsed.data);
  const body = JSON.stringify({
    envelope: sanitizeEnvelopePublic(env),
    inviteLinks: env.signers.map((s) => ({
      slotOrder: s.slotOrder,
      name: s.name,
      role: s.role,
      inviteToken: s.inviteToken,
      path: `/sign?envelope=${env.id}&token=${s.inviteToken}`,
    })),
  });
  if (idemKey) {
    await store.saveIdempotency(idemKey, '/api/v1/envelopes', 201, body);
  }
  return new Response(body, {
    status: 201,
    headers: { 'Content-Type': 'application/json' },
  });
});

app.get('/api/v1/envelopes/invite/:token', async (c) => {
  const token = c.req.param('token');
  if (!/^tok_[a-f0-9]{16,48}$/.test(token)) {
    return c.json({ error: 'Invalid invite token format.' }, 400);
  }
  const found = await c.get('store').getEnvelopeByInviteToken(token);
  if (!found) {
    return c.json({ error: 'Invite link not found or expired.' }, 404);
  }
  return c.json({
    envelope: sanitizeEnvelopePublic(found.envelope),
    signer: {
      id: found.signer.id,
      slotOrder: found.signer.slotOrder,
      name: found.signer.name,
      role: found.signer.role,
      status: found.signer.status,
      signedAt: found.signer.signedAt,
    },
  });
});

app.get('/api/v1/envelopes/:id', async (c) => {
  const id = c.req.param('id');
  const env = await c.get('store').getEnvelopeById(id);
  if (!env) {
    return c.json({ error: 'Envelope not found.' }, 404);
  }
  return c.json({ envelope: sanitizeEnvelopePublic(env) });
});

// CCA Aadhaar eSign v2.1 Bridge (Edge cached provider list — sandbox/preview only)
app.get('/api/v1/esign/providers', (c) => {
  const rawAsp = c.env?.ESIGN_ASP_ID?.trim() ?? '';
  const hasAspId = Boolean(rawAsp && rawAsp !== 'YOUR-CCA-LICENSED-ASP-ID');
  c.header('Cache-Control', 'public, max-age=300, s-maxage=600');
  return c.json({
    mode: hasAspId ? 'asp_id_supplied_unsigned_xml' : 'spec_ready_sandbox',
    certifiedGatewayActive: false,
    specVersion: 'CCA eSign 2.1',
    privacyNote: 'Aadhaar numbers, VIDs, OTPs, biometrics, and raw PDFs are strictly rejected by this API. Enter identity details only on a licensed ESP portal.',
    providers: ESP_PROVIDERS,
  });
});

app.post('/api/v1/esign/request', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`esign:${ip}`, 25, 60_000);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded. Retry shortly.' }, 429);
  }
  const raw = await c.req.json().catch(() => null);
  const parsed = EsignRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json(
      {
        error: 'Invalid eSign request. Only SHA-256 document hash, ESP provider, auth mode, and consent are allowed.',
        issues: parsed.error.issues,
      },
      400
    );
  }
  const origin = c.env?.APP_ORIGIN ?? new URL(c.req.url).origin;
  const result = await buildCcaEsignV21Xml({
    docHash: parsed.data.docHash,
    docInfo: parsed.data.docInfo,
    espProvider: parsed.data.espProvider,
    authMode: parsed.data.authMode,
    aspId: c.env?.ESIGN_ASP_ID,
    responseUrl: parsed.data.responseUrl ?? `${origin}/esign`,
  });
  return c.json(result);
});

// Full Merkle chain audit check
app.get('/api/v1/proof/verify-chain', async (c) => {
  const integrity = await c.get('store').verifyChain();
  return c.json({ integrity, verifiedAt: new Date().toISOString() });
});

// ---- Real WebAuthn Challenge-Response Endpoints (Single-Use, Expiring, Replay-Protected) ----
app.post('/api/v1/webauthn/challenge', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`wa_chal:${ip}`, 30, 60_000);
  if (!rl.allowed) return c.json({ error: 'Rate limit exceeded.' }, 429);

  const raw = await c.req.json().catch(() => null);
  const parsed = WebAuthnChallengeRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid WebAuthn challenge request.', issues: parsed.error.issues }, 400);
  }

  const reqUrl = new URL(c.req.url);
  const origin = c.env?.APP_ORIGIN ?? reqUrl.origin;
  const rpId = new URL(origin).hostname;
  const challenge = generateChallengeBase64Url();
  const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString(); // 5 minute single-use TTL

  await c.get('store').storeChallenge({
    challenge,
    purpose: parsed.data.purpose,
    docHash: parsed.data.docHash,
    rpId,
    origin,
    expiresAt,
  });

  return c.json({ challenge, rpId, origin, purpose: parsed.data.purpose, docHash: parsed.data.docHash, expiresAt });
});

app.post('/api/v1/webauthn/verify', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`wa_ver:${ip}`, 30, 60_000);
  if (!rl.allowed) return c.json({ error: 'Rate limit exceeded.' }, 429);

  const raw = await c.req.json().catch(() => null);
  const parsed = WebAuthnVerifyRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid WebAuthn verification payload.', issues: parsed.error.issues }, 400);
  }

  // Atomic single-use consume prevents replay and rejects expired challenges
  const rec = await c.get('store').consumeChallenge(parsed.data.challenge, parsed.data.purpose);
  if (!rec) {
    return c.json({ error: 'WebAuthn challenge is invalid, expired, or already used (replay rejected).' }, 409);
  }

  const res = await verifyWebAuthnEnvelope({
    expectedType: parsed.data.purpose === 'register' ? 'webauthn.create' : 'webauthn.get',
    expectedChallenge: rec.challenge,
    expectedOrigin: rec.origin,
    expectedRpId: rec.rpId,
    clientDataJSONB64u: parsed.data.clientDataJSON,
    authenticatorDataB64u: parsed.data.authenticatorData,
    requireUv: parsed.data.requireUv,
  });

  if (!res.ok) {
    return c.json({ verified: false, error: res.error }, 400);
  }

  const store = c.get('store');
  if (parsed.data.purpose === 'register') {
    if (parsed.data.alg !== -7) {
      return c.json({ verified: false, error: 'Only ES256 (alg -7, ECDSA P-256) credentials are supported.' }, 400);
    }
    const keyValid = await importEcdsaP256Spki(parsed.data.publicKeySpkiB64!);
    if (!keyValid) {
      return c.json({ verified: false, error: 'Invalid ES256 SPKI public key.' }, 400);
    }
    const existing = await store.getCredential(parsed.data.credentialId);
    if (existing) {
      return c.json({ verified: false, error: 'Credential ID is already registered.' }, 409);
    }
    await store.storeCredential({
      credentialId: parsed.data.credentialId,
      publicKeySpkiB64: parsed.data.publicKeySpkiB64!,
      alg: parsed.data.alg,
      signCount: res.signCount ?? 0,
      rpId: rec.rpId,
    });
    return c.json({
      registered: true,
      verified: false,
      docHash: rec.docHash,
      purpose: 'register',
      credentialId: parsed.data.credentialId,
      rpId: rec.rpId,
      userPresent: res.userPresent,
      userVerified: res.userVerified,
      signCount: res.signCount ?? 0,
      registeredAt: new Date().toISOString(),
    });
  }

  // Authentication assertion: MUST verify stored public key + ES256 cryptographic signature + monotonic signCount
  const storedCred = await store.getCredential(parsed.data.credentialId);
  if (!storedCred) {
    return c.json({ verified: false, error: 'Unknown WebAuthn credential ID. Register the passkey first.' }, 404);
  }
  if (storedCred.rpId !== rec.rpId) {
    return c.json({ verified: false, error: 'Credential RP ID does not match challenge RP ID.' }, 400);
  }

  const sigCheck = await verifyWebAuthnAssertionSignature({
    publicKeySpkiB64: storedCred.publicKeySpkiB64,
    authenticatorDataB64u: parsed.data.authenticatorData,
    clientDataJSONB64u: parsed.data.clientDataJSON,
    signatureB64u: parsed.data.signature!,
  });
  if (!sigCheck.ok) {
    return c.json({ verified: false, error: sigCheck.error }, 400);
  }

  const newCount = res.signCount ?? 0;
  if ((storedCred.signCount > 0 || newCount > 0) && newCount <= storedCred.signCount) {
    return c.json(
      { verified: false, error: 'WebAuthn signature counter did not advance (possible cloned authenticator).' },
      409
    );
  }
  await store.updateCredentialSignCount(storedCred.credentialId, newCount);

  return c.json({
    verified: true,
    docHash: rec.docHash,
    purpose: rec.purpose,
    credentialId: storedCred.credentialId,
    rpId: rec.rpId,
    userPresent: res.userPresent,
    userVerified: res.userVerified,
    signCount: newCount,
    verifiedAt: new Date().toISOString(),
  });
});

// Unknown API routes return JSON 404
app.all('/api/*', (c) => c.json({ error: 'API endpoint not found.' }, 404));

// Static SPA fallback via Cloudflare Workers Static Assets / Pages Advanced Mode
app.all('*', async (c) => {
  if (c.env?.ASSETS) {
    const res = await c.env.ASSETS.fetch(c.req.raw);
    if (res.status === 404 && c.req.method === 'GET') {
      const url = new URL(c.req.url);
      const lastSeg = url.pathname.split('/').pop() ?? '';
      if (!lastSeg.includes('.')) {
        return c.env.ASSETS.fetch(new Request(new URL('/index.html', url), c.req.raw));
      }
    }
    return res;
  }
  return c.text('SealProof API Worker running. Attach ASSETS binding for web UI.', 200);
});

export default app;
