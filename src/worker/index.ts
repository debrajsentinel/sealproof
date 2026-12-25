import { Hono } from 'hono';
import {
  CreateEnvelopeSchema,
  EsignRequestSchema,
  LogAnchorRequestSchema,
  TimestampRequestSchema,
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

export interface Env {
  ASSETS?: Fetcher;
  DB?: D1Database;
  APP_NAME?: string;
  APP_ORIGIN?: string;
  TSA_ISSUER?: string;
  TSA_SECRET?: string;
  ESIGN_ASP_ID?: string;
}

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
  const canonical = `rfc3161.edge.v1|${serial}|${genTime}|SHA-256|${imprint}|${nonce}`;
  const tokenHash = await sha256Hex(canonical);
  const attestationSignatureHex = await hmacSha256Hex(tsaSecret, canonical);

  return {
    status: 'granted',
    issuer,
    mode: 'edge_attested_rfc3161_structure',
    notice:
      'Timestamp is cryptographically attested by the SealProof Edge TSA key in RFC 3161 field layout. Connect an accredited third party TSA URL for statutory legal compliance.',
    serial,
    genTime,
    hashAlgorithm: 'SHA-256',
    messageImprint: imprint,
    nonce,
    tokenHash,
    attestationSignatureHex,
  };
}

// Health check
app.get('/api/v1/health', async (c) => {
  const chain = await c.get('store').verifyChain();
  return c.json({
    ok: true,
    service: c.env?.APP_NAME ?? 'SealProof',
    persistence: c.env?.DB ? 'cloudflare_d1' : 'memory_ephemeral',
    zeroKnowledge: true,
    chainValid: chain.valid,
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

// RFC 3161-structured Timestamp endpoint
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
  const secret = c.env?.TSA_SECRET?.trim();
  if (!secret || secret.length < 32) {
    return c.json({ error: 'Timestamp service is not configured with a sufficiently strong TSA_SECRET.' }, 503);
  }
  const receipt = await issueTimestamp(
    parsed.data.messageImprint,
    nonce,
    c.env?.TSA_ISSUER ?? 'SealProof Edge Timestamp Authority',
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
  const secret = c.env?.TSA_SECRET?.trim();
  if (!secret || secret.length < 32) {
    return c.json({ error: 'Timestamp service is not configured with a sufficiently strong TSA_SECRET.' }, 503);
  }
  const tsa = await issueTimestamp(
    parsed.data.docHash,
    randomId('n', 8),
    c.env?.TSA_ISSUER ?? 'SealProof Edge Timestamp Authority',
    secret
  );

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
    await store.markSignerSigned(parsed.data.envelopeId, parsed.data.inviteToken, entry.id);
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

// CCA Aadhaar eSign v2.1 Bridge (Edge cached provider list!)
app.get('/api/v1/esign/providers', (c) => {
  c.header('Cache-Control', 'public, max-age=300, s-maxage=600');
  return c.json({
    // An ASP ID alone is not enough to establish a working live integration.
    mode: 'spec_ready_sandbox',
    specVersion: 'CCA eSign 2.1',
    privacyNote: 'Aadhaar numbers, VIDs, and raw PDFs are strictly rejected by this API. Enter identity details only on a licensed ESP portal.',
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
