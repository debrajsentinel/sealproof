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
  hmacSha256Hex,
  maskEmail,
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
};

const app = new Hono<{ Bindings: Env; Variables: Variables }>();

// Apply fortress security headers on every response (clone immutable ASSETS responses first)
app.use('*', async (c, next) => {
  const store = c.env.DB ? new D1SealStore(c.env.DB) : new MemorySealStore();
  c.set('store', store);
  await next();
  try {
    applySecurityHeaders(c.res.headers);
  } catch {
    const mutableHeaders = new Headers(c.res.headers);
    applySecurityHeaders(mutableHeaders);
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
    service: c.env.APP_NAME ?? 'SealProof',
    persistence: c.env.DB ? 'cloudflare_d1' : 'memory_ephemeral',
    zeroKnowledge: true,
    chainValid: chain.valid,
    logEntries: chain.totalEntries,
    headHash: chain.headHash,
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
  const secret = c.env.TSA_SECRET ?? 'sealproof-ephemeral-dev-tsa-key';
  const receipt = await issueTimestamp(
    parsed.data.messageImprint,
    nonce,
    c.env.TSA_ISSUER ?? 'SealProof Edge Timestamp Authority',
    secret
  );
  return c.json(receipt);
});

// Transparency log listing
app.get('/api/v1/logs', async (c) => {
  const limitParam = Number(c.req.query('limit') ?? '25');
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(1, Math.floor(limitParam)), 100) : 25;
  const store = c.get('store');
  const [entries, integrity] = await Promise.all([store.listLogs(limit), store.verifyChain()]);
  return c.json({ entries, integrity });
});

// Anchor a hash-only dual signature event
app.post('/api/v1/logs', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`log:${ip}`, 30, 60_000);
  if (!rl.allowed) {
    return c.json({ error: 'Rate limit exceeded. Wait before anchoring again.' }, 429);
  }
  const raw = await c.req.json().catch(() => null);
  const parsed = LogAnchorRequestSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json(
      { error: 'Only cryptographic hashes and metadata are accepted. Document payloads are rejected.', issues: parsed.error.issues },
      400
    );
  }
  const store = c.get('store');
  const secret = c.env.TSA_SECRET ?? 'sealproof-ephemeral-dev-tsa-key';
  const tsa = await issueTimestamp(
    parsed.data.docHash,
    randomId('n', 8),
    c.env.TSA_ISSUER ?? 'SealProof Edge Timestamp Authority',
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

  return c.json({ entry, tsa }, 201);
});

// Public verification lookup by log ID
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
  return c.json({ entry, integrity });
});

// Multi-party envelopes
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
  const raw = await c.req.json().catch(() => null);
  const parsed = CreateEnvelopeSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid envelope payload.', issues: parsed.error.issues }, 400);
  }
  const env = await c.get('store').createEnvelope(parsed.data);
  return c.json(
    {
      envelope: sanitizeEnvelopePublic(env),
      inviteLinks: env.signers.map((s) => ({
        slotOrder: s.slotOrder,
        name: s.name,
        role: s.role,
        inviteToken: s.inviteToken,
        path: `/sign?envelope=${env.id}&token=${s.inviteToken}`,
      })),
    },
    201
  );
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

// CCA Aadhaar eSign v2.1 Bridge (hash-only, NEVER accepts Aadhaar numbers or PDF bytes)
app.get('/api/v1/esign/providers', (c) => {
  const liveConfigured = Boolean(c.env.ESIGN_ASP_ID?.trim());
  return c.json({
    mode: liveConfigured ? 'live_asp_configured' : 'spec_ready_sandbox',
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
  const origin = c.env.APP_ORIGIN ?? new URL(c.req.url).origin;
  const result = await buildCcaEsignV21Xml({
    docHash: parsed.data.docHash,
    docInfo: parsed.data.docInfo,
    espProvider: parsed.data.espProvider,
    authMode: parsed.data.authMode,
    aspId: c.env.ESIGN_ASP_ID,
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
  if (c.env.ASSETS) {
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
