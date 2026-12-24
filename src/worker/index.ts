import { Hono } from 'hono';
import {
  AdminLoginSchema,
  CreateApiKeySchema,
  CreateEnvelopeSchema,
  LogAnchorRequestSchema,
  TimestampRequestSchema,
  type EnvelopeRecord,
  type TimestampReceipt,
} from '../shared/schemas';
import { randomId, sha256Hex } from '../shared/utils';
import {
  COOKIE_NAME,
  applySecurityHeaders,
  buildClearSessionCookie,
  buildSessionCookie,
  checkRateLimit,
  hashClientIp,
  hmacSha256Hex,
  maskEmail,
  parseCookies,
  signSessionToken,
  verifyPasswordAgainstEnv,
  verifySessionToken,
  type SessionPayload,
} from './security';
import { D1SealStore, MemorySealStore, type SealStore } from './store';

export interface Env {
  ASSETS?: Fetcher;
  DB?: D1Database;
  APP_NAME?: string;
  APP_ORIGIN?: string;
  TSA_ISSUER?: string;
  ADMIN_EMAIL?: string;
  ADMIN_PASSWORD_HASH?: string;
  SESSION_SECRET?: string;
  TSA_SECRET?: string;
}

type Variables = {
  store: SealStore;
  adminSession?: SessionPayload;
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
  const secret = c.env.TSA_SECRET ?? c.env.SESSION_SECRET ?? 'sealproof-ephemeral-dev-tsa-key';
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
  const secret = c.env.TSA_SECRET ?? c.env.SESSION_SECRET ?? 'sealproof-ephemeral-dev-tsa-key';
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

// ---- Fortress-Protected Admin Routes ----
app.get('/api/admin/status', async (c) => {
  const configured = Boolean(c.env.ADMIN_EMAIL && c.env.ADMIN_PASSWORD_HASH && c.env.SESSION_SECRET);
  if (!configured) {
    return c.json({ configured: false, authenticated: false });
  }
  const cookies = parseCookies(c.req.header('cookie'));
  const token = cookies[COOKIE_NAME];
  const session = token ? await verifySessionToken(token, c.env.SESSION_SECRET!) : null;
  return c.json({
    configured: true,
    authenticated: Boolean(session),
    user: session ? { email: session.sub, role: session.role } : null,
  });
});

app.post('/api/admin/login', async (c) => {
  const ip = getClientIp(c.req.raw);
  const rl = checkRateLimit(`admin_login:${ip}`, 8, 5 * 60_000);
  if (!rl.allowed) {
    return c.json({ error: `Too many sign in attempts. Retry in ${rl.retryAfterSec}s.` }, 429);
  }

  const adminEmail = c.env.ADMIN_EMAIL;
  const adminHash = c.env.ADMIN_PASSWORD_HASH;
  const sessionSecret = c.env.SESSION_SECRET;
  if (!adminEmail || !adminHash || !sessionSecret) {
    return c.json(
      { error: 'Admin authentication is locked because Worker secrets are not configured.' },
      503
    );
  }

  const raw = await c.req.json().catch(() => null);
  const parsed = AdminLoginSchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Provide a valid email and password.' }, 400);
  }

  const ipHash = await hashClientIp(ip, sessionSecret);
  const emailOk = parsed.data.email.toLowerCase() === adminEmail.toLowerCase();
  const pwOk = await verifyPasswordAgainstEnv(parsed.data.password, adminHash);
  if (!emailOk || !pwOk) {
    await c.get('store').recordAudit(parsed.data.email, 'admin.login', 'session', ipHash, 'denied');
    return c.json({ error: 'Invalid credentials.' }, 401);
  }

  const token = await signSessionToken({ sub: adminEmail, role: 'admin' }, sessionSecret);
  const isHttps = c.req.url.startsWith('https://');
  c.header('Set-Cookie', buildSessionCookie(token, isHttps));
  await c.get('store').recordAudit(adminEmail, 'admin.login', 'session', ipHash, 'ok');
  return c.json({ authenticated: true, user: { email: adminEmail, role: 'admin' } });
});

app.post('/api/admin/logout', (c) => {
  const isHttps = c.req.url.startsWith('https://');
  c.header('Set-Cookie', buildClearSessionCookie(isHttps));
  return c.json({ ok: true });
});

// Middleware protecting every remaining /api/admin/* endpoint
app.use('/api/admin/*', async (c, next) => {
  if (c.req.path === '/api/admin/status' || c.req.path === '/api/admin/login' || c.req.path === '/api/admin/logout') {
    return next();
  }
  const secret = c.env.SESSION_SECRET;
  if (!secret) {
    return c.json({ error: 'Admin routes are fail closed without SESSION_SECRET.' }, 503);
  }
  const cookies = parseCookies(c.req.header('cookie'));
  const token = cookies[COOKIE_NAME];
  const session = token ? await verifySessionToken(token, secret) : null;
  if (!session) {
    return c.json({ error: 'Authentication required.' }, 401);
  }
  c.set('adminSession', session);
  return next();
});

app.get('/api/admin/overview', async (c) => {
  const store = c.get('store');
  const [integrity, logs, envelopes, apiKeys, audit] = await Promise.all([
    store.verifyChain(),
    store.listLogs(50),
    store.listEnvelopes(50),
    store.listApiKeys(),
    store.listAudit(50),
  ]);
  return c.json({
    persistence: c.env.DB ? 'cloudflare_d1' : 'memory_ephemeral',
    integrity,
    logs,
    envelopes,
    apiKeys,
    audit,
  });
});

app.post('/api/admin/api-keys', async (c) => {
  const session = c.get('adminSession')!;
  if (session.role !== 'admin') {
    return c.json({ error: 'Insufficient role privileges.' }, 403);
  }
  const raw = await c.req.json().catch(() => null);
  const parsed = CreateApiKeySchema.safeParse(raw);
  if (!parsed.success) {
    return c.json({ error: 'Invalid API key payload.', issues: parsed.error.issues }, 400);
  }
  const secretPart = randomId('sp_live', 16);
  const keyPrefix = secretPart.slice(0, 14);
  const keyHash = await sha256Hex(secretPart);
  const summary = await c.get('store').createApiKey(parsed.data.name, parsed.data.role, keyPrefix, keyHash);
  const ipHash = await hashClientIp(getClientIp(c.req.raw), c.env.SESSION_SECRET ?? 'sp');
  await c.get('store').recordAudit(session.sub, 'apikey.create', summary.id, ipHash, 'ok');
  return c.json({ apiKey: summary, plaintextKey: secretPart }, 201);
});

app.delete('/api/admin/api-keys/:id', async (c) => {
  const session = c.get('adminSession')!;
  if (session.role !== 'admin') {
    return c.json({ error: 'Insufficient role privileges.' }, 403);
  }
  const id = c.req.param('id');
  const ok = await c.get('store').revokeApiKey(id);
  if (!ok) return c.json({ error: 'API key not found.' }, 404);
  const ipHash = await hashClientIp(getClientIp(c.req.raw), c.env.SESSION_SECRET ?? 'sp');
  await c.get('store').recordAudit(session.sub, 'apikey.revoke', id, ipHash, 'ok');
  return c.json({ ok: true });
});

app.post('/api/admin/envelopes/:id/revoke', async (c) => {
  const session = c.get('adminSession')!;
  if (session.role !== 'admin') {
    return c.json({ error: 'Insufficient role privileges.' }, 403);
  }
  const id = c.req.param('id');
  const ok = await c.get('store').revokeEnvelope(id);
  if (!ok) return c.json({ error: 'Envelope not found.' }, 404);
  const ipHash = await hashClientIp(getClientIp(c.req.raw), c.env.SESSION_SECRET ?? 'sp');
  await c.get('store').recordAudit(session.sub, 'envelope.revoke', id, ipHash, 'ok');
  return c.json({ ok: true });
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
