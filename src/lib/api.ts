import type {
  EnvelopeRecord,
  TimestampReceipt,
  TransparencyLogEntry,
} from '../shared/schemas';

export interface ChainIntegrity {
  valid: boolean;
  totalEntries: number;
  headHash: string;
  brokenAtSeq: number | null;
}

export interface LogsPageResponse {
  entries: TransparencyLogEntry[];
  nextCursor: number | null;
  hasMore: boolean;
  integrity: ChainIntegrity;
}

const DEFAULT_TIMEOUT_MS = 15_000;

async function fetchWithTimeout(input: string, init: RequestInit = {}, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s. Please retry.`);
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

function makeIdempotencyKey(prefix: string): string {
  const rand = new Uint8Array(8);
  window.crypto.getRandomValues(rand);
  const hex = Array.from(rand).map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}-${Date.now()}-${hex}`;
}

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({ error: 'Unexpected server response.' }));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error ?? `Request failed (${res.status}).`);
  }
  return data as T;
}

export const api = {
  async health() {
    const res = await fetchWithTimeout('/api/v1/health');
    return parseJsonOrThrow<{
      ok: boolean;
      persistence: string;
      hashOnlyBackend: boolean;
      documentProcessing: string;
      chainValid: boolean;
      chainTruncated: boolean;
      logEntries: number;
      headHash: string;
    }>(res);
  },

  async metrics() {
    const res = await fetchWithTimeout('/api/v1/metrics');
    return parseJsonOrThrow<{
      service: string;
      timestamp: string;
      latency: { sampleCount: number; totalRequests: number; errorRate: number; p50Ms: number; p95Ms: number; p99Ms: number };
    }>(res);
  },

  async requestTimestamp(messageImprint: string, nonce?: string) {
    const res = await fetchWithTimeout('/api/v1/timestamp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messageImprint, nonce }),
    });
    return parseJsonOrThrow<TimestampReceipt>(res);
  },

  async anchorLog(payload: {
    docHash: string;
    originalDocHash?: string;
    fileNameLabel: string;
    signerLabel: string;
    signerOrg?: string;
    keySource: 'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid';
    classicalAlg: string;
    classicalSigHash: string;
    classicalPubKeyFp: string;
    pqAlg: string;
    pqSigHash: string;
    pqPubKeyFp: string;
    webauthnBound: boolean;
    envelopeId?: string;
    inviteToken?: string;
    preferredLogId?: string;
  }) {
    const res = await fetchWithTimeout('/api/v1/logs', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': makeIdempotencyKey('log'),
      },
      body: JSON.stringify(payload),
    });
    return parseJsonOrThrow<{ entry: TransparencyLogEntry; tsa: TimestampReceipt }>(res);
  },

  async listLogs(limit = 10, opts?: { cursor?: number | null; search?: string }) {
    const params = new URLSearchParams({ limit: String(limit) });
    if (opts?.cursor) params.set('cursor', String(opts.cursor));
    if (opts?.search?.trim()) params.set('search', opts.search.trim());
    const res = await fetchWithTimeout(`/api/v1/logs?${params.toString()}`);
    return parseJsonOrThrow<LogsPageResponse>(res);
  },

  async verifyLog(logId: string) {
    const res = await fetchWithTimeout(`/api/v1/verify/${encodeURIComponent(logId)}`);
    return parseJsonOrThrow<{ entry: TransparencyLogEntry; integrity: ChainIntegrity }>(res);
  },

  async listEnvelopes() {
    const res = await fetchWithTimeout('/api/v1/envelopes');
    return parseJsonOrThrow<{ envelopes: EnvelopeRecord[] }>(res);
  },

  async createEnvelope(payload: {
    title: string;
    docHash: string;
    createdBy: string;
    expiresInDays: number;
    signers: Array<{ name: string; email: string; role: 'signer' | 'approver' | 'witness' }>;
  }) {
    const res = await fetchWithTimeout('/api/v1/envelopes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': makeIdempotencyKey('env'),
      },
      body: JSON.stringify(payload),
    });
    return parseJsonOrThrow<{
      envelope: EnvelopeRecord;
      inviteLinks: Array<{
        slotOrder: number;
        name: string;
        role: string;
        inviteToken: string;
        path: string;
      }>;
    }>(res);
  },

  async resolveInvite(token: string) {
    const res = await fetchWithTimeout(`/api/v1/envelopes/invite/${encodeURIComponent(token)}`);
    return parseJsonOrThrow<{
      envelope: EnvelopeRecord;
      signer: { id: string; slotOrder: number; name: string; role: string; status: string; signedAt: string | null };
    }>(res);
  },

  async esignProviders() {
    const res = await fetchWithTimeout('/api/v1/esign/providers');
    return parseJsonOrThrow<{
      mode: 'asp_id_supplied_unsigned_xml' | 'spec_ready_sandbox';
      certifiedGatewayActive: boolean;
      specVersion: string;
      privacyNote: string;
      providers: Array<{
        id: 'cdac' | 'protean_nsdl' | 'emudhra' | 'capricorn';
        name: string;
        role: string;
        specVersion: string;
        authModes: Array<'1' | '2' | '3'>;
        endpointTemplate: string;
      }>;
    }>(res);
  },

  async createEsignRequest(payload: {
    docHash: string;
    docInfo: string;
    espProvider: 'cdac' | 'protean_nsdl' | 'emudhra' | 'capricorn';
    authMode: '1' | '2' | '3';
    consentAccepted: true;
  }) {
    const res = await fetchWithTimeout('/api/v1/esign/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseJsonOrThrow<{
      txnId: string;
      timestamp: string;
      esp: { id: string; name: string; endpointTemplate: string };
      xml: string;
      xmlSha256: string;
      mode: 'asp_id_supplied_unsigned_xml' | 'spec_ready_sandbox';
      notice: string;
    }>(res);
  },

  async verifyChain() {
    const res = await fetchWithTimeout('/api/v1/proof/verify-chain');
    return parseJsonOrThrow<{ integrity: ChainIntegrity; verifiedAt: string }>(res);
  },

  async webauthnChallenge(purpose: 'register' | 'authenticate', docHash: string) {
    const res = await fetchWithTimeout('/api/v1/webauthn/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ purpose, docHash }),
    });
    return parseJsonOrThrow<{
      challenge: string;
      rpId: string;
      origin: string;
      purpose: 'register' | 'authenticate';
      docHash: string;
      expiresAt: string;
    }>(res);
  },

  async webauthnVerify(payload: {
    challenge: string;
    purpose: 'register' | 'authenticate';
    clientDataJSON: string;
    authenticatorData: string;
    credentialId: string;
    publicKeySpkiB64?: string;
    signature?: string;
    alg?: number;
    requireUv?: boolean;
  }) {
    const res = await fetchWithTimeout('/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseJsonOrThrow<{
      verified: boolean;
      registered?: boolean;
      credentialId: string;
      docHash: string;
      userPresent: boolean;
      userVerified: boolean;
      signCount: number;
    }>(res);
  },
};
