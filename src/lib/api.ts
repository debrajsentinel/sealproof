import type {
  ApiKeySummary,
  AuditEvent,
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

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({ error: 'Unexpected server response.' }));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error ?? `Request failed (${res.status}).`);
  }
  return data as T;
}

export const api = {
  async health() {
    const res = await fetch('/api/v1/health');
    return parseJsonOrThrow<{
      ok: boolean;
      persistence: string;
      chainValid: boolean;
      logEntries: number;
      headHash: string;
    }>(res);
  },

  async requestTimestamp(messageImprint: string, nonce?: string) {
    const res = await fetch('/api/v1/timestamp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messageImprint, nonce }),
    });
    return parseJsonOrThrow<TimestampReceipt>(res);
  },

  async anchorLog(payload: {
    docHash: string;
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
    const res = await fetch('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseJsonOrThrow<{ entry: TransparencyLogEntry; tsa: TimestampReceipt }>(res);
  },

  async listLogs(limit = 25) {
    const res = await fetch(`/api/v1/logs?limit=${limit}`);
    return parseJsonOrThrow<{ entries: TransparencyLogEntry[]; integrity: ChainIntegrity }>(res);
  },

  async verifyLog(logId: string) {
    const res = await fetch(`/api/v1/verify/${encodeURIComponent(logId)}`);
    return parseJsonOrThrow<{ entry: TransparencyLogEntry; integrity: ChainIntegrity }>(res);
  },

  async listEnvelopes() {
    const res = await fetch('/api/v1/envelopes');
    return parseJsonOrThrow<{ envelopes: EnvelopeRecord[] }>(res);
  },

  async createEnvelope(payload: {
    title: string;
    docHash: string;
    createdBy: string;
    expiresInDays: number;
    signers: Array<{ name: string; email: string; role: 'signer' | 'approver' | 'witness' }>;
  }) {
    const res = await fetch('/api/v1/envelopes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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
    const res = await fetch(`/api/v1/envelopes/invite/${encodeURIComponent(token)}`);
    return parseJsonOrThrow<{
      envelope: EnvelopeRecord;
      signer: { id: string; slotOrder: number; name: string; role: string; status: string; signedAt: string | null };
    }>(res);
  },

  async adminStatus() {
    const res = await fetch('/api/admin/status', { credentials: 'include' });
    return parseJsonOrThrow<{
      configured: boolean;
      authenticated: boolean;
      user?: { email: string; role: string } | null;
    }>(res);
  },

  async adminLogin(email: string, password: string) {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    return parseJsonOrThrow<{ authenticated: boolean; user: { email: string; role: string } }>(res);
  },

  async adminLogout() {
    const res = await fetch('/api/admin/logout', { method: 'POST', credentials: 'include' });
    return parseJsonOrThrow<{ ok: boolean }>(res);
  },

  async adminOverview() {
    const res = await fetch('/api/admin/overview', { credentials: 'include' });
    return parseJsonOrThrow<{
      persistence: string;
      integrity: ChainIntegrity;
      logs: TransparencyLogEntry[];
      envelopes: EnvelopeRecord[];
      apiKeys: ApiKeySummary[];
      audit: AuditEvent[];
    }>(res);
  },

  async adminCreateApiKey(name: string, role: 'integrator' | 'auditor') {
    const res = await fetch('/api/admin/api-keys', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, role }),
    });
    return parseJsonOrThrow<{ apiKey: ApiKeySummary; plaintextKey: string }>(res);
  },

  async adminRevokeApiKey(id: string) {
    const res = await fetch(`/api/admin/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      credentials: 'include',
    });
    return parseJsonOrThrow<{ ok: boolean }>(res);
  },

  async adminRevokeEnvelope(id: string) {
    const res = await fetch(`/api/admin/envelopes/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Revoked by administrator' }),
    });
    return parseJsonOrThrow<{ ok: boolean }>(res);
  },
};
