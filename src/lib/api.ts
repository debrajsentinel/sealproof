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

  async esignProviders() {
    const res = await fetch('/api/v1/esign/providers');
    return parseJsonOrThrow<{
      mode: 'live_asp_configured' | 'spec_ready_sandbox';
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
    const res = await fetch('/api/v1/esign/request', {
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
      mode: 'live_asp_configured' | 'spec_ready_sandbox';
      notice: string;
    }>(res);
  },

  async verifyChain() {
    const res = await fetch('/api/v1/proof/verify-chain');
    return parseJsonOrThrow<{ integrity: ChainIntegrity; verifiedAt: string }>(res);
  },
};
