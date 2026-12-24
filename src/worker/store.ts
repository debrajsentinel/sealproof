import {
  GENESIS_PREV_HASH,
  type ApiKeySummary,
  type AuditEvent,
  type EnvelopeRecord,
  type EnvelopeSigner,
  type TransparencyLogEntry,
} from '../shared/schemas';
import { computeMerkleEntryHash, randomId } from '../shared/utils';

export interface AnchorInput {
  preferredLogId?: string;
  docHash: string;
  fileNameLabel: string;
  signerLabel: string;
  signerOrg: string;
  keySource: 'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid';
  classicalAlg: string;
  classicalSigHash: string;
  classicalPubKeyFp: string;
  pqAlg: string;
  pqSigHash: string;
  pqPubKeyFp: string;
  webauthnBound: boolean;
  envelopeId: string | null;
  tsaGenTime: string;
  tsaSerial: string;
  tsaTokenHash: string;
}

export interface CreateEnvelopeInput {
  title: string;
  docHash: string;
  createdBy: string;
  expiresInDays: number;
  signers: Array<{ name: string; email: string; role: 'signer' | 'approver' | 'witness' }>;
}

export interface SealStore {
  listLogs(limit: number): Promise<TransparencyLogEntry[]>;
  getLogById(id: string): Promise<TransparencyLogEntry | null>;
  anchorLog(input: AnchorInput): Promise<TransparencyLogEntry>;
  verifyChain(): Promise<{ valid: boolean; totalEntries: number; headHash: string; brokenAtSeq: number | null }>;
  createEnvelope(input: CreateEnvelopeInput): Promise<EnvelopeRecord>;
  listEnvelopes(limit: number): Promise<EnvelopeRecord[]>;
  getEnvelopeById(id: string): Promise<EnvelopeRecord | null>;
  getEnvelopeByInviteToken(token: string): Promise<{ envelope: EnvelopeRecord; signer: EnvelopeSigner } | null>;
  markSignerSigned(envelopeId: string, inviteToken: string, logId: string): Promise<EnvelopeRecord | null>;
  revokeEnvelope(envelopeId: string): Promise<boolean>;
  listApiKeys(): Promise<ApiKeySummary[]>;
  createApiKey(name: string, role: 'integrator' | 'auditor', keyPrefix: string, keyHash: string): Promise<ApiKeySummary>;
  revokeApiKey(id: string): Promise<boolean>;
  recordAudit(actor: string, action: string, target: string, ipHash: string, outcome: 'ok' | 'denied' | 'error'): Promise<void>;
  listAudit(limit: number): Promise<AuditEvent[]>;
}

// Memory store (used when D1 binding is not attached, e.g. local dev / tests)
const memoryLogs: TransparencyLogEntry[] = [];
const memoryEnvelopes = new Map<string, EnvelopeRecord>();
const memoryApiKeys: Array<ApiKeySummary & { keyHash: string }> = [];
const memoryAudit: AuditEvent[] = [];

export class MemorySealStore implements SealStore {
  async listLogs(limit: number): Promise<TransparencyLogEntry[]> {
    return [...memoryLogs].reverse().slice(0, limit);
  }

  async getLogById(id: string): Promise<TransparencyLogEntry | null> {
    return memoryLogs.find((e) => e.id === id) ?? null;
  }

  async anchorLog(input: AnchorInput): Promise<TransparencyLogEntry> {
    const prev = memoryLogs[memoryLogs.length - 1];
    const seq = prev ? prev.seq + 1 : 1;
    const prevHash = prev ? prev.entryHash : GENESIS_PREV_HASH;
    const id = input.preferredLogId && !memoryLogs.some((e) => e.id === input.preferredLogId)
      ? input.preferredLogId
      : randomId('sp', 8);
    const createdAt = new Date().toISOString();
    const entryHash = await computeMerkleEntryHash({
      prevHash,
      docHash: input.docHash,
      classicalSigHash: input.classicalSigHash,
      pqSigHash: input.pqSigHash,
      tsaGenTime: input.tsaGenTime,
      signerLabel: input.signerLabel,
    });

    const entry: TransparencyLogEntry = {
      id,
      seq,
      docHash: input.docHash,
      fileNameLabel: input.fileNameLabel,
      signerLabel: input.signerLabel,
      signerOrg: input.signerOrg,
      keySource: input.keySource,
      classicalAlg: input.classicalAlg,
      classicalSigHash: input.classicalSigHash,
      classicalPubKeyFp: input.classicalPubKeyFp,
      pqAlg: input.pqAlg,
      pqSigHash: input.pqSigHash,
      pqPubKeyFp: input.pqPubKeyFp,
      webauthnBound: input.webauthnBound,
      envelopeId: input.envelopeId,
      prevHash,
      entryHash,
      tsaGenTime: input.tsaGenTime,
      tsaSerial: input.tsaSerial,
      tsaTokenHash: input.tsaTokenHash,
      createdAt,
    };
    memoryLogs.push(entry);
    return entry;
  }

  async verifyChain() {
    let expectedPrev = GENESIS_PREV_HASH;
    for (const entry of memoryLogs) {
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, totalEntries: memoryLogs.length, headHash: expectedPrev, brokenAtSeq: entry.seq };
      }
      const recomputed = await computeMerkleEntryHash({
        prevHash: entry.prevHash,
        docHash: entry.docHash,
        classicalSigHash: entry.classicalSigHash,
        pqSigHash: entry.pqSigHash,
        tsaGenTime: entry.tsaGenTime,
        signerLabel: entry.signerLabel,
      });
      if (recomputed !== entry.entryHash) {
        return { valid: false, totalEntries: memoryLogs.length, headHash: expectedPrev, brokenAtSeq: entry.seq };
      }
      expectedPrev = entry.entryHash;
    }
    return { valid: true, totalEntries: memoryLogs.length, headHash: expectedPrev, brokenAtSeq: null };
  }

  async createEnvelope(input: CreateEnvelopeInput): Promise<EnvelopeRecord> {
    const id = randomId('env', 8);
    const now = new Date();
    const expires = new Date(now.getTime() + input.expiresInDays * 86_400_000);
    const signers: EnvelopeSigner[] = input.signers.map((s, idx) => ({
      id: randomId('sig', 6),
      envelopeId: id,
      slotOrder: idx + 1,
      name: s.name,
      email: s.email,
      role: s.role,
      inviteToken: randomId('tok', 12),
      status: 'waiting',
      logId: null,
      signedAt: null,
    }));
    const record: EnvelopeRecord = {
      id,
      title: input.title,
      docHash: input.docHash,
      status: 'pending',
      createdBy: input.createdBy,
      expiresAt: expires.toISOString(),
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
      signers,
    };
    memoryEnvelopes.set(id, record);
    return record;
  }

  async listEnvelopes(limit: number): Promise<EnvelopeRecord[]> {
    return Array.from(memoryEnvelopes.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  async getEnvelopeById(id: string): Promise<EnvelopeRecord | null> {
    return memoryEnvelopes.get(id) ?? null;
  }

  async getEnvelopeByInviteToken(token: string) {
    for (const env of memoryEnvelopes.values()) {
      const signer = env.signers.find((s) => s.inviteToken === token);
      if (signer) return { envelope: env, signer };
    }
    return null;
  }

  async markSignerSigned(envelopeId: string, inviteToken: string, logId: string) {
    const env = memoryEnvelopes.get(envelopeId);
    if (!env || env.status === 'revoked') return null;
    const signer = env.signers.find((s) => s.inviteToken === inviteToken);
    if (!signer || signer.status === 'signed') return null;
    signer.status = 'signed';
    signer.logId = logId;
    signer.signedAt = new Date().toISOString();
    const allSigned = env.signers.every((s) => s.status === 'signed');
    env.status = allSigned ? 'completed' : 'partially_signed';
    env.updatedAt = new Date().toISOString();
    return env;
  }

  async revokeEnvelope(envelopeId: string): Promise<boolean> {
    const env = memoryEnvelopes.get(envelopeId);
    if (!env) return false;
    env.status = 'revoked';
    env.updatedAt = new Date().toISOString();
    return true;
  }

  async listApiKeys(): Promise<ApiKeySummary[]> {
    return memoryApiKeys.map(({ keyHash: _hash, ...rest }) => rest);
  }

  async createApiKey(name: string, role: 'integrator' | 'auditor', keyPrefix: string, keyHash: string): Promise<ApiKeySummary> {
    const rec = {
      id: randomId('key', 6),
      name,
      keyPrefix,
      keyHash,
      role,
      status: 'active' as const,
      lastUsedAt: null,
      createdAt: new Date().toISOString(),
    };
    memoryApiKeys.unshift(rec);
    return {
      id: rec.id,
      name: rec.name,
      keyPrefix: rec.keyPrefix,
      role: rec.role,
      status: rec.status,
      lastUsedAt: rec.lastUsedAt,
      createdAt: rec.createdAt,
    };
  }

  async revokeApiKey(id: string): Promise<boolean> {
    const found = memoryApiKeys.find((k) => k.id === id);
    if (!found) return false;
    found.status = 'revoked';
    return true;
  }

  async recordAudit(actor: string, action: string, target: string, ipHash: string, outcome: 'ok' | 'denied' | 'error') {
    memoryAudit.unshift({
      id: randomId('aud', 6),
      actor,
      action,
      target,
      ipHash,
      outcome,
      createdAt: new Date().toISOString(),
    });
    if (memoryAudit.length > 500) memoryAudit.length = 500;
  }

  async listAudit(limit: number): Promise<AuditEvent[]> {
    return memoryAudit.slice(0, limit);
  }
}

interface LogRow {
  id: string;
  seq: number;
  doc_hash: string;
  file_name_label: string;
  signer_label: string;
  signer_org: string;
  key_source: 'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid';
  classical_alg: string;
  classical_sig_hash: string;
  classical_pubkey_fp: string;
  pq_alg: string;
  pq_sig_hash: string;
  pq_pubkey_fp: string;
  webauthn_bound: number;
  envelope_id: string | null;
  prev_hash: string;
  entry_hash: string;
  tsa_gen_time: string;
  tsa_serial: string;
  tsa_token_hash: string;
  created_at: string;
}

function mapLogRow(r: LogRow): TransparencyLogEntry {
  return {
    id: r.id,
    seq: r.seq,
    docHash: r.doc_hash,
    fileNameLabel: r.file_name_label,
    signerLabel: r.signer_label,
    signerOrg: r.signer_org,
    keySource: r.key_source,
    classicalAlg: r.classical_alg,
    classicalSigHash: r.classical_sig_hash,
    classicalPubKeyFp: r.classical_pubkey_fp,
    pqAlg: r.pq_alg,
    pqSigHash: r.pq_sig_hash,
    pqPubKeyFp: r.pq_pubkey_fp,
    webauthnBound: r.webauthn_bound === 1,
    envelopeId: r.envelope_id,
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
    tsaGenTime: r.tsa_gen_time,
    tsaSerial: r.tsa_serial,
    tsaTokenHash: r.tsa_token_hash,
    createdAt: r.created_at,
  };
}

export class D1SealStore implements SealStore {
  constructor(private readonly db: D1Database) {}

  async listLogs(limit: number): Promise<TransparencyLogEntry[]> {
    const res = await this.db
      .prepare('SELECT * FROM transparency_logs ORDER BY seq DESC LIMIT ?')
      .bind(limit)
      .all<LogRow>();
    return (res.results ?? []).map(mapLogRow);
  }

  async getLogById(id: string): Promise<TransparencyLogEntry | null> {
    const row = await this.db
      .prepare('SELECT * FROM transparency_logs WHERE id = ?')
      .bind(id)
      .first<LogRow>();
    return row ? mapLogRow(row) : null;
  }

  async anchorLog(input: AnchorInput): Promise<TransparencyLogEntry> {
    const last = await this.db
      .prepare('SELECT seq, entry_hash FROM transparency_logs ORDER BY seq DESC LIMIT 1')
      .first<{ seq: number; entry_hash: string }>();
    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.entry_hash : GENESIS_PREV_HASH;
    const id = input.preferredLogId ?? randomId('sp', 8);
    const createdAt = new Date().toISOString();
    const entryHash = await computeMerkleEntryHash({
      prevHash,
      docHash: input.docHash,
      classicalSigHash: input.classicalSigHash,
      pqSigHash: input.pqSigHash,
      tsaGenTime: input.tsaGenTime,
      signerLabel: input.signerLabel,
    });

    await this.db
      .prepare(
        `INSERT INTO transparency_logs (
          id, seq, doc_hash, file_name_label, signer_label, signer_org, key_source,
          classical_alg, classical_sig_hash, classical_pubkey_fp,
          pq_alg, pq_sig_hash, pq_pubkey_fp, webauthn_bound, envelope_id,
          prev_hash, entry_hash, tsa_gen_time, tsa_serial, tsa_token_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        id,
        seq,
        input.docHash,
        input.fileNameLabel,
        input.signerLabel,
        input.signerOrg,
        input.keySource,
        input.classicalAlg,
        input.classicalSigHash,
        input.classicalPubKeyFp,
        input.pqAlg,
        input.pqSigHash,
        input.pqPubKeyFp,
        input.webauthnBound ? 1 : 0,
        input.envelopeId,
        prevHash,
        entryHash,
        input.tsaGenTime,
        input.tsaSerial,
        input.tsaTokenHash,
        createdAt
      )
      .run();

    return {
      id,
      seq,
      docHash: input.docHash,
      fileNameLabel: input.fileNameLabel,
      signerLabel: input.signerLabel,
      signerOrg: input.signerOrg,
      keySource: input.keySource,
      classicalAlg: input.classicalAlg,
      classicalSigHash: input.classicalSigHash,
      classicalPubKeyFp: input.classicalPubKeyFp,
      pqAlg: input.pqAlg,
      pqSigHash: input.pqSigHash,
      pqPubKeyFp: input.pqPubKeyFp,
      webauthnBound: input.webauthnBound,
      envelopeId: input.envelopeId,
      prevHash,
      entryHash,
      tsaGenTime: input.tsaGenTime,
      tsaSerial: input.tsaSerial,
      tsaTokenHash: input.tsaTokenHash,
      createdAt,
    };
  }

  async verifyChain() {
    const res = await this.db
      .prepare('SELECT * FROM transparency_logs ORDER BY seq ASC LIMIT 1000')
      .all<LogRow>();
    const rows = (res.results ?? []).map(mapLogRow);
    let expectedPrev = GENESIS_PREV_HASH;
    for (const entry of rows) {
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, totalEntries: rows.length, headHash: expectedPrev, brokenAtSeq: entry.seq };
      }
      const recomputed = await computeMerkleEntryHash({
        prevHash: entry.prevHash,
        docHash: entry.docHash,
        classicalSigHash: entry.classicalSigHash,
        pqSigHash: entry.pqSigHash,
        tsaGenTime: entry.tsaGenTime,
        signerLabel: entry.signerLabel,
      });
      if (recomputed !== entry.entryHash) {
        return { valid: false, totalEntries: rows.length, headHash: expectedPrev, brokenAtSeq: entry.seq };
      }
      expectedPrev = entry.entryHash;
    }
    return { valid: true, totalEntries: rows.length, headHash: expectedPrev, brokenAtSeq: null };
  }

  private async loadSigners(envelopeId: string): Promise<EnvelopeSigner[]> {
    const res = await this.db
      .prepare('SELECT * FROM envelope_signers WHERE envelope_id = ? ORDER BY slot_order ASC')
      .bind(envelopeId)
      .all<{
        id: string;
        envelope_id: string;
        slot_order: number;
        name: string;
        email: string;
        role: 'signer' | 'approver' | 'witness';
        invite_token: string;
        status: 'waiting' | 'signed';
        log_id: string | null;
        signed_at: string | null;
      }>();
    return (res.results ?? []).map((s) => ({
      id: s.id,
      envelopeId: s.envelope_id,
      slotOrder: s.slot_order,
      name: s.name,
      email: s.email,
      role: s.role,
      inviteToken: s.invite_token,
      status: s.status,
      logId: s.log_id,
      signedAt: s.signed_at,
    }));
  }

  async createEnvelope(input: CreateEnvelopeInput): Promise<EnvelopeRecord> {
    const id = randomId('env', 8);
    const now = new Date();
    const expires = new Date(now.getTime() + input.expiresInDays * 86_400_000);

    await this.db
      .prepare(
        'INSERT INTO envelopes (id, title, doc_hash, status, created_by, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .bind(id, input.title, input.docHash, 'pending', input.createdBy, expires.toISOString(), now.toISOString(), now.toISOString())
      .run();

    const signers: EnvelopeSigner[] = [];
    for (let i = 0; i < input.signers.length; i++) {
      const s = input.signers[i];
      const signerId = randomId('sig', 6);
      const token = randomId('tok', 12);
      await this.db
        .prepare(
          'INSERT INTO envelope_signers (id, envelope_id, slot_order, name, email, role, invite_token, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        )
        .bind(signerId, id, i + 1, s.name, s.email, s.role, token, 'waiting')
        .run();
      signers.push({
        id: signerId,
        envelopeId: id,
        slotOrder: i + 1,
        name: s.name,
        email: s.email,
        role: s.role,
        inviteToken: token,
        status: 'waiting',
        logId: null,
        signedAt: null,
      });
    }

    return {
      id,
      title: input.title,
      docHash: input.docHash,
      status: 'pending',
      createdBy: input.createdBy,
      expiresAt: expires.toISOString(),
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
      signers,
    };
  }

  async listEnvelopes(limit: number): Promise<EnvelopeRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM envelopes ORDER BY created_at DESC LIMIT ?')
      .bind(limit)
      .all<{
        id: string;
        title: string;
        doc_hash: string;
        status: 'pending' | 'partially_signed' | 'completed' | 'revoked';
        created_by: string;
        expires_at: string;
        created_at: string;
        updated_at: string;
      }>();
    const out: EnvelopeRecord[] = [];
    for (const row of res.results ?? []) {
      const signers = await this.loadSigners(row.id);
      out.push({
        id: row.id,
        title: row.title,
        docHash: row.doc_hash,
        status: row.status,
        createdBy: row.created_by,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        signers,
      });
    }
    return out;
  }

  async getEnvelopeById(id: string): Promise<EnvelopeRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM envelopes WHERE id = ?')
      .bind(id)
      .first<{
        id: string;
        title: string;
        doc_hash: string;
        status: 'pending' | 'partially_signed' | 'completed' | 'revoked';
        created_by: string;
        expires_at: string;
        created_at: string;
        updated_at: string;
      }>();
    if (!row) return null;
    const signers = await this.loadSigners(row.id);
    return {
      id: row.id,
      title: row.title,
      docHash: row.doc_hash,
      status: row.status,
      createdBy: row.created_by,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      signers,
    };
  }

  async getEnvelopeByInviteToken(token: string) {
    const signerRow = await this.db
      .prepare('SELECT * FROM envelope_signers WHERE invite_token = ?')
      .bind(token)
      .first<{
        id: string;
        envelope_id: string;
      }>();
    if (!signerRow) return null;
    const envelope = await this.getEnvelopeById(signerRow.envelope_id);
    if (!envelope) return null;
    const signer = envelope.signers.find((s) => s.id === signerRow.id);
    if (!signer) return null;
    return { envelope, signer };
  }

  async markSignerSigned(envelopeId: string, inviteToken: string, logId: string) {
    const env = await this.getEnvelopeById(envelopeId);
    if (!env || env.status === 'revoked') return null;
    const signer = env.signers.find((s) => s.inviteToken === inviteToken);
    if (!signer || signer.status === 'signed') return null;
    const now = new Date().toISOString();
    await this.db
      .prepare('UPDATE envelope_signers SET status = ?, log_id = ?, signed_at = ? WHERE id = ?')
      .bind('signed', logId, now, signer.id)
      .run();
    const updatedSigners = await this.loadSigners(envelopeId);
    const allSigned = updatedSigners.every((s) => s.status === 'signed');
    const nextStatus: EnvelopeRecord['status'] = allSigned ? 'completed' : 'partially_signed';
    await this.db
      .prepare('UPDATE envelopes SET status = ?, updated_at = ? WHERE id = ?')
      .bind(nextStatus, now, envelopeId)
      .run();
    return { ...env, status: nextStatus, updatedAt: now, signers: updatedSigners };
  }

  async revokeEnvelope(envelopeId: string): Promise<boolean> {
    const res = await this.db
      .prepare('UPDATE envelopes SET status = ?, updated_at = ? WHERE id = ?')
      .bind('revoked', new Date().toISOString(), envelopeId)
      .run();
    return Boolean(res.success && (res.meta?.changes ?? 0) > 0);
  }

  async listApiKeys(): Promise<ApiKeySummary[]> {
    const res = await this.db
      .prepare('SELECT id, name, key_prefix, role, status, last_used_at, created_at FROM api_keys ORDER BY created_at DESC')
      .all<{
        id: string;
        name: string;
        key_prefix: string;
        role: 'integrator' | 'auditor';
        status: 'active' | 'revoked';
        last_used_at: string | null;
        created_at: string;
      }>();
    return (res.results ?? []).map((r) => ({
      id: r.id,
      name: r.name,
      keyPrefix: r.key_prefix,
      role: r.role,
      status: r.status,
      lastUsedAt: r.last_used_at,
      createdAt: r.created_at,
    }));
  }

  async createApiKey(name: string, role: 'integrator' | 'auditor', keyPrefix: string, keyHash: string): Promise<ApiKeySummary> {
    const id = randomId('key', 6);
    const createdAt = new Date().toISOString();
    await this.db
      .prepare('INSERT INTO api_keys (id, name, key_prefix, key_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(id, name, keyPrefix, keyHash, role, 'active', createdAt)
      .run();
    return { id, name, keyPrefix, role, status: 'active', lastUsedAt: null, createdAt };
  }

  async revokeApiKey(id: string): Promise<boolean> {
    const res = await this.db
      .prepare('UPDATE api_keys SET status = ? WHERE id = ?')
      .bind('revoked', id)
      .run();
    return Boolean(res.success && (res.meta?.changes ?? 0) > 0);
  }

  async recordAudit(actor: string, action: string, target: string, ipHash: string, outcome: 'ok' | 'denied' | 'error') {
    await this.db
      .prepare('INSERT INTO audit_events (id, actor, action, target, ip_hash, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(randomId('aud', 6), actor, action, target, ipHash, outcome, new Date().toISOString())
      .run();
  }

  async listAudit(limit: number): Promise<AuditEvent[]> {
    const res = await this.db
      .prepare('SELECT id, actor, action, target, ip_hash, outcome, created_at FROM audit_events ORDER BY created_at DESC LIMIT ?')
      .bind(limit)
      .all<{
        id: string;
        actor: string;
        action: string;
        target: string;
        ip_hash: string;
        outcome: 'ok' | 'denied' | 'error';
        created_at: string;
      }>();
    return (res.results ?? []).map((r) => ({
      id: r.id,
      actor: r.actor,
      action: r.action,
      target: r.target,
      ipHash: r.ip_hash,
      outcome: r.outcome,
      createdAt: r.created_at,
    }));
  }
}
