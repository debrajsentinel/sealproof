import {
  GENESIS_PREV_HASH,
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

export interface ListLogsOptions {
  limit: number;
  cursor?: number | null; // Return entries with seq < cursor
  search?: string;
}

export interface ListLogsPage {
  entries: TransparencyLogEntry[];
  nextCursor: number | null;
  hasMore: boolean;
}

export interface CachedIdempotencyRecord {
  statusCode: number;
  responseJson: string;
}

export interface SealStore {
  listLogs(limit: number): Promise<TransparencyLogEntry[]>;
  listLogsPage(opts: ListLogsOptions): Promise<ListLogsPage>;
  getLogById(id: string): Promise<TransparencyLogEntry | null>;
  anchorLog(input: AnchorInput): Promise<TransparencyLogEntry>;
  verifyChain(): Promise<{ valid: boolean; totalEntries: number; headHash: string; brokenAtSeq: number | null }>;
  createEnvelope(input: CreateEnvelopeInput): Promise<EnvelopeRecord>;
  listEnvelopes(limit: number): Promise<EnvelopeRecord[]>;
  getEnvelopeById(id: string): Promise<EnvelopeRecord | null>;
  getEnvelopeByInviteToken(token: string): Promise<{ envelope: EnvelopeRecord; signer: EnvelopeSigner } | null>;
  markSignerSigned(envelopeId: string, inviteToken: string, logId: string): Promise<EnvelopeRecord | null>;
  getIdempotency(key: string, endpoint: string): Promise<CachedIdempotencyRecord | null>;
  saveIdempotency(key: string, endpoint: string, statusCode: number, responseJson: string): Promise<void>;
}

// Memory store (local dev / tests / zero-config fallback)
const memoryLogs: TransparencyLogEntry[] = [];
const memoryEnvelopes = new Map<string, EnvelopeRecord>();
const memoryIdempotency = new Map<string, CachedIdempotencyRecord>();

export function __resetMemoryStoreForTests(): void {
  memoryLogs.length = 0;
  memoryEnvelopes.clear();
  memoryIdempotency.clear();
}

export class MemorySealStore implements SealStore {
  async listLogs(limit: number): Promise<TransparencyLogEntry[]> {
    return [...memoryLogs].reverse().slice(0, limit);
  }

  async listLogsPage(opts: ListLogsOptions): Promise<ListLogsPage> {
    const q = opts.search?.trim().toLowerCase() ?? '';
    let filtered = [...memoryLogs].reverse();
    if (opts.cursor && Number.isFinite(opts.cursor)) {
      filtered = filtered.filter((e) => e.seq < opts.cursor!);
    }
    if (q) {
      filtered = filtered.filter(
        (e) =>
          e.id.toLowerCase().includes(q) ||
          e.signerLabel.toLowerCase().includes(q) ||
          e.fileNameLabel.toLowerCase().includes(q) ||
          e.docHash.toLowerCase().includes(q)
      );
    }
    const slice = filtered.slice(0, opts.limit + 1);
    const hasMore = slice.length > opts.limit;
    const entries = hasMore ? slice.slice(0, opts.limit) : slice;
    const nextCursor = hasMore ? entries[entries.length - 1]?.seq ?? null : null;
    return { entries, nextCursor, hasMore };
  }

  async getLogById(id: string): Promise<TransparencyLogEntry | null> {
    return memoryLogs.find((e) => e.id === id) ?? null;
  }

  async anchorLog(input: AnchorInput): Promise<TransparencyLogEntry> {
    const prev = memoryLogs[memoryLogs.length - 1];
    const seq = prev ? prev.seq + 1 : 1;
    const prevHash = prev ? prev.entryHash : GENESIS_PREV_HASH;
    const id =
      input.preferredLogId && !memoryLogs.some((e) => e.id === input.preferredLogId)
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

  async getIdempotency(key: string, endpoint: string): Promise<CachedIdempotencyRecord | null> {
    return memoryIdempotency.get(`${endpoint}:${key}`) ?? null;
  }

  async saveIdempotency(key: string, endpoint: string, statusCode: number, responseJson: string): Promise<void> {
    if (memoryIdempotency.size > 1000) memoryIdempotency.clear();
    memoryIdempotency.set(`${endpoint}:${key}`, { statusCode, responseJson });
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

interface SignerRow {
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

function mapSignerRow(s: SignerRow): EnvelopeSigner {
  return {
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

  async listLogsPage(opts: ListLogsOptions): Promise<ListLogsPage> {
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (opts.cursor && Number.isFinite(opts.cursor)) {
      conditions.push('seq < ?');
      params.push(opts.cursor);
    }
    const q = opts.search?.trim();
    if (q) {
      const like = `%${q}%`;
      conditions.push('(id LIKE ? OR signer_label LIKE ? OR file_name_label LIKE ? OR doc_hash LIKE ?)');
      params.push(like, like, like, like);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    params.push(opts.limit + 1);

    const res = await this.db
      .prepare(`SELECT * FROM transparency_logs ${where} ORDER BY seq DESC LIMIT ?`)
      .bind(...params)
      .all<LogRow>();

    const all = (res.results ?? []).map(mapLogRow);
    const hasMore = all.length > opts.limit;
    const entries = hasMore ? all.slice(0, opts.limit) : all;
    const nextCursor = hasMore ? entries[entries.length - 1]?.seq ?? null : null;
    return { entries, nextCursor, hasMore };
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
      .all<SignerRow>();
    return (res.results ?? []).map(mapSignerRow);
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

  // Batched query (eliminates N+1 query per envelope!)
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

    const envRows = res.results ?? [];
    if (envRows.length === 0) return [];

    const placeholders = envRows.map(() => '?').join(', ');
    const signerRes = await this.db
      .prepare(`SELECT * FROM envelope_signers WHERE envelope_id IN (${placeholders}) ORDER BY slot_order ASC`)
      .bind(...envRows.map((r) => r.id))
      .all<SignerRow>();

    const signersByEnv = new Map<string, EnvelopeSigner[]>();
    for (const sRow of signerRes.results ?? []) {
      const list = signersByEnv.get(sRow.envelope_id) ?? [];
      list.push(mapSignerRow(sRow));
      signersByEnv.set(sRow.envelope_id, list);
    }

    return envRows.map((row) => ({
      id: row.id,
      title: row.title,
      docHash: row.doc_hash,
      status: row.status,
      createdBy: row.created_by,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      signers: signersByEnv.get(row.id) ?? [],
    }));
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
      .prepare('SELECT id, envelope_id FROM envelope_signers WHERE invite_token = ?')
      .bind(token)
      .first<{ id: string; envelope_id: string }>();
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

  async getIdempotency(key: string, endpoint: string): Promise<CachedIdempotencyRecord | null> {
    try {
      const row = await this.db
        .prepare('SELECT status_code, response_json FROM idempotency_keys WHERE idem_key = ? AND endpoint = ?')
        .bind(key, endpoint)
        .first<{ status_code: number; response_json: string }>();
      return row ? { statusCode: row.status_code, responseJson: row.response_json } : null;
    } catch {
      return null;
    }
  }

  async saveIdempotency(key: string, endpoint: string, statusCode: number, responseJson: string): Promise<void> {
    try {
      await this.db
        .prepare(
          'INSERT OR IGNORE INTO idempotency_keys (idem_key, endpoint, response_json, status_code, created_at) VALUES (?, ?, ?, ?, ?)'
        )
        .bind(key, endpoint, responseJson, statusCode, new Date().toISOString())
        .run();
    } catch {
      // Fail open if migration table not applied yet in an older environment
    }
  }
}
