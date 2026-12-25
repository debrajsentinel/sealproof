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

export interface ChainIntegrityResult {
  valid: boolean;
  totalEntries: number;
  checkedEntries: number;
  truncated: boolean;
  headHash: string;
  brokenAtSeq: number | null;
}

export interface MarkSignerResult {
  ok: boolean;
  statusCode: 200 | 400 | 403 | 404 | 409;
  error?: string;
  envelope?: EnvelopeRecord;
}

export interface WebAuthnChallengeRecord {
  challenge: string;
  purpose: 'register' | 'authenticate';
  docHash: string;
  rpId: string;
  origin: string;
  expiresAt: string;
  usedAt: string | null;
}

export interface WebAuthnCredentialRecord {
  credentialId: string;
  publicKeySpkiB64: string;
  alg: number;
  signCount: number;
  rpId: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface SealStore {
  listLogs(limit: number): Promise<TransparencyLogEntry[]>;
  listLogsPage(opts: ListLogsOptions): Promise<ListLogsPage>;
  getLogById(id: string): Promise<TransparencyLogEntry | null>;
  anchorLog(input: AnchorInput): Promise<TransparencyLogEntry>;
  verifyChain(): Promise<ChainIntegrityResult>;
  createEnvelope(input: CreateEnvelopeInput): Promise<EnvelopeRecord>;
  listEnvelopes(limit: number): Promise<EnvelopeRecord[]>;
  getEnvelopeById(id: string): Promise<EnvelopeRecord | null>;
  getEnvelopeByInviteToken(token: string): Promise<{ envelope: EnvelopeRecord; signer: EnvelopeSigner } | null>;
  markSignerSigned(
    envelopeId: string,
    inviteToken: string,
    logId: string,
    submittedOriginalDocHash?: string
  ): Promise<MarkSignerResult>;
  getIdempotency(key: string, endpoint: string): Promise<CachedIdempotencyRecord | null>;
  saveIdempotency(key: string, endpoint: string, statusCode: number, responseJson: string): Promise<void>;
  storeChallenge(record: Omit<WebAuthnChallengeRecord, 'usedAt'>): Promise<void>;
  consumeChallenge(challenge: string, purpose: 'register' | 'authenticate'): Promise<WebAuthnChallengeRecord | null>;
  storeCredential(record: Omit<WebAuthnCredentialRecord, 'createdAt' | 'lastUsedAt'>): Promise<void>;
  getCredential(credentialId: string): Promise<WebAuthnCredentialRecord | null>;
  updateCredentialSignCount(credentialId: string, newCount: number): Promise<boolean>;
}

// Memory store (local dev / tests / zero-config fallback)
const memoryLogs: TransparencyLogEntry[] = [];
const memoryEnvelopes = new Map<string, EnvelopeRecord>();
const memoryIdempotency = new Map<string, CachedIdempotencyRecord>();
const memoryChallenges = new Map<string, WebAuthnChallengeRecord>();
const memoryCredentials = new Map<string, WebAuthnCredentialRecord>();

export function __resetMemoryStoreForTests(): void {
  memoryLogs.length = 0;
  memoryEnvelopes.clear();
  memoryIdempotency.clear();
  memoryChallenges.clear();
  memoryCredentials.clear();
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

  async verifyChain(): Promise<ChainIntegrityResult> {
    let expectedPrev = GENESIS_PREV_HASH;
    for (const entry of memoryLogs) {
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: memoryLogs.length,
          checkedEntries: entry.seq,
          truncated: false,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
        };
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
        return {
          valid: false,
          totalEntries: memoryLogs.length,
          checkedEntries: entry.seq,
          truncated: false,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
        };
      }
      expectedPrev = entry.entryHash;
    }
    return {
      valid: true,
      totalEntries: memoryLogs.length,
      checkedEntries: memoryLogs.length,
      truncated: false,
      headHash: expectedPrev,
      brokenAtSeq: null,
    };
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

  async markSignerSigned(
    envelopeId: string,
    inviteToken: string,
    logId: string,
    submittedOriginalDocHash?: string
  ): Promise<MarkSignerResult> {
    const env = memoryEnvelopes.get(envelopeId);
    if (!env) return { ok: false, statusCode: 404, error: 'Envelope not found.' };
    if (env.status === 'revoked') return { ok: false, statusCode: 409, error: 'Envelope has been revoked.' };
    if (new Date(env.expiresAt).getTime() < Date.now()) {
      return { ok: false, statusCode: 409, error: 'Envelope has expired.' };
    }
    const signer = env.signers.find((s) => s.inviteToken === inviteToken);
    if (!signer) return { ok: false, statusCode: 403, error: 'Invalid signer invite token.' };
    if (signer.status === 'signed') {
      return { ok: false, statusCode: 409, error: 'This invite token has already been used to sign.' };
    }
    if (!submittedOriginalDocHash || submittedOriginalDocHash.toLowerCase() !== env.docHash.toLowerCase()) {
      return {
        ok: false,
        statusCode: 400,
        error: 'Submitted originalDocHash does not match the envelope document hash.',
      };
    }
    const earlierPending = env.signers.find((s) => s.slotOrder < signer.slotOrder && s.status !== 'signed');
    if (earlierPending) {
      return {
        ok: false,
        statusCode: 409,
        error: `Sequential signing order enforced. Waiting for slot ${earlierPending.slotOrder} (${earlierPending.name}).`,
      };
    }

    signer.status = 'signed';
    signer.logId = logId;
    signer.signedAt = new Date().toISOString();
    const allSigned = env.signers.every((s) => s.status === 'signed');
    env.status = allSigned ? 'completed' : 'partially_signed';
    env.updatedAt = new Date().toISOString();
    return { ok: true, statusCode: 200, envelope: env };
  }

  async getIdempotency(key: string, endpoint: string): Promise<CachedIdempotencyRecord | null> {
    return memoryIdempotency.get(`${endpoint}:${key}`) ?? null;
  }

  async saveIdempotency(key: string, endpoint: string, statusCode: number, responseJson: string): Promise<void> {
    if (memoryIdempotency.size > 1000) memoryIdempotency.clear();
    memoryIdempotency.set(`${endpoint}:${key}`, { statusCode, responseJson });
  }

  async storeChallenge(record: Omit<WebAuthnChallengeRecord, 'usedAt'>): Promise<void> {
    memoryChallenges.set(record.challenge, { ...record, usedAt: null });
  }

  async consumeChallenge(
    challenge: string,
    purpose: 'register' | 'authenticate'
  ): Promise<WebAuthnChallengeRecord | null> {
    const rec = memoryChallenges.get(challenge);
    if (!rec) return null;
    if (rec.purpose !== purpose) return null;
    if (rec.usedAt !== null) return null;
    if (new Date(rec.expiresAt).getTime() <= Date.now()) return null;
    rec.usedAt = new Date().toISOString();
    return rec;
  }

  async storeCredential(record: Omit<WebAuthnCredentialRecord, 'createdAt' | 'lastUsedAt'>): Promise<void> {
    memoryCredentials.set(record.credentialId, {
      ...record,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    });
  }

  async getCredential(credentialId: string): Promise<WebAuthnCredentialRecord | null> {
    return memoryCredentials.get(credentialId) ?? null;
  }

  async updateCredentialSignCount(credentialId: string, newCount: number): Promise<boolean> {
    const rec = memoryCredentials.get(credentialId);
    if (!rec) return false;
    rec.signCount = newCount;
    rec.lastUsedAt = new Date().toISOString();
    return true;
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

  async verifyChain(): Promise<ChainIntegrityResult> {
    const countRow = await this.db
      .prepare('SELECT COUNT(*) as cnt FROM transparency_logs')
      .first<{ cnt: number }>();
    const totalEntries = Number(countRow?.cnt ?? 0);
    const limit = 1000;
    const res = await this.db
      .prepare('SELECT * FROM transparency_logs ORDER BY seq ASC LIMIT ?')
      .bind(limit)
      .all<LogRow>();
    const rows = (res.results ?? []).map(mapLogRow);
    const truncated = totalEntries > rows.length;
    let expectedPrev = GENESIS_PREV_HASH;
    for (let i = 0; i < rows.length; i++) {
      const entry = rows[i];
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          totalEntries,
          checkedEntries: i + 1,
          truncated,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
        };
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
        return {
          valid: false,
          totalEntries,
          checkedEntries: i + 1,
          truncated,
          headHash: expectedPrev,
          brokenAtSeq: entry.seq,
        };
      }
      expectedPrev = entry.entryHash;
    }
    return {
      valid: !truncated,
      totalEntries,
      checkedEntries: rows.length,
      truncated,
      headHash: expectedPrev,
      brokenAtSeq: null,
    };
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

  async markSignerSigned(
    envelopeId: string,
    inviteToken: string,
    logId: string,
    submittedOriginalDocHash?: string
  ): Promise<MarkSignerResult> {
    const env = await this.getEnvelopeById(envelopeId);
    if (!env) return { ok: false, statusCode: 404, error: 'Envelope not found.' };
    if (env.status === 'revoked') return { ok: false, statusCode: 409, error: 'Envelope has been revoked.' };
    if (new Date(env.expiresAt).getTime() < Date.now()) {
      return { ok: false, statusCode: 409, error: 'Envelope has expired.' };
    }
    const signer = env.signers.find((s) => s.inviteToken === inviteToken);
    if (!signer) return { ok: false, statusCode: 403, error: 'Invalid signer invite token.' };
    if (signer.status === 'signed') {
      return { ok: false, statusCode: 409, error: 'This invite token has already been used to sign.' };
    }
    if (!submittedOriginalDocHash || submittedOriginalDocHash.toLowerCase() !== env.docHash.toLowerCase()) {
      return {
        ok: false,
        statusCode: 400,
        error: 'Submitted originalDocHash does not match the envelope document hash.',
      };
    }
    const earlierPending = env.signers.find((s) => s.slotOrder < signer.slotOrder && s.status !== 'signed');
    if (earlierPending) {
      return {
        ok: false,
        statusCode: 409,
        error: `Sequential signing order enforced. Waiting for slot ${earlierPending.slotOrder} (${earlierPending.name}).`,
      };
    }

    const now = new Date().toISOString();
    // Atomic conditional update prevents concurrent double-signing race conditions
    const upd = await this.db
      .prepare('UPDATE envelope_signers SET status = ?, log_id = ?, signed_at = ? WHERE id = ? AND status = ?')
      .bind('signed', logId, now, signer.id, 'waiting')
      .run();
    if (!upd.meta?.changes) {
      return { ok: false, statusCode: 409, error: 'Signer slot was already signed concurrently.' };
    }

    const updatedSigners = await this.loadSigners(envelopeId);
    const allSigned = updatedSigners.every((s) => s.status === 'signed');
    const nextStatus: EnvelopeRecord['status'] = allSigned ? 'completed' : 'partially_signed';
    await this.db
      .prepare('UPDATE envelopes SET status = ?, updated_at = ? WHERE id = ?')
      .bind(nextStatus, now, envelopeId)
      .run();
    return { ok: true, statusCode: 200, envelope: { ...env, status: nextStatus, updatedAt: now, signers: updatedSigners } };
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
      // Table may be pending migration in older dev DBs
    }
  }

  async storeChallenge(record: Omit<WebAuthnChallengeRecord, 'usedAt'>): Promise<void> {
    await this.db
      .prepare(
        'INSERT INTO webauthn_challenges (challenge, purpose, doc_hash, rp_id, origin, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
      .bind(
        record.challenge,
        record.purpose,
        record.docHash,
        record.rpId,
        record.origin,
        record.expiresAt,
        new Date().toISOString()
      )
      .run();
  }

  async consumeChallenge(
    challenge: string,
    purpose: 'register' | 'authenticate'
  ): Promise<WebAuthnChallengeRecord | null> {
    const now = new Date().toISOString();
    const row = await this.db
      .prepare(
        'SELECT challenge, purpose, doc_hash, rp_id, origin, expires_at, used_at FROM webauthn_challenges WHERE challenge = ? AND purpose = ?'
      )
      .bind(challenge, purpose)
      .first<{
        challenge: string;
        purpose: 'register' | 'authenticate';
        doc_hash: string;
        rp_id: string;
        origin: string;
        expires_at: string;
        used_at: string | null;
      }>();
    if (!row || row.used_at || row.expires_at <= now) return null;

    const upd = await this.db
      .prepare('UPDATE webauthn_challenges SET used_at = ? WHERE challenge = ? AND used_at IS NULL')
      .bind(now, challenge)
      .run();
    if (!upd.meta?.changes) return null;

    return {
      challenge: row.challenge,
      purpose: row.purpose,
      docHash: row.doc_hash,
      rpId: row.rp_id,
      origin: row.origin,
      expiresAt: row.expires_at,
      usedAt: now,
    };
  }

  async storeCredential(record: Omit<WebAuthnCredentialRecord, 'createdAt' | 'lastUsedAt'>): Promise<void> {
    await this.db
      .prepare(
        'INSERT INTO webauthn_credentials (credential_id, public_key_spki_b64, alg, sign_count, rp_id, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .bind(
        record.credentialId,
        record.publicKeySpkiB64,
        record.alg,
        record.signCount,
        record.rpId,
        new Date().toISOString()
      )
      .run();
  }

  async getCredential(credentialId: string): Promise<WebAuthnCredentialRecord | null> {
    const row = await this.db
      .prepare(
        'SELECT credential_id, public_key_spki_b64, alg, sign_count, rp_id, created_at, last_used_at FROM webauthn_credentials WHERE credential_id = ?'
      )
      .bind(credentialId)
      .first<{
        credential_id: string;
        public_key_spki_b64: string;
        alg: number;
        sign_count: number;
        rp_id: string;
        created_at: string;
        last_used_at: string | null;
      }>();
    if (!row) return null;
    return {
      credentialId: row.credential_id,
      publicKeySpkiB64: row.public_key_spki_b64,
      alg: row.alg,
      signCount: row.sign_count,
      rpId: row.rp_id,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
    };
  }

  async updateCredentialSignCount(credentialId: string, newCount: number): Promise<boolean> {
    const res = await this.db
      .prepare('UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE credential_id = ?')
      .bind(newCount, new Date().toISOString(), credentialId)
      .run();
    return Boolean(res.success && (res.meta?.changes ?? 0) > 0);
  }
}
