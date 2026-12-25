import { z } from 'zod';

export const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

export const LogAnchorRequestSchema = z
  .object({
    docHash: z.string().regex(SHA256_HEX_REGEX, 'Document hash must be a 64 character SHA-256 hex digest'),
    originalDocHash: z.string().regex(SHA256_HEX_REGEX).optional(),
    fileNameLabel: z.string().trim().min(1).max(160),
    signerLabel: z.string().trim().min(1).max(120),
    signerOrg: z.string().trim().max(120).optional().default(''),
    keySource: z.enum(['ephemeral_dual', 'pkcs12_upload', 'webauthn_hybrid']),
    classicalAlg: z.string().trim().min(1).max(60),
    classicalSigHash: z.string().regex(SHA256_HEX_REGEX),
    classicalPubKeyFp: z.string().trim().min(8).max(80),
    pqAlg: z.string().trim().min(1).max(60),
    pqSigHash: z.string().regex(SHA256_HEX_REGEX),
    pqPubKeyFp: z.string().trim().min(8).max(80),
    webauthnBound: z.boolean().default(false),
    envelopeId: z.string().trim().min(4).max(64).optional(),
    inviteToken: z.string().trim().min(8).max(128).optional(),
    preferredLogId: z.string().trim().regex(/^[a-zA-Z0-9_-]{8,48}$/).optional(),
  })
  .strict();

export const TimestampRequestSchema = z
  .object({
    messageImprint: z.string().regex(SHA256_HEX_REGEX, 'Message imprint must be SHA-256 hex'),
    nonce: z.string().trim().min(8).max(64).optional(),
  })
  .strict();

export const EnvelopeSignerInputSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
    email: z.string().trim().email().max(160),
    role: z.enum(['signer', 'approver', 'witness']).default('signer'),
  })
  .strict();

export const CreateEnvelopeSchema = z
  .object({
    title: z.string().trim().min(2).max(160),
    docHash: z.string().regex(SHA256_HEX_REGEX, 'Provide the client computed SHA-256 hash of the PDF'),
    createdBy: z.string().trim().email().max(160),
    expiresInDays: z.number().int().min(1).max(90).default(14),
    signers: z.array(EnvelopeSignerInputSchema).min(1).max(10),
  })
  .strict();

export const WebAuthnChallengeRequestSchema = z
  .object({
    purpose: z.enum(['register', 'authenticate']),
    docHash: z.string().regex(SHA256_HEX_REGEX, 'Document hash must be a 64 character SHA-256 hex digest'),
  })
  .strict();

export const WebAuthnVerifyRequestSchema = z
  .object({
    challenge: z.string().min(16).max(128),
    purpose: z.enum(['register', 'authenticate']),
    clientDataJSON: z.string().min(16).max(4096),
    authenticatorData: z.string().min(48).max(4096),
    credentialId: z.string().min(8).max(512),
    publicKeySpkiB64: z.string().min(32).max(2048).optional(),
    signature: z.string().min(32).max(2048).optional(),
    alg: z.number().int().optional().default(-7),
    requireUv: z.boolean().default(true),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.purpose === 'register' && !val.publicKeySpkiB64) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['publicKeySpkiB64'],
        message: 'publicKeySpkiB64 is required when registering a WebAuthn credential.',
      });
    }
    if (val.purpose === 'authenticate' && !val.signature) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['signature'],
        message: 'signature is required to cryptographically verify a WebAuthn authentication assertion.',
      });
    }
  });

export const EsignRequestSchema = z
  .object({
    docHash: z.string().regex(SHA256_HEX_REGEX, 'Document hash must be a 64 character SHA-256 hex digest'),
    docInfo: z.string().trim().min(2).max(120),
    espProvider: z.enum(['cdac', 'protean_nsdl', 'emudhra', 'capricorn']),
    authMode: z.enum(['1', '2', '3']),
    responseUrl: z.string().url().max(300).optional(),
    consentAccepted: z.literal(true, {
      errorMap: () => ({ message: 'Explicit Aadhaar eSign consent is required.' }),
    }),
  })
  .strict();

export interface TransparencyLogEntry {
  id: string;
  seq: number;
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
  prevHash: string;
  entryHash: string;
  tsaGenTime: string;
  tsaSerial: string;
  tsaTokenHash: string;
  createdAt: string;
}

export interface EnvelopeSigner {
  id: string;
  envelopeId: string;
  slotOrder: number;
  name: string;
  email: string;
  role: 'signer' | 'approver' | 'witness';
  inviteToken: string;
  status: 'waiting' | 'signed';
  logId: string | null;
  signedAt: string | null;
}

export interface EnvelopeRecord {
  id: string;
  title: string;
  docHash: string;
  status: 'pending' | 'partially_signed' | 'completed' | 'revoked';
  createdBy: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  signers: EnvelopeSigner[];
}

export interface TimestampReceipt {
  status: 'granted';
  issuer: string;
  /** Accurately distinguishes an internal HMAC receipt from an accredited RFC 3161 DER TSA token. */
  mode: 'internal_hmac_receipt';
  qualified: false;
  notice: string;
  serial: string;
  genTime: string;
  hashAlgorithm: 'SHA-256';
  messageImprint: string;
  nonce: string;
  tokenHash: string;
  attestationSignatureHex: string;
}

export interface DualProofManifest {
  version: 'sealproof.v1';
  logId: string;
  fileNameLabel: string;
  signedAt: string;
  originalDocHash: string;
  signerLabel: string;
  signerOrg: string;
  reason: string;
  keySource: 'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid';
  classical: {
    padesSubFilter: 'adbe.pkcs7.detached';
    padesAlg: string;
    padesCertSubject: string;
    padesCertFingerprint: string;
    ecdsaAlg: 'ECDSA-P256-SHA256';
    ecdsaPublicKeySpkiB64: string;
    ecdsaSignatureB64: string;
    ecdsaPubKeyFp: string;
  };
  postQuantum: {
    algorithm: 'ML-DSA-65';
    standard: 'FIPS-204';
    publicKeyB64: string;
    signatureB64: string;
    pubKeyFp: string;
  };
  webauthn: {
    bound: boolean;
    credentialId: string | null;
    assertionHash: string | null;
    attachment: string | null;
  };
  tsa: TimestampReceipt | null;
  envelopeId: string | null;
}

export const GENESIS_PREV_HASH = '0'.repeat(64);
