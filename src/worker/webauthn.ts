import { bytesToHex, sha256Hex } from '../shared/utils';

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(b64u: string): Uint8Array {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(b64u.length / 4) * 4, '=');
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64Decode(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function generateChallengeBase64Url(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

/**
 * Converts an ASN.1 DER ECDSA P-256 signature (as emitted by WebAuthn authenticators)
 * into raw 64-byte IEEE P1363 (r || s) format expected by WebCrypto subtle.verify.
 * If already 64 bytes raw P1363, returns a copy directly.
 */
export function normalizeEcdsaP256Signature(sig: Uint8Array): Uint8Array | null {
  if (sig.length === 64) {
    return new Uint8Array(sig);
  }
  if (sig.length < 8 || sig[0] !== 0x30) return null;
  let seqLen: number;
  let offset: number;
  if ((sig[1] & 0x80) === 0) {
    seqLen = sig[1];
    offset = 2;
  } else {
    const lenBytes = sig[1] & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || sig.length < 2 + lenBytes) return null;
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | sig[2 + i];
    }
    if (seqLen < 0x80) return null; // non-minimal long form DER length
    offset = 2 + lenBytes;
  }
  if (offset + seqLen !== sig.length) return null;

  if (offset + 2 > sig.length || sig[offset] !== 0x02) return null;
  const rLen = sig[offset + 1];
  if (rLen === 0 || rLen > 33) return null;
  const rStart = offset + 2;
  const rEnd = rStart + rLen;
  if (rEnd + 2 > sig.length || sig[rEnd] !== 0x02) return null;

  const sLen = sig[rEnd + 1];
  if (sLen === 0 || sLen > 33) return null;
  const sStart = rEnd + 2;
  const sEnd = sStart + sLen;
  if (sEnd !== sig.length) return null;

  const rRaw = sig.subarray(rStart, rEnd);
  const sRaw = sig.subarray(sStart, sEnd);
  // Reject negative integers or non-minimal DER zero-padding
  if ((rRaw[0] & 0x80) !== 0 || (sRaw[0] & 0x80) !== 0) return null;
  if (rRaw.length > 1 && rRaw[0] === 0x00 && (rRaw[1] & 0x80) === 0) return null;
  if (sRaw.length > 1 && sRaw[0] === 0x00 && (sRaw[1] & 0x80) === 0) return null;

  const rTrim = rRaw.length === 33 && rRaw[0] === 0x00 ? rRaw.subarray(1) : rRaw;
  const sTrim = sRaw.length === 33 && sRaw[0] === 0x00 ? sRaw.subarray(1) : sRaw;
  if (rTrim.length > 32 || sTrim.length > 32) return null;

  const out = new Uint8Array(64);
  out.set(rTrim, 32 - rTrim.length);
  out.set(sTrim, 64 - sTrim.length);
  return out;
}

export async function importEcdsaP256Spki(publicKeySpkiB64: string): Promise<CryptoKey | null> {
  try {
    const raw = base64Decode(publicKeySpkiB64);
    const copy = new Uint8Array(raw.byteLength);
    copy.set(raw);
    return await crypto.subtle.importKey(
      'spki',
      copy.buffer,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch {
    return null;
  }
}

export interface ClientDataVerifyResult {
  ok: boolean;
  error?: string;
  rpIdHashHex?: string;
  userPresent?: boolean;
  userVerified?: boolean;
  signCount?: number;
}

/**
 * Verifies WebAuthn clientDataJSON & authenticatorData according to W3C WebAuthn Level 2:
 * - Exact type ('webauthn.create' or 'webauthn.get')
 * - Exact server-issued single-use challenge
 * - Exact allowed origin
 * - Exact SHA-256(rpId) in authenticatorData[0..31]
 * - User Present flag (bit 0) set
 * - User Verified flag (bit 2) set when requireUv is true
 */
export async function verifyWebAuthnEnvelope(params: {
  expectedType: 'webauthn.create' | 'webauthn.get';
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  clientDataJSONB64u: string;
  authenticatorDataB64u: string;
  requireUv?: boolean;
}): Promise<ClientDataVerifyResult> {
  const requireUv = params.requireUv ?? true;
  let clientDataBytes: Uint8Array;
  let authData: Uint8Array;
  try {
    clientDataBytes = base64UrlDecode(params.clientDataJSONB64u);
    authData = base64UrlDecode(params.authenticatorDataB64u);
  } catch {
    return { ok: false, error: 'Malformed base64url encoding in WebAuthn payload.' };
  }

  let clientData: { type?: string; challenge?: string; origin?: string };
  try {
    clientData = JSON.parse(new TextDecoder('utf-8').decode(clientDataBytes)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
  } catch {
    return { ok: false, error: 'Malformed clientDataJSON.' };
  }

  if (clientData.type !== params.expectedType) {
    return { ok: false, error: `Unexpected WebAuthn ceremony type: ${clientData.type ?? 'missing'}.` };
  }
  if (clientData.challenge !== params.expectedChallenge) {
    return { ok: false, error: 'WebAuthn challenge mismatch.' };
  }
  if (clientData.origin !== params.expectedOrigin) {
    return { ok: false, error: `WebAuthn origin mismatch (expected ${params.expectedOrigin}).` };
  }

  if (authData.length < 37) {
    return { ok: false, error: 'Truncated authenticatorData (must be at least 37 bytes).' };
  }

  const rpIdHashActual = bytesToHex(authData.subarray(0, 32));
  const rpIdHashExpected = await sha256Hex(params.expectedRpId);
  if (rpIdHashActual !== rpIdHashExpected) {
    return { ok: false, error: 'WebAuthn RP ID hash mismatch.' };
  }

  const flags = authData[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const signCount =
    ((authData[33] << 24) >>> 0) +
    (authData[34] << 16) +
    (authData[35] << 8) +
    authData[36];

  if (!userPresent) {
    return { ok: false, error: 'WebAuthn User Present (UP) flag is not set.' };
  }
  if (requireUv && !userVerified) {
    return { ok: false, error: 'WebAuthn User Verified (UV) flag is required for biometric signing.' };
  }

  return { ok: true, rpIdHashHex: rpIdHashActual, userPresent, userVerified, signCount };
}

/**
 * Cryptographically verifies a WebAuthn ES256 assertion signature over:
 *   authenticatorData || SHA-256(clientDataJSON)
 */
export async function verifyWebAuthnAssertionSignature(params: {
  publicKeySpkiB64: string;
  authenticatorDataB64u: string;
  clientDataJSONB64u: string;
  signatureB64u: string;
}): Promise<{ ok: boolean; error?: string }> {
  const key = await importEcdsaP256Spki(params.publicKeySpkiB64);
  if (!key) {
    return { ok: false, error: 'Stored credential public key is invalid or unsupported (ES256 P-256 required).' };
  }

  let authData: Uint8Array;
  let clientDataBytes: Uint8Array;
  let rawSig: Uint8Array;
  try {
    authData = base64UrlDecode(params.authenticatorDataB64u);
    clientDataBytes = base64UrlDecode(params.clientDataJSONB64u);
    rawSig = base64UrlDecode(params.signatureB64u);
  } catch {
    return { ok: false, error: 'Malformed base64url encoding in WebAuthn assertion signature.' };
  }

  const p1363Sig = normalizeEcdsaP256Signature(rawSig);
  if (!p1363Sig) {
    return { ok: false, error: 'Malformed ECDSA P-256 signature (expected DER ASN.1 or 64-byte P1363).' };
  }

  const cdCopy = new Uint8Array(clientDataBytes.byteLength);
  cdCopy.set(clientDataBytes);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', cdCopy.buffer));

  const signedMessage = new Uint8Array(authData.length + clientDataHash.length);
  signedMessage.set(authData, 0);
  signedMessage.set(clientDataHash, authData.length);

  const sigCopy = new Uint8Array(p1363Sig.byteLength);
  sigCopy.set(p1363Sig);
  const verified = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    sigCopy.buffer,
    signedMessage.buffer
  );
  if (!verified) {
    return { ok: false, error: 'WebAuthn ES256 cryptographic assertion signature verification failed.' };
  }
  return { ok: true };
}
