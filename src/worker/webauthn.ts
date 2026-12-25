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

export function generateChallengeBase64Url(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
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
