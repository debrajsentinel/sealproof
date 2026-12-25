import { describe, expect, it } from 'vitest';
import {
  base64UrlEncode,
  normalizeEcdsaP256Signature,
  verifyWebAuthnAssertionSignature,
} from './webauthn';

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function encodeDerInt(raw: Uint8Array): Uint8Array {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start++;
  let trimmed = raw.subarray(start);
  if ((trimmed[0] & 0x80) !== 0) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded.set(trimmed, 1);
    trimmed = padded;
  }
  const out = new Uint8Array(2 + trimmed.length);
  out[0] = 0x02;
  out[1] = trimmed.length;
  out.set(trimmed, 2);
  return out;
}

function p1363ToDer(p1363: Uint8Array): Uint8Array {
  const rDer = encodeDerInt(p1363.subarray(0, 32));
  const sDer = encodeDerInt(p1363.subarray(32, 64));
  const out = new Uint8Array(2 + rDer.length + sDer.length);
  out[0] = 0x30;
  out[1] = rDer.length + sDer.length;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return out;
}

describe('WebAuthn ES256 signature normalization and verification', () => {
  it('passes through 64-byte raw IEEE P1363 signatures as a copy', () => {
    const raw = new Uint8Array(64).fill(0x2a);
    const out = normalizeEcdsaP256Signature(raw);
    expect(out).not.toBeNull();
    expect(out!.length).toBe(64);
    expect(Array.from(out!)).toEqual(Array.from(raw));
    raw[0] = 0xff;
    expect(out![0]).toBe(0x2a);
  });

  it('converts canonical ASN.1 DER signatures (including 0x00 high-bit sign padding and short ints)', () => {
    const p1363 = new Uint8Array(64);
    p1363[0] = 0x9f; // high bit set -> DER adds leading 0x00 (33 bytes)
    p1363[1] = 0x11;
    p1363[31] = 0x22;
    p1363[32] = 0x00; // short s (31 bytes after trimming)
    p1363[33] = 0x55;
    p1363[63] = 0x77;
    const der = p1363ToDer(p1363);
    const normalized = normalizeEcdsaP256Signature(der);
    expect(normalized).not.toBeNull();
    expect(Array.from(normalized!)).toEqual(Array.from(p1363));
  });

  it('rejects malformed, negative, non-canonical, or trailing-byte DER signatures', () => {
    // Non-SEQUENCE header
    expect(normalizeEcdsaP256Signature(new Uint8Array([0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]))).toBeNull();
    // Truncated
    expect(normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x06, 0x02]))).toBeNull();
    // Trailing garbage
    expect(
      normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]))
    ).toBeNull();
    // Mismatched outer length
    expect(
      normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]))
    ).toBeNull();
    // Zero-length integer
    expect(normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]))).toBeNull();
    // Negative r integer (high bit set without leading 0x00)
    expect(normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]))).toBeNull();
    // Non-minimal leading 0x00 padding on r
    expect(
      normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x7f, 0x02, 0x01, 0x01]))
    ).toBeNull();
    // Non-minimal long-form length (0x81 0x06)
    expect(
      normalizeEcdsaP256Signature(new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]))
    ).toBeNull();
  });

  it('verifies valid ES256 assertion signatures and rejects tampered data or wrong key', async () => {
    const keyPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const otherPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const spkiBuf = (await crypto.subtle.exportKey('spki', keyPair.publicKey)) as ArrayBuffer;
    const otherSpkiBuf = (await crypto.subtle.exportKey('spki', otherPair.publicKey)) as ArrayBuffer;
    const spkiB64 = bytesToBase64(new Uint8Array(spkiBuf));
    const otherSpkiB64 = bytesToBase64(new Uint8Array(otherSpkiBuf));

    const authData = new Uint8Array(37);
    authData[32] = 0x05;
    authData[36] = 1;
    const clientDataBytes = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: 'test-chal', origin: 'https://sealproof.pages.dev' })
    );
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
    const msg = new Uint8Array(authData.length + clientDataHash.length);
    msg.set(authData, 0);
    msg.set(clientDataHash, authData.length);

    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, msg));
    const derSig = p1363ToDer(rawSig);

    const okRaw = await verifyWebAuthnAssertionSignature({
      publicKeySpkiB64: spkiB64,
      authenticatorDataB64u: base64UrlEncode(authData),
      clientDataJSONB64u: base64UrlEncode(clientDataBytes),
      signatureB64u: base64UrlEncode(rawSig),
    });
    expect(okRaw.ok).toBe(true);

    const okDer = await verifyWebAuthnAssertionSignature({
      publicKeySpkiB64: spkiB64,
      authenticatorDataB64u: base64UrlEncode(authData),
      clientDataJSONB64u: base64UrlEncode(clientDataBytes),
      signatureB64u: base64UrlEncode(derSig),
    });
    expect(okDer.ok).toBe(true);

    const wrongKey = await verifyWebAuthnAssertionSignature({
      publicKeySpkiB64: otherSpkiB64,
      authenticatorDataB64u: base64UrlEncode(authData),
      clientDataJSONB64u: base64UrlEncode(clientDataBytes),
      signatureB64u: base64UrlEncode(derSig),
    });
    expect(wrongKey.ok).toBe(false);

    const tamperedAuthData = new Uint8Array(authData);
    tamperedAuthData[36] = 2;
    const badAd = await verifyWebAuthnAssertionSignature({
      publicKeySpkiB64: spkiB64,
      authenticatorDataB64u: base64UrlEncode(tamperedAuthData),
      clientDataJSONB64u: base64UrlEncode(clientDataBytes),
      signatureB64u: base64UrlEncode(derSig),
    });
    expect(badAd.ok).toBe(false);
  });
});
