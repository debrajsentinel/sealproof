import { beforeEach, describe, expect, it } from 'vitest';
import app, { TSA_SECRET_MIN_LENGTH } from './index';
import { __resetMemoryStoreForTests } from './store';
import { base64UrlEncode } from './webauthn';
import { hexToBytes, sha256Hex } from '../shared/utils';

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

describe('SealProof API integration & security regression tests', () => {
  beforeEach(() => {
    __resetMemoryStoreForTests();
  });

  const validHash = 'a'.repeat(64);
  const sigHashA = 'b'.repeat(64);
  const sigHashB = 'c'.repeat(64);

  const baseAnchorPayload = {
    docHash: validHash,
    fileNameLabel: 'contract.pdf',
    signerLabel: 'Aarav Sen',
    keySource: 'ephemeral_dual',
    classicalAlg: 'RSA-2048-PKCS7-SHA256',
    classicalSigHash: sigHashA,
    classicalPubKeyFp: '1122:3344:5566:7788',
    pqAlg: 'ML-DSA-65',
    pqSigHash: sigHashB,
    pqPubKeyFp: '99aa:bbcc:ddee:ff00',
    webauthnBound: false,
  };

  it('serves /api/v1/health without unsupported zeroKnowledge claim', async () => {
    const res = await app.request('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.headers.get('x-request-id')).toMatch(/^req_/);
    expect(res.headers.get('traceparent')).toMatch(/^00-[a-f0-9]{32}-[a-f0-9]{16}-01$/);
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    const json = (await res.json()) as Record<string, unknown>;
    expect(json.ok).toBe(true);
    expect(json.chainValid).toBe(true);
    expect('zeroKnowledge' in json).toBe(false);
    expect(json.hashOnlyBackend).toBe(true);
    expect(json.documentProcessing).toBe('client_side_local');
    expect(typeof json.chainTruncated).toBe('boolean');
  });

  it('labels timestamp receipts accurately as internal_hmac_receipt (qualified: false)', async () => {
    const res = await app.request('/api/v1/timestamp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messageImprint: validHash }),
    });
    expect(res.status).toBe(200);
    const json = (await res.json()) as { mode: string; qualified: boolean };
    expect(json.mode).toBe('internal_hmac_receipt');
    expect(json.qualified).toBe(false);
  });

  it('enforces 32-character TSA_SECRET minimum and fails closed in production or with D1', async () => {
    expect(TSA_SECRET_MIN_LENGTH).toBe(32);

    const makeReq = (path: string, body: unknown, env: Record<string, unknown>) =>
      app.request(
        path,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
        env
      );

    // Missing TSA_SECRET with D1 attached -> 503
    expect((await makeReq('/api/v1/timestamp', { messageImprint: validHash }, { DB: {} })).status).toBe(503);
    expect((await makeReq('/api/v1/logs', baseAnchorPayload, { DB: {} })).status).toBe(503);

    // 31-char TSA_SECRET with D1 attached -> 503
    expect(
      (await makeReq('/api/v1/timestamp', { messageImprint: validHash }, { DB: {}, TSA_SECRET: 's'.repeat(31) })).status
    ).toBe(503);
    expect(
      (await makeReq('/api/v1/logs', baseAnchorPayload, { DB: {}, TSA_SECRET: 's'.repeat(31) })).status
    ).toBe(503);

    // Missing TSA_SECRET in production environment (even without D1) -> 503
    expect(
      (await makeReq('/api/v1/timestamp', { messageImprint: validHash }, { ENVIRONMENT: 'production' })).status
    ).toBe(503);

    // Short TSA_SECRET (31 chars) fails closed even in local test mode
    expect(
      (await makeReq('/api/v1/timestamp', { messageImprint: validHash }, { TSA_SECRET: 's'.repeat(31) })).status
    ).toBe(503);

    // Valid 32-char TSA_SECRET in production succeeds and stays marked internal_hmac_receipt
    const okRes = await makeReq(
      '/api/v1/timestamp',
      { messageImprint: validHash },
      { ENVIRONMENT: 'production', TSA_SECRET: 's'.repeat(32) }
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { mode: string; qualified: boolean };
    expect(okJson.mode).toBe('internal_hmac_receipt');
    expect(okJson.qualified).toBe(false);
  });

  it('never reports live_asp_configured on /api/v1/esign/providers even when ESIGN_ASP_ID is supplied', async () => {
    const rSandbox = await app.request('/api/v1/esign/providers');
    expect(rSandbox.status).toBe(200);
    const jSandbox = (await rSandbox.json()) as { mode: string; certifiedGatewayActive: boolean };
    expect(jSandbox.mode).toBe('spec_ready_sandbox');
    expect(jSandbox.certifiedGatewayActive).toBe(false);

    const rPlaceholder = await app.request('/api/v1/esign/providers', {}, { ESIGN_ASP_ID: 'YOUR-CCA-LICENSED-ASP-ID' });
    const jPlaceholder = (await rPlaceholder.json()) as { mode: string; certifiedGatewayActive: boolean };
    expect(jPlaceholder.mode).toBe('spec_ready_sandbox');
    expect(jPlaceholder.certifiedGatewayActive).toBe(false);

    const rSupplied = await app.request('/api/v1/esign/providers', {}, { ESIGN_ASP_ID: 'ASP-TEST-1234' });
    const jSupplied = (await rSupplied.json()) as { mode: string; certifiedGatewayActive: boolean };
    expect(jSupplied.mode).toBe('asp_id_supplied_unsigned_xml');
    expect(jSupplied.mode).not.toBe('live_asp_configured');
    expect(jSupplied.certifiedGatewayActive).toBe(false);
  });

  it('deduplicates retried log anchor requests via Idempotency-Key', async () => {
    const r1 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-test-0001' },
      body: JSON.stringify(baseAnchorPayload),
    });
    expect(r1.status).toBe(201);
    const j1 = (await r1.json()) as { entry: { id: string; seq: number } };

    const r2 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-test-0001' },
      body: JSON.stringify(baseAnchorPayload),
    });
    expect(r2.status).toBe(201);
    expect(r2.headers.get('x-idempotent-replay')).toBe('true');
    const j2 = (await r2.json()) as { entry: { id: string; seq: number } };
    expect(j2.entry.id).toBe(j1.entry.id);
    expect(j2.entry.seq).toBe(j1.entry.seq);
  });

  it('enforces multi-party sequential signing order, docHash binding, and single-use tokens', async () => {
    const createRes = await app.request('/api/v1/envelopes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Board NDA',
        docHash: validHash,
        createdBy: 'ops@example.com',
        expiresInDays: 7,
        signers: [
          { name: 'Alice', email: 'alice@example.com', role: 'signer' },
          { name: 'Bob', email: 'bob@example.com', role: 'signer' },
        ],
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      envelope: { id: string };
      inviteLinks: Array<{ slotOrder: number; inviteToken: string }>;
    };
    const tok1 = created.inviteLinks[0].inviteToken;
    const tok2 = created.inviteLinks[1].inviteToken;

    // Slot 2 tries to jump ahead -> 409 Conflict
    const jump = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...baseAnchorPayload,
        originalDocHash: validHash,
        envelopeId: created.envelope.id,
        inviteToken: tok2,
      }),
    });
    expect(jump.status).toBe(409);

    // Wrong originalDocHash -> 400 Bad Request
    const wrongHash = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...baseAnchorPayload,
        originalDocHash: 'd'.repeat(64),
        envelopeId: created.envelope.id,
        inviteToken: tok1,
      }),
    });
    expect(wrongHash.status).toBe(400);

    // Slot 1 signs legitimately -> 201
    const ok1 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...baseAnchorPayload,
        originalDocHash: validHash,
        envelopeId: created.envelope.id,
        inviteToken: tok1,
      }),
    });
    expect(ok1.status).toBe(201);

    // Replay slot 1 invite token -> 409
    const replay1 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...baseAnchorPayload,
        originalDocHash: validHash,
        envelopeId: created.envelope.id,
        inviteToken: tok1,
      }),
    });
    expect(replay1.status).toBe(409);

    // Slot 2 can now sign -> 201
    const ok2 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...baseAnchorPayload,
        originalDocHash: validHash,
        envelopeId: created.envelope.id,
        inviteToken: tok2,
      }),
    });
    expect(ok2.status).toBe(201);
  });

  it('stores WebAuthn ES256 SPKI credential, verifies DER & P1363 assertions, and blocks replay/tampering/clone/UV bypass', async () => {
    const keyPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const spkiBuf = (await crypto.subtle.exportKey('spki', keyPair.publicKey)) as ArrayBuffer;
    const spkiB64 = bytesToBase64(new Uint8Array(spkiBuf));
    const credentialId = 'cred_es256_test_001';

    const issueChallenge = async (purpose: 'register' | 'authenticate') => {
      const r = await app.request('http://localhost/api/v1/webauthn/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ purpose, docHash: validHash }),
      });
      expect(r.status).toBe(200);
      return (await r.json()) as { challenge: string; rpId: string; origin: string };
    };

    const makeAssertion = async (
      chal: { challenge: string; rpId: string; origin: string },
      type: 'webauthn.create' | 'webauthn.get',
      flags: number,
      signCount: number,
      originOverride?: string
    ) => {
      const rpHash = hexToBytes(await sha256Hex(chal.rpId));
      const ad = new Uint8Array(37);
      ad.set(rpHash, 0);
      ad[32] = flags;
      ad[33] = (signCount >>> 24) & 0xff;
      ad[34] = (signCount >>> 16) & 0xff;
      ad[35] = (signCount >>> 8) & 0xff;
      ad[36] = signCount & 0xff;
      const clientDataBytes = new TextEncoder().encode(
        JSON.stringify({ type, challenge: chal.challenge, origin: originOverride ?? chal.origin })
      );
      const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
      const msg = new Uint8Array(ad.length + clientDataHash.length);
      msg.set(ad, 0);
      msg.set(clientDataHash, ad.length);
      const p1363Sig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, msg)
      );
      return {
        clientDataJSON: base64UrlEncode(clientDataBytes),
        authenticatorData: base64UrlEncode(ad),
        rawSig: p1363Sig,
        derSig: p1363ToDer(p1363Sig),
      };
    };

    // 1. Register credential -> 200 { registered: true, verified: false }
    const regChal = await issueChallenge('register');
    const regEnv = await makeAssertion(regChal, 'webauthn.create', 0x05, 0);
    const regRes = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: regChal.challenge,
        purpose: 'register',
        credentialId,
        publicKeySpkiB64: spkiB64,
        alg: -7,
        clientDataJSON: regEnv.clientDataJSON,
        authenticatorData: regEnv.authenticatorData,
        requireUv: true,
      }),
    });
    expect(regRes.status).toBe(200);
    const regJson = (await regRes.json()) as { registered: boolean; verified: boolean; credentialId: string };
    expect(regJson.registered).toBe(true);
    expect(regJson.verified).toBe(false);
    expect(regJson.credentialId).toBe(credentialId);

    // 2. Duplicate registration -> 409
    const dupChal = await issueChallenge('register');
    const dupEnv = await makeAssertion(dupChal, 'webauthn.create', 0x05, 0);
    const dupRes = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: dupChal.challenge,
        purpose: 'register',
        credentialId,
        publicKeySpkiB64: spkiB64,
        alg: -7,
        clientDataJSON: dupEnv.clientDataJSON,
        authenticatorData: dupEnv.authenticatorData,
      }),
    });
    expect(dupRes.status).toBe(409);

    // 3. Authenticate with valid raw 64-byte P1363 signature (signCount = 1) -> 200
    const a1Chal = await issueChallenge('authenticate');
    const a1 = await makeAssertion(a1Chal, 'webauthn.get', 0x05, 1);
    const ok1 = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: a1Chal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: a1.clientDataJSON,
        authenticatorData: a1.authenticatorData,
        signature: base64UrlEncode(a1.rawSig),
        requireUv: true,
      }),
    });
    expect(ok1.status).toBe(200);
    expect(((await ok1.json()) as { verified: boolean; signCount: number }).verified).toBe(true);

    // 4. Replay same challenge -> 409
    const replay = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: a1Chal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: a1.clientDataJSON,
        authenticatorData: a1.authenticatorData,
        signature: base64UrlEncode(a1.rawSig),
        requireUv: true,
      }),
    });
    expect(replay.status).toBe(409);

    // 5. Authenticate with valid ASN.1 DER signature (signCount = 2) -> 200
    const a2Chal = await issueChallenge('authenticate');
    const a2 = await makeAssertion(a2Chal, 'webauthn.get', 0x05, 2);
    const ok2 = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: a2Chal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: a2.clientDataJSON,
        authenticatorData: a2.authenticatorData,
        signature: base64UrlEncode(a2.derSig),
        requireUv: true,
      }),
    });
    expect(ok2.status).toBe(200);
    expect(((await ok2.json()) as { verified: boolean; signCount: number }).signCount).toBe(2);

    // 6. Tampered 1-bit signature -> 400
    const badSigChal = await issueChallenge('authenticate');
    const badSigEnv = await makeAssertion(badSigChal, 'webauthn.get', 0x05, 3);
    const tampered = new Uint8Array(badSigEnv.rawSig);
    tampered[0] ^= 0x01;
    const badSig = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: badSigChal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: badSigEnv.clientDataJSON,
        authenticatorData: badSigEnv.authenticatorData,
        signature: base64UrlEncode(tampered),
        requireUv: true,
      }),
    });
    expect(badSig.status).toBe(400);

    // 7. Missing signature -> 400
    const noSigChal = await issueChallenge('authenticate');
    const noSigEnv = await makeAssertion(noSigChal, 'webauthn.get', 0x05, 4);
    const noSig = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: noSigChal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: noSigEnv.clientDataJSON,
        authenticatorData: noSigEnv.authenticatorData,
        requireUv: true,
      }),
    });
    expect(noSig.status).toBe(400);

    // 8. Unknown credentialId -> 404
    const unkChal = await issueChallenge('authenticate');
    const unkEnv = await makeAssertion(unkChal, 'webauthn.get', 0x05, 5);
    const unk = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: unkChal.challenge,
        purpose: 'authenticate',
        credentialId: 'cred_does_not_exist',
        clientDataJSON: unkEnv.clientDataJSON,
        authenticatorData: unkEnv.authenticatorData,
        signature: base64UrlEncode(unkEnv.derSig),
        requireUv: true,
      }),
    });
    expect(unk.status).toBe(404);

    // 9. Non-advancing / cloned signCount (2 <= 2) -> 409
    const cloneChal = await issueChallenge('authenticate');
    const cloneEnv = await makeAssertion(cloneChal, 'webauthn.get', 0x05, 2);
    const cloned = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: cloneChal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: cloneEnv.clientDataJSON,
        authenticatorData: cloneEnv.authenticatorData,
        signature: base64UrlEncode(cloneEnv.derSig),
        requireUv: true,
      }),
    });
    expect(cloned.status).toBe(409);

    // 10. Missing UV flag (flags = 0x01) -> 400
    const uvChal = await issueChallenge('authenticate');
    const uvEnv = await makeAssertion(uvChal, 'webauthn.get', 0x01, 6);
    const badUv = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: uvChal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: uvEnv.clientDataJSON,
        authenticatorData: uvEnv.authenticatorData,
        signature: base64UrlEncode(uvEnv.derSig),
        requireUv: true,
      }),
    });
    expect(badUv.status).toBe(400);

    // 11. Wrong origin -> 400
    const orgChal = await issueChallenge('authenticate');
    const orgEnv = await makeAssertion(orgChal, 'webauthn.get', 0x05, 7, 'https://evil.example');
    const badOrigin = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: orgChal.challenge,
        purpose: 'authenticate',
        credentialId,
        clientDataJSON: orgEnv.clientDataJSON,
        authenticatorData: orgEnv.authenticatorData,
        signature: base64UrlEncode(orgEnv.derSig),
        requireUv: true,
      }),
    });
    expect(badOrigin.status).toBe(400);
  });

  it('rejects raw PDF payloads and Aadhaar numbers strictly with HTTP 400', async () => {
    const badLog = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pdfBytes: 'raw-secret-bytes' }),
    });
    expect(badLog.status).toBe(400);

    const badEsign = await app.request('/api/v1/esign/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        docHash: validHash,
        docInfo: 'Test',
        espProvider: 'cdac',
        authMode: '1',
        consentAccepted: true,
        aadhaarNumber: '123412341234',
      }),
    });
    expect(badEsign.status).toBe(400);
  });

  it('supports cursor pagination and search filtering on GET /api/v1/logs', async () => {
    for (let i = 1; i <= 3; i++) {
      await app.request('/api/v1/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...baseAnchorPayload,
          fileNameLabel: i === 2 ? 'invoice-alpha.pdf' : `doc-${i}.pdf`,
          signerLabel: i === 2 ? 'Rina Roy' : `Signer ${i}`,
        }),
      });
    }

    const p1 = await app.request('/api/v1/logs?limit=2');
    const j1 = (await p1.json()) as { entries: Array<{ seq: number }>; nextCursor: number; hasMore: boolean };
    expect(j1.entries.length).toBe(2);
    expect(j1.hasMore).toBe(true);
    expect(j1.nextCursor).toBe(2);

    const p2 = await app.request(`/api/v1/logs?limit=2&cursor=${j1.nextCursor}`);
    const j2 = (await p2.json()) as { entries: Array<{ seq: number }>; hasMore: boolean };
    expect(j2.entries.length).toBe(1);
    expect(j2.hasMore).toBe(false);

    const search = await app.request('/api/v1/logs?limit=10&search=Rina');
    const js = (await search.json()) as { entries: Array<{ signerLabel: string }> };
    expect(js.entries.length).toBe(1);
    expect(js.entries[0].signerLabel).toBe('Rina Roy');
  });

  it('reports real p50/p95/p99 latency metrics on GET /api/v1/metrics', async () => {
    await app.request('/api/v1/health');
    const res = await app.request('/api/v1/metrics');
    expect(res.status).toBe(200);
    const json = (await res.json()) as { latency: { totalRequests: number; p95Ms: number } };
    expect(json.latency.totalRequests).toBeGreaterThan(0);
    expect(typeof json.latency.p95Ms).toBe('number');
  });
});
