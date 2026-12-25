import { beforeEach, describe, expect, it } from 'vitest';
import app from './index';
import { __resetMemoryStoreForTests } from './store';
import { base64UrlEncode } from './webauthn';
import { hexToBytes, sha256Hex } from '../shared/utils';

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

  it('serves /api/v1/health with W3C traceparent, request ID, and security headers', async () => {
    const res = await app.request('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.headers.get('x-request-id')).toMatch(/^req_/);
    expect(res.headers.get('traceparent')).toMatch(/^00-[a-f0-9]{32}-[a-f0-9]{16}-01$/);
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    const json = (await res.json()) as { ok: boolean; chainValid: boolean };
    expect(json.ok).toBe(true);
    expect(json.chainValid).toBe(true);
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

  it('verifies WebAuthn single-use challenge and rejects replay & missing UV flag', async () => {
    const chalRes = await app.request('http://localhost/api/v1/webauthn/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ purpose: 'authenticate', docHash: validHash }),
    });
    expect(chalRes.status).toBe(200);
    const chal = (await chalRes.json()) as { challenge: string; rpId: string; origin: string };

    const rpHash = hexToBytes(await sha256Hex(chal.rpId));
    const makeAuthData = (flags: number) => {
      const ad = new Uint8Array(37);
      ad.set(rpHash, 0);
      ad[32] = flags;
      ad[36] = 1; // signCount = 1
      return base64UrlEncode(ad);
    };
    const clientDataJSON = base64UrlEncode(
      new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge: chal.challenge, origin: chal.origin })
      )
    );

    // Valid UP + UV assertion (flags = 0x05)
    const okVer = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: chal.challenge,
        purpose: 'authenticate',
        clientDataJSON,
        authenticatorData: makeAuthData(0x05),
        requireUv: true,
      }),
    });
    expect(okVer.status).toBe(200);

    // Replay same challenge -> 409
    const replay = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: chal.challenge,
        purpose: 'authenticate',
        clientDataJSON,
        authenticatorData: makeAuthData(0x05),
        requireUv: true,
      }),
    });
    expect(replay.status).toBe(409);

    // Missing UV flag (flags = 0x01 only UP) -> 400
    const chal2Res = await app.request('http://localhost/api/v1/webauthn/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ purpose: 'authenticate', docHash: validHash }),
    });
    const chal2 = (await chal2Res.json()) as { challenge: string; origin: string };
    const cd2 = base64UrlEncode(
      new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge: chal2.challenge, origin: chal2.origin })
      )
    );
    const badUv = await app.request('http://localhost/api/v1/webauthn/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: chal2.challenge,
        purpose: 'authenticate',
        clientDataJSON: cd2,
        authenticatorData: makeAuthData(0x01),
        requireUv: true,
      }),
    });
    expect(badUv.status).toBe(400);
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
