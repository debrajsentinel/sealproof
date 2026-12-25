import { beforeEach, describe, expect, it } from 'vitest';
import app from './index';
import { __resetMemoryStoreForTests } from './store';

describe('SealProof API integration tests', () => {
  beforeEach(() => {
    __resetMemoryStoreForTests();
  });

  const validHash = 'a'.repeat(64);
  const sigHashA = 'b'.repeat(64);
  const sigHashB = 'c'.repeat(64);
  const testEnv = { TSA_SECRET: 'test-only-secret-with-at-least-32-characters' };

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

  it('deduplicates retried log anchor requests via Idempotency-Key', async () => {
    const payload = {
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

    const r1 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-test-0001' },
      body: JSON.stringify(payload),
    }, testEnv);
    expect(r1.status).toBe(201);
    const j1 = (await r1.json()) as { entry: { id: string; seq: number } };

    const r2 = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-test-0001' },
      body: JSON.stringify(payload),
    }, testEnv);
    expect(r2.status).toBe(201);
    expect(r2.headers.get('x-idempotent-replay')).toBe('true');
    const j2 = (await r2.json()) as { entry: { id: string; seq: number } };
    expect(j2.entry.id).toBe(j1.entry.id);
    expect(j2.entry.seq).toBe(j1.entry.seq);
  });

  it('supports cursor pagination and search filtering on GET /api/v1/logs', async () => {
    for (let i = 1; i <= 3; i++) {
      await app.request('/api/v1/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          docHash: validHash,
          fileNameLabel: i === 2 ? 'invoice-alpha.pdf' : `doc-${i}.pdf`,
          signerLabel: i === 2 ? 'Rina Roy' : `Signer ${i}`,
          keySource: 'ephemeral_dual',
          classicalAlg: 'RSA-2048-PKCS7-SHA256',
          classicalSigHash: sigHashA,
          classicalPubKeyFp: '1122:3344:5566:7788',
          pqAlg: 'ML-DSA-65',
          pqSigHash: sigHashB,
          pqPubKeyFp: '99aa:bbcc:ddee:ff00',
          webauthnBound: false,
        }),
      }, testEnv);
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

  it('rejects raw PDF payloads and Aadhaar numbers strictly with HTTP 400', async () => {
    const badLog = await app.request('/api/v1/logs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pdfBytes: 'raw-secret-bytes' }),
    }, testEnv);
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

  it('fails closed when no TSA secret is configured', async () => {
    const res = await app.request('/api/v1/timestamp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messageImprint: validHash }),
    });
    expect(res.status).toBe(503);
  });

  it('does not report a live eSign integration from an ASP ID alone', async () => {
    const res = await app.request('/api/v1/esign/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        docHash: validHash,
        docInfo: 'Preview contract',
        espProvider: 'cdac',
        authMode: '1',
        consentAccepted: true,
      }),
    }, { ESIGN_ASP_ID: 'ASP-DEMO-1234' });
    expect(res.status).toBe(200);
    const json = (await res.json()) as { mode: string; notice: string };
    expect(json.mode).toBe('spec_ready_sandbox');
    expect(json.notice).toContain('has not been signed with an ASP key');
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
