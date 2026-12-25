import { describe, expect, it } from 'vitest';
import { buildCcaEsignV21Xml } from './aadhaarEsign';
import { sha256Hex } from './hex';

describe('CCA Aadhaar eSign v2.1 XML generator', () => {
  it('builds valid hash-only CCA eSign 2.1 XML without storing Aadhaar numbers', async () => {
    const docHash = await sha256Hex('sample-contract-pdf');
    const res = await buildCcaEsignV21Xml({
      docHash,
      docInfo: 'Lease Agreement & Terms <Final>',
      espProvider: 'cdac',
      authMode: '2',
      responseUrl: 'https://sealproof.pages.dev/esign',
      txnId: 'SP-TEST-001',
    });

    expect(res.txnId).toBe('SP-TEST-001');
    expect(res.mode).toBe('spec_ready_sandbox');
    expect(res.xml).toContain('ver="2.1"');
    expect(res.xml).toContain('AuthMode="2"');
    expect(res.xml).toContain(`>${docHash}</InputHash>`);
    expect(res.xml).toContain('ekycId=""');
    expect(res.xml).toContain('&amp; Terms &lt;Final&gt;');
    expect(res.xmlSha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it('keeps XML in preview mode even when an ASP ID is supplied without a gateway integration', async () => {
    const docHash = await sha256Hex('doc');
    const res = await buildCcaEsignV21Xml({
      docHash,
      docInfo: 'Offer Letter',
      espProvider: 'protean_nsdl',
      authMode: '1',
      aspId: 'ASP-DEMO-9999',
      responseUrl: 'https://sealproof.pages.dev/esign',
    });
    expect(res.mode).toBe('spec_ready_sandbox');
    expect(res.notice).toContain('has not been signed with an ASP key');
    expect(res.xml).toContain('aspId="ASP-DEMO-9999"');
  });
});
