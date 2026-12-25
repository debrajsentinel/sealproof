import { describe, expect, it } from 'vitest';
import { buildCcaEsignV21Xml } from './aadhaarEsign';
import { sha256Hex } from '../../shared/utils';

describe('CCA Aadhaar eSign v2.1 XML generator', () => {
  it('builds valid hash-only CCA eSign 2.1 XML with CSPRNG txnId and zero Aadhaar data', async () => {
    const docHash = await sha256Hex('sample-contract-pdf');
    const r1 = await buildCcaEsignV21Xml({
      docHash,
      docInfo: 'Lease Agreement & Terms <Final>',
      espProvider: 'cdac',
      authMode: '2',
      responseUrl: 'https://sealproof.pages.dev/esign',
    });
    const r2 = await buildCcaEsignV21Xml({
      docHash,
      docInfo: 'Lease Agreement & Terms <Final>',
      espProvider: 'cdac',
      authMode: '2',
      responseUrl: 'https://sealproof.pages.dev/esign',
    });

    expect(r1.txnId).not.toBe(r2.txnId);
    expect(r1.mode).toBe('spec_ready_sandbox');
    expect(r1.xml).toContain('ver="2.1"');
    expect(r1.xml).toContain('AuthMode="2"');
    expect(r1.xml).toContain(`>${docHash}</InputHash>`);
    expect(r1.xml).toContain('ekycId=""');
    expect(r1.xml).toContain('&amp; Terms &lt;Final&gt;');
  });

  it('honestly marks asp_id_supplied_unsigned_xml instead of claiming live certified integration', async () => {
    const docHash = await sha256Hex('doc');
    const res = await buildCcaEsignV21Xml({
      docHash,
      docInfo: 'Offer Letter',
      espProvider: 'protean_nsdl',
      authMode: '1',
      aspId: 'ASP-DEMO-9999',
      responseUrl: 'https://sealproof.pages.dev/esign',
    });
    expect(res.mode).toBe('asp_id_supplied_unsigned_xml');
    expect(res.notice).toContain('UNSIGNED');
  });
});
