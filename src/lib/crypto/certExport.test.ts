import { describe, expect, it } from 'vitest';
import { generateReusablePkcs12Bundle } from './certExport';
import { parsePkcs12Buffer } from './pdfEngine';

describe('Free reusable PKCS#12 & PEM certificate generator', () => {
  it('mints a password-protected .p12 bundle that re-parses cleanly with matching fingerprint', () => {
    const bundle = generateReusablePkcs12Bundle({
      commonName: 'Debraj Dutta',
      organization: 'SealProof Free',
      email: 'debrajdutta200de@gmail.com',
      password: 'TestCertPassword123!',
      validityYears: 2,
    });

    expect(bundle.publicCertPem).toContain('BEGIN CERTIFICATE');
    expect(bundle.pkcs12Bytes.length).toBeGreaterThan(500);
    expect(bundle.fingerprintHex).toMatch(/^[a-f0-9]{64}$/);

    const parsed = parsePkcs12Buffer(bundle.pkcs12Bytes, 'TestCertPassword123!');
    expect(parsed.subjectCn).toBe('Debraj Dutta');
    expect(parsed.fingerprintHex).toBe(bundle.fingerprintHex);
  }, 20_000);
});
