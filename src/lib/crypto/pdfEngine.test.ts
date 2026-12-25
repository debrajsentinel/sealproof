import { describe, expect, it } from 'vitest';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import forge from 'node-forge';
import { computeMerkleEntryHash, sha256Hex } from '../../shared/utils';
import { GENESIS_PREV_HASH } from '../../shared/schemas';
import { parsePkcs12Buffer, signPdfDual } from './pdfEngine';
import { generateReusablePkcs12Bundle } from './certExport';
import { verifyPdfDual } from './pdfVerify';

async function makeSamplePdf(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const page = doc.addPage([595, 842]);
  const font = await doc.embedFont(StandardFonts.Helvetica);
  page.drawText('SealProof cryptographic test agreement', { x: 50, y: 760, size: 18, font });
  page.drawText('Document integrity verification fixture.', { x: 50, y: 730, size: 12, font });
  return doc.save();
}

describe('SealProof dual cryptographic PDF engine', () => {
  it('signs a PDF and reports integrity_valid_self_signed (not false CA trust)', async () => {
    const rawPdf = await makeSamplePdf();
    const signed = await signPdfDual({
      pdfBytes: rawPdf,
      fileName: 'agreement.pdf',
      signerName: 'Aarav Sen',
      signerOrg: 'Veritas Advisory',
      reason: 'Board approval',
      keySource: 'ephemeral_dual',
      stamp: { pageIndex: 0, corner: 'bottom-right' },
      verifyBaseUrl: 'https://sealproof.app',
    });

    const report = await verifyPdfDual(signed.signedPdfBytes);
    expect(report.hasPdfSignature).toBe(true);
    expect(report.byteRangeValid).toBe(true);
    expect(report.padesDigestMatch).toBe(true);
    expect(report.padesSignatureValid).toBe(true);
    expect(report.padesIntegrityValid).toBe(true);
    expect(report.padesCertSelfSigned).toBe(true);
    expect(report.manifestBoundToPadesCert).toBe(true);
    expect(report.ecdsaManifestValid).toBe(true);
    expect(report.mlDsaManifestValid).toBe(true);
    expect(report.overallStatus).toBe('integrity_valid_self_signed');
    expect(report.warnings.some((w) => w.toLowerCase().includes('self-signed'))).toBe(true);
  }, 20_000);

  it('detects tampering when a single byte inside the signed ByteRange is modified', async () => {
    const rawPdf = await makeSamplePdf();
    const signed = await signPdfDual({
      pdfBytes: rawPdf,
      fileName: 'contract.pdf',
      signerName: 'Rina Roy',
      signerOrg: 'Delta Legal',
      reason: 'Execution copy',
      keySource: 'ephemeral_dual',
      stamp: { pageIndex: 0, corner: 'bottom-right' },
      verifyBaseUrl: 'https://sealproof.app',
    });

    const tampered = new Uint8Array(signed.signedPdfBytes);
    tampered[20] = tampered[20] ^ 0xff;

    const report = await verifyPdfDual(tampered);
    expect(report.padesDigestMatch).toBe(false);
    expect(report.padesIntegrityValid).toBe(false);
    expect(report.overallStatus).toBe('invalid_tampered');
  }, 20_000);

  it('verifies FIPS 204 ML-DSA-65 independently and rejects a 1-bit flipped signature', () => {
    const seed = new Uint8Array(32);
    seed.fill(0x42);
    const kp = ml_dsa65.keygen(seed);
    const msg = new TextEncoder().encode('sealproof.fips204.vector-check');
    const sig = ml_dsa65.sign(kp.secretKey, msg);
    expect(ml_dsa65.verify(kp.publicKey, msg, sig)).toBe(true);

    const badSig = new Uint8Array(sig);
    badSig[0] ^= 0x01;
    expect(ml_dsa65.verify(kp.publicKey, msg, badSig)).toBe(false);
    expect(ml_dsa65.verify(kp.publicKey, new TextEncoder().encode('tampered'), sig)).toBe(false);
  });

  it('mints end-entity PKCS#12 certs with cA=false and rejects wrong passwords', () => {
    const bundle = generateReusablePkcs12Bundle({
      commonName: 'Test Signer',
      password: 'ValidPassword#1',
      validityYears: 1,
    });
    const parsed = parsePkcs12Buffer(bundle.pkcs12Bytes, 'ValidPassword#1');
    expect(parsed.isSelfSigned).toBe(true);
    expect(parsed.isExpired).toBe(false);
    expect(parsed.hasDigitalSignatureUsage).toBe(true);

    const bc = parsed.certificate.getExtension('basicConstraints') as { cA?: boolean } | null;
    expect(bc?.cA).toBe(false);

    expect(() => parsePkcs12Buffer(bundle.pkcs12Bytes, 'WrongPassword')).toThrow();
    expect(forge.pki.certificateToPem(parsed.certificate)).toContain('BEGIN CERTIFICATE');
  }, 20_000);

  it('reports verification_incomplete for malformed non-PDF bytes and unsigned for plain PDFs', async () => {
    const garbage = await verifyPdfDual(new TextEncoder().encode('not a pdf'));
    expect(garbage.overallStatus).toBe('verification_incomplete');

    const rawPdf = await makeSamplePdf();
    const unsigned = await verifyPdfDual(rawPdf);
    expect(unsigned.hasPdfSignature).toBe(false);
    expect(unsigned.overallStatus).toBe('unsigned');
  });

  it('produces deterministic Merkle chain entry hashes', async () => {
    const docHash = await sha256Hex('doc');
    const cHash = await sha256Hex('classical');
    const pHash = await sha256Hex('pq');
    const h1 = await computeMerkleEntryHash({
      prevHash: GENESIS_PREV_HASH,
      docHash,
      classicalSigHash: cHash,
      pqSigHash: pHash,
      tsaGenTime: '2026-12-24T12:00:00.000Z',
      signerLabel: 'Signer One',
    });
    const h2 = await computeMerkleEntryHash({
      prevHash: GENESIS_PREV_HASH,
      docHash,
      classicalSigHash: cHash,
      pqSigHash: pHash,
      tsaGenTime: '2026-12-24T12:00:00.000Z',
      signerLabel: 'Signer Two',
    });
    expect(h1).toMatch(/^[a-f0-9]{64}$/);
    expect(h1).not.toBe(h2);
  });
});
