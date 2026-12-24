import { describe, expect, it } from 'vitest';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { computeMerkleEntryHash, sha256Hex } from '../../shared/utils';
import { GENESIS_PREV_HASH } from '../../shared/schemas';
import { signPdfDual } from './pdfEngine';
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
  it('signs a PDF with real PAdES PKCS#7, ECDSA P-256, and post quantum ML-DSA-65 and verifies cleanly', async () => {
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

    expect(signed.signedPdfBytes.length).toBeGreaterThan(rawPdf.length);
    expect(signed.originalDocHash).toMatch(/^[a-f0-9]{64}$/);
    expect(signed.pqAlg).toBe('ML-DSA-65');

    const report = await verifyPdfDual(signed.signedPdfBytes);
    expect(report.hasPdfSignature).toBe(true);
    expect(report.byteRangeValid).toBe(true);
    expect(report.padesDigestMatch).toBe(true);
    expect(report.padesSignatureValid).toBe(true);
    expect(report.padesIntegrityValid).toBe(true);
    expect(report.ecdsaManifestValid).toBe(true);
    expect(report.mlDsaManifestValid).toBe(true);
    expect(report.overallStatus).toBe('verified_dual');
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
    // Mutate a byte near the beginning of the PDF (well inside ByteRange[0..1])
    tampered[20] = tampered[20] ^ 0xff;

    const report = await verifyPdfDual(tampered);
    expect(report.padesDigestMatch).toBe(false);
    expect(report.padesIntegrityValid).toBe(false);
    expect(report.overallStatus).toBe('invalid_tampered');
  }, 20_000);

  it('reports unsigned for an ordinary PDF without signature dictionary', async () => {
    const rawPdf = await makeSamplePdf();
    const report = await verifyPdfDual(rawPdf);
    expect(report.hasPdfSignature).toBe(false);
    expect(report.overallStatus).toBe('unsigned');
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
