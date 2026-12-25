import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import QRCode from 'qrcode';
import type { DualProofManifest } from '../../shared/schemas';
import { base64ToBytes } from './hex';

/**
 * Generates a standalone, printable SealProof Audit Certificate PDF entirely in browser RAM.
 * Lets recipients archive and inspect cryptographic proofs even without an active server connection.
 */
export async function generateAuditCertificatePdf(params: {
  manifest: DualProofManifest;
  signedPdfSha256: string;
  verifyUrl: string;
  chainSeq?: number | null;
  chainEntryHash?: string | null;
}): Promise<Uint8Array> {
  const { manifest, signedPdfSha256, verifyUrl, chainSeq, chainEntryHash } = params;
  const doc = await PDFDocument.create();
  const page = doc.addPage([595, 842]); // A4
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const fontBold = await doc.embedFont(StandardFonts.HelveticaBold);
  const mono = await doc.embedFont(StandardFonts.Courier);

  const { width, height } = page.getSize();

  // Header band
  page.drawRectangle({ x: 0, y: height - 92, width, height: 92, color: rgb(0.05, 0.05, 0.05) });
  page.drawText('SEALPROOF AUDIT CERTIFICATE', {
    x: 42,
    y: height - 46,
    size: 16,
    font: fontBold,
    color: rgb(1, 1, 1),
  });
  page.drawText('Hybrid Zero Knowledge Cryptographic Signature Proof', {
    x: 42,
    y: height - 66,
    size: 10,
    font,
    color: rgb(0.75, 0.75, 0.75),
  });

  // QR code in header right
  const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
    margin: 1,
    width: 180,
    color: { dark: '#000000', light: '#FFFFFF' },
  });
  const qrBytes = base64ToBytes(qrDataUrl.split(',')[1] ?? '');
  const qrImg = await doc.embedPng(qrBytes);
  page.drawImage(qrImg, { x: width - 108, y: height - 80, width: 66, height: 66 });

  let y = height - 128;
  const drawRow = (label: string, value: string, isMono = false) => {
    page.drawText(label.toUpperCase(), {
      x: 42,
      y,
      size: 7.5,
      font: fontBold,
      color: rgb(0.45, 0.45, 0.45),
    });
    y -= 13;
    const textFont = isMono ? mono : font;
    const safeVal = value || 'None';
    // Wrap long hashes cleanly
    if (safeVal.length > 74) {
      const first = safeVal.slice(0, 74);
      const rest = safeVal.slice(74, 148);
      page.drawText(first, { x: 42, y, size: isMono ? 8.5 : 10, font: textFont, color: rgb(0.08, 0.08, 0.08) });
      y -= 12;
      page.drawText(rest, { x: 42, y, size: isMono ? 8.5 : 10, font: textFont, color: rgb(0.08, 0.08, 0.08) });
    } else {
      page.drawText(safeVal, { x: 42, y, size: isMono ? 8.5 : 10, font: textFont, color: rgb(0.08, 0.08, 0.08) });
    }
    y -= 18;
    page.drawLine({
      start: { x: 42, y: y + 6 },
      end: { x: width - 42, y: y + 6 },
      thickness: 0.5,
      color: rgb(0.86, 0.86, 0.86),
    });
    y -= 6;
  };

  drawRow('Verification Log ID', manifest.logId, true);
  drawRow('Document Label', manifest.fileNameLabel);
  drawRow('Signer Identity', manifest.signerOrg ? `${manifest.signerLabel} (${manifest.signerOrg})` : manifest.signerLabel);
  drawRow('Signing Reason', manifest.reason);
  drawRow('Signing Timestamp (UTC)', manifest.signedAt, true);
  drawRow('Source Document SHA-256', manifest.originalDocHash, true);
  drawRow('Signed PDF SHA-256', signedPdfSha256, true);
  drawRow('Classical Layer', `${manifest.classical.padesAlg} / ${manifest.classical.ecdsaAlg}`);
  drawRow('Certificate Fingerprint', manifest.classical.padesCertFingerprint, true);
  drawRow('Post Quantum Layer', `${manifest.postQuantum.algorithm} (${manifest.postQuantum.standard})`);
  drawRow('ML-DSA-65 Public Key Fingerprint', manifest.postQuantum.pubKeyFp, true);
  drawRow(
    'Hardware Biometric / Passkey Binding',
    manifest.webauthn.bound
      ? `Bound (${manifest.webauthn.attachment ?? 'platform'}) · Assertion ${manifest.webauthn.assertionHash?.slice(0, 24)}...`
      : 'Not bound on this signature'
  );
  if (chainSeq && chainEntryHash) {
    drawRow('Transparency Log Chain', `Seq #${chainSeq} · ${chainEntryHash}`, true);
  }
  drawRow('Public Verification URL', verifyUrl, true);

  page.drawText(
    'Privacy Guarantee: No raw PDF bytes or private keys were uploaded to SealProof servers. Only cryptographic hashes were anchored.',
    {
      x: 42,
      y: 44,
      size: 7.5,
      font,
      color: rgb(0.42, 0.42, 0.42),
    }
  );

  doc.setTitle(`SealProof Audit Certificate - ${manifest.logId}`);
  doc.setProducer('SealProof Local Audit Certificate Generator');
  return doc.save();
}
