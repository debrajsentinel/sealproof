import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import forge from 'node-forge';
import {
  PDFArray,
  PDFDict,
  PDFDocument,
  PDFHexString,
  PDFName,
  PDFRawStream,
  PDFString,
  decodePDFRawStream,
} from 'pdf-lib';
import type { DualProofManifest } from '../../shared/schemas';
import { base64ToBytes, hexToBytes, sha256Hex } from './hex';
import { MANIFEST_ATTACHMENT_NAME } from './pdfEngine';

export type VerificationOverallStatus =
  | 'verified_ca_trusted_dual'
  | 'integrity_valid_self_signed'
  | 'verified_pades_only'
  | 'certificate_untrusted'
  | 'expired'
  | 'invalid_tampered'
  | 'unsigned'
  | 'verification_incomplete';

export interface PdfVerificationReport {
  fileSha256: string;
  fileSizeBytes: number;
  isEncryptedPdf: boolean;
  hasPdfSignature: boolean;
  byteRangeValid: boolean;
  padesIntegrityValid: boolean;
  padesSignerCn: string | null;
  padesIssuerCn: string | null;
  padesCertFingerprint: string | null;
  padesCertSelfSigned: boolean | null;
  padesCertExpired: boolean | null;
  padesCertNotBefore: string | null;
  padesCertNotAfter: string | null;
  padesSigningTime: string | null;
  padesDigestMatch: boolean;
  padesSignatureValid: boolean;
  hasSealProofManifest: boolean;
  manifestBoundToPadesCert: boolean | null;
  ecdsaManifestValid: boolean | null;
  mlDsaManifestValid: boolean | null;
  manifest: DualProofManifest | null;
  warnings: string[];
  errors: string[];
  overallStatus: VerificationOverallStatus;
  /** Accurate technical profile description — never overclaims unverified PAdES baseline compliance. */
  signatureProfile: string;
}

function asciiIndexOf(haystack: Uint8Array, needle: string, start = 0): number {
  const target = new TextEncoder().encode(needle);
  outer: for (let i = start; i <= haystack.length - target.length; i++) {
    for (let j = 0; j < target.length; j++) {
      if (haystack[i + j] !== target[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function parseByteRangeFromPdf(pdfBytes: Uint8Array): {
  byteRange: [number, number, number, number];
  contentsHex: string;
} | null {
  let lastBr = -1;
  let cursor = 0;
  while (true) {
    const found = asciiIndexOf(pdfBytes, '/ByteRange', cursor);
    if (found === -1) break;
    lastBr = found;
    cursor = found + 10;
  }
  if (lastBr === -1) return null;

  const openBracket = asciiIndexOf(pdfBytes, '[', lastBr);
  const closeBracket = asciiIndexOf(pdfBytes, ']', openBracket + 1);
  if (openBracket === -1 || closeBracket === -1) return null;

  const brStr = new TextDecoder('ascii').decode(pdfBytes.subarray(openBracket + 1, closeBracket));
  const nums = brStr.trim().split(/\s+/).map((n) => Number(n));
  if (nums.length !== 4 || nums.some((n) => !Number.isFinite(n) || n < 0)) return null;

  const br: [number, number, number, number] = [nums[0], nums[1], nums[2], nums[3]];
  const contentsStart = br[0] + br[1];
  const contentsEnd = br[2];
  if (contentsEnd <= contentsStart || contentsEnd > pdfBytes.length) return null;

  const rawSlice = new TextDecoder('ascii').decode(pdfBytes.subarray(contentsStart, contentsEnd)).trim();
  if (!rawSlice.startsWith('<') || !rawSlice.endsWith('>')) return null;

  const stripped = rawSlice.slice(1, -1).replace(/\s+/g, '');
  if (!/^[a-fA-F0-9]+$/.test(stripped)) return null;
  return { byteRange: br, contentsHex: stripped };
}

function trimDerPadding(rawBytes: Uint8Array): Uint8Array {
  if (rawBytes.length < 4 || rawBytes[0] !== 0x30) return rawBytes;
  const lenByte = rawBytes[1];
  if ((lenByte & 0x80) === 0) {
    return rawBytes.subarray(0, 2 + lenByte);
  }
  const numLenBytes = lenByte & 0x7f;
  if (numLenBytes === 0 || numLenBytes > 4 || rawBytes.length < 2 + numLenBytes) return rawBytes;
  let totalLen = 0;
  for (let i = 0; i < numLenBytes; i++) {
    totalLen = (totalLen << 8) | rawBytes[2 + i];
  }
  const end = 2 + numLenBytes + totalLen;
  if (end <= rawBytes.length) return rawBytes.subarray(0, end);
  return rawBytes;
}

function isCertSelfSigned(cert: forge.pki.Certificate): boolean {
  const s = JSON.stringify(cert.subject.attributes.map((a) => [a.name ?? a.type, String(a.value)]));
  const i = JSON.stringify(cert.issuer.attributes.map((a) => [a.name ?? a.type, String(a.value)]));
  return s === i;
}

async function extractEmbeddedManifest(pdfBytes: Uint8Array): Promise<{ manifest: DualProofManifest | null; encrypted: boolean }> {
  try {
    const doc = await PDFDocument.load(pdfBytes);
    if (doc.isEncrypted) return { manifest: null, encrypted: true };

    const namesDict = doc.catalog.lookup(PDFName.of('Names'));
    if (!(namesDict instanceof PDFDict)) return { manifest: null, encrypted: false };
    const embeddedFiles = namesDict.lookup(PDFName.of('EmbeddedFiles'));
    if (!(embeddedFiles instanceof PDFDict)) return { manifest: null, encrypted: false };

    const readStreamManifest = (specObj: PDFDict): DualProofManifest | null => {
      const ef = specObj.lookup(PDFName.of('EF'));
      if (!(ef instanceof PDFDict)) return null;
      const streamObj = ef.lookup(PDFName.of('F'));
      if (!(streamObj instanceof PDFRawStream)) return null;
      const decoded = decodePDFRawStream(streamObj).decode();
      const parsed = JSON.parse(new TextDecoder('utf-8').decode(decoded)) as DualProofManifest;
      return parsed.version === 'sealproof.v1' ? parsed : null;
    };

    const searchNode = (node: PDFDict): DualProofManifest | null => {
      const namesArr = node.lookup(PDFName.of('Names'));
      if (namesArr instanceof PDFArray) {
        for (let i = 0; i < namesArr.size() - 1; i += 2) {
          const nameObj = namesArr.lookup(i);
          const specObj = namesArr.lookup(i + 1);
          const label =
            nameObj instanceof PDFString || nameObj instanceof PDFHexString
              ? nameObj.decodeText()
              : nameObj?.toString() ?? '';
          if (!label.includes(MANIFEST_ATTACHMENT_NAME) || !(specObj instanceof PDFDict)) continue;
          const found = readStreamManifest(specObj);
          if (found) return found;
        }
      }
      const kidsArr = node.lookup(PDFName.of('Kids'));
      if (kidsArr instanceof PDFArray) {
        for (let i = 0; i < kidsArr.size(); i++) {
          const kid = kidsArr.lookup(i);
          if (kid instanceof PDFDict) {
            const found = searchNode(kid);
            if (found) return found;
          }
        }
      }
      return null;
    };

    const direct = searchNode(embeddedFiles);
    if (direct) return { manifest: direct, encrypted: false };

    for (const [, obj] of doc.context.enumerateIndirectObjects()) {
      if (!(obj instanceof PDFDict)) continue;
      const uf = obj.lookup(PDFName.of('UF')) ?? obj.lookup(PDFName.of('F'));
      const fname = uf instanceof PDFString || uf instanceof PDFHexString ? uf.decodeText() : '';
      if (!fname.includes(MANIFEST_ATTACHMENT_NAME)) continue;
      const found = readStreamManifest(obj);
      if (found) return { manifest: found, encrypted: false };
    }
    return { manifest: null, encrypted: false };
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : '';
    return { manifest: null, encrypted: msg.includes('encrypt') };
  }
}

export async function verifyPdfDual(pdfBytes: Uint8Array): Promise<PdfVerificationReport> {
  const fileSha256 = await sha256Hex(pdfBytes);
  const errors: string[] = [];
  const warnings: string[] = [];

  if (pdfBytes.length < 8 || new TextDecoder('ascii').decode(pdfBytes.subarray(0, 5)) !== '%PDF-') {
    return {
      fileSha256,
      fileSizeBytes: pdfBytes.length,
      isEncryptedPdf: false,
      hasPdfSignature: false,
      byteRangeValid: false,
      padesIntegrityValid: false,
      padesSignerCn: null,
      padesIssuerCn: null,
      padesCertFingerprint: null,
      padesCertSelfSigned: null,
      padesCertExpired: null,
      padesCertNotBefore: null,
      padesCertNotAfter: null,
      padesSigningTime: null,
      padesDigestMatch: false,
      padesSignatureValid: false,
      hasSealProofManifest: false,
      manifestBoundToPadesCert: null,
      ecdsaManifestValid: null,
      mlDsaManifestValid: null,
      manifest: null,
      warnings,
      errors: ['Input is not a valid PDF document (missing %PDF- header).'],
      overallStatus: 'verification_incomplete',
      signatureProfile: 'Invalid file',
    };
  }

  const parsedBr = parseByteRangeFromPdf(pdfBytes);
  if (!parsedBr) {
    return {
      fileSha256,
      fileSizeBytes: pdfBytes.length,
      isEncryptedPdf: false,
      hasPdfSignature: false,
      byteRangeValid: false,
      padesIntegrityValid: false,
      padesSignerCn: null,
      padesIssuerCn: null,
      padesCertFingerprint: null,
      padesCertSelfSigned: null,
      padesCertExpired: null,
      padesCertNotBefore: null,
      padesCertNotAfter: null,
      padesSigningTime: null,
      padesDigestMatch: false,
      padesSignatureValid: false,
      hasSealProofManifest: false,
      manifestBoundToPadesCert: null,
      ecdsaManifestValid: null,
      mlDsaManifestValid: null,
      manifest: null,
      warnings,
      errors: ['No embedded PDF /ByteRange signature dictionary was found in this document.'],
      overallStatus: 'unsigned',
      signatureProfile: 'Unsigned PDF',
    };
  }

  const { byteRange, contentsHex } = parsedBr;
  const byteRangeCoversWholeFile =
    byteRange[0] === 0 && byteRange[2] + byteRange[3] === pdfBytes.length;

  let padesSignerCn: string | null = null;
  let padesIssuerCn: string | null = null;
  let padesCertFingerprint: string | null = null;
  let padesCertSelfSigned: boolean | null = null;
  let padesCertExpired: boolean | null = null;
  let padesCertNotBefore: string | null = null;
  let padesCertNotAfter: string | null = null;
  let padesSigningTime: string | null = null;
  let padesDigestMatch = false;
  let padesSignatureValid = false;

  if (!byteRangeCoversWholeFile) {
    errors.push('PDF bytes exist outside the signed /ByteRange boundary.');
  }

  try {
    const rawSigBytes = trimDerPadding(hexToBytes(contentsHex));
    let binaryDer = '';
    for (let i = 0; i < rawSigBytes.length; i++) {
      binaryDer += String.fromCharCode(rawSigBytes[i]);
    }
    const asn1 = forge.asn1.fromDer(binaryDer);
    const p7 = forge.pkcs7.messageFromAsn1(asn1) as unknown as {
      certificates: forge.pki.Certificate[];
      rawCapture?: {
        signature?: string;
        authenticatedAttributes?: forge.asn1.Asn1[];
      };
    };

    const cert = p7.certificates?.[0];
    if (cert) {
      padesSignerCn = cert.subject.getField('CN')?.value ? String(cert.subject.getField('CN').value) : null;
      padesIssuerCn = cert.issuer.getField('CN')?.value ? String(cert.issuer.getField('CN').value) : null;
      const certDer = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
      padesCertFingerprint = forge.md.sha256.create().update(certDer).digest().toHex();
      padesCertSelfSigned = isCertSelfSigned(cert);
      padesCertNotBefore = cert.validity.notBefore.toISOString();
      padesCertNotAfter = cert.validity.notAfter.toISOString();
      const now = Date.now();
      padesCertExpired = cert.validity.notAfter.getTime() < now || cert.validity.notBefore.getTime() > now;

      if (padesCertSelfSigned) {
        warnings.push('Certificate is self-signed. Mathematical integrity is verifiable, but signer identity is not attested by a public Certificate Authority.');
      }
      if (padesCertExpired) {
        warnings.push('Signing certificate is expired or outside its validity window.');
      }
      warnings.push('Certificate revocation (CRL/OCSP) is not checked automatically in offline browser verification.');
    }

    const part1 = pdfBytes.subarray(byteRange[0], byteRange[0] + byteRange[1]);
    const part2 = pdfBytes.subarray(byteRange[2], byteRange[2] + byteRange[3]);
    const combined = new Uint8Array(part1.length + part2.length);
    combined.set(part1, 0);
    combined.set(part2, part1.length);
    const computedDigestHex = await sha256Hex(combined);

    const rawAttrs = p7.rawCapture?.authenticatedAttributes;
    const rawSignature = p7.rawCapture?.signature;
    if (rawAttrs && rawAttrs.length > 0) {
      let embeddedDigestHex: string | null = null;
      for (const attr of rawAttrs) {
        if (attr.value && Array.isArray(attr.value) && attr.value.length >= 2) {
          const oid = forge.asn1.derToOid(attr.value[0].value as string);
          if (oid === forge.pki.oids.messageDigest) {
            const setNode = attr.value[1];
            if (Array.isArray(setNode.value) && setNode.value[0]) {
              embeddedDigestHex = forge.util.bytesToHex(setNode.value[0].value as string);
            }
          } else if (oid === forge.pki.oids.signingTime) {
            const setNode = attr.value[1];
            if (Array.isArray(setNode.value) && setNode.value[0]) {
              padesSigningTime = String(setNode.value[0].value);
            }
          }
        }
      }

      padesDigestMatch =
        embeddedDigestHex !== null && embeddedDigestHex.toLowerCase() === computedDigestHex.toLowerCase();
      if (!padesDigestMatch) {
        errors.push('Embedded PKCS#7 message digest does not match the PDF ByteRange contents.');
      }

      if (cert && rawSignature) {
        const attrsSetAsn1 = forge.asn1.create(
          forge.asn1.Class.UNIVERSAL,
          forge.asn1.Type.SET,
          true,
          rawAttrs
        );
        const attrsDer = forge.asn1.toDer(attrsSetAsn1).getBytes();
        const md = forge.md.sha256.create();
        md.update(attrsDer);
        const rsaPub = cert.publicKey as forge.pki.rsa.PublicKey;
        padesSignatureValid = rsaPub.verify(md.digest().getBytes(), rawSignature);
        if (!padesSignatureValid) {
          errors.push('RSA cryptographic signature over PKCS#7 authenticated attributes failed.');
        }
      }
    } else {
      errors.push('PKCS#7 container is missing authenticated attributes.');
    }
  } catch (err) {
    errors.push(
      `Failed to parse PKCS#7 signature structure: ${err instanceof Error ? err.message : 'unknown error'}`
    );
  }

  const { manifest, encrypted } = await extractEmbeddedManifest(pdfBytes);
  if (encrypted) {
    errors.push('PDF is encrypted; embedded dual-signature manifest cannot be inspected.');
  }

  let manifestBoundToPadesCert: boolean | null = null;
  let ecdsaManifestValid: boolean | null = null;
  let mlDsaManifestValid: boolean | null = null;

  if (manifest) {
    // CRITICAL SECURITY CHECK (CRIT-02): Bind embedded manifest strictly to the CMS signing cert!
    manifestBoundToPadesCert =
      Boolean(padesCertFingerprint) &&
      manifest.classical.padesCertFingerprint.toLowerCase() === padesCertFingerprint!.toLowerCase();
    if (!manifestBoundToPadesCert) {
      errors.push('Embedded manifest certificate fingerprint does not match the PDF PKCS#7 signing certificate (possible manifest transplant).');
    }

    const bindingPayload = JSON.stringify({
      v: 'sealproof.sig.v1',
      logId: manifest.logId,
      originalDocHash: manifest.originalDocHash,
      signerName: manifest.signerLabel,
      signerOrg: manifest.signerOrg,
      reason: manifest.reason,
      signedAt: manifest.signedAt,
      padesCertFingerprint: manifest.classical.padesCertFingerprint,
      webauthnAssertionHash: manifest.webauthn.bound ? manifest.webauthn.assertionHash : null,
      envelopeId: manifest.envelopeId ?? null,
    });
    const bindingBytes = new TextEncoder().encode(bindingPayload);

    try {
      const spkiBytes = base64ToBytes(manifest.classical.ecdsaPublicKeySpkiB64);
      const sigBytes = base64ToBytes(manifest.classical.ecdsaSignatureB64);
      const spkiCopy = new Uint8Array(spkiBytes.byteLength);
      spkiCopy.set(spkiBytes);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const key = await globalThis.crypto.subtle.importKey(
        'spki',
        spkiCopy.buffer,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      ecdsaManifestValid = await globalThis.crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        sigCopy.buffer,
        bindingBytes
      );
      if (!ecdsaManifestValid) {
        errors.push('Manifest ECDSA P-256 signature verification failed.');
      }
    } catch {
      ecdsaManifestValid = false;
      errors.push('Could not verify manifest ECDSA P-256 public key or signature.');
    }

    try {
      const pqPub = base64ToBytes(manifest.postQuantum.publicKeyB64);
      const pqSig = base64ToBytes(manifest.postQuantum.signatureB64);
      mlDsaManifestValid = ml_dsa65.verify(pqPub, bindingBytes, pqSig);
      if (!mlDsaManifestValid) {
        errors.push('Post quantum ML-DSA-65 signature verification failed.');
      }
    } catch {
      mlDsaManifestValid = false;
      errors.push('Could not verify manifest ML-DSA-65 public key or signature.');
    }
  }

  const padesIntegrityValid = byteRangeCoversWholeFile && padesDigestMatch && padesSignatureValid;
  let overallStatus: VerificationOverallStatus = 'invalid_tampered';

  if (encrypted) {
    overallStatus = 'verification_incomplete';
  } else if (!padesIntegrityValid) {
    overallStatus = 'invalid_tampered';
  } else if (manifest && (manifestBoundToPadesCert !== true || ecdsaManifestValid !== true || mlDsaManifestValid !== true)) {
    overallStatus = 'invalid_tampered';
  } else if (padesCertExpired) {
    overallStatus = 'expired';
  } else if (manifest && padesCertSelfSigned) {
    overallStatus = 'integrity_valid_self_signed';
  } else if (manifest && !padesCertSelfSigned) {
    overallStatus = 'certificate_untrusted'; // Trust store chain verification requires desktop/CA root validation
  } else {
    overallStatus = 'verified_pades_only';
  }

  const signatureProfile = manifest
    ? 'Detached adbe.pkcs7.detached CMS + SealProof ECDSA P-256 & ML-DSA-65 manifest (not full PAdES-B-LTV)'
    : 'Detached adbe.pkcs7.detached CMS signature';

  return {
    fileSha256,
    fileSizeBytes: pdfBytes.length,
    isEncryptedPdf: encrypted,
    hasPdfSignature: true,
    byteRangeValid: byteRangeCoversWholeFile,
    padesIntegrityValid,
    padesSignerCn,
    padesIssuerCn,
    padesCertFingerprint,
    padesCertSelfSigned,
    padesCertExpired,
    padesCertNotBefore,
    padesCertNotAfter,
    padesSigningTime,
    padesDigestMatch,
    padesSignatureValid,
    hasSealProofManifest: Boolean(manifest),
    manifestBoundToPadesCert,
    ecdsaManifestValid,
    mlDsaManifestValid,
    manifest,
    warnings,
    errors,
    overallStatus,
    signatureProfile,
  };
}
