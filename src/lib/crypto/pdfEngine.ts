import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import forge from 'node-forge';
import {
  PDFArray,
  PDFDict,
  PDFDocument,
  PDFHexString,
  PDFName,
  PDFNumber,
  PDFRef,
  PDFString,
  StandardFonts,
  rgb,
} from 'pdf-lib';
import QRCode from 'qrcode';
import type { DualProofManifest, TimestampReceipt } from '../../shared/schemas';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  randomId,
  sha256Hex,
  shortFingerprint,
} from './hex';

export const SIGNATURE_PLACEHOLDER_BYTES = 8192; // 16384 hex chars inside /Contents <...>
export const MANIFEST_ATTACHMENT_NAME = 'sealproof.manifest.json';

export interface ParsedPkcs12Identity {
  certificatePem: string;
  certificate: forge.pki.Certificate;
  privateKey: forge.pki.rsa.PrivateKey;
  subjectCn: string;
  subjectOrg: string;
  issuerCn: string;
  validFrom: string;
  validTo: string;
  fingerprintHex: string;
  isSelfSigned: boolean;
  isExpired: boolean;
  isNotYetValid: boolean;
  hasDigitalSignatureUsage: boolean;
  keyAlgorithm: 'RSA';
  keySizeBits: number;
}

export interface WebAuthnBinding {
  bound: boolean;
  supported: boolean;
  credentialId: string | null;
  assertionHash: string | null;
  attachment: string | null;
  error?: string;
}

export interface StampPosition {
  pageIndex: number; // 0-based
  corner: 'bottom-right' | 'bottom-left' | 'top-right' | 'none';
}

export interface SignPdfOptions {
  pdfBytes: Uint8Array;
  fileName: string;
  signerName: string;
  signerOrg: string;
  reason: string;
  keySource: 'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid';
  pkcs12?: ParsedPkcs12Identity | null;
  webauthn?: WebAuthnBinding | null;
  stamp: StampPosition;
  verifyBaseUrl: string;
  envelopeId?: string | null;
  tsaReceipt?: TimestampReceipt | null;
  onProgress?: (stage: string) => void;
}

export interface SignPdfResult {
  signedPdfBytes: Uint8Array;
  signedPdfSha256: string;
  originalDocHash: string;
  classicalAlg: string;
  classicalSigHash: string;
  classicalPubKeyFp: string;
  pqAlg: 'ML-DSA-65';
  pqSigHash: string;
  pqPubKeyFp: string;
  logId: string;
  qrDataUrl: string;
  manifest: DualProofManifest;
}

export function generateSelfSignedRsaIdentity(commonName: string, org: string): ParsedPkcs12Identity {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: -1 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  const serialBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(serialBytes);
  cert.serialNumber = bytesToHex(serialBytes);
  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 60_000);
  cert.validity.notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

  const attrs = [
    { name: 'commonName', value: commonName || 'SealProof Signer' },
    { name: 'organizationName', value: org || 'Self-Signed Local Identity' },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, nonRepudiation: true },
    { name: 'extKeyUsage', emailProtection: true, clientAuth: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());

  const derBytes = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fp = forge.md.sha256.create().update(derBytes).digest().toHex();

  const rsaPub = cert.publicKey as forge.pki.rsa.PublicKey;
  return {
    certificatePem: forge.pki.certificateToPem(cert),
    certificate: cert,
    privateKey: keys.privateKey,
    subjectCn: commonName || 'SealProof Signer',
    subjectOrg: org || 'Self-Signed Local Identity',
    issuerCn: commonName || 'SealProof Signer',
    validFrom: cert.validity.notBefore.toISOString(),
    validTo: cert.validity.notAfter.toISOString(),
    fingerprintHex: fp,
    isSelfSigned: true,
    isExpired: false,
    isNotYetValid: false,
    hasDigitalSignatureUsage: true,
    keyAlgorithm: 'RSA',
    keySizeBits: rsaPub.n.bitLength(),
  };
}

function isCertificateSelfSigned(cert: forge.pki.Certificate): boolean {
  const subjectHash = JSON.stringify(cert.subject.attributes.map((a) => [a.name ?? a.type, String(a.value)]));
  const issuerHash = JSON.stringify(cert.issuer.attributes.map((a) => [a.name ?? a.type, String(a.value)]));
  return subjectHash === issuerHash;
}

export function parsePkcs12Buffer(bytes: Uint8Array, password: string): ParsedPkcs12Identity {
  if (!bytes || bytes.length < 16) {
    throw new Error('PKCS#12 archive is empty or truncated.');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  let p12: forge.pkcs12.Pkcs12Pfx;
  try {
    const asn1 = forge.asn1.fromDer(binary);
    p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password);
  } catch (err) {
    throw new Error(
      `Failed to decrypt PKCS#12 archive. Check password and file format (${
        err instanceof Error ? err.message : 'invalid DER'
      }).`
    );
  }

  const keyBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[
    forge.pki.oids.pkcs8ShroudedKeyBag
  ];
  const fallbackKeyBags = p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag];
  const keyBag = (keyBags && keyBags[0]) || (fallbackKeyBags && fallbackKeyBags[0]);
  if (!keyBag || !keyBag.key) {
    throw new Error('No private key found inside the certificate archive.');
  }

  const privKey = keyBag.key as Partial<forge.pki.rsa.PrivateKey>;
  if (!privKey.n || !privKey.d || !privKey.e) {
    throw new Error(
      'Unsupported private key algorithm in PKCS#12 archive. Only RSA signing keys are supported by the browser CMS engine.'
    );
  }

  const certBags = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag];
  const validCerts = (certBags ?? []).map((b) => b.cert).filter((c): c is forge.pki.Certificate => Boolean(c));
  if (validCerts.length === 0) {
    throw new Error('No X.509 certificate found inside the archive.');
  }

  // Match private key modulus/exponent against certificate public key (never blindly pick certBags[0]!)
  const matchingCert = validCerts.find((c) => {
    const pub = c.publicKey as Partial<forge.pki.rsa.PublicKey>;
    return pub.n && pub.e && pub.n.equals(privKey.n!) && pub.e.equals(privKey.e!);
  });
  if (!matchingCert) {
    throw new Error('Private key inside PKCS#12 archive does not match any included X.509 certificate.');
  }

  const cert = matchingCert;
  const cnAttr = cert.subject.getField('CN');
  const oAttr = cert.subject.getField('O');
  const issuerCnAttr = cert.issuer.getField('CN');
  const derBytes = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fp = forge.md.sha256.create().update(derBytes).digest().toHex();

  const now = Date.now();
  const isExpired = cert.validity.notAfter.getTime() < now;
  const isNotYetValid = cert.validity.notBefore.getTime() > now;

  const keyUsageExt = cert.getExtension('keyUsage') as { digitalSignature?: boolean; nonRepudiation?: boolean } | null;
  const hasDigitalSignatureUsage =
    !keyUsageExt || Boolean(keyUsageExt.digitalSignature || keyUsageExt.nonRepudiation);

  const rsaPub = cert.publicKey as forge.pki.rsa.PublicKey;
  return {
    certificatePem: forge.pki.certificateToPem(cert),
    certificate: cert,
    privateKey: privKey as forge.pki.rsa.PrivateKey,
    subjectCn: cnAttr?.value ? String(cnAttr.value) : 'Certificate Holder',
    subjectOrg: oAttr?.value ? String(oAttr.value) : '',
    issuerCn: issuerCnAttr?.value ? String(issuerCnAttr.value) : 'Unknown Issuer',
    validFrom: cert.validity.notBefore.toISOString(),
    validTo: cert.validity.notAfter.toISOString(),
    fingerprintHex: fp,
    isSelfSigned: isCertificateSelfSigned(cert),
    isExpired,
    isNotYetValid,
    hasDigitalSignatureUsage,
    keyAlgorithm: 'RSA',
    keySizeBits: rsaPub.n.bitLength(),
  };
}

export async function bindWebAuthnAssertion(docHashHex: string, signerName: string): Promise<WebAuthnBinding> {
  if (
    typeof window === 'undefined' ||
    !('PublicKeyCredential' in window) ||
    !navigator.credentials?.create
  ) {
    return {
      bound: false,
      supported: false,
      credentialId: null,
      assertionHash: null,
      attachment: null,
      error: 'WebAuthn hardware passkeys are unavailable in this browser context.',
    };
  }

  try {
    const challengeBytes = new Uint8Array(
      docHashHex.match(/.{1,2}/g)?.map((b) => parseInt(b, 16)) ?? []
    );
    const userId = new Uint8Array(16);
    globalThis.crypto.getRandomValues(userId);

    const cred = (await navigator.credentials.create({
      publicKey: {
        challenge: challengeBytes,
        rp: {
          name: 'SealProof',
        },
        user: {
          id: userId,
          name: signerName || 'signer@sealproof.local',
          displayName: signerName || 'SealProof Signer',
        },
        pubKeyCredParams: [
          { alg: -7, type: 'public-key' }, // ES256
          { alg: -257, type: 'public-key' }, // RS256
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          residentKey: 'preferred',
          userVerification: 'required',
        },
        timeout: 45_000,
        attestation: 'none',
      },
    })) as PublicKeyCredential | null;

    if (!cred) {
      return {
        bound: false,
        supported: true,
        credentialId: null,
        assertionHash: null,
        attachment: null,
        error: 'Hardware authenticator ceremony was cancelled.',
      };
    }

    const rawId = new Uint8Array(cred.rawId);
    const attObj = new Uint8Array(
      (cred.response as AuthenticatorAttestationResponse).attestationObject
    );
    const assertionHash = await sha256Hex(attObj);

    return {
      bound: true,
      supported: true,
      credentialId: bytesToBase64(rawId),
      assertionHash,
      attachment: cred.authenticatorAttachment ?? 'platform',
    };
  } catch (err) {
    return {
      bound: false,
      supported: true,
      credentialId: null,
      assertionHash: null,
      attachment: null,
      error: err instanceof Error ? err.message : 'WebAuthn assertion failed.',
    };
  }
}

export function buildDetachedPkcs7(dataToSign: Uint8Array, identity: ParsedPkcs12Identity, signingTime: Date): string {
  const p7 = forge.pkcs7.createSignedData();
  let binaryContent = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < dataToSign.length; i += chunkSize) {
    binaryContent += String.fromCharCode(...dataToSign.subarray(i, i + chunkSize));
  }
  p7.content = forge.util.createBuffer(binaryContent, 'raw');
  p7.addCertificate(identity.certificate);
  p7.addSigner({
    key: identity.privateKey,
    certificate: identity.certificate,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
      { type: forge.pki.oids.messageDigest },
      { type: forge.pki.oids.signingTime, value: signingTime.toISOString() },
    ],
  });
  p7.sign({ detached: true });
  const der = forge.asn1.toDer(p7.toAsn1()).getBytes();
  return forge.util.bytesToHex(der);
}

function formatPdfDate(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(
    date.getUTCHours()
  )}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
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

function writeAsciiAt(buf: Uint8Array, offset: number, text: string): void {
  for (let i = 0; i < text.length; i++) {
    buf[offset + i] = text.charCodeAt(i);
  }
}

function extractByteRangeTarget(pdfBytes: Uint8Array): {
  bytesToSign: Uint8Array;
  contentsHexStart: number;
  contentsHexEnd: number;
} {
  // Locate the last /ByteRange placeholder we created
  let lastIdx = -1;
  let searchFrom = 0;
  while (true) {
    const idx = asciiIndexOf(pdfBytes, '/ByteRange', searchFrom);
    if (idx === -1) break;
    lastIdx = idx;
    searchFrom = idx + 10;
  }
  if (lastIdx === -1) {
    throw new Error('Could not locate PDF /ByteRange signature dictionary.');
  }

  const contentsKeyIdx = asciiIndexOf(pdfBytes, '/Contents', Math.max(0, lastIdx - 320));
  if (contentsKeyIdx === -1) {
    throw new Error('Could not locate PDF /Contents placeholder.');
  }

  const ltIdx = asciiIndexOf(pdfBytes, '<', contentsKeyIdx);
  const gtIdx = asciiIndexOf(pdfBytes, '>', ltIdx + 1);
  if (ltIdx === -1 || gtIdx === -1) {
    throw new Error('Malformed PDF /Contents hex placeholder.');
  }

  const bracketOpen = asciiIndexOf(pdfBytes, '[', lastIdx);
  const bracketClose = asciiIndexOf(pdfBytes, ']', bracketOpen + 1);
  if (bracketOpen === -1 || bracketClose === -1) {
    throw new Error('Malformed PDF /ByteRange array placeholder.');
  }

  const byteRange: [number, number, number, number] = [
    0,
    ltIdx,
    gtIdx + 1,
    pdfBytes.length - (gtIdx + 1),
  ];

  const slotLength = bracketClose - bracketOpen - 1;
  const formatted = `${byteRange[0]} ${byteRange[1]} ${byteRange[2]} ${byteRange[3]}`;
  if (formatted.length > slotLength) {
    throw new Error('PDF /ByteRange slot overflow.');
  }
  writeAsciiAt(pdfBytes, bracketOpen + 1, formatted.padEnd(slotLength, ' '));

  const part1 = pdfBytes.subarray(byteRange[0], byteRange[0] + byteRange[1]);
  const part2 = pdfBytes.subarray(byteRange[2], byteRange[2] + byteRange[3]);
  const bytesToSign = new Uint8Array(part1.length + part2.length);
  bytesToSign.set(part1, 0);
  bytesToSign.set(part2, part1.length);

  return {
    bytesToSign,
    contentsHexStart: ltIdx + 1,
    contentsHexEnd: gtIdx,
  };
}

export async function signPdfDual(options: SignPdfOptions): Promise<SignPdfResult> {
  const {
    pdfBytes,
    fileName,
    signerName,
    signerOrg,
    reason,
    keySource,
    pkcs12,
    webauthn,
    stamp,
    verifyBaseUrl,
    envelopeId,
    tsaReceipt,
    onProgress,
  } = options;

  const signingTime = new Date();
  const logId = randomId('sp', 8);

  onProgress?.('Computing SHA-256 digest of source PDF...');
  const originalDocHash = await sha256Hex(pdfBytes);

  onProgress?.('Generating classical ECDSA P-256 & post quantum ML-DSA-65 keys...');
  // 1. Classical RSA identity (either user's uploaded .p12 or fresh local self-signed)
  const rsaIdentity = pkcs12 ?? generateSelfSignedRsaIdentity(signerName, signerOrg);

  // 2. Classical WebCrypto ECDSA P-256 keypair for manifest binding
  const ecdsaPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const ecdsaPubSpki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', ecdsaPair.publicKey));
  const ecdsaPubKeyFp = await sha256Hex(ecdsaPubSpki);

  // 3. Post-Quantum ML-DSA-65 (FIPS 204 / Dilithium3) keypair with CSPRNG 32-byte seed
  const pqSeed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(pqSeed);
  const pqKeys = ml_dsa65.keygen(pqSeed);
  const pqPubKeyFp = await sha256Hex(pqKeys.publicKey);

  // Canonical signing message binding docHash, identity, timestamp, and optional WebAuthn
  const bindingPayload = JSON.stringify({
    v: 'sealproof.sig.v1',
    logId,
    originalDocHash,
    signerName,
    signerOrg,
    reason,
    signedAt: signingTime.toISOString(),
    padesCertFingerprint: rsaIdentity.fingerprintHex,
    webauthnAssertionHash: webauthn?.bound ? webauthn.assertionHash : null,
    envelopeId: envelopeId ?? null,
  });
  const bindingBytes = new TextEncoder().encode(bindingPayload);

  onProgress?.('Signing payload with ECDSA P-256 and ML-DSA-65...');
  const ecdsaSigBuffer = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    ecdsaPair.privateKey,
    bindingBytes
  );
  const ecdsaSigBytes = new Uint8Array(ecdsaSigBuffer);
  const pqSigBytes = ml_dsa65.sign(pqKeys.secretKey, bindingBytes);

  const manifest: DualProofManifest = {
    version: 'sealproof.v1',
    logId,
    fileNameLabel: fileName,
    signedAt: signingTime.toISOString(),
    originalDocHash,
    signerLabel: signerName,
    signerOrg,
    reason,
    keySource,
    classical: {
      padesSubFilter: 'adbe.pkcs7.detached',
      padesAlg: pkcs12 ? 'RSA-PKCS7-SHA256' : 'RSA-2048-PKCS7-SHA256',
      padesCertSubject: rsaIdentity.subjectCn,
      padesCertFingerprint: rsaIdentity.fingerprintHex,
      ecdsaAlg: 'ECDSA-P256-SHA256',
      ecdsaPublicKeySpkiB64: bytesToBase64(ecdsaPubSpki),
      ecdsaSignatureB64: bytesToBase64(ecdsaSigBytes),
      ecdsaPubKeyFp,
    },
    postQuantum: {
      algorithm: 'ML-DSA-65',
      standard: 'FIPS-204',
      publicKeyB64: bytesToBase64(pqKeys.publicKey),
      signatureB64: bytesToBase64(pqSigBytes),
      pubKeyFp: pqPubKeyFp,
    },
    webauthn: {
      bound: Boolean(webauthn?.bound),
      credentialId: webauthn?.bound ? webauthn.credentialId : null,
      assertionHash: webauthn?.bound ? webauthn.assertionHash : null,
      attachment: webauthn?.bound ? webauthn.attachment : null,
    },
    tsa: tsaReceipt ?? null,
    envelopeId: envelopeId ?? null,
  };

  onProgress?.('Embedding visible seal, QR verification code, and PDF signature dictionary...');
  const verifyUrl = `${verifyBaseUrl.replace(/\/$/, '')}/verify/${logId}`;
  const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
    margin: 1,
    width: 192,
    color: { dark: '#000000', light: '#FFFFFF' },
  });

  if (pkcs12?.isExpired) {
    throw new Error('Selected PKCS#12 certificate has expired and cannot be used for signing.');
  }
  if (pkcs12?.isNotYetValid) {
    throw new Error('Selected PKCS#12 certificate is not yet valid.');
  }
  if (pkcs12 && !pkcs12.hasDigitalSignatureUsage) {
    throw new Error('Selected PKCS#12 certificate lacks digitalSignature / nonRepudiation keyUsage.');
  }

  const pdfDoc = await PDFDocument.load(pdfBytes);
  if (pdfDoc.isEncrypted) {
    throw new Error('Encrypted/password-protected PDFs must be decrypted before cryptographic signing.');
  }
  pdfDoc.setTitle(pdfDoc.getTitle() ?? fileName);
  pdfDoc.setProducer('SealProof Hybrid Cryptographic Signer (PAdES + ML-DSA-65)');
  pdfDoc.setModificationDate(signingTime);

  const pages = pdfDoc.getPages();
  const safePageIdx = Math.min(Math.max(0, stamp.pageIndex), pages.length - 1);
  const page = pages[safePageIdx];
  const { width, height } = page.getSize();

  if (stamp.corner !== 'none') {
    const fontRegular = await pdfDoc.embedFont(StandardFonts.Helvetica);
    const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
    const qrBytes = base64ToBytes(qrDataUrl.split(',')[1] ?? '');
    const qrImage = await pdfDoc.embedPng(qrBytes);

    const boxW = 248;
    const boxH = 74;
    const margin = 24;
    const x = stamp.corner === 'bottom-left' ? margin : width - boxW - margin;
    const y = stamp.corner === 'top-right' ? height - boxH - margin : margin;

    page.drawRectangle({
      x,
      y,
      width: boxW,
      height: boxH,
      color: rgb(0.98, 0.98, 0.98),
      borderColor: rgb(0.15, 0.15, 0.15),
      borderWidth: 1,
    });
    page.drawImage(qrImage, { x: x + 6, y: y + 6, width: 62, height: 62 });

    const textX = x + 76;
    page.drawText('CRYPTOGRAPHICALLY SEALED', {
      x: textX,
      y: y + 57,
      size: 7.0,
      font: fontBold,
      color: rgb(0.08, 0.08, 0.08),
    });
    page.drawText(signerName.slice(0, 30), {
      x: textX,
      y: y + 45,
      size: 9,
      font: fontBold,
      color: rgb(0, 0, 0),
    });
    if (signerOrg) {
      page.drawText(signerOrg.slice(0, 32), {
        x: textX,
        y: y + 34,
        size: 7,
        font: fontRegular,
        color: rgb(0.32, 0.32, 0.32),
      });
    }
    page.drawText(
      rsaIdentity.isSelfSigned ? 'Self-signed integrity seal' : 'CA-issued PKCS#7 + ML-DSA-65',
      {
        x: textX,
        y: y + 22,
        size: 6.2,
        font: fontRegular,
        color: rgb(0.2, 0.2, 0.2),
      }
    );
    page.drawText(`SHA256: ${originalDocHash.slice(0, 18)}...`, {
      x: textX,
      y: y + 12,
      size: 6,
      font: fontRegular,
      color: rgb(0.4, 0.4, 0.4),
    });
    page.drawText(signingTime.toISOString().replace('T', ' ').slice(0, 19) + ' UTC', {
      x: textX,
      y: y + 4,
      size: 5.8,
      font: fontRegular,
      color: rgb(0.45, 0.45, 0.45),
    });
  }

  // Embed manifest JSON inside PDF EmbeddedFiles
  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest, null, 2));
  await pdfDoc.attach(manifestBytes, MANIFEST_ATTACHMENT_NAME, {
    mimeType: 'application/json',
    description: 'SealProof dual classical and post quantum cryptographic proof manifest',
    creationDate: signingTime,
    modificationDate: signingTime,
  });

  // Also store compact binding JSON in Subject metadata for fast inspection fallback
  pdfDoc.setSubject(`SealProof:${logId}|SHA256:${originalDocHash.slice(0, 16)}`);

  // Create real AcroForm /Sig dictionary with /ByteRange and /Contents placeholders
  const placeholderHex = '0'.repeat(SIGNATURE_PLACEHOLDER_BYTES * 2);
  const sigDict = pdfDoc.context.obj({
    Type: 'Sig',
    Filter: 'Adobe.PPKLite',
    SubFilter: 'adbe.pkcs7.detached',
    ByteRange: [
      PDFNumber.of(0),
      PDFNumber.of(1000000000),
      PDFNumber.of(1000000000),
      PDFNumber.of(1000000000),
    ],
    Contents: PDFHexString.of(placeholderHex),
    Reason: PDFString.of(reason || 'Cryptographically signed with SealProof'),
    M: PDFString.of(formatPdfDate(signingTime)),
    Name: PDFString.of(signerName),
  });
  const sigDictRef = pdfDoc.context.register(sigDict);

  const widgetDict = pdfDoc.context.obj({
    Type: 'Annot',
    Subtype: 'Widget',
    FT: 'Sig',
    Rect: [0, 0, 0, 0],
    V: sigDictRef,
    T: PDFString.of(`SealProof_${logId}`),
    F: 4,
    P: page.ref,
  });
  const widgetRef = pdfDoc.context.register(widgetDict);

  let annots = page.node.lookup(PDFName.of('Annots'));
  if (!(annots instanceof PDFArray)) {
    annots = pdfDoc.context.obj([]);
    page.node.set(PDFName.of('Annots'), annots);
  }
  (annots as PDFArray).push(widgetRef);

  const existingAcroForm = pdfDoc.catalog.lookup(PDFName.of('AcroForm'));
  if (existingAcroForm instanceof PDFDict) {
    let fields = existingAcroForm.lookup(PDFName.of('Fields'));
    if (!(fields instanceof PDFArray)) {
      fields = pdfDoc.context.obj([]);
      existingAcroForm.set(PDFName.of('Fields'), fields);
    }
    (fields as PDFArray).push(widgetRef);
    existingAcroForm.set(PDFName.of('SigFlags'), PDFNumber.of(3));
  } else {
    const acroForm = pdfDoc.context.obj({
      Fields: [widgetRef] as PDFRef[],
      SigFlags: 3,
    });
    pdfDoc.catalog.set(PDFName.of('AcroForm'), pdfDoc.context.register(acroForm));
  }

  // Save with useObjectStreams: false so /ByteRange and /Contents are plain ASCII
  const rawSaved = await pdfDoc.save({ useObjectStreams: false });
  const mutablePdf = new Uint8Array(rawSaved);

  onProgress?.('Computing detached PKCS#7 CMS signature over PDF ByteRange...');
  const { bytesToSign, contentsHexStart, contentsHexEnd } = extractByteRangeTarget(mutablePdf);
  const pkcs7Hex = buildDetachedPkcs7(bytesToSign, rsaIdentity, signingTime);

  const availableHexChars = contentsHexEnd - contentsHexStart;
  if (pkcs7Hex.length > availableHexChars) {
    throw new Error(
      `PKCS#7 signature (${pkcs7Hex.length} hex chars) exceeded placeholder (${availableHexChars} chars).`
    );
  }
  writeAsciiAt(mutablePdf, contentsHexStart, pkcs7Hex.toUpperCase().padEnd(availableHexChars, '0'));

  const signedPdfSha256 = await sha256Hex(mutablePdf);
  const classicalSigHash = await sha256Hex(new TextEncoder().encode(pkcs7Hex.toLowerCase()));
  const pqSigHash = await sha256Hex(pqSigBytes);

  return {
    signedPdfBytes: mutablePdf,
    signedPdfSha256,
    originalDocHash,
    classicalAlg: manifest.classical.padesAlg,
    classicalSigHash,
    classicalPubKeyFp: shortFingerprint(rsaIdentity.fingerprintHex, 20),
    pqAlg: 'ML-DSA-65',
    pqSigHash,
    pqPubKeyFp: shortFingerprint(pqPubKeyFp, 20),
    logId,
    qrDataUrl,
    manifest,
  };
}
