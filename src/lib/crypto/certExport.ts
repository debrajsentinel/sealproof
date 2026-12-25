import forge from 'node-forge';
import { bytesToHex } from './hex';

export interface GeneratedCertificateBundle {
  commonName: string;
  organization: string;
  email: string;
  fingerprintHex: string;
  validFrom: string;
  validTo: string;
  publicCertPem: string;
  pkcs12Bytes: Uint8Array;
}

/**
 * Generates a 100% free, reusable RSA-2048 X.509 certificate and password-protected PKCS#12 (.p12)
 * archive entirely in local browser RAM. Usable in SealProof, Adobe Acrobat, LibreOffice, and Foxit.
 */
export function generateReusablePkcs12Bundle(params: {
  commonName: string;
  organization?: string;
  email?: string;
  password: string;
  validityYears?: number;
}): GeneratedCertificateBundle {
  const cn = params.commonName.trim() || 'SealProof User';
  const org = params.organization?.trim() || 'Independent Signer';
  const email = params.email?.trim() || '';
  const years = Math.min(Math.max(1, params.validityYears ?? 2), 5);

  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: -1 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;

  const serialBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(serialBytes);
  cert.serialNumber = bytesToHex(serialBytes);

  const now = new Date();
  const expiry = new Date(now.getTime() + years * 365 * 24 * 60 * 60 * 1000);
  cert.validity.notBefore = new Date(now.getTime() - 60_000);
  cert.validity.notAfter = expiry;

  const attrs: forge.pki.CertificateField[] = [
    { name: 'commonName', value: cn },
    { name: 'organizationName', value: org },
  ];
  if (email) {
    attrs.push({ name: 'emailAddress', value: email });
  }
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    // End-entity signing certificate (cA: false — NOT a certificate authority!)
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, nonRepudiation: true },
    { name: 'extKeyUsage', emailProtection: true, clientAuth: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());

  const certDer = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fingerprintHex = forge.md.sha256.create().update(certDer).digest().toHex();
  const publicCertPem = forge.pki.certificateToPem(cert);

  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, [cert], params.password, {
    algorithm: '3des',
    friendlyName: cn,
  });
  const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
  const pkcs12Bytes = new Uint8Array(p12Der.length);
  for (let i = 0; i < p12Der.length; i++) {
    pkcs12Bytes[i] = p12Der.charCodeAt(i);
  }

  return {
    commonName: cn,
    organization: org,
    email,
    fingerprintHex,
    validFrom: cert.validity.notBefore.toISOString(),
    validTo: cert.validity.notAfter.toISOString(),
    publicCertPem,
    pkcs12Bytes,
  };
}
