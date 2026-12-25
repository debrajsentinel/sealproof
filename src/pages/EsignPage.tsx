import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  Certificate,
  CheckCircle,
  Copy,
  DownloadSimple,
  Fingerprint,
  IdentificationCard,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import { bytesToBase64, sha256Hex, truncateMiddle } from '../lib/crypto/hex';
import { bindWebAuthnAssertion, type WebAuthnBinding } from '../lib/crypto/pdfEngine';
import { ESP_PROVIDERS, type EsignAuthMode, type EspProviderId } from '../lib/crypto/aadhaarEsign';
import { generateReusablePkcs12Bundle, type GeneratedCertificateBundle } from '../lib/crypto/certExport';

export function EsignPage() {
  const [pdfName, setPdfName] = useState('');
  const [docHash, setDocHash] = useState('');
  const [docInfo, setDocInfo] = useState('');
  const [espProvider, setEspProvider] = useState<EspProviderId>('cdac');
  const [authMode, setAuthMode] = useState<EsignAuthMode>('1');
  const [consent, setConsent] = useState(false);

  const [mode, setMode] = useState<'asp_id_supplied_unsigned_xml' | 'spec_ready_sandbox'>('spec_ready_sandbox');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [xmlResult, setXmlResult] = useState<{
    txnId: string;
    xml: string;
    xmlSha256: string;
    notice: string;
    esp: { name: string; endpointTemplate: string };
  } | null>(null);
  const [signedXmlSig, setSignedXmlSig] = useState<{ alg: string; pubFp: string; sigB64: string } | null>(null);
  const [copied, setCopied] = useState(false);

  // Device Biometric quick-enroll tester
  const [bioSupported, setBioSupported] = useState<boolean | null>(null);
  const [bioStatus, setBioStatus] = useState<WebAuthnBinding | null>(null);
  const [bioBusy, setBioBusy] = useState(false);

  // Free Reusable Digital ID (.p12 + .pem) Generator
  const [certName, setCertName] = useState('');
  const [certOrg, setCertOrg] = useState('');
  const [certEmail, setCertEmail] = useState('');
  const [certPass, setCertPass] = useState('');
  const [certBusy, setCertBusy] = useState(false);
  const [certError, setCertError] = useState('');
  const [certBundle, setCertBundle] = useState<GeneratedCertificateBundle | null>(null);

  useEffect(() => {
    setBioSupported(typeof window !== 'undefined' && 'PublicKeyCredential' in window);
    api
      .esignProviders()
      .then((res) => setMode(res.mode))
      .catch(() => {});
  }, []);

  const handleFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError('');
    setXmlResult(null);
    setSignedXmlSig(null);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hash = await sha256Hex(bytes);
    setPdfName(file.name);
    setDocHash(hash);
    if (!docInfo.trim()) setDocInfo(file.name.replace(/\.pdf$/i, '').slice(0, 60));
  };

  const handleGenerateXml = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setXmlResult(null);
    setSignedXmlSig(null);
    if (!/^[a-f0-9]{64}$/.test(docHash.trim().toLowerCase())) {
      setError('Select a PDF first or provide a valid 64 character SHA-256 document hash.');
      return;
    }
    if (!consent) {
      setError('Confirm explicit consent to generate a CCA eSign 2.1 request envelope.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.createEsignRequest({
        docHash: docHash.trim().toLowerCase(),
        docInfo: docInfo.trim() || 'PDF Document',
        espProvider,
        authMode,
        consentAccepted: true,
      });
      setXmlResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate eSign XML.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSignXmlLocally = async () => {
    if (!xmlResult) return;
    const pair = await window.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const xmlBytes = new TextEncoder().encode(xmlResult.xml);
    const sig = new Uint8Array(
      await window.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, xmlBytes)
    );
    const spki = new Uint8Array(await window.crypto.subtle.exportKey('spki', pair.publicKey));
    const pubFp = await sha256Hex(spki);
    setSignedXmlSig({
      alg: 'ECDSA-P256-SHA256 (Local XML Proof)',
      pubFp,
      sigB64: bytesToBase64(sig),
    });
  };

  const copyXml = async () => {
    if (!xmlResult) return;
    await navigator.clipboard.writeText(xmlResult.xml).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const downloadXml = () => {
    if (!xmlResult) return;
    const payload = signedXmlSig
      ? xmlResult.xml.replace(
          '</Esign>',
          `  <SealProofLocalSignature algorithm="${signedXmlSig.alg}" keyFingerprint="${signedXmlSig.pubFp}">${signedXmlSig.sigB64}</SealProofLocalSignature>\n</Esign>`
        )
      : xmlResult.xml;
    const blob = new Blob([payload], { type: 'application/xml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${xmlResult.txnId}.esign-2.1.xml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestBiometric = async () => {
    setBioBusy(true);
    setError('');
    try {
      const targetHash = docHash || (await sha256Hex('sealproof-biometric-probe'));
      const bound = await bindWebAuthnAssertion(targetHash, 'SealProof Device Owner');
      setBioStatus(bound);
    } finally {
      setBioBusy(false);
    }
  };

  const handleMintCert = async (e: FormEvent) => {
    e.preventDefault();
    setCertError('');
    setCertBundle(null);
    if (!certName.trim()) {
      setCertError('Enter your full name for the certificate subject.');
      return;
    }
    if (certPass.length < 6) {
      setCertError('Choose a password of at least 6 characters to protect your .p12 file.');
      return;
    }
    setCertBusy(true);
    try {
      // Allow UI to paint loading state before RSA-2048 keygen
      await new Promise((resolve) => window.setTimeout(resolve, 40));
      const bundle = generateReusablePkcs12Bundle({
        commonName: certName.trim(),
        organization: certOrg.trim(),
        email: certEmail.trim(),
        password: certPass,
        validityYears: 2,
      });
      setCertBundle(bundle);
    } catch (err) {
      setCertError(err instanceof Error ? err.message : 'Certificate generation failed.');
    } finally {
      setCertBusy(false);
    }
  };

  const downloadP12 = () => {
    if (!certBundle) return;
    const copy = new Uint8Array(certBundle.pkcs12Bytes.byteLength);
    copy.set(certBundle.pkcs12Bytes);
    const url = URL.createObjectURL(new Blob([copy.buffer], { type: 'application/x-pkcs12' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${certBundle.commonName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.sealproof.p12`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadPem = () => {
    if (!certBundle) return;
    const url = URL.createObjectURL(new Blob([certBundle.publicCertPem], { type: 'application/x-pem-file' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${certBundle.commonName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.public.pem`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Free digital ID, biometrics &amp; eSign bridge
        </p>
        <h1 className="heading-2 text-white">Zero cost digital signing tools</h1>
        <p className="body-3 text-[#B3B3B3]">
          Mint your own reusable PKCS#12 certificate for free, bind device biometrics (Fingerprint, Face ID, Windows Hello), or generate and locally sign CCA India eSign 2.1 XML requests without paying for an ASP license.
        </p>
      </div>

      {/* 3 Free Paths */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="surface-card p-5 space-y-2">
          <p className="caption-4 font-mono text-[#8A8A8A]">100% Free Forever</p>
          <h2 className="title-3 text-white">Reusable .p12 + .pem ID</h2>
          <p className="caption-2 text-[#B3B3B3]">
            Create a password protected certificate below. Reuse it in SealProof, Adobe Acrobat, Foxit, and LibreOffice. Share only the .pem file so recipients can trust your seal.
          </p>
        </div>
        <div className="surface-card p-5 space-y-2">
          <p className="caption-4 font-mono text-[#8A8A8A]">100% Free Hardware</p>
          <h2 className="title-3 text-white">Device Biometric Sign</h2>
          <p className="caption-2 text-[#B3B3B3]">
            Bind your Android fingerprint, iPhone Face ID, or laptop Windows Hello directly to any PDF digest via WebAuthn with zero cloud fees.
          </p>
        </div>
        <div className="surface-card p-5 space-y-2">
          <p className="caption-4 font-mono text-[#8A8A8A]">Zero Paid ASP Needed</p>
          <h2 className="title-3 text-white">CCA eSign 2.1 XML Prep</h2>
          <p className="caption-2 text-[#B3B3B3]">
            Build and locally sign real CCA eSign v2.1 XML envelopes using hashes only. Never stores Aadhaar numbers; ready whenever you connect a licensed ESP later.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Free Reusable Certificate Studio */}
        <form onSubmit={handleMintCert} className="lg:col-span-6 surface-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-white">
            <Certificate size={20} weight="regular" aria-hidden="true" />
            <h2 className="title-2">Free Digital ID generator (.p12 + .pem)</h2>
          </div>
          <p className="caption-2 text-[#8A8A8A]">
            Generates an RSA 2048 X.509 certificate strictly inside browser memory. Your private key and password never touch any server.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="space-y-1 block">
              <span className="caption-3 text-[#B3B3B3]">Full name</span>
              <input
                type="text"
                required
                value={certName}
                onChange={(e) => setCertName(e.target.value)}
                placeholder="Debraj Dutta"
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
              />
            </label>
            <label className="space-y-1 block">
              <span className="caption-3 text-[#B3B3B3]">Organization (optional)</span>
              <input
                type="text"
                value={certOrg}
                onChange={(e) => setCertOrg(e.target.value)}
                placeholder="Independent"
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="space-y-1 block">
              <span className="caption-3 text-[#B3B3B3]">Email (optional)</span>
              <input
                type="email"
                value={certEmail}
                onChange={(e) => setCertEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
              />
            </label>
            <label className="space-y-1 block">
              <span className="caption-3 text-[#B3B3B3]">.p12 archive password</span>
              <input
                type="password"
                required
                minLength={6}
                value={certPass}
                onChange={(e) => setCertPass(e.target.value)}
                placeholder="Minimum 6 characters"
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
              />
            </label>
          </div>

          {certError && <p role="alert" className="caption-2 text-white">{certError}</p>}

          <button type="submit" disabled={certBusy} className="btn-primary w-full py-3">
            <Certificate size={16} weight="regular" aria-hidden="true" />
            <span>{certBusy ? 'Generating RSA 2048 certificate...' : 'Generate free .p12 & .pem certificate'}</span>
          </button>

          {certBundle && (
            <div className="bg-[#000000] border border-[#313131] rounded-xl p-4 space-y-3">
              <p className="title-4 text-white inline-flex items-center gap-2">
                <CheckCircle size={16} weight="regular" aria-hidden="true" />
                <span>Certificate ready (valid 2 years)</span>
              </p>
              <p className="caption-5 font-mono text-[#8A8A8A] break-all">
                SHA-256 FP: {certBundle.fingerprintHex}
              </p>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={downloadP12} className="btn-primary">
                  <DownloadSimple size={14} weight="regular" aria-hidden="true" />
                  <span>Download .p12 (Private)</span>
                </button>
                <button type="button" onClick={downloadPem} className="btn-secondary">
                  <DownloadSimple size={14} weight="regular" aria-hidden="true" />
                  <span>Download .pem (Public)</span>
                </button>
              </div>
              <p className="caption-5 text-[#8A8A8A]">
                Keep the .p12 private and reuse it inside Sign PDF → PKCS#12 cert. Share only the .pem file with recipients so desktop readers can trust your key.
              </p>
            </div>
          )}
        </form>

        {/* Device Biometric Hardware Panel */}
        <div className="lg:col-span-6 space-y-6">
          <div className="surface-card p-6 space-y-4">
            <div className="flex items-center gap-2 text-white">
              <Fingerprint size={20} weight="regular" aria-hidden="true" />
              <h2 className="title-2">Device biometric sign (Passkey)</h2>
            </div>
            <p className="body-6 text-[#B3B3B3]">
              Bind your phone or laptop biometric chip (Android fingerprint, iPhone Face ID, or Windows Hello) directly to the PDF SHA-256 digest via hardware backed WebAuthn.
            </p>
            <p className="caption-4 font-mono text-[#8A8A8A]">
              WebAuthn hardware support:{' '}
              <span className="text-white">
                {bioSupported === null ? 'Checking...' : bioSupported ? 'Available' : 'Unavailable'}
              </span>
            </p>
            <button
              type="button"
              onClick={handleTestBiometric}
              disabled={bioBusy || bioSupported === false}
              className="btn-secondary w-full py-3"
            >
              <Fingerprint size={16} weight="regular" aria-hidden="true" />
              <span>{bioBusy ? 'Waiting for biometric sensor...' : 'Test biometric hardware binding'}</span>
            </button>

            {bioStatus && (
              <div className="bg-[#000000] border border-[#272727] rounded-xl p-3 space-y-1 caption-4">
                <p className="text-white font-semibold">
                  {bioStatus.bound ? 'Biometric assertion bound' : 'Biometric ceremony not completed'}
                </p>
                {bioStatus.bound ? (
                  <p className="font-mono text-[#8A8A8A] break-all">
                    {bioStatus.attachment} · {truncateMiddle(bioStatus.assertionHash ?? '', 12, 10)}
                  </p>
                ) : (
                  <p className="text-[#8A8A8A]">{bioStatus.error}</p>
                )}
              </div>
            )}
          </div>

          <div className="surface-card p-5 border-[#313131] flex items-start gap-3">
            <IdentificationCard size={20} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1">
              <p className="title-4 text-white">
                Aadhaar eSign mode:{' '}
                <span className="font-mono">
                  {mode === 'asp_id_supplied_unsigned_xml' ? 'ASP ID set (unsigned XML)' : 'Free preview sandbox'}
                </span>
              </p>
              <p className="caption-2 text-[#8A8A8A]">
                No paid CCA ASP license is required to build and locally sign CCA eSign 2.1 XML envelopes below. Aadhaar numbers are never requested or stored.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Free CCA eSign 2.1 XML Builder + Local ECDSA XML Signer */}
      <form onSubmit={handleGenerateXml} className="surface-card p-6 space-y-5">
        <h2 className="title-2 text-white">Free CCA eSign v2.1 XML builder &amp; local signer</h2>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Select PDF to hash locally (zero upload)</span>
            <input
              type="file"
              accept="application/pdf,.pdf"
              onChange={handleFile}
              className="block w-full caption-2 text-[#B3B3B3]"
            />
            {pdfName && (
              <p className="caption-4 font-mono text-[#8A8A8A]">
                {pdfName} · {truncateMiddle(docHash, 14, 12)}
              </p>
            )}
          </label>
          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Document description (docInfo)</span>
            <input
              type="text"
              required
              value={docInfo}
              onChange={(e) => setDocInfo(e.target.value)}
              placeholder="Rental Agreement"
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252]"
            />
          </label>
        </div>

        <label className="space-y-2 block">
          <span className="caption-3 text-[#B3B3B3]">Document SHA-256 hash</span>
          <input
            type="text"
            required
            value={docHash}
            onChange={(e) => setDocHash(e.target.value)}
            placeholder="64 hex characters"
            className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 font-mono text-white placeholder:text-[#525252]"
          />
        </label>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">ESP profile (CCA 2.1 format)</span>
            <select
              value={espProvider}
              onChange={(e) => setEspProvider(e.target.value as EspProviderId)}
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
            >
              {ESP_PROVIDERS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>

          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">AuthMode</span>
            <select
              value={authMode}
              onChange={(e) => setAuthMode(e.target.value as EsignAuthMode)}
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
            >
              <option value="1">1 — OTP</option>
              <option value="2">2 — Biometric fingerprint</option>
              <option value="3">3 — Biometric iris scan</option>
            </select>
          </label>
        </div>

        <label className="flex items-start gap-3 cursor-pointer">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => setConsent(e.target.checked)}
            className="mt-1 accent-white"
          />
          <span className="caption-2 text-[#B3B3B3]">
            I consent to generate a hash only CCA eSign 2.1 XML envelope. My Aadhaar number is never requested or stored on SealProof.
          </span>
        </label>

        {error && (
          <div role="alert" className="rounded-xl bg-[#1F1F1F] border border-white/40 p-3 flex items-start gap-2">
            <WarningCircle size={16} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
            <p className="caption-2 text-white">{error}</p>
          </div>
        )}

        <button type="submit" disabled={submitting} className="btn-primary py-3 px-6">
          <ShieldCheck size={16} weight="regular" aria-hidden="true" />
          <span>{submitting ? 'Generating XML...' : 'Generate CCA eSign 2.1 XML'}</span>
        </button>

        {xmlResult && (
          <div className="bg-[#000000] border border-[#313131] rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="title-4 text-white inline-flex items-center gap-2">
                <CheckCircle size={16} weight="regular" aria-hidden="true" />
                <span>{xmlResult.txnId}</span>
              </p>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={handleSignXmlLocally} className="btn-secondary">
                  Sign XML locally (Free ECDSA)
                </button>
                <button type="button" onClick={copyXml} className="btn-secondary">
                  <Copy size={14} weight="regular" aria-hidden="true" />
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
                <button type="button" onClick={downloadXml} className="btn-primary">
                  <DownloadSimple size={14} weight="regular" aria-hidden="true" />
                  <span>Download XML</span>
                </button>
              </div>
            </div>
            <pre className="caption-5 font-mono text-[#B3B3B3] overflow-x-auto whitespace-pre-wrap break-all">
              {xmlResult.xml}
            </pre>
            {signedXmlSig && (
              <p className="caption-5 font-mono text-white break-all">
                Locally signed ({signedXmlSig.alg}) · Key FP: {truncateMiddle(signedXmlSig.pubFp, 12, 10)}
              </p>
            )}
            <p className="caption-5 text-[#8A8A8A]">{xmlResult.notice}</p>
          </div>
        )}
      </form>
    </div>
  );
}
