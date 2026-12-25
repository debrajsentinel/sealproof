import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  CheckCircle,
  Copy,
  DownloadSimple,
  Fingerprint,
  IdentificationCard,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import { sha256Hex, truncateMiddle } from '../lib/crypto/hex';
import { bindWebAuthnAssertion, type WebAuthnBinding } from '../lib/crypto/pdfEngine';
import { ESP_PROVIDERS, type EsignAuthMode, type EspProviderId } from '../lib/crypto/aadhaarEsign';

export function EsignPage() {
  const [pdfName, setPdfName] = useState('');
  const [docHash, setDocHash] = useState('');
  const [docInfo, setDocInfo] = useState('');
  const [espProvider, setEspProvider] = useState<EspProviderId>('cdac');
  const [authMode, setAuthMode] = useState<EsignAuthMode>('1');
  const [consent, setConsent] = useState(false);

  const [mode, setMode] = useState<'live_asp_configured' | 'spec_ready_sandbox'>('spec_ready_sandbox');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [xmlResult, setXmlResult] = useState<{
    txnId: string;
    xml: string;
    xmlSha256: string;
    notice: string;
    esp: { name: string; endpointTemplate: string };
  } | null>(null);
  const [copied, setCopied] = useState(false);

  // Device Biometric quick-enroll tester
  const [bioSupported, setBioSupported] = useState<boolean | null>(null);
  const [bioStatus, setBioStatus] = useState<WebAuthnBinding | null>(null);
  const [bioBusy, setBioBusy] = useState(false);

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

  const copyXml = async () => {
    if (!xmlResult) return;
    await navigator.clipboard.writeText(xmlResult.xml).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const downloadXml = () => {
    if (!xmlResult) return;
    const blob = new Blob([xmlResult.xml], { type: 'application/xml' });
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

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Aadhaar eSign &amp; device biometric hub
        </p>
        <h1 className="heading-2 text-white">CCA eSign 2.1 bridge and hardware biometric sign</h1>
        <p className="body-3 text-[#B3B3B3]">
          Generate standards compliant hash only Aadhaar eSign v2.1 XML requests for licensed Indian ESP gateways, or verify your device biometric authenticator (Fingerprint, Face ID, Windows Hello) locally.
        </p>
      </div>

      {/* Honest compliance notice */}
      <div className="surface-card p-5 border-[#313131] flex items-start gap-3">
        <IdentificationCard size={22} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-1">
          <p className="title-4 text-white">
            Gateway status:{' '}
            <span className="font-mono">
              {mode === 'live_asp_configured' ? 'ASP ID configured' : 'Spec ready sandbox (no paid ASP key attached)'}
            </span>
          </p>
          <p className="caption-2 text-[#B3B3B3]">
            SealProof never collects or stores Aadhaar numbers, VIDs, or raw PDF files. For legally binding statutory Aadhaar eSign, attach your registered CCA ASP credentials to redirect holders to a licensed ESP (C-DAC, Protean NSDL, eMudhra, or Capricorn) for OTP, fingerprint, or iris authentication.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <form onSubmit={handleGenerateXml} className="lg:col-span-7 surface-card p-6 space-y-5">
          <h2 className="title-2 text-white">Build CCA eSign v2.1 XML request</h2>

          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Select PDF to compute SHA-256 locally (zero upload)</span>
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

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="space-y-2 block">
              <span className="caption-3 text-[#B3B3B3]">Licensed ESP provider</span>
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
              <span className="caption-3 text-[#B3B3B3]">Aadhaar AuthMode</span>
              <select
                value={authMode}
                onChange={(e) => setAuthMode(e.target.value as EsignAuthMode)}
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
              >
                <option value="1">1 — Aadhaar OTP</option>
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
              I consent to generate a hash only CCA eSign 2.1 XML envelope. I understand my Aadhaar number is never entered on SealProof and must only be entered on a licensed ESP portal.
            </span>
          </label>

          {error && (
            <div role="alert" className="rounded-xl bg-[#1F1F1F] border border-white/40 p-3 flex items-start gap-2">
              <WarningCircle size={16} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
              <p className="caption-2 text-white">{error}</p>
            </div>
          )}

          <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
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
                <div className="flex gap-2">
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
              <p className="caption-5 text-[#8A8A8A]">
                Target ESP: {xmlResult.esp.name} · XML SHA-256: <span className="font-mono">{truncateMiddle(xmlResult.xmlSha256, 10, 8)}</span>
              </p>
              <p className="caption-5 text-[#8A8A8A]">{xmlResult.notice}</p>
            </div>
          )}
        </form>

        {/* Device Biometric Hardware Panel */}
        <aside className="lg:col-span-5 space-y-6">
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

          <div className="surface-card p-6 space-y-3">
            <h3 className="title-3 text-white">Why this beats other PDF apps</h3>
            <ul className="space-y-2 body-6 text-[#8A8A8A]">
              <li>Zero Aadhaar number storage or logging on our server.</li>
              <li>Real CCA India eSign 2.1 XML structure ready for ASP XMLDSig.</li>
              <li>Hardware biometric sign works offline on Android, iOS, and desktop.</li>
              <li>Dual classical PAdES plus post quantum ML-DSA-65 proof option.</li>
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
