import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  CheckCircle,
  DownloadSimple,
  FilePdf,
  Fingerprint,
  Key,
  LockKey,
  ShieldCheck,
  UploadSimple,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import { sha256Hex, truncateMiddle } from '../lib/crypto/hex';
import {
  bindWebAuthnAssertion,
  parsePkcs12Buffer,
  signPdfDual,
  type ParsedPkcs12Identity,
  type SignPdfResult,
  type StampPosition,
  type WebAuthnBinding,
} from '../lib/crypto/pdfEngine';
import { generateAuditCertificatePdf } from '../lib/crypto/auditPdf';
import { PDFDocument } from 'pdf-lib';
import type { EnvelopeRecord, TransparencyLogEntry } from '../shared/schemas';

export function SignPage() {
  const [searchParams] = useSearchParams();
  const envelopeParam = searchParams.get('envelope');
  const inviteTokenParam = searchParams.get('token');

  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [pdfBytes, setPdfBytes] = useState<Uint8Array | null>(null);
  const [docHash, setDocHash] = useState<string>('');

  const [signerName, setSignerName] = useState(() =>
    typeof window !== 'undefined' ? window.localStorage.getItem('sealproof_signer_name') ?? '' : ''
  );
  const [signerOrg, setSignerOrg] = useState(() =>
    typeof window !== 'undefined' ? window.localStorage.getItem('sealproof_signer_org') ?? '' : ''
  );
  const [pdfMeta, setPdfMeta] = useState<{ pageCount: number; widthPt: number; heightPt: number; hasExistingSig: boolean } | null>(null);
  const [batchFiles, setBatchFiles] = useState<File[]>([]);
  const [batchBusy, setBatchBusy] = useState(false);
  const [batchSummary, setBatchSummary] = useState<Array<{ name: string; logId: string; hash: string }>>([]);
  const [reason, setReason] = useState('Approved and executed');
  const [keySource, setKeySource] = useState<'ephemeral_dual' | 'pkcs12_upload' | 'webauthn_hybrid'>('ephemeral_dual');
  const [corner, setCorner] = useState<StampPosition['corner']>('bottom-right');
  const [pageIndex, setPageIndex] = useState(0);
  const [anchorToLog, setAnchorToLog] = useState(true);

  // PKCS#12 state
  const [p12File, setP12File] = useState<File | null>(null);
  const [p12Password, setP12Password] = useState('');
  const [parsedP12, setParsedP12] = useState<ParsedPkcs12Identity | null>(null);
  const [p12Error, setP12Error] = useState('');

  // WebAuthn state
  const [webauthnState, setWebauthnState] = useState<WebAuthnBinding | null>(null);

  // Envelope context
  const [inviteInfo, setInviteInfo] = useState<{
    envelope: EnvelopeRecord;
    signer: { name: string; role: string; status: string };
  } | null>(null);

  const [stage, setStage] = useState('');
  const [isSigning, setIsSigning] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SignPdfResult | null>(null);
  const [anchoredEntry, setAnchoredEntry] = useState<TransparencyLogEntry | null>(null);
  const [anchorWarning, setAnchorWarning] = useState('');

  useEffect(() => {
    if (!inviteTokenParam) return;
    api
      .resolveInvite(inviteTokenParam)
      .then((res) => {
        setInviteInfo(res);
        setSignerName(res.signer.name);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Unable to resolve signing invite.');
      });
  }, [inviteTokenParam]);

  const handlePdfUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError('');
    setResult(null);
    setAnchoredEntry(null);
    if (file.type !== 'application/pdf' && !file.name.toLowerCase().endsWith('.pdf')) {
      setError('Please select a valid PDF document.');
      return;
    }
    if (file.size > 25 * 1024 * 1024) {
      setError('File exceeds the 25 MB browser memory guard.');
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    const hash = await sha256Hex(buf);
    setPdfFile(file);
    setPdfBytes(buf);
    setDocHash(hash);
    try {
      const parsed = await PDFDocument.load(buf, { ignoreEncryption: true });
      const first = parsed.getPage(0);
      const { width, height } = first.getSize();
      const rawText = new TextDecoder('latin1').decode(buf.subarray(0, Math.min(buf.length, 65536)));
      setPdfMeta({
        pageCount: parsed.getPageCount(),
        widthPt: Math.round(width),
        heightPt: Math.round(height),
        hasExistingSig: rawText.includes('/ByteRange'),
      });
    } catch {
      setPdfMeta(null);
    }
  };

  const handleUnlockP12 = async () => {
    setP12Error('');
    setParsedP12(null);
    if (!p12File) {
      setP12Error('Select a .p12 or .pfx archive first.');
      return;
    }
    try {
      const bytes = new Uint8Array(await p12File.arrayBuffer());
      const identity = parsePkcs12Buffer(bytes, p12Password);
      setParsedP12(identity);
      if (!signerName.trim()) setSignerName(identity.subjectCn);
      if (!signerOrg.trim() && identity.subjectOrg) setSignerOrg(identity.subjectOrg);
    } catch (err) {
      setP12Error(err instanceof Error ? err.message : 'Could not unlock PKCS#12 archive. Check password.');
    }
  };

  const handleBindWebAuthn = async () => {
    setError('');
    if (!docHash) {
      setError('Load a PDF first so the hardware authenticator binds directly to its SHA-256 hash.');
      return;
    }
    const binding = await bindWebAuthnAssertion(docHash, signerName || 'SealProof Signer');
    setWebauthnState(binding);
    if (!binding.bound && binding.error) {
      setError(binding.error);
    }
  };

  const handleSign = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setAnchorWarning('');
    setResult(null);
    setAnchoredEntry(null);

    if (!pdfBytes || !pdfFile) {
      setError('Load a PDF file before signing.');
      return;
    }
    if (!signerName.trim()) {
      setError('Enter the signer name shown on the certificate and seal.');
      return;
    }
    if (keySource === 'pkcs12_upload' && !parsedP12) {
      setError('Unlock your PKCS#12 certificate archive before signing.');
      return;
    }

    setIsSigning(true);
    window.localStorage.setItem('sealproof_signer_name', signerName.trim());
    window.localStorage.setItem('sealproof_signer_org', signerOrg.trim());
    try {
      let tsaReceipt = null;
      if (anchorToLog) {
        setStage('Requesting edge timestamp receipt...');
        tsaReceipt = await api.requestTimestamp(docHash).catch(() => null);
      }

      const signed = await signPdfDual({
        pdfBytes,
        fileName: pdfFile.name,
        signerName: signerName.trim(),
        signerOrg: signerOrg.trim(),
        reason: reason.trim() || 'Cryptographically signed with SealProof',
        keySource,
        pkcs12: keySource === 'pkcs12_upload' ? parsedP12 : null,
        webauthn: webauthnState,
        stamp: { pageIndex, corner },
        verifyBaseUrl: window.location.origin,
        envelopeId: envelopeParam ?? inviteInfo?.envelope.id ?? null,
        tsaReceipt,
        onProgress: setStage,
      });

      setResult(signed);

      if (anchorToLog) {
        setStage('Anchoring hash only record to public transparency log...');
        try {
          const anchored = await api.anchorLog({
            preferredLogId: signed.logId,
            docHash: signed.signedPdfSha256,
            originalDocHash: signed.originalDocHash,
            fileNameLabel: pdfFile.name,
            signerLabel: signerName.trim(),
            signerOrg: signerOrg.trim(),
            keySource,
            classicalAlg: signed.classicalAlg,
            classicalSigHash: signed.classicalSigHash,
            classicalPubKeyFp: signed.classicalPubKeyFp,
            pqAlg: signed.pqAlg,
            pqSigHash: signed.pqSigHash,
            pqPubKeyFp: signed.pqPubKeyFp,
            webauthnBound: Boolean(webauthnState?.bound),
            envelopeId: envelopeParam ?? inviteInfo?.envelope.id ?? undefined,
            inviteToken: inviteTokenParam ?? undefined,
          });
          setAnchoredEntry(anchored.entry);
        } catch (err) {
          setAnchorWarning(
            `PDF signed locally with full cryptographic proofs, but log anchoring could not reach the API (${
              err instanceof Error ? err.message : 'offline'
            }).`
          );
        }
      }
      setStage('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Signing failed.');
    } finally {
      setIsSigning(false);
    }
  };

  const downloadSignedPdf = () => {
    if (!result || !pdfFile) return;
    const copy = new Uint8Array(result.signedPdfBytes.byteLength);
    copy.set(result.signedPdfBytes);
    const blob = new Blob([copy.buffer], { type: 'application/pdf' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = pdfFile.name.replace(/\.pdf$/i, '') + '.sealproof.pdf';
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadAuditPdf = async () => {
    if (!result) return;
    const bytes = await generateAuditCertificatePdf({
      manifest: result.manifest,
      signedPdfSha256: result.signedPdfSha256,
      verifyUrl: `${window.location.origin}/verify/${anchoredEntry?.id ?? result.logId}`,
      chainSeq: anchoredEntry?.seq ?? null,
      chainEntryHash: anchoredEntry?.entryHash ?? null,
    });
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const blob = new Blob([copy.buffer], { type: 'application/pdf' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${result.logId}.audit-certificate.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleBatchSign = async () => {
    if (batchFiles.length === 0 || !signerName.trim()) {
      setError('Select PDFs for batch signing and enter your signer name above.');
      return;
    }
    setBatchBusy(true);
    setError('');
    const out: Array<{ name: string; logId: string; hash: string }> = [];
    try {
      for (const file of batchFiles.slice(0, 10)) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const signed = await signPdfDual({
          pdfBytes: bytes,
          fileName: file.name,
          signerName: signerName.trim(),
          signerOrg: signerOrg.trim(),
          reason: reason.trim() || 'Batch signed with SealProof',
          keySource: 'ephemeral_dual',
          stamp: { pageIndex: 0, corner },
          verifyBaseUrl: window.location.origin,
        });
        out.push({ name: file.name, logId: signed.logId, hash: signed.signedPdfSha256 });
        const copy = new Uint8Array(signed.signedPdfBytes.byteLength);
        copy.set(signed.signedPdfBytes);
        const url = URL.createObjectURL(new Blob([copy.buffer], { type: 'application/pdf' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = file.name.replace(/\.pdf$/i, '') + '.sealproof.pdf';
        a.click();
        URL.revokeObjectURL(url);
      }
      setBatchSummary(out);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Batch signing failed.');
    } finally {
      setBatchBusy(false);
    }
  };

  const downloadProofJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result.manifest, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${result.logId}.proof.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Client side signing studio
        </p>
        <h1 className="heading-2 text-white">Sign a PDF without uploading it</h1>
        <p className="body-3 text-[#B3B3B3]">
          Generate a detached PAdES PKCS#7 ByteRange signature alongside a post quantum ML-DSA-65 proof directly in browser memory.
        </p>
      </div>

      {inviteInfo && (
        <div className="surface-card p-4 border-[#313131] flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="caption-4 font-mono text-[#8A8A8A]">Multi party envelope invite</p>
            <p className="title-3 text-white">{inviteInfo.envelope.title}</p>
            <p className="caption-2 text-[#B3B3B3]">
              Signing as {inviteInfo.signer.name} ({inviteInfo.signer.role}) · Expected hash:{' '}
              <span className="font-mono">{truncateMiddle(inviteInfo.envelope.docHash)}</span>
            </p>
          </div>
          {docHash && docHash !== inviteInfo.envelope.docHash && (
            <span className="caption-3 text-white bg-[#272727] border border-[#313131] rounded-lg px-3 py-1">
              Hash mismatch with envelope
            </span>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Form column */}
        <form onSubmit={handleSign} className="lg:col-span-7 space-y-6">
          {/* Step 1: PDF file drop */}
          <div className="surface-card p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="title-2 text-white">1. Select PDF file</h2>
              <span className="caption-4 font-mono text-[#8A8A8A] inline-flex items-center gap-1">
                <LockKey size={14} weight="regular" aria-hidden="true" />
                Zero upload
              </span>
            </div>

            <label className="block cursor-pointer rounded-xl border border-dashed border-[#313131] bg-[#1F1F1F] p-6 text-center hover:border-white transition-colors duration-300 ease-seal">
              <input
                type="file"
                accept="application/pdf,.pdf"
                onChange={handlePdfUpload}
                className="sr-only"
              />
              <div className="flex flex-col items-center gap-2">
                {pdfFile ? (
                  <>
                    <FilePdf size={28} weight="regular" className="text-white" aria-hidden="true" />
                    <p className="title-3 text-white break-all">{pdfFile.name}</p>
                    <p className="caption-4 font-mono text-[#8A8A8A]">
                      {(pdfFile.size / 1024).toFixed(1)} KB · SHA-256: {truncateMiddle(docHash, 14, 12)}
                    </p>
                    {pdfMeta && (
                      <p className="caption-5 font-mono text-[#B3B3B3]">
                        {pdfMeta.pageCount} page(s) · {pdfMeta.widthPt}x{pdfMeta.heightPt} pt
                        {pdfMeta.hasExistingSig ? ' · Existing signature detected' : ''}
                      </p>
                    )}
                  </>
                ) : (
                  <>
                    <UploadSimple size={28} weight="regular" className="text-[#B3B3B3]" aria-hidden="true" />
                    <p className="title-3 text-white">Choose a PDF from your device</p>
                    <p className="caption-2 text-[#8A8A8A]">Processed locally inside RAM. Maximum 25 MB.</p>
                  </>
                )}
              </div>
            </label>
          </div>

          {/* Step 2: Identity & Key source */}
          <div className="surface-card p-6 space-y-4">
            <h2 className="title-2 text-white">2. Identity and key source</h2>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="space-y-2 block">
                <span className="caption-3 text-[#B3B3B3]">Signer full name</span>
                <input
                  type="text"
                  required
                  value={signerName}
                  onChange={(e) => setSignerName(e.target.value)}
                  placeholder="Aarav Sen"
                  className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252] focus:border-white focus:outline-none"
                />
              </label>

              <label className="space-y-2 block">
                <span className="caption-3 text-[#B3B3B3]">Organization (optional)</span>
                <input
                  type="text"
                  value={signerOrg}
                  onChange={(e) => setSignerOrg(e.target.value)}
                  placeholder="Veritas Legal"
                  className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252] focus:border-white focus:outline-none"
                />
              </label>
            </div>

            <label className="space-y-2 block">
              <span className="caption-3 text-[#B3B3B3]">Signing reason</span>
              <input
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white focus:border-white focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
              {[
                { id: 'ephemeral_dual', label: 'Dual keypair', sub: 'RSA + ML-DSA-65', icon: ShieldCheck },
                { id: 'pkcs12_upload', label: 'PKCS#12 cert', sub: 'Local .p12 / .pfx', icon: Key },
                { id: 'webauthn_hybrid', label: 'WebAuthn key', sub: 'Hardware passkey', icon: Fingerprint },
              ].map((opt) => {
                const Icon = opt.icon;
                const active = keySource === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setKeySource(opt.id as typeof keySource)}
                    className={`rounded-xl p-3 border text-left transition-colors duration-300 ease-seal ${
                      active
                        ? 'bg-[#272727] border-white text-white'
                        : 'bg-[#1F1F1F] border-[#272727] text-[#B3B3B3] hover:border-[#313131]'
                    }`}
                  >
                    <Icon size={18} weight="regular" aria-hidden="true" />
                    <p className="title-4 mt-2">{opt.label}</p>
                    <p className="caption-5 text-[#8A8A8A]">{opt.sub}</p>
                  </button>
                );
              })}
            </div>

            {keySource === 'pkcs12_upload' && (
              <div className="rounded-xl bg-[#000000] border border-[#272727] p-4 space-y-3">
                <p className="caption-2 text-[#B3B3B3]">
                  Your certificate archive is decrypted locally using node-forge and never transmitted.
                </p>
                <input
                  type="file"
                  accept=".p12,.pfx"
                  onChange={(e) => setP12File(e.target.files?.[0] ?? null)}
                  className="block w-full caption-2 text-[#B3B3B3]"
                />
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="password"
                    value={p12Password}
                    onChange={(e) => setP12Password(e.target.value)}
                    placeholder="Certificate password"
                    className="flex-1 rounded-lg bg-[#181818] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252]"
                  />
                  <button type="button" onClick={handleUnlockP12} className="btn-secondary">
                    Unlock certificate
                  </button>
                </div>
                {p12Error && <p className="caption-2 text-white">{p12Error}</p>}
                {parsedP12 && (
                  <div className="caption-4 font-mono space-y-1">
                    <p className="text-white">
                      Unlocked: {parsedP12.subjectCn} ({parsedP12.keyAlgorithm}-{parsedP12.keySizeBits}) · FP {truncateMiddle(parsedP12.fingerprintHex, 10, 8)}
                    </p>
                    <p className="text-[#8A8A8A]">
                      {parsedP12.isSelfSigned ? 'Self-signed certificate (identity not CA-attested)' : `Issuer: ${parsedP12.issuerCn}`}
                      {parsedP12.isExpired ? ' · EXPIRED' : ` · Valid until ${parsedP12.validTo.slice(0, 10)}`}
                    </p>
                  </div>
                )}
              </div>
            )}

            {keySource === 'webauthn_hybrid' && (
              <div className="rounded-xl bg-[#000000] border border-[#272727] p-4 space-y-3">
                <p className="caption-2 text-[#B3B3B3]">
                  Bind a hardware passkey assertion directly to the PDF SHA-256 digest alongside your dual signature.
                </p>
                <button type="button" onClick={handleBindWebAuthn} className="btn-secondary">
                  <Fingerprint size={16} weight="regular" aria-hidden="true" />
                  <span>{webauthnState?.bound ? 'Passkey bound' : 'Bind hardware passkey'}</span>
                </button>
                {webauthnState?.bound && (
                  <p className="caption-4 font-mono text-white">
                    Bound ({webauthnState.attachment}) · Assertion {truncateMiddle(webauthnState.assertionHash ?? '', 10, 8)}
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Step 3: Visible stamp & anchoring */}
          <div className="surface-card p-6 space-y-4">
            <h2 className="title-2 text-white">3. Seal placement and log anchoring</h2>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="space-y-2 block">
                <span className="caption-3 text-[#B3B3B3]">Visible stamp corner</span>
                <select
                  value={corner}
                  onChange={(e) => setCorner(e.target.value as StampPosition['corner'])}
                  className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
                >
                  <option value="bottom-right">Bottom right</option>
                  <option value="bottom-left">Bottom left</option>
                  <option value="top-right">Top right</option>
                  <option value="none">Invisible signature only</option>
                </select>
              </label>

              <label className="space-y-2 block">
                <span className="caption-3 text-[#B3B3B3]">Page number (1 based)</span>
                <input
                  type="number"
                  min={1}
                  value={pageIndex + 1}
                  onChange={(e) => setPageIndex(Math.max(0, Number(e.target.value) - 1))}
                  className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white font-mono"
                />
              </label>
            </div>

            <label className="flex items-start gap-3 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={anchorToLog}
                onChange={(e) => setAnchorToLog(e.target.checked)}
                className="mt-1 accent-white"
              />
              <span className="body-6 text-[#B3B3B3]">
                Anchor cryptographic hashes and timestamp receipt to the public transparency log for QR verification. Document bytes are never sent.
              </span>
            </label>
          </div>

          {error && (
            <div role="alert" className="rounded-xl bg-[#1F1F1F] border border-white/40 p-4 flex items-start gap-3">
              <WarningCircle size={18} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
              <p className="body-6 text-white">{error}</p>
            </div>
          )}

          <button type="submit" disabled={isSigning} className="btn-primary w-full py-3 button-md">
            <ShieldCheck size={18} weight="regular" aria-hidden="true" />
            <span>{isSigning ? stage || 'Signing document...' : 'Sign PDF with dual proofs'}</span>
          </button>
        </form>

        {/* Output / Receipt column */}
        <aside className="lg:col-span-5 space-y-6">
          {!result && !isSigning && (
            <div className="surface-card p-6 space-y-3">
              <h2 className="title-2 text-white">Ready for local execution</h2>
              <p className="body-6 text-[#8A8A8A]">
                Your signed document, detached PKCS#7 ByteRange proof, post quantum ML-DSA-65 signature, and QR code verification receipt will appear here once generated.
              </p>
              <div className="border-t border-[#272727] pt-4 space-y-2 caption-4 font-mono text-[#8A8A8A]">
                <p>Classical: RSA-PKCS7 + ECDSA-P256</p>
                <p>Post quantum: ML-DSA-65 (FIPS 204)</p>
                <p>Hardware: WebAuthn optional</p>
              </div>
            </div>
          )}

          {isSigning && (
            <div className="surface-card p-6 space-y-4" aria-live="polite">
              <div className="h-4 w-2/3 rounded bg-[#272727] animate-pulse" />
              <div className="h-24 w-full rounded-xl bg-[#272727] animate-pulse" />
              <p className="caption-4 font-mono text-[#B3B3B3]">{stage}</p>
            </div>
          )}

          {result && (
            <div className="surface-card p-6 space-y-5">
              <div className="flex items-start gap-3">
                <CheckCircle size={22} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <h2 className="title-1 text-white">Dual signature sealed</h2>
                  <p className="caption-2 text-[#8A8A8A]">Log ID: <span className="font-mono text-white">{result.logId}</span></p>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <button type="button" onClick={downloadSignedPdf} className="btn-primary flex-1">
                  <DownloadSimple size={16} weight="regular" aria-hidden="true" />
                  <span>Download signed PDF</span>
                </button>
                <button type="button" onClick={downloadProofJson} className="btn-secondary">
                  Proof JSON
                </button>
                <button type="button" onClick={downloadAuditPdf} className="btn-secondary">
                  Audit PDF
                </button>
              </div>

              <div className="flex items-center gap-4 bg-[#000000] border border-[#272727] rounded-xl p-3">
                <img
                  src={result.qrDataUrl}
                  alt={`QR verification code for ${result.logId}`}
                  width={80}
                  height={80}
                  loading="lazy"
                  decoding="async"
                  className="w-20 h-20 aspect-square rounded-lg bg-white p-1 shrink-0"
                />
                <div className="space-y-1 min-w-0">
                  <p className="title-4 text-white">Public verification link</p>
                  <Link
                    to={`/verify/${anchoredEntry?.id ?? result.logId}`}
                    className="caption-4 font-mono text-[#B3B3B3] hover:text-white underline underline-offset-4 break-all"
                  >
                    /verify/{anchoredEntry?.id ?? result.logId}
                  </Link>
                </div>
              </div>

              <dl className="space-y-3 border-t border-[#272727] pt-4 caption-4">
                <div>
                  <dt className="text-[#8A8A8A]">Source SHA-256</dt>
                  <dd className="font-mono text-white break-all">{result.originalDocHash}</dd>
                </div>
                <div>
                  <dt className="text-[#8A8A8A]">Signed PDF SHA-256</dt>
                  <dd className="font-mono text-white break-all">{result.signedPdfSha256}</dd>
                </div>
                <div>
                  <dt className="text-[#8A8A8A]">Classical layer</dt>
                  <dd className="font-mono text-white">{result.classicalAlg} · FP {result.classicalPubKeyFp}</dd>
                </div>
                <div>
                  <dt className="text-[#8A8A8A]">Post quantum layer</dt>
                  <dd className="font-mono text-white">{result.pqAlg} (FIPS 204) · FP {result.pqPubKeyFp}</dd>
                </div>
                {anchoredEntry && (
                  <div>
                    <dt className="text-[#8A8A8A]">Transparency Merkle entry</dt>
                    <dd className="font-mono text-white break-all">
                      Seq #{anchoredEntry.seq} · {truncateMiddle(anchoredEntry.entryHash, 14, 10)}
                    </dd>
                  </div>
                )}
              </dl>

              {anchorWarning && (
                <p className="caption-2 text-[#B3B3B3] bg-[#1F1F1F] border border-[#272727] rounded-lg p-3">
                  {anchorWarning}
                </p>
              )}
            </div>
          )}

          {/* Local Batch Signing Tool */}
          <div className="surface-card p-6 space-y-3">
            <h2 className="title-3 text-white">Batch sign multiple PDFs (up to 10)</h2>
            <p className="caption-2 text-[#8A8A8A]">
              Sign a folder of invoices or offer letters locally using your signer name above.
            </p>
            <input
              type="file"
              accept="application/pdf,.pdf"
              multiple
              onChange={(e) => setBatchFiles(Array.from(e.target.files ?? []).slice(0, 10))}
              className="block w-full caption-2 text-[#B3B3B3]"
            />
            <button
              type="button"
              onClick={handleBatchSign}
              disabled={batchBusy || batchFiles.length === 0}
              className="btn-secondary w-full"
            >
              {batchBusy ? 'Signing batch locally...' : `Sign ${batchFiles.length || ''} PDF(s) locally`}
            </button>
            {batchSummary.length > 0 && (
              <ul className="space-y-1 caption-5 font-mono text-[#B3B3B3] border-t border-[#272727] pt-3">
                {batchSummary.map((b) => (
                  <li key={b.logId}>
                    {b.name} → {b.logId}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
