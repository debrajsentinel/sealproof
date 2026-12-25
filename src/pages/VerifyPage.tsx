import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import {
  CheckCircle,
  MagnifyingGlass,
  ShieldWarning,
  UploadSimple,
  WarningCircle,
} from '@phosphor-icons/react';
import { api, type ChainIntegrity } from '../lib/api';
import { verifyPdfDual, type PdfVerificationReport } from '../lib/crypto/pdfVerify';
import { generateAuditCertificatePdf } from '../lib/crypto/auditPdf';
import { sha256Hex, truncateMiddle } from '../lib/crypto/hex';
import type { TransparencyLogEntry } from '../shared/schemas';

export function VerifyPage() {
  const { logId: routeLogId } = useParams();
  const [queryId, setQueryId] = useState(routeLogId ?? '');
  const [report, setReport] = useState<PdfVerificationReport | null>(null);
  const [isVerifyingFile, setIsVerifyingFile] = useState(false);

  const [logEntry, setLogEntry] = useState<TransparencyLogEntry | null>(null);
  const [integrity, setIntegrity] = useState<ChainIntegrity | null>(null);
  const [logError, setLogError] = useState('');
  const [isLookingUp, setIsLookingUp] = useState(false);

  const [recentLogs, setRecentLogs] = useState<TransparencyLogEntry[]>([]);
  const [recentLoading, setRecentLoading] = useState(true);
  const [filterText, setFilterText] = useState('');
  const [debouncedFilter, setDebouncedFilter] = useState('');
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [compareA, setCompareA] = useState<{ name: string; size: number; hash: string } | null>(null);
  const [compareB, setCompareB] = useState<{ name: string; size: number; hash: string } | null>(null);

  const hashCompareFile = async (file: File | undefined, slot: 'a' | 'b') => {
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hash = await sha256Hex(bytes);
    const info = { name: file.name, size: file.size, hash };
    if (slot === 'a') setCompareA(info);
    else setCompareB(info);
  };

  const downloadVerifiedAuditPdf = async () => {
    if (!report?.manifest) return;
    const bytes = await generateAuditCertificatePdf({
      manifest: report.manifest,
      signedPdfSha256: report.fileSha256,
      verifyUrl: `${window.location.origin}/verify/${logEntry?.id ?? report.manifest.logId}`,
      chainSeq: logEntry?.seq ?? null,
      chainEntryHash: logEntry?.entryHash ?? null,
    });
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const url = URL.createObjectURL(new Blob([copy.buffer], { type: 'application/pdf' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.manifest.logId}.verified-audit.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // 300ms debounce on search filter
  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedFilter(filterText), 300);
    return () => window.clearTimeout(timer);
  }, [filterText]);

  useEffect(() => {
    setRecentLoading(true);
    api
      .listLogs(6, { search: debouncedFilter })
      .then((res) => {
        setRecentLogs(res.entries);
        setNextCursor(res.nextCursor);
        setHasMore(res.hasMore);
        setIntegrity(res.integrity);
      })
      .catch(() => {})
      .finally(() => setRecentLoading(false));
  }, [debouncedFilter]);

  const loadMoreLogs = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const res = await api.listLogs(6, { cursor: nextCursor, search: debouncedFilter });
      setRecentLogs((prev) => [...prev, ...res.entries]);
      setNextCursor(res.nextCursor);
      setHasMore(res.hasMore);
    } finally {
      setLoadingMore(false);
    }
  };

  useEffect(() => {
    if (!routeLogId) return;
    setIsLookingUp(true);
    setLogError('');
    api
      .verifyLog(routeLogId)
      .then((res) => {
        setLogEntry(res.entry);
        setIntegrity(res.integrity);
      })
      .catch((err) => {
        setLogEntry(null);
        setLogError(err instanceof Error ? err.message : 'Log entry not found.');
      })
      .finally(() => setIsLookingUp(false));
  }, [routeLogId]);

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setIsVerifyingFile(true);
    setReport(null);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const res = await verifyPdfDual(bytes);
      setReport(res);
      if (res.manifest?.logId) {
        api
          .verifyLog(res.manifest.logId)
          .then((found) => {
            setLogEntry(found.entry);
            setIntegrity(found.integrity);
          })
          .catch(() => {});
      }
    } finally {
      setIsVerifyingFile(false);
    }
  };

  const handleLookup = async (e: FormEvent) => {
    e.preventDefault();
    const id = queryId.trim();
    if (!id) return;
    setIsLookingUp(true);
    setLogError('');
    setLogEntry(null);
    try {
      const res = await api.verifyLog(id);
      setLogEntry(res.entry);
      setIntegrity(res.integrity);
    } catch (err) {
      setLogError(err instanceof Error ? err.message : 'Transparency entry not found.');
    } finally {
      setIsLookingUp(false);
    }
  };

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Public verifier
        </p>
        <h1 className="heading-2 text-white">Verify PDF signatures and log proofs</h1>
        <p className="body-3 text-[#B3B3B3]">
          Check embedded PKCS#7 ByteRange integrity and post quantum ML-DSA-65 signatures locally, or look up any QR verification ID in the public transparency log.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Local PDF Verifier */}
        <section className="lg:col-span-7 space-y-6">
          <div className="surface-card p-6 space-y-4">
            <h2 className="title-2 text-white">Verify PDF file locally</h2>
            <label className="block cursor-pointer rounded-xl border border-dashed border-[#313131] bg-[#1F1F1F] p-8 text-center hover:border-white transition-colors duration-300 ease-seal">
              <input
                type="file"
                accept="application/pdf,.pdf"
                onChange={handleFileChange}
                className="sr-only"
              />
              <UploadSimple size={28} weight="regular" className="text-[#B3B3B3] mx-auto" aria-hidden="true" />
              <p className="title-3 text-white mt-2">Select a signed PDF to inspect</p>
              <p className="caption-2 text-[#8A8A8A] mt-1">No bytes leave your device during verification.</p>
            </label>
          </div>

          {isVerifyingFile && (
            <div className="surface-card p-6 space-y-3">
              <div className="h-5 w-1/2 rounded bg-[#272727] animate-pulse" />
              <div className="h-20 w-full rounded-xl bg-[#272727] animate-pulse" />
            </div>
          )}

          {report && (
            <div className="surface-card p-6 space-y-5">
              <div className="flex items-start gap-3">
                {report.overallStatus === 'integrity_valid_self_signed' ||
                report.overallStatus === 'verified_ca_trusted_dual' ||
                report.overallStatus === 'verified_pades_only' ? (
                  <CheckCircle size={24} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
                ) : report.overallStatus === 'unsigned' || report.overallStatus === 'certificate_untrusted' ? (
                  <WarningCircle size={24} weight="regular" className="text-[#B3B3B3] shrink-0 mt-0.5" aria-hidden="true" />
                ) : (
                  <ShieldWarning size={24} weight="regular" className="text-white shrink-0 mt-0.5" aria-hidden="true" />
                )}
                <div>
                  <h3 className="heading-6 text-white">
                    {report.overallStatus === 'verified_ca_trusted_dual' && 'Dual signature valid (CA trusted)'}
                    {report.overallStatus === 'integrity_valid_self_signed' && 'Integrity valid (self-signed — identity unverified)'}
                    {report.overallStatus === 'certificate_untrusted' && 'Integrity valid (certificate chain unverified offline)'}
                    {report.overallStatus === 'verified_pades_only' && 'Detached CMS signature intact'}
                    {report.overallStatus === 'expired' && 'Signing certificate expired'}
                    {report.overallStatus === 'unsigned' && 'No signature found'}
                    {report.overallStatus === 'verification_incomplete' && 'Verification incomplete (encrypted or invalid PDF)'}
                    {report.overallStatus === 'invalid_tampered' && 'Verification failed or file modified'}
                  </h3>
                  <p className="caption-5 text-[#8A8A8A] mt-1">{report.signatureProfile}</p>
                  <p className="caption-4 font-mono text-[#8A8A8A] break-all mt-1">
                    SHA-256: {report.fileSha256}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="surface-inset p-3 space-y-1">
                  <p className="caption-4 text-[#8A8A8A]">PDF ByteRange coverage</p>
                  <p className="title-4 text-white">{report.byteRangeValid ? 'Valid (whole file)' : 'Invalid or absent'}</p>
                </div>
                <div className="surface-inset p-3 space-y-1">
                  <p className="caption-4 text-[#8A8A8A]">PKCS#7 RSA signature</p>
                  <p className="title-4 text-white">
                    {report.padesDigestMatch && report.padesSignatureValid ? 'Cryptographically valid' : 'Invalid'}
                  </p>
                </div>
                <div className="surface-inset p-3 space-y-1">
                  <p className="caption-4 text-[#8A8A8A]">ECDSA P-256 manifest</p>
                  <p className="title-4 text-white">
                    {report.ecdsaManifestValid === true
                      ? 'Valid'
                      : report.ecdsaManifestValid === false
                        ? 'Invalid'
                        : 'Not attached'}
                  </p>
                </div>
                <div className="surface-inset p-3 space-y-1">
                  <p className="caption-4 text-[#8A8A8A]">Post quantum ML-DSA-65</p>
                  <p className="title-4 text-white">
                    {report.mlDsaManifestValid === true
                      ? 'Valid (FIPS 204)'
                      : report.mlDsaManifestValid === false
                        ? 'Invalid'
                        : 'Not attached'}
                  </p>
                </div>
              </div>

              {report.padesSignerCn && (
                <dl className="border-t border-[#272727] pt-4 space-y-2 caption-4">
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#8A8A8A]">Certificate subject</dt>
                    <dd className="text-white text-right">{report.padesSignerCn}</dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#8A8A8A]">Certificate fingerprint</dt>
                    <dd className="font-mono text-white text-right">
                      {truncateMiddle(report.padesCertFingerprint ?? '', 12, 10)}
                    </dd>
                  </div>
                  {report.manifest?.webauthn.bound && (
                    <div className="flex justify-between gap-4">
                      <dt className="text-[#8A8A8A]">Hardware passkey</dt>
                      <dd className="font-mono text-white text-right">
                        Bound ({report.manifest.webauthn.attachment ?? 'platform'})
                      </dd>
                    </div>
                  )}
                </dl>
              )}

              {report.manifest && (
                <button type="button" onClick={downloadVerifiedAuditPdf} className="btn-secondary">
                  Download Audit Certificate PDF
                </button>
              )}

              {report.warnings.length > 0 && (
                <ul className="border-t border-[#272727] pt-4 space-y-1">
                  {report.warnings.map((w) => (
                    <li key={w} className="caption-4 text-[#B3B3B3]">
                      Note: {w}
                    </li>
                  ))}
                </ul>
              )}

              {report.errors.length > 0 && (
                <ul className="border-t border-[#272727] pt-4 space-y-2">
                  {report.errors.map((err) => (
                    <li key={err} className="caption-2 text-[#B3B3B3]">
                      {err}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>

        {/* Transparency Log lookup */}
        <aside className="lg:col-span-5 space-y-6">
          <div className="surface-card p-6 space-y-4">
            <h2 className="title-2 text-white">Transparency log lookup</h2>
            <form onSubmit={handleLookup} className="flex gap-2">
              <input
                type="text"
                value={queryId}
                onChange={(e) => setQueryId(e.target.value)}
                placeholder="sp_01ab23cd..."
                className="flex-1 rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 font-mono text-white placeholder:text-[#525252]"
              />
              <button type="submit" disabled={isLookingUp} className="btn-primary shrink-0">
                <MagnifyingGlass size={16} weight="regular" aria-hidden="true" />
                <span>Check</span>
              </button>
            </form>

            {logError && <p className="caption-2 text-[#B3B3B3]">{logError}</p>}

            {logEntry && (
              <div className="bg-[#000000] border border-[#272727] rounded-xl p-4 space-y-2 caption-4">
                <p className="title-4 text-white">Entry #{logEntry.seq} anchored</p>
                <p className="text-[#8A8A8A]">
                  Signer: <span className="text-white">{logEntry.signerLabel}</span>
                </p>
                <p className="text-[#8A8A8A]">
                  Label: <span className="text-white">{logEntry.fileNameLabel}</span>
                </p>
                <p className="text-[#8A8A8A] break-all font-mono">
                  Doc hash: {truncateMiddle(logEntry.docHash, 14, 10)}
                </p>
                <p className="text-[#8A8A8A] break-all font-mono">
                  Entry hash: {truncateMiddle(logEntry.entryHash, 14, 10)}
                </p>
                <p className="text-[#8A8A8A] font-mono">
                  Timestamp: {logEntry.tsaGenTime}
                </p>
              </div>
            )}

            {integrity && (
              <div className="border-t border-[#272727] pt-3 flex items-center justify-between caption-4 font-mono">
                <span className="text-[#8A8A8A]">Chain integrity</span>
                <span className="text-white">
                  {integrity.valid ? `Valid (${integrity.totalEntries})` : `Broken at #${integrity.brokenAtSeq}`}
                </span>
              </div>
            )}
          </div>

          <div className="surface-card p-6 space-y-3">
            <h3 className="title-3 text-white">Recent anchored hashes</h3>
            <input
              type="search"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter by signer, file, or log ID"
              aria-label="Filter recent transparency log entries"
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
            />
            {recentLoading ? (
              <div className="space-y-2" aria-label="Loading anchored hashes">
                <div className="h-12 rounded-lg bg-[#272727] animate-pulse" />
                <div className="h-12 rounded-lg bg-[#272727] animate-pulse" />
              </div>
            ) : recentLogs.length === 0 ? (
              <p className="caption-2 text-[#8A8A8A] py-2">
                {debouncedFilter ? 'No entries match your filter.' : 'No anchored entries recorded yet.'}
              </p>
            ) : (
              <>
                <ul className="space-y-2">
                  {recentLogs.map((entry) => (
                    <li key={entry.id}>
                      <button
                        type="button"
                        onClick={() => {
                          setQueryId(entry.id);
                          setLogEntry(entry);
                          setLogError('');
                        }}
                        className="w-full text-left rounded-lg bg-[#1F1F1F] border border-[#272727] px-3 py-2 hover:border-[#313131] transition-colors duration-300 ease-seal"
                      >
                        <div className="flex justify-between gap-2 caption-4">
                          <span className="font-mono text-white">{entry.id}</span>
                          <span className="text-[#8A8A8A]">#{entry.seq}</span>
                        </div>
                        <p className="caption-5 text-[#8A8A8A] truncate">{entry.signerLabel} · {entry.fileNameLabel}</p>
                      </button>
                    </li>
                  ))}
                </ul>
                {hasMore && (
                  <button
                    type="button"
                    onClick={loadMoreLogs}
                    disabled={loadingMore}
                    className="btn-secondary w-full"
                  >
                    {loadingMore ? 'Loading more...' : 'Load more'}
                  </button>
                )}
              </>
            )}
          </div>

          {/* Bit-for-bit PDF Compare / Tamper Diff Lab */}
          <div className="surface-card p-6 space-y-4">
            <h3 className="title-3 text-white">Compare two PDFs (Tamper Diff)</h3>
            <p className="caption-2 text-[#8A8A8A]">
              Check whether two copies are bit for bit identical without uploading either file.
            </p>
            <div className="space-y-3">
              <label className="block space-y-1">
                <span className="caption-4 text-[#B3B3B3]">Original copy (A)</span>
                <input
                  type="file"
                  accept="application/pdf,.pdf"
                  onChange={(e) => hashCompareFile(e.target.files?.[0], 'a')}
                  className="block w-full caption-2 text-[#B3B3B3]"
                />
              </label>
              <label className="block space-y-1">
                <span className="caption-4 text-[#B3B3B3]">Received copy (B)</span>
                <input
                  type="file"
                  accept="application/pdf,.pdf"
                  onChange={(e) => hashCompareFile(e.target.files?.[0], 'b')}
                  className="block w-full caption-2 text-[#B3B3B3]"
                />
              </label>
            </div>
            {compareA && compareB && (
              <div className="bg-[#000000] border border-[#272727] rounded-xl p-3 space-y-1 caption-4">
                <p className="title-4 text-white">
                  {compareA.hash === compareB.hash ? 'Exact match (bit for bit identical)' : 'Modified (files do not match)'}
                </p>
                <p className="font-mono text-[#8A8A8A]">A: {truncateMiddle(compareA.hash, 12, 10)} ({compareA.size} B)</p>
                <p className="font-mono text-[#8A8A8A]">B: {truncateMiddle(compareB.hash, 12, 10)} ({compareB.size} B)</p>
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
