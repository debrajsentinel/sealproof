import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Copy, Plus, Trash, UsersThree, CheckCircle } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { sha256Hex, truncateMiddle } from '../lib/crypto/hex';
import type { EnvelopeRecord } from '../shared/schemas';

interface SignerDraft {
  name: string;
  email: string;
  role: 'signer' | 'approver' | 'witness';
}

export function EnvelopesPage() {
  const [envelopes, setEnvelopes] = useState<EnvelopeRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [title, setTitle] = useState('');
  const [docHash, setDocHash] = useState('');
  const [createdBy, setCreatedBy] = useState('');
  const [signers, setSigners] = useState<SignerDraft[]>([
    { name: '', email: '', role: 'signer' },
  ]);
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [createdLinks, setCreatedLinks] = useState<
    Array<{ slotOrder: number; name: string; role: string; path: string }>
  >([]);
  const [copiedPath, setCopiedPath] = useState('');

  const load = () => {
    setLoading(true);
    api
      .listEnvelopes()
      .then((res) => setEnvelopes(res.envelopes))
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const hashLocalFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hash = await sha256Hex(bytes);
    setDocHash(hash);
    if (!title.trim()) setTitle(file.name.replace(/\.pdf$/i, ''));
  };

  const addSigner = () => {
    if (signers.length >= 10) return;
    setSigners((prev) => [...prev, { name: '', email: '', role: 'signer' }]);
  };

  const removeSigner = (idx: number) => {
    if (signers.length <= 1) return;
    setSigners((prev) => prev.filter((_, i) => i !== idx));
  };

  const updateSigner = (idx: number, patch: Partial<SignerDraft>) => {
    setSigners((prev) => prev.map((s, i) => (i === idx ? { ...s, ...patch } : s)));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setCreatedLinks([]);
    if (!/^[a-f0-9]{64}$/.test(docHash.trim().toLowerCase())) {
      setError('Select a PDF to compute its SHA-256 hash or paste a valid 64 character hex digest.');
      return;
    }
    setCreating(true);
    try {
      const res = await api.createEnvelope({
        title: title.trim(),
        docHash: docHash.trim().toLowerCase(),
        createdBy: createdBy.trim(),
        expiresInDays: 14,
        signers: signers.map((s) => ({
          name: s.name.trim(),
          email: s.email.trim(),
          role: s.role,
        })),
      });
      setCreatedLinks(res.inviteLinks);
      setTitle('');
      setDocHash('');
      setSigners([{ name: '', email: '', role: 'signer' }]);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create envelope.');
    } finally {
      setCreating(false);
    }
  };

  const copyLink = async (path: string) => {
    const full = `${window.location.origin}${path}`;
    await navigator.clipboard.writeText(full).catch(() => {});
    setCopiedPath(path);
    window.setTimeout(() => setCopiedPath(''), 2000);
  };

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Multi party envelopes
        </p>
        <h1 className="heading-2 text-white">Coordinate co signatures using hashes only</h1>
        <p className="body-3 text-[#B3B3B3]">
          Create an envelope bound to a local SHA-256 digest and share unique signing links. Every participant signs the document in their own browser without storing the PDF on a server.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <form onSubmit={handleSubmit} className="lg:col-span-6 surface-card p-6 space-y-4">
          <h2 className="title-2 text-white">Create hash only envelope</h2>

          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Compute hash from local PDF (zero upload)</span>
            <input
              type="file"
              accept="application/pdf,.pdf"
              onChange={hashLocalFile}
              className="block w-full caption-2 text-[#B3B3B3]"
            />
          </label>

          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Envelope title</span>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Master services agreement"
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252]"
            />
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
            <span className="caption-3 text-[#B3B3B3]">Coordinator email</span>
            <input
              type="email"
              required
              value={createdBy}
              onChange={(e) => setCreatedBy(e.target.value)}
              placeholder="ops@company.com"
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white placeholder:text-[#525252]"
            />
          </label>

          <div className="space-y-3 pt-2 border-t border-[#272727]">
            <div className="flex items-center justify-between">
              <span className="title-4 text-white">Ordered signers</span>
              <button type="button" onClick={addSigner} className="btn-ghost">
                <Plus size={14} weight="regular" aria-hidden="true" />
                <span>Add signer</span>
              </button>
            </div>

            {signers.map((s, idx) => (
              <div key={idx} className="bg-[#000000] border border-[#272727] rounded-xl p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="caption-4 font-mono text-[#8A8A8A]">Slot {idx + 1}</span>
                  {signers.length > 1 && (
                    <button
                      type="button"
                      onClick={() => removeSigner(idx)}
                      aria-label={`Remove signer ${idx + 1}`}
                      className="text-[#8A8A8A] hover:text-white"
                    >
                      <Trash size={14} weight="regular" aria-hidden="true" />
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    type="text"
                    required
                    value={s.name}
                    onChange={(e) => updateSigner(idx, { name: e.target.value })}
                    placeholder="Full name"
                    className="rounded-lg bg-[#181818] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
                  />
                  <input
                    type="email"
                    required
                    value={s.email}
                    onChange={(e) => updateSigner(idx, { email: e.target.value })}
                    placeholder="Email address"
                    className="rounded-lg bg-[#181818] border border-[#272727] px-3 py-2 caption-2 text-white placeholder:text-[#525252]"
                  />
                </div>
                <select
                  value={s.role}
                  onChange={(e) => updateSigner(idx, { role: e.target.value as SignerDraft['role'] })}
                  className="w-full rounded-lg bg-[#181818] border border-[#272727] px-3 py-2 caption-2 text-white"
                >
                  <option value="signer">Signer</option>
                  <option value="approver">Approver</option>
                  <option value="witness">Witness</option>
                </select>
              </div>
            ))}
          </div>

          {error && <p className="caption-2 text-white">{error}</p>}

          <button type="submit" disabled={creating} className="btn-primary w-full py-3">
            <UsersThree size={16} weight="regular" aria-hidden="true" />
            <span>{creating ? 'Creating envelope...' : 'Create envelope and generate invite links'}</span>
          </button>

          {createdLinks.length > 0 && (
            <div className="bg-[#000000] border border-[#313131] rounded-xl p-4 space-y-3">
              <div className="flex items-center gap-2 text-white">
                <CheckCircle size={16} weight="regular" aria-hidden="true" />
                <p className="title-4">Invite links generated (shown once)</p>
              </div>
              {createdLinks.map((lnk) => (
                <div key={lnk.path} className="flex items-center justify-between gap-2 bg-[#181818] border border-[#272727] rounded-lg px-3 py-2">
                  <div className="min-w-0">
                    <p className="caption-3 text-white">
                      {lnk.slotOrder}. {lnk.name} ({lnk.role})
                    </p>
                    <p className="caption-5 font-mono text-[#8A8A8A] truncate">{lnk.path}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button type="button" onClick={() => copyLink(lnk.path)} className="btn-secondary">
                      <Copy size={14} weight="regular" aria-hidden="true" />
                      <span>{copiedPath === lnk.path ? 'Copied' : 'Copy'}</span>
                    </button>
                    <Link to={lnk.path} className="btn-primary">
                      Open
                    </Link>
                  </div>
                </div>
              ))}
            </div>
          )}
        </form>

        <section className="lg:col-span-6 space-y-4">
          <h2 className="title-2 text-white">Active envelopes</h2>
          {loading && (
            <div className="surface-card p-6 space-y-3">
              <div className="h-5 w-1/2 rounded bg-[#272727] animate-pulse" />
              <div className="h-12 w-full rounded bg-[#272727] animate-pulse" />
            </div>
          )}
          {!loading && envelopes.length === 0 && (
            <div className="surface-card p-6 space-y-2">
              <p className="title-4 text-white">No envelopes anchored yet</p>
              <p className="body-6 text-[#8A8A8A]">
                Create your first multi party envelope on the left. Only the document SHA-256 digest and masked participant state are stored.
              </p>
            </div>
          )}
          {envelopes.map((env) => (
            <article key={env.id} className="surface-card p-5 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="title-3 text-white truncate">{env.title}</h3>
                  <p className="caption-5 font-mono text-[#8A8A8A]">
                    {env.id} · {truncateMiddle(env.docHash, 12, 10)}
                  </p>
                </div>
                <span className="caption-4 font-mono px-2 py-1 rounded-lg bg-[#1F1F1F] border border-[#272727] text-white shrink-0">
                  {env.status.replace('_', ' ')}
                </span>
              </div>
              <ul className="space-y-2 border-t border-[#272727] pt-3">
                {env.signers.map((s) => (
                  <li key={s.id} className="flex items-center justify-between gap-2 caption-4">
                    <span className="text-[#B3B3B3]">
                      {s.slotOrder}. {s.name} ({s.role})
                    </span>
                    <span className="font-mono text-white">
                      {s.status === 'signed' && s.logId ? (
                        <Link to={`/verify/${s.logId}`} className="underline underline-offset-4">
                          signed
                        </Link>
                      ) : (
                        s.status
                      )}
                    </span>
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </section>
      </div>
    </div>
  );
}
