import { useEffect, useState, type FormEvent } from 'react';
import { Key, LockKey, ShieldCheck, SignOut, Trash } from '@phosphor-icons/react';
import { api, type ChainIntegrity } from '../lib/api';
import { truncateMiddle } from '../lib/crypto/hex';
import type { ApiKeySummary, AuditEvent, EnvelopeRecord, TransparencyLogEntry } from '../shared/schemas';

export function AdminPage() {
  const [statusLoading, setStatusLoading] = useState(true);
  const [configured, setConfigured] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [userEmail, setUserEmail] = useState('');

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);

  const [overview, setOverview] = useState<{
    persistence: string;
    integrity: ChainIntegrity;
    logs: TransparencyLogEntry[];
    envelopes: EnvelopeRecord[];
    apiKeys: ApiKeySummary[];
    audit: AuditEvent[];
  } | null>(null);

  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyRole, setNewKeyRole] = useState<'integrator' | 'auditor'>('integrator');
  const [mintedKey, setMintedKey] = useState('');

  const loadOverview = async () => {
    const data = await api.adminOverview();
    setOverview(data);
  };

  useEffect(() => {
    api
      .adminStatus()
      .then((res) => {
        setConfigured(res.configured);
        setAuthenticated(res.authenticated);
        setUserEmail(res.user?.email ?? '');
        if (res.authenticated) {
          return loadOverview();
        }
        return undefined;
      })
      .catch(() => {
        setConfigured(false);
        setAuthenticated(false);
      })
      .finally(() => setStatusLoading(false));
  }, []);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setLoggingIn(true);
    try {
      const res = await api.adminLogin(email, password);
      setAuthenticated(true);
      setUserEmail(res.user.email);
      setPassword('');
      await loadOverview();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign in failed.');
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    await api.adminLogout();
    setAuthenticated(false);
    setOverview(null);
    setUserEmail('');
  };

  const handleCreateKey = async (e: FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    const res = await api.adminCreateApiKey(newKeyName.trim(), newKeyRole);
    setMintedKey(res.plaintextKey);
    setNewKeyName('');
    await loadOverview();
  };

  const handleRevokeKey = async (id: string) => {
    await api.adminRevokeApiKey(id);
    await loadOverview();
  };

  const handleRevokeEnvelope = async (id: string) => {
    await api.adminRevokeEnvelope(id);
    await loadOverview();
  };

  if (statusLoading) {
    return (
      <div className="pt-32 pb-20 px-4 max-w-md mx-auto">
        <div className="surface-card p-6 space-y-3">
          <div className="h-5 w-1/2 rounded bg-[#272727] animate-pulse" />
          <div className="h-24 w-full rounded bg-[#272727] animate-pulse" />
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="pt-32 pb-24 px-4 sm:px-6 max-w-md mx-auto space-y-6">
        <div className="space-y-2">
          <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider inline-flex items-center gap-2">
            <LockKey size={14} weight="regular" aria-hidden="true" />
            Protected console
          </p>
          <h1 className="heading-3 text-white">Administrator sign in</h1>
          <p className="body-6 text-[#8A8A8A]">
            Access is enforced server side via HMAC signed HttpOnly SameSite=Strict session cookies and PBKDF2 password verification.
          </p>
        </div>

        {!configured && (
          <div className="surface-card p-4 border-[#313131] space-y-2">
            <p className="title-4 text-white">Fail closed protection active</p>
            <p className="caption-2 text-[#B3B3B3]">
              Worker secrets (<code className="font-mono text-white">ADMIN_EMAIL</code>,{' '}
              <code className="font-mono text-white">ADMIN_PASSWORD_HASH</code>, and{' '}
              <code className="font-mono text-white">SESSION_SECRET</code>) are not configured in this environment, so administrator APIs remain locked.
            </p>
          </div>
        )}

        <form onSubmit={handleLogin} className="surface-card p-6 space-y-4">
          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Admin email</span>
            <input
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
            />
          </label>
          <label className="space-y-2 block">
            <span className="caption-3 text-[#B3B3B3]">Password</span>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 body-6 text-white"
            />
          </label>
          {authError && <p role="alert" className="caption-2 text-white">{authError}</p>}
          <button type="submit" disabled={loggingIn || !configured} className="btn-primary w-full py-3">
            {loggingIn ? 'Verifying credentials...' : 'Sign in securely'}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider inline-flex items-center gap-1">
            <ShieldCheck size={14} weight="regular" aria-hidden="true" />
            Authenticated session
          </p>
          <h1 className="heading-2 text-white">Security &amp; Ledger Console</h1>
          <p className="caption-2 text-[#8A8A8A]">{userEmail} · Persistence: {overview?.persistence}</p>
        </div>
        <button type="button" onClick={handleLogout} className="btn-secondary">
          <SignOut size={16} weight="regular" aria-hidden="true" />
          <span>Sign out</span>
        </button>
      </div>

      {overview && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="surface-card p-5 space-y-1">
              <p className="caption-4 text-[#8A8A8A]">Chain integrity</p>
              <p className="heading-5 text-white">{overview.integrity.valid ? 'Valid' : 'Broken'}</p>
            </div>
            <div className="surface-card p-5 space-y-1">
              <p className="caption-4 text-[#8A8A8A]">Anchored hashes</p>
              <p className="heading-5 font-mono text-white">{overview.integrity.totalEntries}</p>
            </div>
            <div className="surface-card p-5 space-y-1">
              <p className="caption-4 text-[#8A8A8A]">Envelopes</p>
              <p className="heading-5 font-mono text-white">{overview.envelopes.length}</p>
            </div>
            <div className="surface-card p-5 space-y-1">
              <p className="caption-4 text-[#8A8A8A]">API keys</p>
              <p className="heading-5 font-mono text-white">{overview.apiKeys.length}</p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="surface-card p-6 space-y-4">
              <h2 className="title-2 text-white inline-flex items-center gap-2">
                <Key size={18} weight="regular" aria-hidden="true" />
                Enterprise API keys
              </h2>
              <form onSubmit={handleCreateKey} className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  required
                  value={newKeyName}
                  onChange={(e) => setNewKeyName(e.target.value)}
                  placeholder="Key label"
                  className="flex-1 rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white"
                />
                <select
                  value={newKeyRole}
                  onChange={(e) => setNewKeyRole(e.target.value as 'integrator' | 'auditor')}
                  className="rounded-lg bg-[#000000] border border-[#272727] px-3 py-2 caption-2 text-white"
                >
                  <option value="integrator">Integrator</option>
                  <option value="auditor">Auditor</option>
                </select>
                <button type="submit" className="btn-primary">Create</button>
              </form>

              {mintedKey && (
                <div className="bg-[#000000] border border-[#313131] rounded-xl p-3 caption-4 font-mono text-white break-all">
                  Copy now (shown once): {mintedKey}
                </div>
              )}

              <ul className="space-y-2">
                {overview.apiKeys.map((k) => (
                  <li key={k.id} className="flex items-center justify-between gap-3 bg-[#1F1F1F] border border-[#272727] rounded-lg px-3 py-2 caption-4">
                    <div>
                      <p className="text-white">{k.name} ({k.role})</p>
                      <p className="font-mono text-[#8A8A8A]">{k.keyPrefix}... · {k.status}</p>
                    </div>
                    {k.status === 'active' && (
                      <button type="button" onClick={() => handleRevokeKey(k.id)} className="btn-ghost" aria-label={`Revoke ${k.name}`}>
                        <Trash size={14} weight="regular" aria-hidden="true" />
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>

            <section className="surface-card p-6 space-y-4">
              <h2 className="title-2 text-white">Envelope oversight</h2>
              <ul className="space-y-2">
                {overview.envelopes.length === 0 && (
                  <li className="caption-2 text-[#8A8A8A]">No envelopes recorded yet.</li>
                )}
                {overview.envelopes.map((env) => (
                  <li key={env.id} className="flex items-center justify-between gap-3 bg-[#1F1F1F] border border-[#272727] rounded-lg px-3 py-2 caption-4">
                    <div className="min-w-0">
                      <p className="text-white truncate">{env.title}</p>
                      <p className="font-mono text-[#8A8A8A]">{env.status} · {truncateMiddle(env.docHash, 10, 8)}</p>
                    </div>
                    {env.status !== 'revoked' && (
                      <button type="button" onClick={() => handleRevokeEnvelope(env.id)} className="btn-secondary">
                        Revoke
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          </div>

          <section className="surface-card p-6 space-y-4">
            <h2 className="title-2 text-white">Recent security audit trail</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left caption-4">
                <thead className="text-[#8A8A8A] border-b border-[#272727]">
                  <tr>
                    <th className="py-2 pr-4">Time</th>
                    <th className="py-2 pr-4">Actor</th>
                    <th className="py-2 pr-4">Action</th>
                    <th className="py-2 pr-4">Outcome</th>
                    <th className="py-2">IP hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#272727] font-mono">
                  {overview.audit.map((ev) => (
                    <tr key={ev.id}>
                      <td className="py-2 pr-4 text-[#8A8A8A]">{ev.createdAt.slice(0, 19)}</td>
                      <td className="py-2 pr-4 text-white">{ev.actor}</td>
                      <td className="py-2 pr-4 text-[#B3B3B3]">{ev.action}</td>
                      <td className="py-2 pr-4 text-white">{ev.outcome}</td>
                      <td className="py-2 text-[#8A8A8A]">{ev.ipHash}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
