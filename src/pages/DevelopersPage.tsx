import { useState } from 'react';
import { Code, Play } from '@phosphor-icons/react';
import { api } from '../lib/api';

const endpoints = [
  { method: 'GET', path: '/api/v1/health', desc: 'Service status, persistence backend, and Merkle chain integrity summary.' },
  { method: 'GET', path: '/api/v1/logs?limit=25', desc: 'Paginated append only transparency log entries with chain head hash.' },
  { method: 'POST', path: '/api/v1/logs', desc: 'Anchor a hash only dual signature event (strictly rejects PDF bytes).' },
  { method: 'GET', path: '/api/v1/verify/:logId', desc: 'Public proof lookup linked from signed PDF QR stamps.' },
  { method: 'POST', path: '/api/v1/timestamp', desc: 'Request an internal HMAC-SHA256 timestamp receipt (not an accredited RFC 3161 DER TSA token).' },
  { method: 'POST', path: '/api/v1/envelopes', desc: 'Create a hash only multi party signing envelope and issue invite links.' },
  { method: 'GET', path: '/api/v1/esign/providers', desc: 'List supported CCA India eSign 2.1 ESP profiles and gateway mode.' },
  { method: 'POST', path: '/api/v1/esign/request', desc: 'Build a hash only CCA eSign 2.1 XML request (never accepts Aadhaar numbers).' },
  { method: 'GET', path: '/api/v1/proof/verify-chain', desc: 'Recompute and audit the complete append only transparency hash chain.' },
  { method: 'GET', path: '/api/v1/metrics', desc: 'Live p50, p95, and p99 API latency snapshot and error rate telemetry.' },
];

export function DevelopersPage() {
  const [output, setOutput] = useState<string>('');
  const [loading, setLoading] = useState(false);

  const testHealth = async () => {
    setLoading(true);
    try {
      const res = await api.health();
      setOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      setOutput(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setLoading(false);
    }
  };

  const testLogs = async () => {
    setLoading(true);
    try {
      const res = await api.listLogs(5);
      setOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      setOutput(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="pt-28 pb-20 px-4 sm:px-6 max-w-6xl mx-auto space-y-10">
      <div className="space-y-2 max-w-[680px]">
        <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
          Enterprise API
        </p>
        <h1 className="heading-2 text-white">Integrate hash only anchoring and verification</h1>
        <p className="body-3 text-[#B3B3B3]">
          All endpoints enforce strict Zod schemas, reject unknown fields, apply rate limiting, and never accept raw PDF files or private keys.
        </p>
      </div>

      <section className="surface-card overflow-hidden">
        <div className="divide-y divide-[#272727]">
          {endpoints.map((ep) => (
            <div key={ep.path} className="p-5 flex flex-col sm:flex-row sm:items-center gap-3">
              <span className="caption-4 font-mono px-2 py-1 rounded-lg bg-[#1F1F1F] border border-[#272727] text-white w-fit shrink-0">
                {ep.method}
              </span>
              <code className="caption-2 font-mono text-white shrink-0">{ep.path}</code>
              <p className="body-6 text-[#8A8A8A]">{ep.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="surface-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-white">
            <Code size={18} weight="regular" aria-hidden="true" />
            <h2 className="title-2">Live API check</h2>
          </div>
          <p className="body-6 text-[#B3B3B3]">
            Query the connected Edge Worker API directly from this browser session.
          </p>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={testHealth} disabled={loading} className="btn-primary">
              <Play size={14} weight="regular" aria-hidden="true" />
              <span>GET /api/v1/health</span>
            </button>
            <button type="button" onClick={testLogs} disabled={loading} className="btn-secondary">
              <Play size={14} weight="regular" aria-hidden="true" />
              <span>GET /api/v1/logs</span>
            </button>
          </div>
          <pre className="bg-[#000000] border border-[#272727] rounded-xl p-4 caption-5 font-mono text-[#B3B3B3] overflow-x-auto min-h-[160px]">
            {loading ? 'Executing request...' : output || '// Response output appears here'}
          </pre>
        </div>

        <div className="surface-card p-6 space-y-4">
          <h2 className="title-2 text-white">Timestamp request example</h2>
          <pre className="bg-[#000000] border border-[#272727] rounded-xl p-4 caption-5 font-mono text-[#B3B3B3] overflow-x-auto">
{`curl -X POST https://sealproof.app/api/v1/timestamp \\
  -H "Content-Type: application/json" \\
  -d '{
    "messageImprint": "<64-char-sha256-hex>"
  }'`}
          </pre>
          <h3 className="title-4 text-white pt-2">Security boundaries</h3>
          <ul className="space-y-2 body-6 text-[#8A8A8A]">
            <li>Strict Zod schemas block extra fields and document payloads.</li>
            <li>CSP, HSTS, X-Frame-Options DENY, and nosniff headers on every response.</li>
            <li>Per IP sliding window rate limiting on timestamp, log anchoring, and envelope routes.</li>
            <li>Zero accounts and no admin panel attack surface.</li>
          </ul>
        </div>
      </section>
    </div>
  );
}
