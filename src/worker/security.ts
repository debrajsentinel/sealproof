import { bytesToHex, randomId } from '../shared/utils';

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

// Per-isolate sliding window rate limiter
interface RateBucket {
  count: number;
  resetAt: number;
}
const buckets = new Map<string, RateBucket>();

export function checkRateLimit(
  key: string,
  maxRequests: number,
  windowMs: number
): {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
} {
  const now = Date.now();
  if (buckets.size > 2000) {
    for (const [k, v] of buckets.entries()) {
      if (v.resetAt <= now) buckets.delete(k);
    }
  }
  const existing = buckets.get(key);
  if (!existing || existing.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, remaining: Math.max(0, maxRequests - 1), retryAfterSec: 0 };
  }
  if (existing.count >= maxRequests) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.ceil((existing.resetAt - now) / 1000),
    };
  }
  existing.count += 1;
  return { allowed: true, remaining: Math.max(0, maxRequests - existing.count), retryAfterSec: 0 };
}

export function applySecurityHeaders(headers: Headers): void {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  headers.set(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)'
  );
  headers.set(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "font-src 'self' data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "worker-src 'self' blob:",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
}

export function maskEmail(email: string): string {
  const [user, domain] = email.split('@');
  if (!user || !domain) return '***';
  const head = user.slice(0, 2);
  return `${head}***@${domain}`;
}

// ---- W3C OpenTelemetry-compatible Trace Context ----
export function resolveTraceparent(incoming: string | null | undefined): {
  traceparent: string;
  traceId: string;
  spanId: string;
} {
  if (incoming && /^00-[a-f0-9]{32}-[a-f0-9]{16}-[a-f0-9]{2}$/.test(incoming.trim())) {
    const parts = incoming.trim().split('-');
    const newSpanBuf = new Uint8Array(8);
    crypto.getRandomValues(newSpanBuf);
    const spanId = bytesToHex(newSpanBuf);
    return {
      traceparent: `00-${parts[1]}-${spanId}-${parts[3]}`,
      traceId: parts[1],
      spanId,
    };
  }
  const traceBuf = new Uint8Array(16);
  const spanBuf = new Uint8Array(8);
  crypto.getRandomValues(traceBuf);
  crypto.getRandomValues(spanBuf);
  const traceId = bytesToHex(traceBuf);
  const spanId = bytesToHex(spanBuf);
  return { traceparent: `00-${traceId}-${spanId}-01`, traceId, spanId };
}

// ---- Bounded Ring Buffer for Real p50/p95/p99 API Latency ----
const MAX_SAMPLES = 500;
const latencySamples: number[] = [];
let totalApiRequests = 0;
let totalApiErrors = 0;

export function recordApiMetric(durationMs: number, status: number): void {
  totalApiRequests += 1;
  if (status >= 500) totalApiErrors += 1;
  latencySamples.push(durationMs);
  if (latencySamples.length > MAX_SAMPLES) {
    latencySamples.shift();
  }
}

export function computePercentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

export function getLatencySnapshot() {
  const sorted = [...latencySamples].sort((a, b) => a - b);
  return {
    sampleCount: sorted.length,
    totalRequests: totalApiRequests,
    errorRate: totalApiRequests === 0 ? 0 : Math.round((totalApiErrors / totalApiRequests) * 10_000) / 100,
    p50Ms: computePercentile(sorted, 50),
    p95Ms: computePercentile(sorted, 95),
    p99Ms: computePercentile(sorted, 99),
  };
}

// ---- Structured Single-Line JSON Logger (Zero PII / Zero PDF Bytes) ----
export function logStructured(entry: {
  level: 'info' | 'warn' | 'error';
  requestId: string;
  traceId: string;
  method: string;
  path: string;
  status: number;
  durationMs: number;
  msg?: string;
}): void {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    service: 'sealproof',
    ...entry,
  });
  if (entry.level === 'error') console.error(line);
  else if (entry.level === 'warn') console.warn(line);
  else console.log(line);
}

export function createRequestId(): string {
  return randomId('req', 6);
}
