import { bytesToHex, constantTimeEqual, hexToBytes, sha256Hex } from '../shared/utils';

export interface SessionPayload {
  sub: string;
  role: 'admin' | 'auditor';
  iat: number;
  exp: number;
}

const COOKIE_NAME = 'sealproof_session';
const SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 hours

export { COOKIE_NAME };

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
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

export async function signSessionToken(
  payload: { sub: string; role: 'admin' | 'auditor' },
  secret: string
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const full: SessionPayload = {
    sub: payload.sub,
    role: payload.role,
    iat: now,
    exp: now + SESSION_TTL_SECONDS,
  };
  const body = btoa(JSON.stringify(full)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const sig = await hmacSha256Hex(secret, body);
  return `${body}.${sig}`;
}

export async function verifySessionToken(token: string, secret: string): Promise<SessionPayload | null> {
  if (!token || !secret) return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx === -1) return null;
  const body = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!body || !sig || sig.length !== 64) return null;

  const expected = await hmacSha256Hex(secret, body);
  if (!constantTimeEqual(sig, expected)) return null;

  try {
    const padded = body.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(body.length / 4) * 4, '=');
    const decoded = JSON.parse(atob(padded)) as SessionPayload;
    if (!decoded.sub || !decoded.role || typeof decoded.exp !== 'number') return null;
    if (decoded.exp < Math.floor(Date.now() / 1000)) return null;
    return decoded;
  } catch {
    return null;
  }
}

export async function derivePbkdf2Hex(password: string, saltHex: string, iterations = 100_000): Promise<string> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const salt = hexToBytes(saltHex);
  const saltCopy = new Uint8Array(salt.byteLength);
  saltCopy.set(salt);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltCopy.buffer, iterations, hash: 'SHA-256' },
    baseKey,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

export async function verifyPasswordAgainstEnv(password: string, storedSpec: string): Promise<boolean> {
  // Format: pbkdf2$<iterations>$<saltHex>$<derivedHex> OR plain sha256:<hex>
  if (storedSpec.startsWith('pbkdf2$')) {
    const parts = storedSpec.split('$');
    if (parts.length !== 4) return false;
    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHex = parts[3];
    if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 500_000) return false;
    const actualHex = await derivePbkdf2Hex(password, saltHex, iterations);
    return constantTimeEqual(actualHex, expectedHex.toLowerCase());
  }
  if (storedSpec.startsWith('sha256:')) {
    const expected = storedSpec.slice(7).toLowerCase();
    const actual = await sha256Hex(password);
    return constantTimeEqual(actual, expected);
  }
  return false;
}

export function buildSessionCookie(token: string, secure: boolean): string {
  const flags = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${SESSION_TTL_SECONDS}`,
  ];
  if (secure) flags.push('Secure');
  return flags.join('; ');
}

export function buildClearSessionCookie(secure: boolean): string {
  const flags = [
    `${COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    'Max-Age=0',
  ];
  if (secure) flags.push('Secure');
  return flags.join('; ');
}

// Per-isolate sliding window rate limiter
interface RateBucket {
  count: number;
  resetAt: number;
}
const buckets = new Map<string, RateBucket>();

export function checkRateLimit(key: string, maxRequests: number, windowMs: number): {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
} {
  const now = Date.now();
  // Periodic pruning to avoid unbounded memory growth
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

export async function hashClientIp(ip: string, pepper: string): Promise<string> {
  const full = await sha256Hex(`${pepper}:${ip}`);
  return full.slice(0, 16);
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

export { hmacSha256Hex };
