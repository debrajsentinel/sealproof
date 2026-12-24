import { describe, expect, it } from 'vitest';
import { applySecurityHeaders, checkRateLimit, hmacSha256Hex, maskEmail } from './security';

describe('SealProof Worker security controls', () => {
  it('computes deterministic HMAC-SHA256 edge timestamp attestations', async () => {
    const a = await hmacSha256Hex('secret-key-a', 'rfc3161|msg');
    const b = await hmacSha256Hex('secret-key-a', 'rfc3161|msg');
    const c = await hmacSha256Hex('secret-key-b', 'rfc3161|msg');
    expect(a).toMatch(/^[a-f0-9]{64}$/);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });

  it('applies hardened security headers on every response', () => {
    const h = new Headers();
    applySecurityHeaders(h);
    expect(h.get('X-Content-Type-Options')).toBe('nosniff');
    expect(h.get('X-Frame-Options')).toBe('DENY');
    expect(h.get('Strict-Transport-Security')).toContain('max-age=');
    expect(h.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
  });

  it('masks participant email addresses in public envelope responses', () => {
    expect(maskEmail('alice@company.com')).toBe('al***@company.com');
  });

  it('enforces sliding window rate limiting', () => {
    const key = `rl_test_${Date.now()}`;
    expect(checkRateLimit(key, 2, 10_000).allowed).toBe(true);
    expect(checkRateLimit(key, 2, 10_000).allowed).toBe(true);
    const blocked = checkRateLimit(key, 2, 10_000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);
  });
});
