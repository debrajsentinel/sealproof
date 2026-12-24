import { describe, expect, it } from 'vitest';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  checkRateLimit,
  derivePbkdf2Hex,
  parseCookies,
  signSessionToken,
  verifyPasswordAgainstEnv,
  verifySessionToken,
} from './security';

describe('SealProof Worker security controls', () => {
  it('signs and verifies HMAC session cookies and rejects tampered tokens', async () => {
    const secret = 'test-secret-value-at-least-32-chars-long';
    const token = await signSessionToken({ sub: 'admin@sealproof.app', role: 'admin' }, secret);
    const verified = await verifySessionToken(token, secret);
    expect(verified?.sub).toBe('admin@sealproof.app');
    expect(verified?.role).toBe('admin');

    const tampered = token.slice(0, -1) + (token.endsWith('0') ? '1' : '0');
    expect(await verifySessionToken(tampered, secret)).toBeNull();
    expect(await verifySessionToken(token, 'wrong-secret')).toBeNull();
  });

  it('hashes and verifies passwords with PBKDF2-SHA256', async () => {
    const salt = '0123456789abcdef0123456789abcdef';
    const derived = await derivePbkdf2Hex('StrongPassphrase!42', salt, 20_000);
    const spec = `pbkdf2$20000$${salt}$${derived}`;
    expect(await verifyPasswordAgainstEnv('StrongPassphrase!42', spec)).toBe(true);
    expect(await verifyPasswordAgainstEnv('WrongPassword', spec)).toBe(false);
  });

  it('builds hardened HttpOnly SameSite=Strict session cookies', () => {
    const cookie = buildSessionCookie('abc.def', true);
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Strict');
    expect(cookie).toContain('Secure');

    const clear = buildClearSessionCookie(true);
    expect(clear).toContain('Max-Age=0');

    const parsed = parseCookies('foo=bar; sealproof_session=abc.def');
    expect(parsed.sealproof_session).toBe('abc.def');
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
