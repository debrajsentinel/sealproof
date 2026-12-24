import { Link } from 'react-router-dom';
import { ArrowLeft } from '@phosphor-icons/react';

function LegalShell({ title, updated, children }: { title: string; updated: string; children: React.ReactNode }) {
  return (
    <article className="pt-28 pb-20 px-4 sm:px-6 max-w-3xl mx-auto space-y-8">
      <Link to="/" className="inline-flex items-center gap-2 caption-3 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
        <ArrowLeft size={14} weight="regular" aria-hidden="true" />
        <span>Back to home</span>
      </Link>
      <div className="space-y-2 border-b border-[#272727] pb-6">
        <h1 className="heading-2 text-white">{title}</h1>
        <p className="caption-4 font-mono text-[#8A8A8A]">Last updated: {updated}</p>
      </div>
      <div className="space-y-6 body-3 text-[#B3B3B3]">{children}</div>
    </article>
  );
}

export function PrivacyPolicyPage() {
  return (
    <LegalShell title="Privacy policy" updated="2026-12-24">
      <section className="space-y-2">
        <h2 className="title-1 text-white">Zero upload document handling</h2>
        <p>
          PDF documents, PKCS#12 certificate archives, passphrases, and private signing keys are processed strictly inside your local browser memory. SealProof servers do not receive or store raw document contents.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="title-1 text-white">Anchored transparency metadata</h2>
        <p>
          When you opt to anchor a signature event, our API stores only the SHA-256 document digest, algorithm identifiers, public key fingerprints, optional signer display label, and timestamp receipt metadata needed for public QR verification.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="title-1 text-white">Security logs and IP hashing</h2>
        <p>
          Administrative security events record a truncated salted SHA-256 hash of the client IP address rather than plaintext IP addresses for rate limiting and audit integrity.
        </p>
      </section>
    </LegalShell>
  );
}

export function TermsPage() {
  return (
    <LegalShell title="Terms of service" updated="2026-12-24">
      <section className="space-y-2">
        <h2 className="title-1 text-white">Cryptographic proofs and legal qualification</h2>
        <p>
          SealProof provides open standard cryptographic signing (PAdES PKCS#7, ECDSA P-256, and ML-DSA-65). Legal enforceability of electronic signatures depends on your jurisdiction and whether you pair signing with an accredited certificate authority and qualified timestamp service.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="title-1 text-white">Immutable transparency log</h2>
        <p>
          Hash records voluntarily anchored to the public transparency log form an append only chain. Do not include confidential names or secrets inside optional display labels.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="title-1 text-white">Responsible security reporting</h2>
        <p>
          Report suspected cryptographic or platform vulnerabilities to security@sealproof.app following our disclosure file at /.well-known/security.txt.
        </p>
      </section>
    </LegalShell>
  );
}

export function CookiesPage() {
  return (
    <LegalShell title="Cookie policy" updated="2026-12-24">
      <section className="space-y-2">
        <h2 className="title-1 text-white">Essential storage only</h2>
        <p>
          SealProof uses local browser storage to remember your selected language (English or Bangla) and cookie preference, plus an HttpOnly SameSite=Strict session cookie strictly for authenticated administrator sessions.
        </p>
      </section>
      <section className="space-y-2">
        <h2 className="title-1 text-white">No advertising or analytics trackers</h2>
        <p>
          We do not embed third party ad pixels, cross site fingerprinting scripts, or behavioral analytics trackers anywhere in the platform.
        </p>
      </section>
    </LegalShell>
  );
}

export function NotFoundPage() {
  return (
    <div className="pt-40 pb-32 px-4 text-center max-w-lg mx-auto space-y-6">
      <p className="caption-3 font-mono text-[#8A8A8A]">404</p>
      <h1 className="heading-2 text-white">Page not found</h1>
      <p className="body-3 text-[#B3B3B3]">
        The requested route or verification page does not exist.
      </p>
      <div className="flex justify-center gap-3">
        <Link to="/" className="btn-primary">Return home</Link>
        <Link to="/verify" className="btn-secondary">Verify a PDF</Link>
      </div>
    </div>
  );
}
