import { Link } from 'react-router-dom';
import { ShieldCheck } from '@phosphor-icons/react';
import { useLanguage } from '../i18n/LanguageContext';

export function Footer() {
  const { t } = useLanguage();

  return (
    <footer className="border-t border-[#272727] bg-[#000000] px-4 sm:px-6 py-16">
      <div className="max-w-6xl mx-auto grid grid-cols-1 md:grid-cols-12 gap-10">
        <div className="md:col-span-5 space-y-3">
          <Link to="/" className="inline-flex items-center gap-2 text-white">
            <ShieldCheck size={20} weight="regular" aria-hidden="true" />
            <span className="title-3 text-white">{t.brand}</span>
          </Link>
          <p className="body-6 text-[#8A8A8A] max-w-sm">{t.footer.tagline}</p>
          <p className="caption-5 font-mono text-[#525252]">
            PAdES PKCS#7 · ECDSA P-256 · ML-DSA-65 · WebAuthn
          </p>
        </div>

        <div className="md:col-span-3 space-y-3">
          <h3 className="title-4 text-white">{t.footer.product}</h3>
          <ul className="space-y-2">
            <li>
              <Link to="/sign" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.nav.sign}
              </Link>
            </li>
            <li>
              <Link to="/verify" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.nav.verify}
              </Link>
            </li>
            <li>
              <Link to="/esign" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                eSign &amp; Biometric
              </Link>
            </li>
            <li>
              <Link to="/envelopes" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.nav.envelopes}
              </Link>
            </li>
            <li>
              <Link to="/developers" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.nav.developers}
              </Link>
            </li>
          </ul>
        </div>

        <div className="md:col-span-4 space-y-3">
          <h3 className="title-4 text-white">{t.footer.legal}</h3>
          <ul className="space-y-2">
            <li>
              <Link to="/privacy-policy" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.footer.privacy}
              </Link>
            </li>
            <li>
              <Link to="/terms" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.footer.terms}
              </Link>
            </li>
            <li>
              <Link to="/cookies" className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal">
                {t.footer.cookies}
              </Link>
            </li>
            <li>
              <a
                href="/.well-known/security.txt"
                className="body-6 text-[#8A8A8A] hover:text-white transition-colors duration-300 ease-seal"
              >
                {t.footer.security}
              </a>
            </li>
          </ul>
        </div>
      </div>

      <div className="max-w-6xl mx-auto mt-12 pt-6 border-t border-[#272727] flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <p className="caption-5 text-[#8A8A8A]">© 2026 {t.footer.copyright}</p>
        <p className="caption-5 font-mono text-[#525252]">debrajdutta200de@gmail.com</p>
      </div>
    </footer>
  );
}
