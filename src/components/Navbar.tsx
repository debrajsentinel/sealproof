import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ShieldCheck, Globe } from '@phosphor-icons/react';
import { useLanguage } from '../i18n/LanguageContext';

export function Navbar() {
  const { locale, setLocale, t } = useLanguage();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!menuOpen) return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
    };
  }, [menuOpen]);

  const navLinks = [
    { to: '/sign', label: t.nav.sign },
    { to: '/verify', label: t.nav.verify },
    { to: '/esign', label: locale === 'bn' ? 'আধার ও বায়োমেট্রিক' : 'eSign & Bio' },
    { to: '/envelopes', label: t.nav.envelopes },
    { to: '/developers', label: t.nav.developers },
  ];

  const isActive = (to: string) =>
    to === '/' ? location.pathname === '/' : location.pathname.startsWith(to);

  return (
    <>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-4 focus:z-[100] focus:bg-white focus:text-black focus:px-3 focus:py-2 focus:rounded-lg button-sm"
      >
        {t.skipToContent}
      </a>

      <header className="fixed top-4 left-0 right-0 z-50 px-4 flex justify-center pointer-events-none">
        <nav
          aria-label="Primary navigation"
          className="pointer-events-auto flex items-center gap-2 sm:gap-4 rounded-2xl bg-[#181818]/80 backdrop-blur-md border border-[#272727] px-3 py-2 max-w-full"
        >
          <Link
            to="/"
            className="flex items-center gap-2 text-white px-2 py-1 rounded-lg hover:bg-[#272727] transition-colors duration-300 ease-seal shrink-0"
          >
            <ShieldCheck size={20} weight="regular" aria-hidden="true" />
            <span className="title-4 text-white">{t.brand}</span>
          </Link>

          <div className="hidden md:flex items-center gap-1">
            {navLinks.map((link) => {
              const active = isActive(link.to);
              return (
                <Link
                  key={link.to}
                  to={link.to}
                  aria-current={active ? 'page' : undefined}
                  className={`px-3 py-2 rounded-lg title-4 transition-colors duration-300 ease-seal whitespace-nowrap ${
                    active
                      ? 'bg-[#272727] text-white'
                      : 'text-[#B3B3B3] hover:text-white hover:bg-[#1F1F1F]'
                  }`}
                >
                  {link.label}
                </Link>
              );
            })}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setLocale(locale === 'en' ? 'bn' : 'en')}
              aria-label={locale === 'en' ? 'Switch language to Bangla' : 'Switch language to English'}
              className="inline-flex items-center gap-1 rounded-lg bg-[#1F1F1F] border border-[#313131] px-2 py-2 caption-3 text-[#B3B3B3] hover:text-white hover:bg-[#272727] transition-colors duration-300 ease-seal active:scale-[0.98]"
            >
              <Globe size={14} weight="regular" aria-hidden="true" />
              <span>{locale === 'en' ? 'বাং' : 'EN'}</span>
            </button>

            <Link to="/sign" className="hidden sm:inline-flex btn-primary whitespace-nowrap">
              {t.nav.cta}
            </Link>

            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-controls="mobile-nav-panel"
              aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              className="md:hidden inline-flex items-center justify-center w-9 h-9 rounded-lg bg-[#1F1F1F] border border-[#313131] text-white transition-colors duration-300 ease-seal active:scale-[0.98]"
            >
              <span className="relative w-4 h-3.5 block" aria-hidden="true">
                <span
                  className={`absolute left-0 right-0 h-[1.5px] bg-white transition-transform duration-500 ease-seal ${
                    menuOpen ? 'top-[6px] rotate-45' : 'top-0'
                  }`}
                />
                <span
                  className={`absolute left-0 right-0 top-[6px] h-[1.5px] bg-white transition-opacity duration-300 ease-seal ${
                    menuOpen ? 'opacity-0' : 'opacity-100'
                  }`}
                />
                <span
                  className={`absolute left-0 right-0 h-[1.5px] bg-white transition-transform duration-500 ease-seal ${
                    menuOpen ? 'top-[6px] -rotate-45' : 'top-[12px]'
                  }`}
                />
              </span>
            </button>
          </div>
        </nav>
      </header>

      {/* Full-height mobile menu panel with 60ms staggered reveal capped at 400ms */}
      <div
        id="mobile-nav-panel"
        aria-hidden={!menuOpen}
        className={`md:hidden fixed inset-0 z-40 bg-[#000000]/95 backdrop-blur-xl transition-opacity duration-500 ease-seal ${
          menuOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'
        }`}
      >
        <div className="pt-24 px-6 pb-8 h-full flex flex-col justify-between overflow-y-auto">
          <div className="flex flex-col gap-2">
            {navLinks.map((link, idx) => {
              const delayMs = Math.min(idx * 60, 360);
              const active = isActive(link.to);
              return (
                <Link
                  key={link.to}
                  to={link.to}
                  style={{
                    transitionDelay: menuOpen ? `${delayMs}ms` : '0ms',
                    transitionTimingFunction: 'cubic-bezier(0.22, 1, 0.36, 1)',
                  }}
                  className={`px-4 py-4 rounded-xl heading-5 border transition-all duration-500 ${
                    menuOpen ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-6'
                  } ${
                    active
                      ? 'bg-[#1F1F1F] border-[#313131] text-white'
                      : 'bg-[#181818] border-[#272727] text-[#B3B3B3]'
                  }`}
                >
                  {link.label}
                </Link>
              );
            })}
          </div>
          <Link to="/sign" className="btn-primary w-full py-3 button-md">
            {t.nav.cta}
          </Link>
        </div>
      </div>
    </>
  );
}
