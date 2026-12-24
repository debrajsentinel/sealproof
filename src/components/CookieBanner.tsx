import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useLanguage } from '../i18n/LanguageContext';

const CONSENT_KEY = 'sealproof_cookie_consent';

export function CookieBanner() {
  const { t } = useLanguage();
  const [dismissed, setDismissed] = useState(() => {
    if (typeof window === 'undefined') return true;
    return Boolean(window.localStorage.getItem(CONSENT_KEY));
  });

  if (dismissed) return null;

  const choose = (value: 'essential' | 'minimal') => {
    window.localStorage.setItem(CONSENT_KEY, value);
    setDismissed(true);
  };

  return (
    <aside
      role="region"
      aria-label="Cookie preferences"
      className="fixed bottom-4 left-4 right-4 sm:left-auto sm:right-6 sm:bottom-6 sm:max-w-md z-50 surface-card p-4 shadow-none"
    >
      <div className="space-y-2">
        <h2 className="title-4 text-white">{t.cookieBanner.title}</h2>
        <p className="caption-2 text-[#B3B3B3]">
          {t.cookieBanner.body}{' '}
          <Link to="/cookies" className="text-white underline underline-offset-4 hover:text-[#B3B3B3]">
            {t.cookieBanner.learnMore}
          </Link>
        </p>
        <div className="flex flex-wrap items-center gap-2 pt-2">
          <button type="button" onClick={() => choose('essential')} className="btn-primary">
            {t.cookieBanner.accept}
          </button>
          <button type="button" onClick={() => choose('minimal')} className="btn-secondary">
            {t.cookieBanner.reject}
          </button>
        </div>
      </div>
    </aside>
  );
}
