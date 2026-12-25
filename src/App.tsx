import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import Lenis from 'lenis';
import { Navbar } from './components/Navbar';
import { Footer } from './components/Footer';
import { CookieBanner } from './components/CookieBanner';
import { LandingPage } from './pages/LandingPage';
import { SignPage } from './pages/SignPage';
import { VerifyPage } from './pages/VerifyPage';
import { EsignPage } from './pages/EsignPage';
import { EnvelopesPage } from './pages/EnvelopesPage';
import { DevelopersPage } from './pages/DevelopersPage';
import { CookiesPage, NotFoundPage, PrivacyPolicyPage, TermsPage } from './pages/LegalPages';

export default function App() {
  const { pathname } = useLocation();

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const lenis = new Lenis({ duration: 1.0, smoothWheel: true });
    let rafId = 0;
    const raf = (time: number) => {
      lenis.raf(time);
      rafId = window.requestAnimationFrame(raf);
    };
    rafId = window.requestAnimationFrame(raf);
    return () => {
      window.cancelAnimationFrame(rafId);
      lenis.destroy();
    };
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-[#000000] text-white">
      <Navbar />
      <main id="main-content" className="flex-1">
        <div key={pathname} className="transition-opacity duration-300 ease-seal">
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/sign" element={<SignPage />} />
            <Route path="/verify" element={<VerifyPage />} />
            <Route path="/verify/:logId" element={<VerifyPage />} />
            <Route path="/esign" element={<EsignPage />} />
            <Route path="/envelopes" element={<EnvelopesPage />} />
            <Route path="/developers" element={<DevelopersPage />} />
            <Route path="/privacy-policy" element={<PrivacyPolicyPage />} />
            <Route path="/terms" element={<TermsPage />} />
            <Route path="/cookies" element={<CookiesPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Routes>
        </div>
      </main>
      <Footer />
      <CookieBanner />
    </div>
  );
}
