import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CaretDown,
  Check,
  Fingerprint,
  LockKey,
  QrCode,
  ShieldCheck,
  Stack,
  X,
} from '@phosphor-icons/react';
import { useLanguage } from '../i18n/LanguageContext';
import { CryptoSeal3D } from '../components/CryptoSeal3D';
import { Reveal } from '../components/Reveal';
import { TaglineReveal } from '../components/TaglineReveal';

export function LandingPage() {
  const { t } = useLanguage();
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  const benefitIcons = [LockKey, ShieldCheck, Fingerprint, QrCode];
  const archIcons = [Stack, ShieldCheck, Fingerprint, QrCode];

  return (
    <div className="bg-[#000000] text-white">
      {/* HERO */}
      <section className="pt-32 pb-16 md:pt-40 md:pb-24 px-4 sm:px-6">
        <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-7 space-y-6">
            <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
              {t.hero.eyebrow}
            </p>
            <h1 className="heading-1 hero-heading-gradient max-w-[680px] leading-[1.05]">
              {t.hero.titleLine1}
              <br />
              {t.hero.titleLine2}
            </h1>
            <p className="body-3 text-[#B3B3B3] max-w-[680px]">
              {t.hero.subtitle}
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-2">
              <Link to="/sign" className="btn-primary px-4 py-3 button-sm">
                <span>{t.hero.primaryCta}</span>
                <ArrowRight size={16} weight="regular" aria-hidden="true" />
              </Link>
              <Link to="/verify" className="btn-secondary px-4 py-3 button-sm">
                {t.hero.secondaryCta}
              </Link>
            </div>
            <p className="caption-4 font-mono text-[#8A8A8A] pt-2">
              {t.hero.proofLine}
            </p>
          </div>

          <div className="lg:col-span-5">
            <div className="surface-card p-3">
              <div className="bg-[#000000] rounded-xl border border-[#272727] overflow-hidden">
                <CryptoSeal3D />
              </div>
              <div className="flex items-center justify-between px-2 pt-3 pb-1 caption-5 font-mono text-[#8A8A8A]">
                <span>PAdES / PKCS#7</span>
                <span>ML-DSA-65</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* PROBLEM -> SOLUTION */}
      <section className="py-16 md:py-24 px-4 sm:px-6 border-t border-[#272727]">
        <div className="max-w-6xl mx-auto space-y-10">
          <Reveal>
            <div className="max-w-[680px] space-y-3">
              <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
                {t.problem.eyebrow}
              </p>
              <h2 className="heading-2 text-white">{t.problem.title}</h2>
              <p className="body-3 text-[#B3B3B3]">{t.problem.body}</p>
            </div>
          </Reveal>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Reveal>
              <div className="surface-card p-6 h-full space-y-4">
                <h3 className="title-2 text-[#B3B3B3]">{t.problem.oldLabel}</h3>
                <ul className="space-y-3">
                  {t.problem.oldItems.map((item) => (
                    <li key={item} className="flex items-start gap-3 body-6 text-[#8A8A8A]">
                      <X size={16} weight="regular" className="mt-1 shrink-0 text-[#8A8A8A]" aria-hidden="true" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </Reveal>

            <Reveal delayMs={80}>
              <div className="bg-[#1F1F1F] border border-[#313131] rounded-2xl p-6 h-full space-y-4">
                <h3 className="title-2 text-white">{t.problem.newLabel}</h3>
                <ul className="space-y-3">
                  {t.problem.newItems.map((item) => (
                    <li key={item} className="flex items-start gap-3 body-6 text-white">
                      <Check size={16} weight="regular" className="mt-1 shrink-0 text-white" aria-hidden="true" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </Reveal>
          </div>
        </div>
      </section>

      {/* MANDATORY B11 TAGLINE REVEAL */}
      <TaglineReveal text={t.taglineReveal} />

      {/* BENEFITS (2x2 restrained layout) */}
      <section className="py-16 md:py-24 px-4 sm:px-6">
        <div className="max-w-6xl mx-auto space-y-12">
          <Reveal>
            <div className="max-w-[680px] space-y-3">
              <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
                {t.benefits.eyebrow}
              </p>
              <h2 className="heading-2 text-white">{t.benefits.title}</h2>
            </div>
          </Reveal>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {t.benefits.items.map((item, idx) => {
              const Icon = benefitIcons[idx % benefitIcons.length];
              return (
                <Reveal key={item.title} delayMs={idx * 60}>
                  <article className="surface-card p-6 h-full flex flex-col gap-4 hover:border-[#313131] transition-colors duration-300 ease-seal">
                    <div className="w-10 h-10 rounded-lg bg-[#1F1F1F] border border-[#272727] flex items-center justify-center text-white">
                      <Icon size={20} weight="regular" aria-hidden="true" />
                    </div>
                    <h3 className="title-1 text-white">{item.title}</h3>
                    <p className="body-6 text-[#B3B3B3]">{item.detail}</p>
                  </article>
                </Reveal>
              );
            })}
          </div>
        </div>
      </section>

      {/* HOW IT WORKS */}
      <section className="py-16 md:py-24 px-4 sm:px-6 border-t border-[#272727] bg-[#181818]">
        <div className="max-w-6xl mx-auto space-y-12">
          <Reveal>
            <div className="max-w-[680px] space-y-3">
              <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
                {t.howItWorks.eyebrow}
              </p>
              <h2 className="heading-2 text-white">{t.howItWorks.title}</h2>
            </div>
          </Reveal>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {t.howItWorks.steps.map((s, idx) => (
              <Reveal key={s.step} delayMs={idx * 70}>
                <div className="bg-[#000000] border border-[#272727] rounded-2xl p-6 h-full space-y-4">
                  <span className="caption-3 font-mono text-[#8A8A8A]">{s.step}</span>
                  <h3 className="title-1 text-white">{s.title}</h3>
                  <p className="body-6 text-[#B3B3B3]">{s.detail}</p>
                </div>
              </Reveal>
            ))}
          </div>
        </div>
      </section>

      {/* CRYPTOGRAPHIC ARCHITECTURE */}
      <section className="py-16 md:py-24 px-4 sm:px-6 border-t border-[#272727]">
        <div className="max-w-6xl mx-auto space-y-12">
          <Reveal>
            <div className="max-w-[680px] space-y-3">
              <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
                {t.architecture.eyebrow}
              </p>
              <h2 className="heading-2 text-white">{t.architecture.title}</h2>
              <p className="body-3 text-[#B3B3B3]">{t.architecture.subtitle}</p>
            </div>
          </Reveal>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {t.architecture.cards.map((card, idx) => {
              const Icon = archIcons[idx % archIcons.length];
              return (
                <Reveal key={card.title} delayMs={idx * 50}>
                  <div className="surface-card p-6 h-full flex flex-col justify-between gap-6">
                    <div className="space-y-3">
                      <Icon size={20} weight="regular" className="text-white" aria-hidden="true" />
                      <h3 className="title-3 text-white">{card.title}</h3>
                      <p className="body-6 text-[#8A8A8A]">{card.detail}</p>
                    </div>
                    <p className="caption-4 font-mono text-white bg-[#1F1F1F] border border-[#272727] rounded-lg px-2 py-1 inline-block w-fit">
                      {card.spec}
                    </p>
                  </div>
                </Reveal>
              );
            })}
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section className="py-16 md:py-24 px-4 sm:px-6 border-t border-[#272727]">
        <div className="max-w-3xl mx-auto space-y-10">
          <Reveal>
            <div className="space-y-3">
              <p className="caption-3 font-mono text-[#8A8A8A] uppercase tracking-wider">
                {t.faq.eyebrow}
              </p>
              <h2 className="heading-3 text-white">{t.faq.title}</h2>
            </div>
          </Reveal>

          <div className="space-y-3">
            {t.faq.items.map((item, idx) => {
              const expanded = openFaq === idx;
              return (
                <div key={item.q} className="surface-card overflow-hidden">
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setOpenFaq(expanded ? null : idx)}
                    className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-[#1F1F1F] transition-colors duration-300 ease-seal"
                  >
                    <span className="title-3 text-white">{item.q}</span>
                    <CaretDown
                      size={18}
                      weight="regular"
                      aria-hidden="true"
                      className={`shrink-0 text-[#B3B3B3] transition-transform duration-300 ease-seal ${
                        expanded ? 'rotate-180' : ''
                      }`}
                    />
                  </button>
                  {expanded && (
                    <div className="px-6 pb-6 pt-1 body-6 text-[#B3B3B3]">
                      {item.a}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* RISK REVERSAL & FINAL CTA */}
      <section className="py-20 md:py-24 px-4 sm:px-6 border-t border-[#272727] bg-[#181818]">
        <Reveal>
          <div className="max-w-[680px] mx-auto text-center space-y-6">
            <h2 className="heading-2 text-white">{t.riskReversal.title}</h2>
            <p className="body-3 text-[#B3B3B3]">{t.riskReversal.subtitle}</p>
            <div className="flex justify-center pt-2">
              <Link to="/sign" className="btn-primary px-6 py-3 button-md">
                <span>{t.riskReversal.primaryCta}</span>
                <ArrowRight size={16} weight="regular" aria-hidden="true" />
              </Link>
            </div>
            <p className="caption-4 text-[#8A8A8A]">{t.riskReversal.note}</p>
          </div>
        </Reveal>
      </section>
    </div>
  );
}
