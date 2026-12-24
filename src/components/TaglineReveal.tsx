import { useEffect, useMemo, useRef, useState } from 'react';

interface TaglineRevealProps {
  text: string;
}

/**
 * Mandatory B11 Tagline Reveal Section:
 * Each word transitions individually from ~28% muted opacity to 100% white
 * as the section scrolls across the trigger zone, throttled via requestAnimationFrame.
 */
export function TaglineReveal({ text }: TaglineRevealProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [progress, setProgress] = useState(0);
  const words = useMemo(() => text.split(/\s+/).filter(Boolean), [text]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setProgress(1);
      return;
    }

    let ticking = false;
    const update = () => {
      ticking = false;
      const rect = el.getBoundingClientRect();
      const vh = window.innerHeight || 800;
      const start = vh * 0.85;
      const end = vh * 0.32;
      const ratio = (start - rect.top) / Math.max(1, start - end);
      setProgress(Math.max(0, Math.min(1, ratio)));
    };

    const onScroll = () => {
      if (!ticking) {
        ticking = true;
        window.requestAnimationFrame(update);
      }
    };

    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, []);

  const activeCount = Math.round(progress * words.length);

  return (
    <section
      ref={containerRef}
      className="py-20 md:py-24 px-4 sm:px-6 border-y border-[#272727] bg-[#131209]"
      aria-label="Core platform statement"
    >
      <div className="max-w-[680px] mx-auto">
        <p className="heading-3 leading-tight text-balance">
          {words.map((word, index) => {
            const isLit = index < activeCount;
            return (
              <span
                key={`${word}-${index}`}
                style={{
                  transitionTimingFunction: 'cubic-bezier(0.22, 1, 0.36, 1)',
                }}
                className={`tagline-word inline-block mr-[0.26em] transition-opacity duration-500 ${
                  isLit ? 'opacity-100 text-white' : 'opacity-[0.28] text-white'
                }`}
              >
                {word}
              </span>
            );
          })}
        </p>
      </div>
    </section>
  );
}
