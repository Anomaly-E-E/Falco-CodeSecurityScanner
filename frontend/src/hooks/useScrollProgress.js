import { useEffect, useState } from 'react';

// How far the page has scrolled through a tall section: 0 when its top reaches
// the top of the screen, 1 when its bottom reaches the bottom of the screen.
// With fromEntry it starts earlier: 0 as soon as the top of the section comes in
// at the bottom of the screen, still 1 when its bottom reaches the bottom.
// The value is also written to the section as --p so CSS can animate from it.
export default function useScrollProgress(ref, { fromEntry = false } = {}) {
  const [progress, setProgress] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let frame = 0;

    function update() {
      const rect = el.getBoundingClientRect();
      let p = 0;
      if (fromEntry) {
        p = rect.height > 0 ? (window.innerHeight - rect.top) / rect.height : 0;
      } else {
        const distance = rect.height - window.innerHeight;
        p = distance > 0 ? -rect.top / distance : 0;
      }
      p = Math.min(1, Math.max(0, p));
      el.style.setProperty('--p', p.toFixed(4));
      // rounded so React only re-renders about 100 times over the whole section
      setProgress(Math.round(p * 100) / 100);
    }

    function onScroll() {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(update);
    }

    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, [ref, fromEntry]);

  return progress;
}
