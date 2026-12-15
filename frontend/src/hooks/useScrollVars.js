import { useEffect } from 'react';

// Writes scroll position into CSS variables so animations can stay in CSS:
//   --scroll: 0 -> 1 over the whole page (progress bar)
//   --hero:   0 -> 1 over the first screen (hero parallax)
export default function useScrollVars() {
  useEffect(() => {
    const root = document.documentElement;
    let frame = 0;

    function update() {
      const max = root.scrollHeight - window.innerHeight;
      const y = window.scrollY;
      root.style.setProperty('--scroll', max > 0 ? (y / max).toFixed(4) : '0');
      root.style.setProperty('--hero', Math.min(1, y / window.innerHeight).toFixed(4));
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
      root.style.removeProperty('--scroll');
      root.style.removeProperty('--hero');
    };
  }, []);
}
