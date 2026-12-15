import { useEffect } from 'react';

// Adds .visible to every .reveal element once it scrolls into view.
// Called once in App. A MutationObserver picks up .reveal elements that
// appear later (new pages, scan results), so pages don't need to call it.
export default function useReveal() {
  useEffect(() => {
    if (!('IntersectionObserver' in window)) {
      document.querySelectorAll('.reveal').forEach(el => el.classList.add('visible'));
      return;
    }

    const io = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });

    let frame = 0;
    function watchNew() {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        document.querySelectorAll('.reveal:not(.visible)').forEach(el => io.observe(el));
      });
    }

    watchNew();
    const mo = new MutationObserver(watchNew);
    mo.observe(document.body, { childList: true, subtree: true });

    return () => {
      cancelAnimationFrame(frame);
      io.disconnect();
      mo.disconnect();
    };
  }, []);
}
