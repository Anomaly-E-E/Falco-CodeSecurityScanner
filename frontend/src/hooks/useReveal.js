import { useEffect } from 'react';

// Adds .visible to .reveal elements as they scroll into view, which plays a
// one-off entrance animation. Content is visible without the class, so a missed
// element is never hidden. A MutationObserver picks up elements added later.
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
    // a little below the screen, so the animation has started before it's seen
    }, { threshold: 0, rootMargin: '0px 0px 10% 0px' });

    function scan() {
      document.querySelectorAll('.reveal:not(.visible)').forEach(el => io.observe(el));
    }

    // anything already scrolled past or on screen after 1.5s gets marked too,
    // in case the observer missed it (e.g. a jump to /#faq)
    function sweep() {
      document.querySelectorAll('.reveal:not(.visible)').forEach(el => {
        if (el.getBoundingClientRect().top < window.innerHeight) el.classList.add('visible');
      });
    }

    let timer = 0;
    function scheduleScan() {
      clearTimeout(timer);
      timer = setTimeout(scan, 30);
    }

    scan();
    const fallback = setTimeout(sweep, 1500);
    const mo = new MutationObserver(scheduleScan);
    mo.observe(document.body, { childList: true, subtree: true });

    return () => {
      clearTimeout(timer);
      clearTimeout(fallback);
      io.disconnect();
      mo.disconnect();
    };
  }, []);
}
