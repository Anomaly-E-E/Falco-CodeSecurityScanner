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
    // threshold 0 so very tall elements still trigger as soon as they enter
    }, { threshold: 0, rootMargin: '0px 0px -8% 0px' });

    function scan() {
      document.querySelectorAll('.reveal:not(.visible)').forEach(el => {
        // already on screen: show it now instead of waiting for the observer
        const rect = el.getBoundingClientRect();
        if (rect.top < window.innerHeight && rect.bottom > 0 && rect.width > 0) {
          el.classList.add('visible');
        } else {
          io.observe(el);
        }
      });
    }

    // batch DOM changes (a page or scan result rendering) into one scan
    let timer = 0;
    function scheduleScan() {
      clearTimeout(timer);
      timer = setTimeout(scan, 30);
    }

    scan();
    const mo = new MutationObserver(scheduleScan);
    mo.observe(document.body, { childList: true, subtree: true });

    return () => {
      clearTimeout(timer);
      io.disconnect();
      mo.disconnect();
    };
  }, []);
}
