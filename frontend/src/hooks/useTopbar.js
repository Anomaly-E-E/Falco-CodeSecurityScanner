import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';

// Shared by the marketing header and the app header:
// tracks whether the page is scrolled and closes the mobile menu on navigation.
export default function useTopbar(threshold = 16) {
  const location = useLocation();
  const [scrolled, setScrolled] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    let frame = 0;
    function onScroll() {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => setScrolled(window.scrollY > threshold));
    }
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('scroll', onScroll);
    };
  }, [threshold]);

  useEffect(() => { setMenuOpen(false); }, [location.pathname, location.hash]);

  return { scrolled, menuOpen, setMenuOpen };
}
