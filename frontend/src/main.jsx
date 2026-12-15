import React, { useEffect } from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, useLocation } from 'react-router-dom';
import App from './App';
import './index.css';

// browsers restore the old scroll position on refresh; always start at the top instead
if ('scrollRestoration' in window.history) {
  window.history.scrollRestoration = 'manual';
}
// a leftover #section in the URL would make the browser jump there on refresh
if (window.location.hash) {
  window.history.replaceState(null, '', window.location.pathname + window.location.search);
}
window.scrollTo(0, 0);

// new page = start at the top (hash links like /#features handle their own scrolling)
function ScrollToTop() {
  const { pathname, hash } = useLocation();
  useEffect(() => {
    if (!hash) window.scrollTo(0, 0);
  }, [pathname, hash]);
  return null;
}

// ?static (handy for screenshots) and the reduced motion setting both turn off
// scroll effects and animations; components check for this class too
const staticMode = new URLSearchParams(window.location.search).has('static');
if (staticMode || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
  document.documentElement.classList.add('no-motion');
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <ScrollToTop />
      <App />
    </BrowserRouter>
  </React.StrictMode>
);
