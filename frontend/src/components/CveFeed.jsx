import React, { useEffect, useRef, useState } from 'react';
import { RECENT_CVES, CHECKED_ON } from '../data/recentCves';
import { noMotion } from '../utils/motion';

function formatDate(iso, withYear = true) {
  const opts = withYear ? { day: 'numeric', month: 'short', year: 'numeric' } : { day: '2-digit', month: 'short' };
  return new Date(`${iso}T00:00:00`).toLocaleDateString('en-GB', opts);
}

// A small "threat feed" window. The alerts drop in one by one the first time
// it scrolls into view, and each CVSS ring fills up to its score.
export default function CveFeed() {
  const windowRef = useRef(null);
  const [play, setPlay] = useState(false);

  useEffect(() => {
    if (noMotion() || !('IntersectionObserver' in window)) {
      setPlay(true);
      return;
    }
    const io = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) {
        clearTimeout(fallback);
        setPlay(true);
        io.disconnect();
      }
    }, { threshold: 0.3 });
    io.observe(windowRef.current);

    // if the observer never fires, show the feed anyway after 1.5s
    const fallback = setTimeout(() => {
      io.disconnect();
      setPlay(true);
    }, 1500);

    return () => {
      clearTimeout(fallback);
      io.disconnect();
    };
  }, []);

  return (
    <section className="section cve-section anchor" id="cves">
      <div className="cve-wrap">
        <div className="cve-copy reveal reveal-left">
          <p className="cve-kicker">// threat feed</p>
          <h2 className="h2 glitch-hover">
            <span className="glitch" data-text="Being exploited right now">Being exploited right now</span>
          </h2>
          <p className="lead">
            The newest vulnerabilities attackers are using in the wild. Most come down to one
            unsafe line, like injection or broken auth, the kind Falco flags in your own code.
          </p>
          <p className="small faint">Last checked {formatDate(CHECKED_ON)} · source: NVD, CISA KEV</p>
        </div>

        <div ref={windowRef} className={`glass cve-window${play ? ' play' : ''}`}>
          <div className="preview-chrome">
            <span /><span /><span />
            <p className="small faint">falco // threat-feed</p>
            <span className="cve-live" aria-hidden="true"><i />live</span>
          </div>
          <ul className="cve-list">
            {RECENT_CVES.map((cve, i) => (
              <li key={cve.id} className="cve-item" style={{ '--i': i }}>
                <span
                  className={`cve-ring${cve.severity === 'CRITICAL' ? '' : ' medium'}`}
                  style={{ '--to': cve.cvss * 10 }}
                  title={`CVSS ${cve.cvss.toFixed(1)}`}
                >
                  {cve.cvss.toFixed(1)}
                </span>
                <a className="cve-main" href={cve.source} target="_blank" rel="noopener noreferrer">
                  <span className="cve-id">{cve.id}</span>
                  <span className="cve-product">{cve.product}</span>
                  <span className="cve-summary">{cve.summary}</span>
                </a>
                <div className="cve-side">
                  <span>{formatDate(cve.published, false)}</span>
                  {cve.exploited && <span className="cve-exploited"><i />exploited</span>}
                  <span>{cve.cwe}</span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
