import React, { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import CountUp from '../components/CountUp';
import ScrollStory from '../components/ScrollStory';
import ScrollStatement from '../components/ScrollStatement';

const PREVIEW_CODE = [
  'def find_user(username):',
  '    conn = sqlite3.connect("app.db")',
  '    cursor = conn.cursor()',
  '    query = "SELECT * FROM users WHERE name = \'" + username + "\'"',
  '    cursor.execute(query)',
  '    return cursor.fetchall()',
];
const PREVIEW_FLAGGED = 4;

const STATS = [
  { value: 4, label: 'Languages supported' },
  { value: 10, label: 'OWASP Top 10 categories mapped' },
  { value: 20000, label: 'Characters per scan' },
  { value: 10, label: 'Free scans to start' },
];

const icon = (path) => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {path}
  </svg>
);

const FEATURES = [
  {
    title: 'Line-level findings',
    text: 'Every issue points at the exact line, highlighted right in your code.',
    tint: '',
    icon: icon(<><path d="M4 6h16M4 12h10M4 18h7" /><circle cx="18" cy="16" r="3" /></>),
  },
  {
    title: 'Suggested fixes, side by side',
    text: 'See the vulnerable line next to a secure rewrite, then copy it in one click.',
    tint: 'tint-green',
    icon: icon(<><rect x="3" y="4" width="8" height="16" rx="2" /><rect x="13" y="4" width="8" height="16" rx="2" /></>),
  },
  {
    title: 'CWE and OWASP tags',
    text: 'Findings are mapped to CWE ids and the OWASP Top 10, so you know what you are dealing with.',
    tint: 'tint-amber',
    icon: icon(<><path d="M20 12l-8 8-9-9V3h8z" /><circle cx="7.5" cy="7.5" r="1.5" /></>),
  },
  {
    title: 'Severity breakdown',
    text: 'High, medium and low counts at a glance. Sort by severity or by line.',
    tint: 'tint-coral',
    icon: icon(<><path d="M4 20V14M10 20V8M16 20v-4M22 20H2" /></>),
  },
  {
    title: 'Validated AI output',
    text: 'Responses are checked against a strict format. A bad answer never shows up as a clean scan.',
    tint: '',
    icon: icon(<><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z" /><path d="M8.5 12l2.5 2.5 4.5-5" /></>),
  },
  {
    title: 'Scan history',
    text: 'Every scan is saved with its findings, so you can come back to it later.',
    tint: 'tint-amber',
    icon: icon(<><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>),
  },
];

// features slide in from the side of the column they sit in
const COLUMN_REVEAL = ['reveal-left', '', 'reveal-right'];

const FAQS = [
  {
    q: 'Which languages are supported?',
    a: 'Python, JavaScript (including Node.js), Java and C/C++. The language is detected from the code you paste.',
  },
  {
    q: 'Is my code stored?',
    a: 'No. Falco saves the findings and the length of the code for your history, but not the code itself.',
  },
  {
    q: 'How accurate is it?',
    a: 'It catches common issues like injection, hardcoded secrets and unsafe deserialization well, but AI can miss things or be wrong. Treat it as a second pair of eyes, not a replacement for a security review.',
  },
  {
    q: 'What counts as a scan?',
    a: 'One click of "Scan code" uses one credit, whatever the size of the code (up to 20,000 characters). If a scan fails, the credit is refunded.',
  },
  {
    q: 'Do I need a credit card?',
    a: 'No. You get 10 free scans when you sign up, and all you need is an email address.',
  },
];

function ProductPreview() {
  return (
    <div className="preview reveal reveal-scale" style={{ '--delay': '0.25s' }}>
      <div className="preview-parallax">
        <div className="glass preview-window">
          <div className="preview-chrome">
            <span /><span /><span />
            <p className="small faint">users.py</p>
          </div>
          <pre className="preview-code">
            {PREVIEW_CODE.map((line, i) => (
              <div key={i} className={i + 1 === PREVIEW_FLAGGED ? 'preview-line flagged' : 'preview-line'}>
                <span className="preview-num">{i + 1}</span>
                <span>{line}</span>
              </div>
            ))}
          </pre>
        </div>

        <div className="glass glass-strong preview-finding">
          <div className="row" style={{ gap: 8 }}>
            <span className="tag tag-high">High</span>
            <span className="preview-finding-title">SQL Injection</span>
          </div>
          <p className="small muted">Line {PREVIEW_FLAGGED} builds a query from user input.</p>
          <div className="row" style={{ gap: 6 }}>
            <span className="tag">CWE-89</span>
            <span className="tag">A03 Injection</span>
          </div>
        </div>
      </div>
    </div>
  );
}

function FaqItem({ item, open, onToggle, id }) {
  return (
    <div className={`faq-item${open ? ' open' : ''}`}>
      <button
        type="button"
        className="faq-question"
        aria-expanded={open}
        aria-controls={`faq-${id}`}
        onClick={onToggle}
      >
        <span>{item.q}</span>
        <span className="faq-icon" aria-hidden="true" />
      </button>
      <div className="faq-answer" id={`faq-${id}`} role="region">
        <div>
          <p className="muted">{item.a}</p>
        </div>
      </div>
    </div>
  );
}

export default function Landing() {
  const location = useLocation();
  const [openFaq, setOpenFaq] = useState(0);

  // /#features etc. should scroll to the section, also when coming from another page
  useEffect(() => {
    if (!location.hash) return;
    const target = document.getElementById(location.hash.slice(1));
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, [location.hash]);

  return (
    <>
      <section className="hero">
        <div className="hero-copy">
          <span className="eyebrow glass reveal">
            <span className="eyebrow-dot" />
            Code security scanner
          </span>
          <h1 className="display reveal" style={{ '--delay': '0.08s' }}>
            Find <span className="gradient-text">security flaws</span> before they ship.
          </h1>
          <p className="lead reveal" style={{ '--delay': '0.16s' }}>
            Paste your code and get every vulnerability with its exact line, severity,
            CWE tag and a ready-to-use fix. In seconds, not days.
          </p>
          <div className="row reveal" style={{ '--delay': '0.24s', gap: 12, marginTop: 8 }}>
            <Link to="/register" className="btn btn-primary btn-large">Get started free</Link>
            <Link to="/demo" className="btn btn-ghost btn-large">Try the demo</Link>
          </div>
          <p className="small faint reveal" style={{ '--delay': '0.3s' }}>10 free scans. No card needed.</p>
        </div>

        <ProductPreview />
      </section>

      <section className="section stats-strip">
        {STATS.map((stat, i) => (
          <div key={stat.label} className="glass stat-tile reveal reveal-scale" style={{ '--delay': `${i * 0.07}s` }}>
            <p className="stat-tile-value"><CountUp value={stat.value} /></p>
            <p className="small muted">{stat.label}</p>
          </div>
        ))}
      </section>

      <ScrollStory />

      <ScrollStatement text="Every finding. Every line. Explained." />

      <section className="section anchor" id="features">
        <div className="section-head reveal">
          <h2 className="h2">Fix it, not just find it</h2>
          <p className="lead">Results you can act on straight away, written for developers rather than auditors.</p>
        </div>
        <div className="grid-3">
          {FEATURES.map((feature, i) => (
            <div
              key={feature.title}
              className={`glass glass-hover feature-card reveal ${COLUMN_REVEAL[i % 3]}`}
              style={{ '--delay': `${(i % 3) * 0.08}s` }}
            >
              <span className={`feature-icon ${feature.tint}`}>{feature.icon}</span>
              <h3 className="h3">{feature.title}</h3>
              <p className="small muted">{feature.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="section anchor" id="faq">
        <div className="section-head reveal">
          <h2 className="h2">Questions</h2>
        </div>
        <div className="faq glass reveal">
          {FAQS.map((item, i) => (
            <FaqItem
              key={item.q}
              id={i}
              item={item}
              open={openFaq === i}
              onToggle={() => setOpenFaq(openFaq === i ? -1 : i)}
            />
          ))}
        </div>
      </section>

      <section className="section">
        <div className="glass cta-band reveal reveal-scale">
          <h2 className="h2">Scan your first file in under a minute.</h2>
          <p className="lead">Create a free account and get 10 scans. No card needed.</p>
          <div className="row" style={{ justifyContent: 'center', gap: 12 }}>
            <Link to="/register" className="btn btn-primary btn-large">Get started free</Link>
            <Link to="/demo" className="btn btn-ghost btn-large">See an example</Link>
          </div>
        </div>
      </section>
    </>
  );
}
