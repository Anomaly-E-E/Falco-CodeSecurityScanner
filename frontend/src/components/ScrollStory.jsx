import React, { useRef } from 'react';
import useScrollProgress from '../hooks/useScrollProgress';

const CODE = [
  'import sqlite3',
  '',
  'def get_user(username):',
  '    conn = sqlite3.connect("app.db")',
  '    query = "SELECT * FROM users WHERE name = \'" + username + "\'"',
  '    user = conn.execute(query).fetchone()',
  '    ADMIN_PASSWORD = "admin123"',
  '    return user',
];

// line number -> severity, lit up as the scan line passes
const FLAGGED = { 5: 'high', 7: 'medium' };

const STEPS = [
  { title: 'Paste your code', text: 'Drop in a file or a single function. The language is detected for you.' },
  { title: 'Falco analyzes it', text: 'Every line is checked for real security issues, and each result is validated before you see it.' },
  { title: 'Get the fix', text: 'Each finding comes with the exact line, a severity, and a secure rewrite you can copy.' },
];

// The product window. All motion comes from --p (0 to 1) set on the section,
// counted from when it starts coming in at the bottom of the screen:
// 0 - 0.42 the code scrolls in, 0.42 - 0.75 the scan sweeps, 0.8 - 1 the fix slides in.
function StoryWindow() {
  return (
    <div className="story-window-wrap">
      <div className="glass story-window">
        <div className="preview-chrome">
          <span /><span /><span />
          <p className="small faint">users.py</p>
        </div>
        <div className="story-code" style={{ '--n': CODE.length }}>
          {CODE.map((line, i) => (
            <div
              key={i}
              className={`story-line ${FLAGGED[i + 1] ? `flag-${FLAGGED[i + 1]}` : ''}`}
              style={{ '--i': i }}
            >
              <span className="preview-num">{i + 1}</span>
              <span>{line || ' '}</span>
            </div>
          ))}
          <div className="story-scan" aria-hidden="true" />
        </div>
      </div>

      <div className="glass glass-strong story-fix">
        <div className="row" style={{ gap: 8 }}>
          <span className="tag tag-high">High</span>
          <span className="preview-finding-title">SQL Injection</span>
          <span className="tag">CWE-89</span>
        </div>
        <div className="story-fix-code">
          <p className="section-title">Original</p>
          <pre className="code-block before">query = "... name = '" + username + "'"</pre>
          <p className="section-title">Fixed</p>
          <pre className="code-block after">conn.execute("... name = ?", (username,))</pre>
        </div>
      </div>
    </div>
  );
}

export default function ScrollStory() {
  const ref = useRef(null);
  const progress = useScrollProgress(ref, { fromEntry: true });
  const step = progress < 0.45 ? 0 : progress < 0.8 ? 1 : 2;

  return (
    <section ref={ref} className="story anchor" id="how" aria-label="How it works">
      {/* pinned version for larger screens */}
      <div className="story-stage">
        <div className="story-inner">
          <div className="story-captions">
            <p className="label">How it works</p>
            <div className="story-caption-stack">
              {STEPS.map((s, i) => (
                <div
                  key={s.title}
                  className={`story-caption ${i === step ? 'active' : i < step ? 'past' : ''}`}
                  aria-hidden={i !== step}
                >
                  <p className="story-step-num">Step {i + 1}</p>
                  <h2 className="h2">{s.title}</h2>
                  <p className="lead">{s.text}</p>
                </div>
              ))}
            </div>
            <div className="story-dots" aria-hidden="true">
              {STEPS.map((s, i) => <span key={s.title} className={i <= step ? 'on' : ''} />)}
            </div>
          </div>
          <StoryWindow />
        </div>
      </div>

      {/* stacked version for phones and reduced motion */}
      <div className="story-stacked">
        <div className="section-head reveal">
          <h2 className="h2">How it works</h2>
        </div>
        {STEPS.map((s, i) => (
          <div key={s.title} className="story-stacked-step reveal" style={{ '--delay': `${i * 0.08}s` }}>
            <p className="story-step-num">Step {i + 1}</p>
            <h3 className="h3">{s.title}</h3>
            <p className="muted">{s.text}</p>
          </div>
        ))}
        <div className="reveal" style={{ '--p': 1 }}>
          <StoryWindow />
        </div>
      </div>
    </section>
  );
}
