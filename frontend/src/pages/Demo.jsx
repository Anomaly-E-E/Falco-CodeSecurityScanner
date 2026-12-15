import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { DEMO_SAMPLES } from '../demo/mockData';
import CodeView, { scrollToLine } from '../components/CodeView';
import ScanResults from '../components/ScanResults';

export default function Demo() {
  const [sampleId, setSampleId] = useState(DEMO_SAMPLES[0].id);
  const sample = DEMO_SAMPLES.find(s => s.id === sampleId);

  return (
    <div className="section" style={{ paddingTop: 72 }}>
      <div className="section-head reveal">
        <span className="eyebrow glass">
          <span className="eyebrow-dot" />
          Precomputed example
        </span>
        <h1 className="h2">See a scan without signing up</h1>
        <p className="lead">
          These are real results for deliberately vulnerable code, saved ahead of time.
          Create an account to scan your own.
        </p>
      </div>

      <div className="demo-switcher reveal" style={{ '--delay': '0.08s' }}>
        <div className="segmented glass" role="group" aria-label="Sample">
          {DEMO_SAMPLES.map(s => (
            <button
              type="button"
              key={s.id}
              aria-pressed={s.id === sampleId}
              onClick={() => setSampleId(s.id)}
            >
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <div className="split reveal" style={{ '--delay': '0.16s' }} key={sample.id}>
        <div className="fade-in">
          <h2 className="label">Sample code</h2>
          <CodeView code={sample.code} vulnerabilities={sample.vulnerabilities} />
        </div>
        <div className="fade-in">
          <h2 className="label">Results</h2>
          <ScanResults
            vulnerabilities={sample.vulnerabilities}
            language={sample.language}
            onLineClick={scrollToLine}
          />
        </div>
      </div>

      <div className="glass cta-band reveal" style={{ marginTop: 72 }}>
        <h2 className="h2">Ready to scan your own code?</h2>
        <p className="lead">10 free scans when you create an account.</p>
        <div className="row" style={{ justifyContent: 'center', gap: 12 }}>
          <Link to="/register" className="btn btn-primary btn-large">Create free account</Link>
          <Link to="/login" className="btn btn-ghost btn-large">Sign in</Link>
        </div>
      </div>
    </div>
  );
}
