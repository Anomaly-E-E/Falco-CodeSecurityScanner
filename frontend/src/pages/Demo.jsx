import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { DEMO_SAMPLES } from '../demo/mockData';
import CodeView, { scrollToLine } from '../components/CodeView';
import ScanResults from '../components/ScanResults';

export default function Demo() {
  const [sampleId, setSampleId] = useState(DEMO_SAMPLES[0].id);
  const sample = DEMO_SAMPLES.find(s => s.id === sampleId);

  return (
    <div className="page">
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 24 }}>
        <div>
          <h1 className="page-title">Falco demo</h1>
          <p className="muted small">
            Example scans of deliberately vulnerable code. These results are precomputed;
            sign up to scan your own code.
          </p>
        </div>
        <div className="row">
          <Link to="/login" className="btn btn-ghost">Sign in</Link>
          <Link to="/register" className="btn btn-primary">Create account</Link>
        </div>
      </div>

      <div className="row" style={{ marginBottom: 20, gap: 8 }}>
        {DEMO_SAMPLES.map(s => (
          <button
            type="button"
            key={s.id}
            className={`btn btn-small ${s.id === sampleId ? 'btn-ghost' : 'btn-link'}`}
            onClick={() => setSampleId(s.id)}
          >
            {s.label}
          </button>
        ))}
      </div>

      <div className="split">
        <div>
          <h2 className="label">Sample code</h2>
          <CodeView code={sample.code} vulnerabilities={sample.vulnerabilities} />
        </div>
        <div>
          <h2 className="label">Results</h2>
          <ScanResults
            vulnerabilities={sample.vulnerabilities}
            language={sample.language}
            onLineClick={scrollToLine}
          />
        </div>
      </div>
    </div>
  );
}
