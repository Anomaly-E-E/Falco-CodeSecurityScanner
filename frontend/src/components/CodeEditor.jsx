import React from 'react';

export const MAX_CODE_LENGTH = 20000;

export default function CodeEditor({ value, onChange, disabled }) {
  const overLimit = value.length > MAX_CODE_LENGTH;

  return (
    <div>
      <textarea
        className={`form-input code ${overLimit ? 'invalid' : ''}`}
        value={value}
        onChange={e => onChange(e.target.value)}
        disabled={disabled}
        placeholder="Paste your code here"
        aria-label="Code to scan"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        style={{ minHeight: 280, fontSize: '0.82rem', resize: 'vertical', display: 'block' }}
      />
      <div className="row small" style={{ justifyContent: 'space-between', marginTop: 6 }}>
        <span className="muted">Python, JavaScript, Java, C/C++</span>
        <span style={{ color: overLimit ? 'var(--high)' : 'var(--text-faint)' }}>
          {value.length.toLocaleString()} / {MAX_CODE_LENGTH.toLocaleString()}
        </span>
      </div>
    </div>
  );
}
