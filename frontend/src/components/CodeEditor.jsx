import React from 'react';

export const MAX_CODE_LENGTH = 20000;

// just the textarea and its footer; the card and toolbar live in Dashboard
export default function CodeEditor({ value, onChange, disabled }) {
  const overLimit = value.length > MAX_CODE_LENGTH;
  const lineCount = value ? value.split('\n').length : 0;

  return (
    <>
      <textarea
        className="editor-textarea"
        value={value}
        onChange={e => onChange(e.target.value)}
        disabled={disabled}
        placeholder="Paste a function, a file or a snippet..."
        aria-label="Code to scan"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
      />
      <div className="editor-footer">
        <span>{lineCount} {lineCount === 1 ? 'line' : 'lines'}</span>
        <span className={overLimit ? 'over' : ''}>
          {value.length.toLocaleString()} / {MAX_CODE_LENGTH.toLocaleString()} characters
        </span>
      </div>
    </>
  );
}
