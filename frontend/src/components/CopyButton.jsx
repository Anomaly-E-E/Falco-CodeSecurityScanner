import React, { useEffect, useRef, useState } from 'react';

// navigator.clipboard only exists on https/localhost, so fall back to execCommand
async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(area);
  if (!ok) throw new Error('copy failed');
}

export default function CopyButton({ text }) {
  const [status, setStatus] = useState('');
  const timer = useRef(null);

  useEffect(() => () => clearTimeout(timer.current), []);

  async function handleCopy() {
    try {
      await copyText(text);
      setStatus('Copied');
    } catch {
      setStatus('Failed');
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setStatus(''), 1500);
  }

  return (
    <button type="button" className="btn btn-ghost btn-small" onClick={handleCopy}>
      {status || 'Copy'}
    </button>
  );
}
