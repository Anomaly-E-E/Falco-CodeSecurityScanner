import React, { useState } from 'react';

export default function CopyButton({ text }) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  }

  return (
    <button className="btn btn-ghost btn-small" onClick={handleCopy}>
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}
