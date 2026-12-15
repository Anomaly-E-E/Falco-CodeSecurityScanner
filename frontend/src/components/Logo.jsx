import React from 'react';

// falcon head in profile; the stripe under the eye is the falcon's "malar" mark
export default function Logo({ size = 28 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="logo">
      <rect width="32" height="32" rx="8" fill="var(--accent)" />
      <g transform="translate(-1.4 -0.4)">
        <path
          d="M10 25c-.4-8 1.5-15.5 6.5-16.8 2-.5 4 .6 5.1 2.2l3 2c.3 1.2-.3 2.3-1.3 2.9-.1-.7-.6-1.2-1.4-1.3l-1 .2c-.3 2-.1 4.2.7 6.2.5 1.5.8 3 .8 4.6H10Z"
          fill="var(--bg)"
        />
        <circle cx="18" cy="11.4" r="1.5" fill="var(--accent)" />
        <path
          d="M16.9 13.2c1.1.4 1.4 1.6 1.1 3.2-.3 1.4-.9 2.6-1.8 3.4-.4-1.4-.4-3 .1-4.6.2-.8.4-1.5.6-2Z"
          fill="var(--accent)"
        />
      </g>
    </svg>
  );
}
