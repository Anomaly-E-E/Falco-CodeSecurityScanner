import React from 'react';

// Falcon head drawn as pixels ("bits"). '#' is a filled pixel, 'E' is the eye.
// The empty column under the eye is the falcon's dark cheek stripe.
const FALCON = [
  '...#####....',
  '..#######...',
  '.#########..',
  '.######E##..',
  '############',
  '#######.#.##',
  '#######.#..#',
  '#######.#...',
  '########....',
  '########....',
  '########....',
];

const PIXELS = [];
FALCON.forEach((row, y) => {
  [...row].forEach((cell, x) => {
    if (cell !== '.') PIXELS.push({ x, y, eye: cell === 'E' });
  });
});

export default function Logo({ size = 26 }) {
  return (
    <svg width={size} height={size} viewBox="-1 -1 38 35" aria-hidden="true" className="logo">
      {PIXELS.map(p => (
        <rect
          key={`${p.x}-${p.y}`}
          x={p.x * 3 + 0.25}
          y={p.y * 3 + 0.25}
          width="2.5"
          height="2.5"
          rx="0.5"
          fill={p.eye ? 'var(--logo-eye, #f5a524)' : 'var(--logo-ink, #eceef2)'}
        />
      ))}
    </svg>
  );
}
