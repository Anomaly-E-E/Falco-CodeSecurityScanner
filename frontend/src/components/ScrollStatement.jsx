import React, { useRef } from 'react';
import useScrollProgress from '../hooks/useScrollProgress';

// each word goes from dim to bright as you scroll through the section (CSS reads --p)
export default function ScrollStatement({ text }) {
  const ref = useRef(null);
  useScrollProgress(ref);
  const words = text.split(' ');

  return (
    <section ref={ref} className="statement">
      <div className="statement-stage">
        <p className="statement-text" style={{ '--n': words.length }}>
          <span className="sr-only">{text}</span>
          {words.map((word, i) => (
            <span key={i} className="statement-word" style={{ '--i': i }} aria-hidden="true">
              {word}{' '}
            </span>
          ))}
        </p>
      </div>
    </section>
  );
}
