import React, { useEffect, useRef } from 'react';
import { noMotion } from '../utils/motion';

// dot grid behind everything; an amber spotlight in the grid follows the pointer
export default function Ambient() {
  const ref = useRef(null);

  useEffect(() => {
    if (noMotion() || !window.matchMedia('(pointer: fine)').matches) return;
    const el = ref.current;
    let frame = 0;
    let x = 0;
    let y = 0;

    function onMove(e) {
      x = e.clientX;
      y = e.clientY;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        el.style.setProperty('--mx', `${x}px`);
        el.style.setProperty('--my', `${y}px`);
      });
    }

    window.addEventListener('pointermove', onMove, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('pointermove', onMove);
    };
  }, []);

  return <div ref={ref} className="ambient" aria-hidden="true" />;
}
