import React, { useEffect, useRef, useState } from 'react';
import { noMotion } from '../utils/motion';

// Counts from 0 to `value` the first time it scrolls into view.
// `format` turns the number into the text shown (e.g. 20 -> "20k").
export default function CountUp({ value, duration = 1200, format = (n) => n.toLocaleString() }) {
  const ref = useRef(null);
  const [shown, setShown] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (noMotion() || !('IntersectionObserver' in window)) {
      setShown(value);
      return;
    }

    let frame = 0;
    let fallback = 0;
    let started = false;

    function start() {
      if (started) return;
      started = true;
      // if animation frames are paused (background tab), still end on the real value
      fallback = setTimeout(() => setShown(value), duration + 200);
      const begin = performance.now();
      function tick(now) {
        const t = (now - begin) / duration;
        if (t >= 1) {
          setShown(value); // always land on the exact number
          return;
        }
        setShown(Math.round(value * (1 - Math.pow(1 - t, 3))));
        frame = requestAnimationFrame(tick);
      }
      frame = requestAnimationFrame(tick);
    }

    const io = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) {
        io.disconnect();
        start();
      }
    }, { threshold: 0 });

    const rect = el.getBoundingClientRect();
    if (rect.top < window.innerHeight && rect.bottom > 0) start();
    else io.observe(el);

    return () => {
      io.disconnect();
      cancelAnimationFrame(frame);
      clearTimeout(fallback);
    };
  }, [value, duration]);

  return (
    <span ref={ref}>
      <span aria-hidden="true">{format(shown)}</span>
      <span className="sr-only">{format(value)}</span>
    </span>
  );
}
