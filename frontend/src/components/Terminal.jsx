import React, { useEffect, useRef, useState } from 'react';
import { noMotion } from '../utils/motion';

const COMMAND = 'falco scan users.py';
const OUTPUT = [
  { text: 'reading users.py (8 lines, python)', cls: 'term-out' },
  { text: 'checking against the OWASP Top 10...', cls: 'term-out' },
  { text: 'HIGH    line 5  SQL injection (CWE-89)', cls: 'term-high' },
  { text: 'MEDIUM  line 7  hardcoded password (CWE-798)', cls: 'term-medium' },
  { text: '> 2 issues found (1 high)', cls: 'term-ok' },
];

// types the command once it scrolls into view, then prints the output line by line
export default function Terminal() {
  const ref = useRef(null);
  const [typed, setTyped] = useState(0);
  const [lines, setLines] = useState(0);

  useEffect(() => {
    if (noMotion() || !('IntersectionObserver' in window)) {
      setTyped(COMMAND.length);
      setLines(OUTPUT.length);
      return;
    }

    const timers = [];
    function play() {
      for (let i = 1; i <= COMMAND.length; i++) {
        timers.push(setTimeout(() => setTyped(i), 300 + i * 45));
      }
      const typedAt = 300 + COMMAND.length * 45;
      OUTPUT.forEach((_, i) => {
        timers.push(setTimeout(() => setLines(i + 1), typedAt + 400 + i * 380));
      });
    }

    const io = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) {
        io.disconnect();
        play();
      }
    }, { threshold: 0.3 });
    io.observe(ref.current);

    return () => {
      io.disconnect();
      timers.forEach(clearTimeout);
    };
  }, []);

  const done = lines === OUTPUT.length;

  return (
    <div ref={ref} className="terminal">
      <div className="preview-chrome">
        <span /><span /><span />
        <p className="small faint">terminal</p>
      </div>
      <div className="terminal-body">
        <p className="sr-only">
          $ {COMMAND}. {OUTPUT.map(l => l.text).join('. ')}
        </p>
        <div aria-hidden="true">
          <p className="term-line term-cmd">
            {COMMAND.slice(0, typed)}
            {lines === 0 && <span className="cursor" />}
          </p>
          {OUTPUT.slice(0, lines).map(line => (
            <p key={line.text} className={`term-line ${line.cls}`}>{line.text}</p>
          ))}
          {done && <p className="term-line term-cmd"><span className="cursor" /></p>}
        </div>
      </div>
    </div>
  );
}
