import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { noMotion } from '../utils/motion';

const FIRST = ['Find security', 'flaws before', 'they ship.'];
const SECOND = ['Falco catches', 'them first.'];
const INTRO_MS = 1200; // first headline decodes from 1s and 0s
const PAUSE_MS = 400; // readable for a moment before the bugs show up
const SEQ_MS = 2500; // bugs -> scan -> new headline
const GLITCH_FIRST_MS = 700; // first glitch shortly after the sequence ends
const GLITCH_EVERY_MS = 900; // gap after each glitch, so a new one starts every 1.2-2s
const GLITCH_JITTER_MS = 800;
const GLITCH_MS = 320;
const GLITCH_TONES = ['red', 'white', 'amber'];

// sequence timeline (p = 0 -> 1 over SEQ_MS)
const BUG_START = 0.06; // letters start turning into bugs
const BUG_SPREAD = 0.3;
const SCAN_START = 0.48; // same numbers as .hero-scan in index.css
const SCAN_SPEED = 4;
const DECODE_START = 0.74; // second headline turns from 1s and 0s into letters
const DECODE_SPREAD = 0.16;

// same index -> same number every render, so letters don't flicker randomly
function seeded(n) {
  let t = (n + 0x6d2b79f5) | 0;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}

function bit(i, step) {
  return seeded(i * 131 + step * 7) > 0.5 ? '1' : '0';
}

const clamp01 = (n) => Math.min(1, Math.max(0, n));

// splits the lines into letters, remembering the line and word each one is in
function toLetters(lines, offset) {
  const out = [];
  let word = 0;
  lines.forEach((line, row) => {
    [...line].forEach((char, col) => {
      if (char === ' ') word++;
      const i = offset + out.length;
      out.push({ char, row, col, i, word, r: seeded(i), kind: Math.floor(seeded(i + 999) * 3) });
    });
    word++;
  });
  return out;
}

const randomItem = (list) => list[Math.floor(Math.random() * list.length)];

// one letter from every word so the glitch is spread over the whole headline,
// plus 1-2 extra, then 1-2 of them turn into bugs and the rest into 1s and 0s
function pickGlitch(letters) {
  const usable = letters.filter(l => /\w/.test(l.char));
  const words = [...new Set(usable.map(l => l.word))];
  const picked = words.map(w => randomItem(usable.filter(l => l.word === w)));
  const size = picked.length + 1 + Math.floor(Math.random() * 2);
  while (picked.length < size) {
    const l = randomItem(usable);
    if (!picked.includes(l)) picked.push(l);
  }
  for (let n = picked.length - 1; n > 0; n--) {
    const m = Math.floor(Math.random() * (n + 1));
    [picked[n], picked[m]] = [picked[m], picked[n]];
  }
  const bugs = 1 + Math.floor(Math.random() * 2);
  return new Map(picked.map((l, n) => [l.i, n < bugs ? 'bug' : 'bin']));
}

function Bug({ kind, red }) {
  const cls = `bug ${red ? 'bug-red' : 'bug-white'}`;
  const props = { className: cls, viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', strokeWidth: 1.4, strokeLinecap: 'round' };
  if (kind === 0) {
    // beetle
    return (
      <svg {...props}>
        <ellipse cx="8" cy="9" rx="3.2" ry="4.2" fill="currentColor" stroke="none" />
        <circle cx="8" cy="3.8" r="1.6" fill="currentColor" stroke="none" />
        <path d="M4.8 7L2 5.5M4.8 9.5H1.8M4.8 12L2.4 13.8M11.2 7L14 5.5M11.2 9.5h3M11.2 12l2.4 1.8" />
      </svg>
    );
  }
  if (kind === 1) {
    // spider
    return (
      <svg {...props}>
        <circle cx="8" cy="9" r="3" fill="currentColor" stroke="none" />
        <circle cx="8" cy="5" r="1.5" fill="currentColor" stroke="none" />
        <path d="M5.5 7.5L2.5 4M5 9H1.5M5.4 10.6L2 13M6.2 11.8L4.5 15M10.5 7.5L13.5 4M11 9h3.5M10.6 10.6L14 13M9.8 11.8l1.7 3.2" />
      </svg>
    );
  }
  // small bug with antennae
  return (
    <svg {...props}>
      <rect x="5" y="6" width="6" height="7.5" rx="3" fill="currentColor" stroke="none" />
      <path d="M6.5 6L5 2.5M9.5 6L11 2.5M5 8.5H2.5M5 11.5L2.8 13M11 8.5h2.5M11 11.5l2.2 1.5" />
    </svg>
  );
}

function Letter({ letter, state, step, glitched }) {
  if (letter.char === ' ') return ' ';
  let over = null;
  if (state === 'bin') over = bit(letter.i, step);
  if (state === 'bug' || state === 'caught') over = <Bug kind={letter.kind} red={letter.r > 0.7} />;

  // glitched letters flash a different colour on every flicker step
  let cls = `ch is-${state}`;
  if (glitched) cls += ` glitching tone-${GLITCH_TONES[Math.floor(seeded(letter.i * 31 + step) * 3)]}`;

  return (
    <span className={cls} style={{ '--d': `${(letter.r * -0.9).toFixed(2)}s` }}>
      <span className="ch-real">{letter.char}</span>
      {over && <span className="ch-over">{over}</span>}
    </span>
  );
}

function Lines({ lines, letters, stateOf, step, glitch, className = '' }) {
  return (
    <span className={`hero-layer ${className}`}>
      {lines.map((line, row) => (
        <span key={row} className="hero-line">
          {letters.filter(l => l.row === row).map(l => (
            <Letter key={l.i} letter={l} state={stateOf(l)} step={step} glitched={!!glitch?.has(l.i)} />
          ))}
        </span>
      ))}
    </span>
  );
}

function HeroRest() {
  return (
    <div className="hero-rest">
      <p className="lead">
        Paste your code and get every vulnerability with its exact line, severity,
        CWE tag and a ready-to-use fix. In seconds, not days.
      </p>
      <div className="row" style={{ gap: 12 }}>
        <Link to="/register" className="btn btn-primary btn-large">Get started free</Link>
        <Link to="/demo" className="btn btn-ghost btn-large">Try the demo</Link>
      </div>
      <p className="small faint">10 free scans. No card needed.</p>
    </div>
  );
}

function StaticHero() {
  return (
    <section className="hero-seq hero-static">
      <div className="hero-stage">
        <div className="hero-inner">
          <h1 className="hero-title">
            <span className="hero-layer">
              <span>Find security flaws before they ship.</span>
              <span className="hero-accent">Falco catches them first.</span>
            </span>
          </h1>
          <HeroRest />
        </div>
      </div>
    </section>
  );
}

function AnimatedHero() {
  const [intro, setIntro] = useState(0);
  const [p, setP] = useState(0);
  const [tick, setTick] = useState(0);

  const first = useMemo(() => toLetters(FIRST, 0), []);
  const second = useMemo(() => toLetters(SECOND, 500), []);

  // plays once on load: decode, short pause, then bugs, scan and the new headline
  useEffect(() => {
    let frame = 0;
    const begin = performance.now();
    const total = INTRO_MS + PAUSE_MS + SEQ_MS;
    function run(now) {
      const elapsed = now - begin;
      setIntro(Math.min(1, elapsed / INTRO_MS));
      setP(clamp01((elapsed - INTRO_MS - PAUSE_MS) / SEQ_MS));
      setTick(Math.floor(elapsed / 70));
      if (elapsed < total) frame = requestAnimationFrame(run);
    }
    frame = requestAnimationFrame(run);
    // background tabs pause animation frames; still end on the final headline
    const fallback = setTimeout(() => {
      setIntro(1);
      setP(1);
    }, total + 300);
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(fallback);
    };
  }, []);

  // after the sequence, 5-6 letters across the headline glitch every 1.2-2s
  // and snap back after GLITCH_MS
  const [glitch, setGlitch] = useState(null);
  const done = p >= 1;
  useEffect(() => {
    if (!done) return;
    let timer = 0;
    let flicker = 0;

    function schedule(wait) {
      timer = setTimeout(fire, wait);
    }
    function fire() {
      setGlitch(pickGlitch(second));
      flicker = setInterval(() => setTick(t => t + 1), 70);
      timer = setTimeout(() => {
        clearInterval(flicker);
        setGlitch(null);
        schedule(GLITCH_EVERY_MS + Math.random() * GLITCH_JITTER_MS);
      }, GLITCH_MS);
    }

    schedule(GLITCH_FIRST_MS);
    return () => {
      clearTimeout(timer);
      clearInterval(flicker);
    };
  }, [done, second]);

  const scan = clamp01((p - SCAN_START) * SCAN_SPEED);
  const step = tick;

  function firstState(l) {
    // the scan line passes a row once it's moved past the middle of it
    if (scan > (l.row + 0.5) / FIRST.length) return 'caught';
    if (p > BUG_START + l.r * BUG_SPREAD) return 'bug';
    const decodedAt = (l.i / first.length) * 0.8 + l.r * 0.2;
    return intro >= decodedAt ? 'real' : 'bin';
  }

  // rows of the new headline appear as 1s and 0s right behind the scan line, then decode
  function secondState(l) {
    if (scan <= (l.row + 0.5) / FIRST.length) return 'hidden';
    if (glitch?.has(l.i)) return glitch.get(l.i);
    return p > DECODE_START + l.r * DECODE_SPREAD ? 'real' : 'bin';
  }

  const total = first.filter(l => l.char !== ' ').length;
  const bugs = first.filter(l => l.char !== ' ' && firstState(l) === 'bug').length;
  const caught = first.filter(l => l.char !== ' ' && firstState(l) === 'caught').length;

  let status = 'falco scan ./your-code';
  if (intro < 1) status = 'decoding…';
  else if (caught === total) status = '0 issues left. all caught';
  else if (scan > 0) status = `scanning… ${caught}/${total} caught`;
  else if (bugs > 0) status = `${bugs} bugs found`;

  return (
    <section className="hero-seq" style={{ '--p': p }}>
      <div className="hero-stage">
        <div className="hero-inner">
          <p className="hero-status" aria-hidden="true">&gt; {status}</p>
          <h1 className="hero-title">
            <span className="sr-only">Find security flaws before they ship. Falco catches them first.</span>
            <span aria-hidden="true" style={{ display: 'contents' }}>
              <Lines lines={FIRST} letters={first} stateOf={firstState} step={step} />
              <Lines lines={SECOND} letters={second} stateOf={secondState} step={step} glitch={glitch} className="hero-accent" />
              <span className="hero-scan" />
            </span>
          </h1>
          <HeroRest />
        </div>
      </div>
    </section>
  );
}

export default function HeroSequence() {
  // decided once: the class is set before React renders
  const [still] = useState(noMotion);
  return still ? <StaticHero /> : <AnimatedHero />;
}
