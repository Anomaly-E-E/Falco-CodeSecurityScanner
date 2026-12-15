import React from 'react';

const ITEMS = [
  'Python', 'JavaScript', 'Java', 'C/C++',
  'CWE-79', 'CWE-89', 'CWE-78', 'CWE-22', 'CWE-798', 'CWE-502', 'CWE-352', 'CWE-287',
];

// rendered twice so the -50% translate loops without a jump
export default function Marquee() {
  return (
    <section className="marquee" aria-label="Supported languages and CWE categories">
      <div className="marquee-window">
        <div className="marquee-track">
          <ul className="marquee-list">
            {ITEMS.map(item => <li key={item}>{item}</li>)}
          </ul>
          <ul className="marquee-list marquee-copy" aria-hidden="true">
            {ITEMS.map(item => <li key={item}>{item}</li>)}
          </ul>
        </div>
      </div>
    </section>
  );
}
