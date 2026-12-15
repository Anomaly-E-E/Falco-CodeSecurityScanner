import React from 'react';

const NAMES = {
  python: 'Python',
  javascript: 'JavaScript',
  java: 'Java',
  'c/c++': 'C/C++',
};

export default function LanguageTag({ language }) {
  if (!language) return null;
  return <span className="tag">{NAMES[language] || language}</span>;
}
