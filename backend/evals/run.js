// Runs FalcoAI on deliberately vulnerable samples and reports how many known issues it caught.
// Usage: npm run eval   (needs GEMINI_API_KEY in backend/.env, uses one Gemini call per sample)
require('dotenv').config({ quiet: true });
const fs = require('fs');
const path = require('path');
const { analyzeCode } = require('../src/services/scanService');

const SAMPLES_DIR = path.join(__dirname, 'samples');
const expected = require('./expected.json');
const LINE_TOLERANCE = 2;
const DELAY_MS = 1500;

function isCaught(issue, findings) {
  return findings.some(f =>
    f.cwe === issue.cwe ||
    (f.line !== null && Math.abs(f.line - issue.line) <= LINE_TOLERANCE)
  );
}

function wait(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function printRow(file, status, detail) {
  console.log(file.padEnd(26) + status.padEnd(8) + detail);
}

async function main() {
  if (!process.env.GEMINI_API_KEY) {
    console.error('GEMINI_API_KEY is missing. Add it to backend/.env and try again.');
    process.exit(1);
  }

  let totalExpected = 0;
  let totalCaught = 0;
  let falsePositives = 0;
  let errored = 0;

  printRow('FILE', 'STATUS', 'DETAILS');
  console.log('-'.repeat(70));

  const files = Object.keys(expected);
  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const issues = expected[file];
    totalExpected += issues.length;

    try {
      const code = fs.readFileSync(path.join(SAMPLES_DIR, file), 'utf8');
      const findings = await analyzeCode(code);

      if (issues.length === 0) {
        falsePositives += findings.length;
        printRow(file, findings.length === 0 ? 'PASS' : 'FP', `${findings.length} finding(s) on clean file`);
      } else {
        const caught = issues.filter(issue => isCaught(issue, findings)).length;
        totalCaught += caught;
        const reported = findings.map(f => `${f.cwe || '?'}@${f.line ?? '?'}`).join(', ') || 'nothing';
        printRow(file, caught === issues.length ? 'PASS' : 'MISS', `${caught}/${issues.length} caught (reported: ${reported})`);
      }
    } catch (error) {
      errored++;
      printRow(file, 'ERROR', error.message);
    }

    if (i < files.length - 1) await wait(DELAY_MS);
  }

  const recall = totalExpected ? Math.round((totalCaught / totalExpected) * 100) : 0;
  console.log('-'.repeat(70));
  console.log(`Caught ${totalCaught} / ${totalExpected} expected issues (recall ${recall}%)`);
  console.log(`False positives on clean files: ${falsePositives}`);
  if (errored) console.log(`Samples that errored: ${errored}`);
}

main();
