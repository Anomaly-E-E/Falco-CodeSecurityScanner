// Runs FalcoAI on deliberately vulnerable samples and reports how many known issues it caught.
// Usage: npm run eval   (needs GEMINI_API_KEY in backend/.env, uses a few Gemini calls)
require('dotenv').config({ quiet: true });
const fs = require('fs');
const path = require('path');
const { analyzeCode } = require('../src/services/scanService');

const SAMPLES_DIR = path.join(__dirname, 'samples');
const expected = require('./expected.json');
const LINE_TOLERANCE = 2;

function isCaught(issue, findings) {
  return findings.some(f =>
    f.cwe === issue.cwe ||
    (f.line !== null && Math.abs(f.line - issue.line) <= LINE_TOLERANCE)
  );
}

function wait(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function main() {
  if (!process.env.GEMINI_API_KEY) {
    console.error('GEMINI_API_KEY is missing. Add it to backend/.env and try again.');
    process.exit(1);
  }

  let totalExpected = 0;
  let totalCaught = 0;
  let falsePositives = 0;
  let failedFiles = 0;

  for (const file of Object.keys(expected)) {
    const code = fs.readFileSync(path.join(SAMPLES_DIR, file), 'utf8');
    const issues = expected[file];

    let findings;
    try {
      findings = await analyzeCode(code);
    } catch (error) {
      console.log(`ERROR  ${file}: ${error.message}`);
      totalExpected += issues.length;
      failedFiles++;
      continue;
    }

    if (issues.length === 0) {
      falsePositives += findings.length;
      const label = findings.length === 0 ? 'PASS ' : 'FAIL ';
      console.log(`${label} ${file}: clean sample, ${findings.length} finding(s) reported`);
    } else {
      const caught = issues.filter(issue => isCaught(issue, findings)).length;
      totalExpected += issues.length;
      totalCaught += caught;
      const label = caught === issues.length ? 'PASS ' : 'MISS ';
      const found = findings.map(f => `${f.cwe || '?'}@${f.line ?? '?'}`).join(', ') || 'nothing';
      console.log(`${label} ${file}: caught ${caught}/${issues.length} (reported: ${found})`);
    }

    await wait(1500);
  }

  const percent = totalExpected ? Math.round((totalCaught / totalExpected) * 100) : 0;
  console.log('\n' + '-'.repeat(50));
  console.log(`Caught ${totalCaught} / ${totalExpected} known issues (${percent}%)`);
  console.log(`False positives on clean samples: ${falsePositives}`);
  if (failedFiles) console.log(`Samples that errored: ${failedFiles}`);
}

main();
