const { GoogleGenerativeAI } = require('@google/generative-ai');
const { parseFindings, OWASP_TOP_10 } = require('../utils/findings');

let model = null;

// created on first use so the rest of the app (and the tests) can load without a key
function getModel() {
  if (!process.env.GEMINI_API_KEY) {
    throw new Error('Missing GEMINI_API_KEY environment variable');
  }
  if (!model) {
    const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
    model = genAI.getGenerativeModel({
      model: 'models/gemini-flash-lite-latest',
      generationConfig: { responseMimeType: 'application/json', temperature: 0.2 },
    });
  }
  return model;
}


function detectLanguage(code) {
  const lower = code.toLowerCase();

  // C/C++ checked first — #include is unambiguous
  if (lower.includes('#include') || lower.includes('printf(') || lower.includes('std::')) {
    return 'c/c++';
  }

  // Java — check before JS since 'import' appears in both
  if (lower.includes('public class ') || lower.includes('system.out.println') || lower.includes('private ')) {
    return 'java';
  }

  // Python — print( is distinct enough after ruling out C/Java
  if (lower.includes('def ') || lower.includes('print(')) {
    return 'python';
  }

  if (lower.includes('const ') || lower.includes('let ') || lower.includes('var ') ||
      lower.includes('function ') || lower.includes('=> ') ||
      lower.includes('require(') || lower.includes('console.log')) {
    return 'javascript';
  }

  return 'unknown';
}


function buildPrompt(code, language) {
  const numbered = code
    .split('\n')
    .map((line, i) => `${i + 1}: ${line}`)
    .join('\n');

  return `You are a cybersecurity expert. Analyze this ${language} code for security vulnerabilities.

Return ONLY a JSON array. Each item must have exactly these fields:
{
  "line": <line number where the issue is>,
  "severity": "HIGH" | "MEDIUM" | "LOW",
  "type": "short vulnerability name, e.g. SQL Injection",
  "cwe": "most specific CWE id, e.g. CWE-89",
  "owasp": "one of: ${Object.keys(OWASP_TOP_10).join(', ')} (OWASP Top 10 2021)",
  "problem": "plain-language description anyone can understand",
  "attack": "how an attacker could exploit this, 1-2 sentences",
  "vulnerableCode": "the exact vulnerable line(s) copied from the code, without line numbers",
  "fixedCode": "the same line(s) rewritten securely, drop-in replacement",
  "fix": "one sentence explaining the fix"
}

Rules:
- If no vulnerabilities are found, return [].
- Only report real, defensible issues. Do not invent vulnerabilities.
- Report each separate occurrence on its own line number.
- Line numbers are shown before each line below; do not include them in vulnerableCode or fixedCode.

Code to analyze:
${numbered}`;
}


async function analyzeCode(code, language = detectLanguage(code)) {
  if (language === 'unknown') {
    throw new Error('Could not detect programming language. Supported: Python, JavaScript, Java, C/C++');
  }

  const result = await getModel().generateContent(buildPrompt(code, language));
  return parseFindings(result.response.text(), code.split('\n').length);
}


module.exports = { detectLanguage, analyzeCode };
