// Precomputed results for the public demo page. No API calls are made in demo mode.

const pythonCode = `import sqlite3

DB_PASSWORD = "admin123"

def find_user(username):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()`;

const javascriptCode = `const express = require('express');
const app = express();

app.get('/search', (req, res) => {
  const q = req.query.q;
  res.send('<h1>Results for ' + q + '</h1>');
});

app.get('/file', (req, res) => {
  res.sendFile(__dirname + '/files/' + req.query.name);
});

app.listen(3000);`;

const javaCode = `import java.security.MessageDigest;

public class PasswordUtil {
    public static byte[] hash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }

    public static void runReport(String name) throws Exception {
        Runtime.getRuntime().exec("report.sh " + name);
    }
}`;

export const DEMO_SAMPLES = [
  {
    id: 'python',
    label: 'Python: login lookup',
    language: 'python',
    code: pythonCode,
    vulnerabilities: [
      {
        line: 8,
        severity: 'HIGH',
        type: 'SQL Injection',
        cwe: 'CWE-89',
        owasp: 'A03:2021 Injection',
        problem: 'The username is pasted straight into the SQL query, so whatever the user types becomes part of the query.',
        attack: "Entering ' OR '1'='1 as the username returns every user in the table.",
        vulnerableCode: `query = "SELECT * FROM users WHERE name = '" + username + "'"\ncursor.execute(query)`,
        fixedCode: `cursor.execute("SELECT * FROM users WHERE name = ?", (username,))`,
        fix: 'Use a parameterised query so the input is always treated as data, never as SQL.',
      },
      {
        line: 3,
        severity: 'HIGH',
        type: 'Hardcoded Password',
        cwe: 'CWE-798',
        owasp: 'A07:2021 Identification and Authentication Failures',
        problem: 'A database password is written directly in the source code.',
        attack: 'Anyone who can read the repository, including its git history, can log in to the database.',
        vulnerableCode: `DB_PASSWORD = "admin123"`,
        fixedCode: `import os\nDB_PASSWORD = os.environ["DB_PASSWORD"]`,
        fix: 'Load secrets from environment variables and keep them out of version control.',
      },
    ],
  },
  {
    id: 'javascript',
    label: 'JavaScript: Express routes',
    language: 'javascript',
    code: javascriptCode,
    vulnerabilities: [
      {
        line: 6,
        severity: 'HIGH',
        type: 'Cross-Site Scripting (XSS)',
        cwe: 'CWE-79',
        owasp: 'A03:2021 Injection',
        problem: 'The search term is inserted into HTML without escaping, so the browser will run any script inside it.',
        attack: 'A link with ?q=<script>...</script> runs the attacker\'s JavaScript in the victim\'s browser and can steal their session.',
        vulnerableCode: `res.send('<h1>Results for ' + q + '</h1>');`,
        fixedCode: `const escapeHtml = s => String(s).replace(/[&<>"']/g, c => \`&#\${c.charCodeAt(0)};\`);\nres.send('<h1>Results for ' + escapeHtml(q) + '</h1>');`,
        fix: 'Escape user input before putting it in HTML, or use a template engine that escapes by default.',
      },
      {
        line: 10,
        severity: 'HIGH',
        type: 'Path Traversal',
        cwe: 'CWE-22',
        owasp: 'A01:2021 Broken Access Control',
        problem: 'The file name comes from the user and is joined to a folder path without any checks.',
        attack: 'Requesting ?name=../../etc/passwd reads files outside the intended folder.',
        vulnerableCode: `res.sendFile(__dirname + '/files/' + req.query.name);`,
        fixedCode: `res.sendFile(path.basename(req.query.name), { root: path.join(__dirname, 'files') });`,
        fix: 'Strip directory parts from the name and serve files relative to a fixed root folder.',
      },
    ],
  },
  {
    id: 'java',
    label: 'Java: password utility',
    language: 'java',
    code: javaCode,
    vulnerabilities: [
      {
        line: 10,
        severity: 'HIGH',
        type: 'Command Injection',
        cwe: 'CWE-78',
        owasp: 'A03:2021 Injection',
        problem: 'User input is added to a shell command string, so extra commands can be slipped in.',
        attack: 'A name like "x; cat /etc/passwd" runs a second command on the server.',
        vulnerableCode: `Runtime.getRuntime().exec("report.sh " + name);`,
        fixedCode: `new ProcessBuilder("report.sh", name).start();`,
        fix: 'Pass arguments as a list so they are never parsed by a shell.',
      },
      {
        line: 5,
        severity: 'MEDIUM',
        type: 'Weak Password Hashing',
        cwe: 'CWE-328',
        owasp: 'A02:2021 Cryptographic Failures',
        problem: 'MD5 is fast and broken, so hashed passwords can be cracked quickly.',
        attack: 'If the database leaks, an attacker can recover most passwords with off-the-shelf cracking tools.',
        vulnerableCode: `MessageDigest md = MessageDigest.getInstance("MD5");`,
        fixedCode: `String hashed = BCrypt.hashpw(password, BCrypt.gensalt());`,
        fix: 'Use a slow, salted password hash such as bcrypt or Argon2.',
      },
    ],
  },
];
