// The 4 most recent CVEs shown on the landing page, newest first.
// Details from NVD; "exploited" means it's listed in the CISA Known Exploited Vulnerabilities catalog.
// Update this list by hand when it gets stale.
export const CHECKED_ON = '2026-12-14';

export const RECENT_CVES = [
  {
    id: 'CVE-2026-105519',
    product: 'Microsoft Windows IIS',
    summary: 'A path equivalence flaw lets an unauthenticated attacker run code remotely when Forms authentication is used.',
    cwe: 'CWE-41',
    severity: 'HIGH',
    cvss: 8.1,
    published: '2026-12-10',
    exploited: true,
  },
  {
    id: 'CVE-2026-147577',
    product: 'Fortinet FortiAnalyzer / FortiManager',
    summary: 'Broken authentication lets unauthenticated attackers run admin commands with crafted HTTP requests.',
    cwe: 'CWE-287',
    severity: 'CRITICAL',
    cvss: 9.8,
    published: '2026-12-09',
    exploited: true,
  },
  {
    id: 'CVE-2026-145717',
    product: 'F5 BIG-IP APM',
    summary: 'Eval injection lets unauthenticated attackers execute code when a VDI profile is configured.',
    cwe: 'CWE-95',
    severity: 'CRITICAL',
    cvss: 9.8,
    published: '2026-12-09',
    exploited: true,
  },
  {
    id: 'CVE-2026-142748',
    product: 'Microsoft .NET Framework (ASP.NET)',
    summary: 'Code injection lets unauthenticated attackers execute code over the network.',
    cwe: 'CWE-94',
    severity: 'CRITICAL',
    cvss: 9.8,
    published: '2026-12-08',
    exploited: true,
  },
].map(cve => ({ ...cve, source: `https://nvd.nist.gov/vuln/detail/${cve.id}` }));
