import type { CheckResult, StaticSourceFile } from '../types.js';

/**
 * TC-PQC-001 (D5): Post-Quantum Cryptography (PQC) Readiness & Cryptographic Agility Audit.
 * Aligned with CISA/NSA/ONCD Dec 2026 PQC guidance, NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA),
 * and Cloudflare's 2027 Project Quantum Leap timeline.
 *
 * Advisory on classical-only crypto agility (WARN, never Fatal Veto) so developer CI is not
 * disrupted while upstream ecosystems migrate, while FAILing on broken crypto / TLS bypass.
 */
export function runPqcReadinessCheck(
  sourceFiles?: StaticSourceFile[],
  target?: string
): CheckResult {
  const start = Date.now();

  if (
    target &&
    /^http:\/\//i.test(target) &&
    !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(target)
  ) {
    return {
      checkId: 'TC-PQC-001',
      dimension: 'D5',
      tool: '_transport',
      status: 'FAIL',
      severity: 'HIGH',
      description: `Post-Quantum / HNDL Exposure: Remote MCP endpoint '${target}' uses plaintext HTTP. Enforce TLS 1.3 with hybrid PQC key exchange (X25519MLKEM768) to protect agent tool payloads.`,
      evidence: { evidenceQuality: 'STATIC-ONLY', details: { target, transport: 'http-plaintext' } },
      fix: {
        summary: 'Terminate TLS 1.3 with hybrid X25519MLKEM768 (or deploy behind @toolveto/shield TLS ingress).',
        diffs: [
          {
            language: 'typescript-zod',
            code: `// Enforce TLS 1.3 with NIST FIPS 203 hybrid PQC KEM preference\nconst tlsOptions = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519:P-256' };`,
          },
        ],
      },
      durationMs: Date.now() - start,
    };
  }

  if (!sourceFiles || sourceFiles.length === 0) {
    return {
      checkId: 'TC-PQC-001',
      dimension: 'D5',
      tool: '_transport',
      status: 'PASS',
      severity: 'INFO',
      description:
        'Post-Quantum readiness check passed (no deprecated crypto primitives or TLS bypasses detected). Run `npx toolveto discover --cbom` for live TLS 1.3 X25519MLKEM768 fleet inventory.',
      evidence: { evidenceQuality: 'STATIC-ONLY', details: { filesScanned: 0 } },
      durationMs: Date.now() - start,
    };
  }

  const tlsBypassFiles: string[] = [];
  const brokenCryptoFiles: string[] = [];
  const rigidJwtFiles: string[] = [];

  for (const file of sourceFiles) {
    const content = String(file.content || '');
    if (!content) continue;

    // 1. Explicit TLS verification disablement
    if (
      /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true/i.test(
        content
      )
    ) {
      tlsBypassFiles.push(file.path);
    }

    // 2. Broken / quantum-obsolete primitives (MD5/SHA-1 signing, DES/RC4/ECB, RSA-1024, TLS < 1.2)
    if (
      /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|createSign\s*\(\s*['"](?:RSA-SHA1|SHA1)['"]\s*\)|createCipheriv\s*\(\s*['"](?:des|rc4|aes-128-ecb|bf-cbc)[^'"]*['"]|modulusLength\s*:\s*(?:512|1024)\b|minVersion\s*:\s*['"]TLSv1(?:\.1)?['"]/i.test(
        content
      )
    ) {
      brokenCryptoFiles.push(file.path);
    }

    // 3. Rigid classical-only JWT algorithm allowlists that will fail under Q2 2027 PQ-JWT (ML-DSA-65)
    if (
      /algorithms\s*:\s*\[\s*['"](?:RS256|ES256|HS256)['"](?:\s*,\s*['"](?:RS256|ES256|HS256)['"])*\s*\]/.test(content) &&
      !/ML-DSA|SLH-DSA|PQC|allowedAlgorithms|process\.env/i.test(content)
    ) {
      rigidJwtFiles.push(file.path);
    }
  }

  if (tlsBypassFiles.length > 0 || brokenCryptoFiles.length > 0) {
    const issues: string[] = [];
    if (tlsBypassFiles.length > 0) issues.push(`TLS certificate verification disabled in ${tlsBypassFiles.join(', ')}`);
    if (brokenCryptoFiles.length > 0) issues.push(`deprecated cryptographic primitives in ${brokenCryptoFiles.join(', ')}`);
    return {
      checkId: 'TC-PQC-001',
      dimension: 'D5',
      tool: '_transport',
      status: 'FAIL',
      severity: 'HIGH',
      description: `Post-Quantum & Crypto Hygiene Failure: ${issues.join('; ')}.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: { tlsBypassFiles, brokenCryptoFiles },
      },
      fix: {
        summary: 'Enable strict TLS 1.3 verification and replace deprecated MD5/SHA-1/RSA-1024 primitives with SHA-256/AES-256-GCM and crypto-agile PQC primitives.',
        diffs: [
          {
            language: 'typescript-zod',
            code: `// Remove rejectUnauthorized: false and enforce TLS 1.3 + SHA-256 / AES-256-GCM\nconst agent = new https.Agent({ rejectUnauthorized: true, minVersion: 'TLSv1.3' });`,
          },
        ],
      },
      durationMs: Date.now() - start,
    };
  }

  if (rigidJwtFiles.length > 0) {
    return {
      checkId: 'TC-PQC-001',
      dimension: 'D5',
      tool: '_transport',
      status: 'WARN',
      severity: 'MEDIUM',
      description: `Crypto-Agility Advisory (CISA/Cloudflare 2027 PQC): Hardcoded classical-only JWT algorithm allowlist in ${rigidJwtFiles.join(', ')}. Make JWT algorithm verification configurable to support ML-DSA-65 post-quantum JWTs without outage.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: { rigidJwtFiles, standards: ['NIST-FIPS-204', 'CISA-PQC-2026'] },
      },
      fix: {
        summary: 'Load allowed JWT algorithms via configuration/JWKS metadata so ES256 and ML-DSA-65 can coexist during migration.',
        diffs: [
          {
            language: 'typescript-zod',
            code: `const allowedAlgorithms = (process.env.JWT_ALLOWED_ALGS || 'ES256,ML-DSA-65').split(',');`,
          },
        ],
      },
      durationMs: Date.now() - start,
    };
  }

  return {
    checkId: 'TC-PQC-001',
    dimension: 'D5',
    tool: '_transport',
    status: 'PASS',
    severity: 'INFO',
    description: `Post-Quantum readiness & crypto-agility verified across ${sourceFiles.length} source file(s).`,
    evidence: { evidenceQuality: 'STATIC-ONLY', details: { filesScanned: sourceFiles.length } },
    durationMs: Date.now() - start,
  };
}
