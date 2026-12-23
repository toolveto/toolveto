import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';

function findRepoRoot(startDir: string): string {
  let cur = startDir;
  for (let i = 0; i < 8; i++) {
    if (fs.existsSync(path.join(cur, 'pnpm-workspace.yaml'))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return path.resolve(startDir, '../../../..');
}

const REPO_ROOT = findRepoRoot(__dirname);

const BANNED_OSS_PATTERNS: Array<{ id: string; pattern: RegExp; reason: string }> = [
  {
    id: 'stale-entity-name',
    pattern: /\b(?:ArriStudio|ToolVeto,?\s+Inc\.?)\b/i,
    reason: 'Canonical legal entity is Applied Verity LLC (d/b/a ToolVeto).',
  },
  {
    id: 'nonexistent-npm-packages',
    pattern: /@toolveto\/(?:cli|mcp-gateway)\b/i,
    reason: 'Published npm packages are toolveto, @toolveto/core, @toolveto/shield, and toolveto-gateway.',
  },
  {
    id: 'stale-rule-family-counts',
    pattern: /\b(?:41\s+deterministic\s+`?toolveto\s+check`?\s+rules|43\s+(?:deterministic\s+)?`?toolveto\s+check`?\s+rules|45\s+(?:deterministic\s+)?Free(?:\s+OSS)?\s+(?:deterministic\s+)?checks|47\s+(?:deterministic\s+)?Free(?:\s+OSS)?\s+(?:deterministic\s+)?checks|18\s+(?:invariant\s+)?families|65\+?\s+total\s+checks)\b/i,
    reason: 'Canonical counts are 46 check + 4 doctor = 50 Free deterministic checks across 22 invariant families (57 total with Cloud SAST).',
  },
  {
    id: 'unverified-compliance-or-kms',
    pattern: /\b(?:Safety\s+Is\s+Guaranteed|AWS\s+KMS|Google\s+Cloud\s+HSM|KMS\s+ES256|SOC\s*2\s+signoff)\b/i,
    reason: 'Avoid unverified guarantee/KMS/SOC 2 signoff claims; use deterministic invariant enforcement, ECDSA P-256 (ES256), and SOC 2 evidence mapping.',
  },
  {
    id: 'apache-shield-license-drift',
    pattern: /Apache[- ]2\.0\s*(?:\/|\s+)?(?:BSL-1\.1|Shield)/i,
    reason: '@toolveto/shield and toolveto-gateway are licensed under BUSL-1.1 (converting to Apache-2.0 after 4 years).',
  },
];

function stripHtmlTags(raw: string, filePath: string): string {
  if (filePath.endsWith('.html')) {
    return raw.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
  }
  return raw;
}

describe('RSI Regression Lock-In: OSS Copy, Legal Entity, BUSL-1.1 License & WCAG Hygiene', () => {
  it('blocks stale entity names, wrong rule/family counts, non-existent npm package names, and unverified claims across READMEs, licenses, action.yml & marketing', () => {
    const candidateFiles: string[] = [
      'README.md',
      'CONTRIBUTING.md',
      'LICENSE',
      'LICENSE-BSL',
      'action.yml',
      'packages/core/README.md',
      'packages/core/LICENSE',
      'packages/cli/README.md',
      'packages/cli/LICENSE',
      'packages/shield/README.md',
      'packages/shield/LICENSE',
      'packages/gateway/README.md',
      'packages/gateway/LICENSE',
    ];

    const marketingDir = path.join(REPO_ROOT, 'apps', 'marketing');
    if (fs.existsSync(marketingDir)) {
      for (const entry of fs.readdirSync(marketingDir)) {
        if (entry.endsWith('.html') || entry.endsWith('.js')) {
          candidateFiles.push(path.join('apps', 'marketing', entry));
        }
      }
    }

    let scanned = 0;
    for (const rel of candidateFiles) {
      const full = path.join(REPO_ROOT, rel);
      if (!fs.existsSync(full)) continue;
      scanned += 1;
      const content = stripHtmlTags(fs.readFileSync(full, 'utf8'), rel);
      for (const rule of BANNED_OSS_PATTERNS) {
        const m = content.match(rule.pattern);
        assert.equal(
          m,
          null,
          `${rel} contains banned/stale claim "${m?.[0]}" (${rule.id}): ${rule.reason}`
        );
      }
    }
    assert.ok(scanned >= 10, `Expected >= 10 OSS files scanned, got ${scanned}`);
  });

  it('enforces exact MIT vs BUSL-1.1 license declarations across published packages and Applied Verity LLC copyright', () => {
    const expectedLicenses: Record<string, string> = {
      'packages/core/package.json': 'MIT',
      'packages/cli/package.json': 'MIT',
      'packages/shield/package.json': 'BUSL-1.1',
      'packages/gateway/package.json': 'BUSL-1.1',
    };

    for (const [rel, expected] of Object.entries(expectedLicenses)) {
      const full = path.join(REPO_ROOT, rel);
      assert.equal(fs.existsSync(full), true, `Required package manifest missing: ${rel}`);
      const pkg = JSON.parse(fs.readFileSync(full, 'utf8'));
      assert.equal(pkg.license, expected, `${rel} must declare license "${expected}", found "${pkg.license}"`);
    }

    const licenseFiles = [
      'LICENSE',
      'LICENSE-BSL',
      'packages/core/LICENSE',
      'packages/cli/LICENSE',
      'packages/shield/LICENSE',
      'packages/gateway/LICENSE',
    ];
    for (const rel of licenseFiles) {
      const full = path.join(REPO_ROOT, rel);
      assert.equal(fs.existsSync(full), true, `Required license file missing: ${rel}`);
      const text = fs.readFileSync(full, 'utf8');
      assert.match(text, /Applied Verity LLC/, `${rel} must name Applied Verity LLC`);
    }
  });

  it('guards action.yml and check.ts against destructive mutations on live HTTP targets, and guards gateway against unhandled rejection crashes & telemetry bursts', () => {
    const actionSrc = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.match(actionSrc, /http:\/\/\*\|https:\/\/\*/, 'action.yml must suppress --ephemeral-mock when target is a live HTTP(S) URL');

    const checkSrc = fs.readFileSync(path.join(REPO_ROOT, 'packages/cli/src/commands/check.ts'), 'utf8');
    assert.match(checkSrc, /let usingEphemeralMock = false/, 'check.ts must only authorize destructive mode when ephemeral mock client was actually created');
    assert.match(checkSrc, /usingEphemeralMock && client/, 'check.ts must gate evaluateServer(..., destructiveAuthorization: true) on usingEphemeralMock');

    const gwSrc = fs.readFileSync(path.join(REPO_ROOT, 'packages/gateway/src/index.ts'), 'utf8');
    assert.match(gwSrc, /MAX_SPAN_QUEUE\s*=\s*\d+/, 'gateway CloudTelemetrySyncer must cap spanQueue size');
    assert.match(gwSrc, /MAX_CONCURRENT_FLUSHES\s*=\s*\d+/, 'gateway CloudTelemetrySyncer must cap concurrent outbound flushes');
    assert.match(gwSrc, /if\s*\(!res\.headersSent\)/, 'gateway error handler must check !res.headersSent before res.writeHead');
    assert.match(gwSrc, /gateway_request_unhandled_error/, 'gateway HTTP handler must attach .catch() to prevent unhandledRejection process crashes');
  });

  it('blocks unguarded outline: none / outline: 0 focus suppression in apps/marketing CSS/HTML', () => {
    const marketingDir = path.join(REPO_ROOT, 'apps', 'marketing');
    if (!fs.existsSync(marketingDir)) return;
    for (const entry of fs.readdirSync(marketingDir)) {
      if (!entry.endsWith('.css') && !entry.endsWith('.html')) continue;
      const text = fs.readFileSync(path.join(marketingDir, entry), 'utf8');
      assert.equal(
        /outline\s*:\s*(?:none|0)\b/i.test(text),
        false,
        `apps/marketing/${entry} must not suppress keyboard focus rings with outline: none / outline: 0`
      );
    }
  });
});
