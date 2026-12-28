import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createProgram, cbomCommand, formatCbomTable } from '../index.js';

function findRepoRoot(startDir: string): string {
  let cur = startDir;
  for (let i = 0; i < 8; i++) {
    if (fs.existsSync(path.join(cur, 'pnpm-workspace.yaml'))) return cur;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return path.resolve(startDir, '../../../..');
}

describe('Trivy/Grype CLI Ergonomics, Top-Level CBOM & Distribution Packaging', () => {
  it('groups --help into Core vs Advanced commands and defaults check target to "."', () => {
    const program = createProgram();
    const helpText = program.helpInformation();

    assert.ok(helpText.includes('Core Commands:'), 'Help must include Core Commands section');
    assert.ok(helpText.includes('Advanced & Compliance Commands:'), 'Help must include Advanced section');
    assert.ok(helpText.includes('cbom [options] [target]'), 'Help must expose top-level cbom command');
    assert.ok(helpText.includes('check [options] [target]'), 'check target must be optional (defaulting to ".")');
    assert.ok(helpText.includes('Quickstart Examples:'), 'Help must include quickstart examples');

    const coreIdx = helpText.indexOf('Core Commands:');
    const advIdx = helpText.indexOf('Advanced & Compliance Commands:');
    const cbomIdx = helpText.indexOf('cbom [options] [target]');
    const evIdx = helpText.indexOf('evidence [options] [target]');
    assert.ok(coreIdx < cbomIdx && cbomIdx < advIdx, 'cbom must appear in Core Commands');
    assert.ok(advIdx < evIdx, 'evidence must appear in Advanced & Compliance Commands');
  });

  it('probes direct remote URLs via cbomCommand offline, strips query/userinfo secrets, writes CycloneDX 1.6, and enforces plaintext gate', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cbom-url-'));
    const origExitCode = process.exitCode;
    const origLog = console.log;
    const logs: string[] = [];
    console.log = (...args: unknown[]) => logs.push(args.map(String).join(' '));

    try {
      process.exitCode = undefined;
      const outPath = path.join(tmpDir, 'mcp-cbom.cdx.json');
      const { report, cbom } = await cbomCommand(
        'http://user:supersecret@mcp.billing.example.com/sse?api_key=sk_live_1234567890',
        {
          offline: true,
          out: outPath,
          failOnPlaintext: true,
          hostSalt: 'unit-test-salt',
        }
      );

      assert.equal(process.exitCode, 1, 'Plaintext HTTP target must trigger --fail-on-plaintext exit code 1');
      assert.equal(report.servers.length, 1);
      assert.equal(report.pqcSummary?.plaintextHttpCount, 1);
      assert.ok(cbom, 'CycloneDX CBOM must be generated');
      assert.equal(cbom?.bomFormat, 'CycloneDX');
      assert.equal(cbom?.specVersion, '1.6');
      assert.ok(fs.existsSync(outPath), 'CBOM JSON file must be written to --out');

      const serialized = fs.readFileSync(outPath, 'utf8');
      assert.equal(serialized.includes('supersecret'), false, 'Userinfo secret must never appear in CBOM');
      assert.equal(serialized.includes('sk_live_1234567890'), false, 'Query API key must never appear in CBOM');

      const tableText = formatCbomTable(report);
      assert.ok(tableText.includes('ENDPOINT'));
      assert.ok(tableText.includes('TLS / PQC KEM'));
      assert.ok(tableText.includes('PLAINTEXT HTTP'));
    } finally {
      console.log = origLog;
      process.exitCode = origExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('scans an explicit local MCP config file via cbomCommand and supports --format cyclonedx piping', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cbom-local-'));
    const origExitCode = process.exitCode;
    const origLog = console.log;
    const logs: string[] = [];
    console.log = (...args: unknown[]) => logs.push(args.map(String).join(' '));

    try {
      process.exitCode = undefined;
      const cfgPath = path.join(tmpDir, 'mcp.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            payments: { url: 'https://mcp.stripe.example.com/mcp' },
            localFs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', '/tmp'] },
          },
        }),
        'utf8'
      );

      const { report, cbom } = await cbomCommand(cfgPath, {
        offline: true,
        format: 'cyclonedx',
        hostSalt: 'unit-test-salt',
      });

      assert.equal(report.servers.length, 2);
      assert.equal(cbom?.bomFormat, 'CycloneDX');
      assert.equal(cbom?.specVersion, '1.6');
      const parsedStdout = JSON.parse(logs.join('\n'));
      assert.equal(parsedStdout.bomFormat, 'CycloneDX');
      assert.equal(parsedStdout.specVersion, '1.6');
      assert.equal(process.exitCode, undefined);
    } finally {
      console.log = origLog;
      process.exitCode = origExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('ships CLI Dockerfile, pre-commit hooks, and aligned 3-pillar + CBOM marketing & README assets', () => {
    const root = findRepoRoot(__dirname);

    const dockerfile = fs.readFileSync(path.join(root, 'packages/cli/Dockerfile'), 'utf8');
    assert.ok(dockerfile.includes('org.opencontainers.image.licenses="MIT"'));
    assert.ok(dockerfile.includes('WORKDIR /work'));
    assert.ok(dockerfile.includes('dist/bin/toolveto.js'));

    const preCommit = fs.readFileSync(path.join(root, '.pre-commit-hooks.yaml'), 'utf8');
    assert.ok(preCommit.includes('id: toolveto-check'));
    assert.ok(preCommit.includes('id: toolveto-cbom'));

    const releaseYml = fs.readFileSync(path.join(root, '.github/workflows/release.yml'), 'utf8');
    assert.ok(releaseYml.includes('ghcr.io/toolveto/toolveto'));
    assert.ok(releaseYml.includes('packages/cli/Dockerfile'));

    const indexHtml = fs.readFileSync(path.join(root, 'apps/marketing/index.html'), 'utf8');
    assert.ok(indexHtml.includes('id="cbom"'));
    assert.ok(indexHtml.includes('toolveto cbom'));
    assert.ok(indexHtml.includes('CycloneDX 1.6'));

    const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
    assert.ok(readme.includes('toolveto cbom'));
    assert.ok(readme.includes('.toolvetoignore'));
    assert.ok(readme.includes('ghcr.io/toolveto/toolveto'));
  });
});
