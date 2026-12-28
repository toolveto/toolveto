import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import {
  parseNpmTargetSpec,
  extractTarGzSafely,
  fetchAndExtractNpmPackage,
  discoverToolsFromTarget,
} from '../index.js';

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

function createTarHeader(name: string, size: number, typeFlag = '0'): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header.write(typeFlag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i]!;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function buildTestTarGz(entries: Array<{ name: string; content: string; typeFlag?: string }>): Buffer {
  const chunks: Buffer[] = [];
  for (const e of entries) {
    const data = Buffer.from(e.content, 'utf8');
    chunks.push(createTarHeader(e.name, e.typeFlag && e.typeFlag !== '0' ? 0 : data.length, e.typeFlag || '0'));
    if (!e.typeFlag || e.typeFlag === '0') {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0)); // EOF zero blocks
  return zlib.gzipSync(Buffer.concat(chunks));
}

describe('Phase 2 Ubiquity: Zero-Clone npm: Scanning, Installers, Homebrew & Public CBOM Benchmark', () => {
  it('validates npm: target specs and rejects traversal / injection inputs', () => {
    assert.deepEqual(parseNpmTargetSpec('npm:@modelcontextprotocol/server-filesystem'), {
      name: '@modelcontextprotocol/server-filesystem',
      versionOrTag: 'latest',
      normalizedSpec: 'npm:@modelcontextprotocol/server-filesystem@latest',
    });
    assert.deepEqual(parseNpmTargetSpec('npm:mcp-server-sqlite@1.4.2'), {
      name: 'mcp-server-sqlite',
      versionOrTag: '1.4.2',
      normalizedSpec: 'npm:mcp-server-sqlite@1.4.2',
    });

    assert.throws(() => parseNpmTargetSpec('npm:'), /missing package name/i);
    assert.throws(() => parseNpmTargetSpec('npm:../etc/passwd'), /Invalid npm package name/i);
    assert.throws(() => parseNpmTargetSpec('npm:@scope/pkg@1.0.0;id'), /Invalid npm version/i);
  });

  it('extracts .tgz safely (blocking zip-slip & symlinks), verifies SHA-512 integrity, and discovers tools from dist/ zero-exec', async () => {
    const regCall = ['server', 'registerTool'].join('.');
    const serverJs = `
      ${regCall}("create_invoice", {
        title: "Create Invoice",
        description: "Creates a billing invoice for a customer. " + "Requires valid currency and positive amount.",
        inputSchema: {
          type: "object",
          properties: {
            customer_id: { type: "string", description: "Customer identifier" },
            amount_cents: { type: "integer", description: "Amount in cents" }
          },
          required: ["customer_id", "amount_cents"]
        }
      }, async () => ({ content: [] }));
    `;

    const tgzBuf = buildTestTarGz([
      { name: 'package/package.json', content: JSON.stringify({ name: '@acme/billing-mcp', version: '1.0.0', main: 'dist/server.js' }) },
      { name: 'package/dist/server.js', content: serverJs },
      { name: 'package/../../evil-escape.js', content: 'throw new Error("zip slip")' },
      { name: 'package/dist/evil-link.js', content: '', typeFlag: '2' },
    ]);

    const sha512B64 = crypto.createHash('sha512').update(tgzBuf).digest('base64');
    let integrityMode: 'valid' | 'tampered' | 'missing' = 'valid';

    const server = http.createServer((req, res) => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      if (req.url === '/@acme%2Fbilling-mcp/1.0.0' || req.url === '/@acme/billing-mcp/1.0.0') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            name: '@acme/billing-mcp',
            version: '1.0.0',
            dist: {
              tarball: `http://127.0.0.1:${port}/tarballs/billing-1.0.0.tgz`,
              ...(integrityMode === 'missing'
                ? {}
                : {
                    integrity:
                      integrityMode === 'tampered'
                        ? 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
                        : `sha512-${sha512B64}`,
                  }),
            },
          })
        );
        return;
      }
      if (req.url === '/tarballs/billing-1.0.0.tgz') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(tgzBuf);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const registryUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Direct extraction blocks zip-slip and symlink entries
      const tmpExtract = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-tar-check-'));
      try {
        const count = extractTarGzSafely(tgzBuf, tmpExtract);
        assert.equal(count, 2, 'Only package.json and dist/server.js should be extracted');
        assert.equal(fs.existsSync(path.join(tmpExtract, 'dist/server.js')), true);
        assert.equal(fs.existsSync(path.join(tmpExtract, 'dist/evil-link.js')), false);
        assert.equal(fs.existsSync(path.resolve(tmpExtract, '../../evil-escape.js')), false);
      } finally {
        fs.rmSync(tmpExtract, { recursive: true, force: true });
      }

      // 2. End-to-end discoverToolsFromTarget on npm: target finds tool from dist/server.js with joined description
      const discovered = await discoverToolsFromTarget('npm:@acme/billing-mcp@1.0.0', {
        registryUrl,
        allowExec: true, // Must still stay zero-exec for npm: targets!
      });
      assert.equal(discovered.client, null, 'npm: scanning must remain strictly zero-execution');
      assert.equal(discovered.resolvedTargetDisplay, 'npm:@acme/billing-mcp@1.0.0');
      assert.equal(discovered.tools.length, 1);
      assert.equal(discovered.tools[0]?.name, 'create_invoice');
      assert.ok(
        discovered.tools[0]?.description?.includes('Requires valid currency and positive amount.'),
        'Must join concatenated string literal descriptions'
      );

      // 3. Integrity tamper check fails closed
      integrityMode = 'tampered';
      await assert.rejects(
        () => fetchAndExtractNpmPackage('npm:@acme/billing-mcp@1.0.0', { registryUrl }),
        /SHA512 integrity check failed/i
      );

      // 4. Missing modern SRI digest fails closed (no legacy SHA-1 fallback)
      integrityMode = 'missing';
      await assert.rejects(
        () => fetchAndExtractNpmPackage('npm:@acme/billing-mcp@1.0.0', { registryUrl }),
        /missing modern Subresource Integrity digest/i
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('ships valid install.sh (mirrored to marketing), Homebrew formula generator, public CBOM benchmark artifacts, and aligned LAUNCH_KIT.md', () => {
    const root = findRepoRoot(__dirname);

    // 1. install.sh parity, syntax, and version injection rejection
    const rootInstall = fs.readFileSync(path.join(root, 'install.sh'), 'utf8');
    const marketingInstall = fs.readFileSync(path.join(root, 'apps/marketing/install.sh'), 'utf8');
    assert.equal(rootInstall, marketingInstall, 'apps/marketing/install.sh must match root install.sh');
    execFileSync('sh', ['-n', path.join(root, 'install.sh')]);
    assert.throws(
      () => execFileSync('sh', [path.join(root, 'install.sh'), '--version', '1.0.0;id'], { stdio: 'pipe' }),
      'install.sh must reject shell metacharacters in --version'
    );

    // 2. Homebrew formula generator
    const fakeSha = 'a'.repeat(64);
    const formula = execFileSync(
      process.execPath,
      [path.join(root, 'scripts/gen-homebrew-formula.mjs'), '--version', '0.2.0', '--sha256', fakeSha],
      { encoding: 'utf8' }
    );
    assert.ok(formula.includes('class Toolveto < Formula'));
    assert.ok(formula.includes(`sha256 "${fakeSha}"`));
    assert.ok(formula.includes('license "MIT"'));
    assert.ok(formula.includes('depends_on "node"'));

    // 3. Public MCP CBOM benchmark artifacts & offline runner execution
    const cbomJson = JSON.parse(
      fs.readFileSync(path.join(root, 'benchmarks/public-mcp-cbom/cbom.cdx.json'), 'utf8')
    );
    assert.equal(cbomJson.bomFormat, 'CycloneDX');
    assert.equal(cbomJson.specVersion, '1.6');
    const resultsJson = JSON.parse(
      fs.readFileSync(path.join(root, 'benchmarks/public-mcp-cbom/results.json'), 'utf8')
    );
    assert.ok(resultsJson.summary.totalEndpoints >= 10);

    const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cbom-bench-'));
    try {
      execFileSync(
        process.execPath,
        [path.join(root, 'scripts/scan-public-mcp-cbom.mjs'), '--offline', '--out-dir', tmpOut],
        { stdio: 'pipe' }
      );
      const offlineCbom = JSON.parse(fs.readFileSync(path.join(tmpOut, 'cbom.cdx.json'), 'utf8'));
      assert.equal(offlineCbom.bomFormat, 'CycloneDX');
      assert.equal(offlineCbom.specVersion, '1.6');
      assert.ok(fs.existsSync(path.join(tmpOut, 'STATE_OF_MCP_CRYPTO_CBOM_2026.md')));
    } finally {
      fs.rmSync(tmpOut, { recursive: true, force: true });
    }

    // 4. LAUNCH_KIT.md alignment (no synthetic $340 loss claims, references real CBOM report)
    const launchKit = fs.readFileSync(path.join(root, 'LAUNCH_KIT.md'), 'utf8');
    assert.equal(launchKit.includes('$340'), false, 'LAUNCH_KIT.md must not contain hardcoded unverified $340 claim');
    assert.ok(launchKit.includes('STATE_OF_MCP_CRYPTO_CBOM_2026.md'));
    assert.ok(launchKit.includes('X25519MLKEM768'));
    assert.ok(launchKit.includes('BUSL-1.1'));
  });
});
