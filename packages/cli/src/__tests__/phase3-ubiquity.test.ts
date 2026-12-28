import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import {
  parsePypiTargetSpec,
  parseGithubTargetSpec,
  extractZipSafely,
  fetchAndExtractPypiPackage,
  fetchAndExtractGithubRepo,
  discoverToolsFromTarget,
  initCommand,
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
  header.fill(0x20, 148, 156);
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
  chunks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(chunks));
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildTestZip(
  entries: Array<{ name: string; content: string; deflate?: boolean; unixMode?: number }>
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const rawBuf = Buffer.from(e.content, 'utf8');
    const method = e.deflate ? 8 : 0;
    const compBuf = e.deflate ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const checksum = crc32(rawBuf);
    const unixMode = e.unixMode ?? 0o100644;

    const lfh = Buffer.alloc(30, 0);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compBuf.length, 18);
    lfh.writeUInt32LE(rawBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    localParts.push(lfh, nameBuf, compBuf);

    const cdh = Buffer.alloc(46, 0);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // Unix made-by + version 2.0
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compBuf.length, 20);
    cdh.writeUInt32LE(rawBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE((unixMode << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22, 0);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

describe('Phase 3 Ubiquity: Zero-Clone pypi:/github: Scanning, Action CBOM Mode, Upgraded Init & Weekly CBOM Pulse', () => {
  it('validates pypi: and github:/gh: target specs and rejects traversal or injection inputs', () => {
    assert.deepEqual(parsePypiTargetSpec('pypi:mcp-server-git'), {
      name: 'mcp-server-git',
      normalizedSpec: 'pypi:mcp-server-git',
    });
    assert.deepEqual(parsePypiTargetSpec('pypi:mcp-server-git@0.6.2'), {
      name: 'mcp-server-git',
      version: '0.6.2',
      normalizedSpec: 'pypi:mcp-server-git@0.6.2',
    });
    assert.deepEqual(parsePypiTargetSpec('pypi:mcp-server-git==0.6.2'), {
      name: 'mcp-server-git',
      version: '0.6.2',
      normalizedSpec: 'pypi:mcp-server-git@0.6.2',
    });
    assert.throws(() => parsePypiTargetSpec('pypi:'), /missing package name/i);
    assert.throws(() => parsePypiTargetSpec('pypi:../etc/passwd'), /Invalid PyPI package name/i);
    assert.throws(() => parsePypiTargetSpec('pypi:mcp-git@1.0;id'), /Invalid PyPI version/i);

    assert.deepEqual(parseGithubTargetSpec('github:modelcontextprotocol/servers'), {
      owner: 'modelcontextprotocol',
      repo: 'servers',
      normalizedSpec: 'github:modelcontextprotocol/servers',
    });
    assert.deepEqual(parseGithubTargetSpec('github:modelcontextprotocol/servers@main/src/fetch'), {
      owner: 'modelcontextprotocol',
      repo: 'servers',
      ref: 'main',
      subpath: 'src/fetch',
      normalizedSpec: 'github:modelcontextprotocol/servers@main/src/fetch',
    });
    assert.deepEqual(parseGithubTargetSpec('gh:acme/mcp-tools/packages/billing@v1.4.0'), {
      owner: 'acme',
      repo: 'mcp-tools',
      ref: 'v1.4.0',
      subpath: 'packages/billing',
      normalizedSpec: 'github:acme/mcp-tools@v1.4.0/packages/billing',
    });
    assert.throws(() => parseGithubTargetSpec('github:only-owner'), /expected 'github:<owner>\/<repo>/i);
    assert.throws(() => parseGithubTargetSpec('github:acme/repo/../../etc'), /Invalid GitHub subpath/i);
    assert.throws(() => parseGithubTargetSpec('github:acme/repo@main;id'), /Invalid GitHub ref/i);
  });

  it('extracts PyPI wheels safely (blocking zip-slip & symlinks), enforces SHA-256 integrity, and discovers Python FastMCP tools zero-exec', async () => {
    const deco = ['@', 'mcp.tool()'].join('');
    const decoV2 = ['@', 'server.tool('].join('');
    const pyServer = [
      'from mcp.server.fastmcp import FastMCP',
      'mcp = FastMCP("acme-git")',
      'FETCH_DESC = ("Fetches a remote document " "with strict timeout bounds.")',
      '',
      deco,
      'def list_branches(repo_path: str, limit: int = 50) -> list[str]:',
      '    """List git branches in a repository with bounded limit."""',
      '    return []',
      '',
      decoV2,
      '    name="fetch_doc",',
      '    description=FETCH_DESC,',
      '    annotations=ToolAnnotations(',
      '        read_only_hint=True,',
      '        idempotent_hint=True,',
      '    ),',
      ')',
      '# Interleaved comment before async def',
      'async def fetch_doc(url: str, max_length: int = 5000) -> str:',
      '    return ""',
    ].join('\n');

    const whlBuf = buildTestZip([
      { name: 'acme_git/__init__.py', content: '# init\n', deflate: false },
      { name: 'acme_git/server.py', content: pyServer, deflate: true },
      { name: '../../evil_escape.py', content: 'raise RuntimeError("escape")', deflate: true },
      { name: 'acme_git/evil_symlink.py', content: '/etc/passwd', unixMode: 0o120777 },
    ]);
    const validSha256 = crypto.createHash('sha256').update(whlBuf).digest('hex');

    let digestMode: 'valid' | 'tampered' | 'missing' = 'valid';
    const server = http.createServer((req, res) => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      if (req.url === '/pypi/acme-git/json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            info: { name: 'acme-git', version: '1.2.3' },
            urls: [
              {
                filename: 'acme_git-1.2.3-py3-none-any.whl',
                packagetype: 'bdist_wheel',
                url: `http://127.0.0.1:${port}/files/acme_git-1.2.3-py3-none-any.whl`,
                digests:
                  digestMode === 'missing'
                    ? {}
                    : { sha256: digestMode === 'tampered' ? '0'.repeat(64) : validSha256 },
              },
            ],
          })
        );
        return;
      }
      if (req.url === '/files/acme_git-1.2.3-py3-none-any.whl') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(whlBuf);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const pypiUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Direct wheel extraction blocks zip-slip and symlinks
      const tmpExtract = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-whl-check-'));
      try {
        const count = extractZipSafely(whlBuf, tmpExtract);
        assert.equal(count, 2, 'Only __init__.py and server.py should be extracted');
        assert.equal(fs.existsSync(path.join(tmpExtract, 'acme_git/server.py')), true);
        assert.equal(fs.existsSync(path.join(tmpExtract, 'acme_git/evil_symlink.py')), false);
        assert.equal(fs.existsSync(path.resolve(tmpExtract, '../../evil_escape.py')), false);
      } finally {
        fs.rmSync(tmpExtract, { recursive: true, force: true });
      }

      // 2. End-to-end discoverToolsFromTarget on pypi: target stays strictly zero-exec
      const discovered = await discoverToolsFromTarget('pypi:acme-git', {
        pypiUrl,
        allowExec: true,
      });
      assert.equal(discovered.client, null, 'pypi: scanning must stay strictly zero-execution');
      assert.equal(discovered.resolvedTargetDisplay, 'pypi:acme-git@1.2.3');
      assert.ok(
        discovered.tools.some((t) => t.name === 'list_branches'),
        `Expected FastMCP tool 'list_branches' to be extracted, got: ${JSON.stringify(discovered.tools.map((t) => t.name))}`
      );
      const fetchDoc = discovered.tools.find((t) => t.name === 'fetch_doc');
      assert.ok(fetchDoc, 'Expected MCP Python SDK v2 multi-line decorated tool fetch_doc to be extracted');
      assert.ok(
        fetchDoc.description?.includes('strict timeout bounds'),
        `Expected resolved constant description, got: ${fetchDoc.description}`
      );
      assert.equal(fetchDoc.annotations?.readOnlyHint, true, 'Expected snake_case read_only_hint to map to readOnlyHint');

      // 3. Tampered and missing SHA-256 digests both fail closed
      digestMode = 'tampered';
      await assert.rejects(
        () => fetchAndExtractPypiPackage('pypi:acme-git', { pypiUrl }),
        /SHA-256 integrity check failed/i
      );

      digestMode = 'missing';
      await assert.rejects(
        () => fetchAndExtractPypiPackage('pypi:acme-git', { pypiUrl }),
        /missing valid SHA-256 digest/i
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('fetches GitHub tarballs zero-clone with monorepo subpath filtering and blocks nonexistent subpaths', async () => {
    const regCall = ['server', 'registerTool'].join('.');
    const billingJs = `
      ${regCall}("refund_charge", {
        description: "Issues a bounded customer refund with idempotency key.",
        inputSchema: {
          type: "object",
          properties: {
            charge_id: { type: "string" },
            idempotency_key: { type: "string" }
          },
          required: ["charge_id", "idempotency_key"]
        }
      }, async () => ({ content: [] }));
    `;
    const otherJs = `
      ${regCall}("unrelated_other_tool", {
        description: "Belongs to another monorepo package."
      }, async () => ({ content: [] }));
    `;

    const tgzBuf = buildTestTarGz([
      { name: 'acme-mcp-monorepo-abcdef1/src/billing/server.js', content: billingJs },
      { name: 'acme-mcp-monorepo-abcdef1/src/other/server.js', content: otherJs },
      { name: 'acme-mcp-monorepo-abcdef1/src/billing/evil-link.js', content: '', typeFlag: '2' },
    ]);

    const server = http.createServer((req, res) => {
      if (req.url === '/repos/acme/mcp-monorepo/tarball/v1.0.0') {
        res.writeHead(200, { 'Content-Type': 'application/gzip' });
        res.end(tgzBuf);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const githubApiUrl = `http://127.0.0.1:${port}`;

    try {
      const discovered = await discoverToolsFromTarget('github:acme/mcp-monorepo@v1.0.0/src/billing', {
        githubApiUrl,
        allowExec: true,
      });
      assert.equal(discovered.client, null, 'github: scanning must remain strictly zero-execution');
      assert.equal(discovered.resolvedTargetDisplay, 'github:acme/mcp-monorepo@v1.0.0/src/billing');
      assert.deepEqual(
        discovered.tools.map((t) => t.name),
        ['refund_charge'],
        'Monorepo subpath filter must isolate src/billing tools from src/other'
      );

      await assert.rejects(
        () => fetchAndExtractGithubRepo('github:acme/mcp-monorepo@v1.0.0/src/does-not-exist', { githubApiUrl }),
        /No scannable source files found under subpath/i
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('scaffolds CBOM workflows, pre-commit hooks, and .toolvetoignore via initCommand, and wires CBOM into action.yml & weekly pulse workflow', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-phase3-init-'));
    try {
      await initCommand(tmpDir, {
        ci: 'github-actions',
        withCbom: true,
        cbomTarget: 'https://mcp.example.com',
        preCommit: true,
        withIgnore: true,
      });

      const ghWf = fs.readFileSync(path.join(tmpDir, '.github/workflows/toolveto.yml'), 'utf8');
      assert.ok(ghWf.includes('cbom "https://mcp.example.com" --out toolveto-cbom.cdx.json'));
      assert.ok(ghWf.includes('actions/upload-artifact@v4'));
      assert.ok(ghWf.includes('TOOLVETO_LICENSE_KEY'));

      const preCommit = fs.readFileSync(path.join(tmpDir, '.pre-commit-config.yaml'), 'utf8');
      assert.ok(preCommit.includes('https://github.com/toolveto/toolveto'));
      assert.ok(preCommit.includes('id: toolveto-check'));
      assert.ok(preCommit.includes('id: toolveto-cbom'));

      const ignoreFile = fs.readFileSync(path.join(tmpDir, '.toolvetoignore'), 'utf8');
      assert.ok(ignoreFile.includes('exp:YYYY-MM-DD'));

      await initCommand(tmpDir, { ci: 'gitlab', withCbom: true });
      const glWf = fs.readFileSync(path.join(tmpDir, '.gitlab-ci.toolveto.yml'), 'utf8');
      assert.ok(glWf.includes('toolveto-cbom.cdx.json'));

      await assert.rejects(
        () => initCommand(tmpDir, { cbomTarget: 'https://mcp.example.com;id' }),
        /Invalid --cbom-target/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    const root = findRepoRoot(__dirname);
    const actionYml = fs.readFileSync(path.join(root, 'action.yml'), 'utf8');
    assert.ok(actionYml.includes('cbom-fail-on-plaintext:'));
    assert.ok(actionYml.includes('cbom-fail-on-hndl:'));
    assert.ok(actionYml.includes('cbom-file:'));
    assert.ok(actionYml.includes('cbom-pqc-ready:'));
    assert.ok(actionYml.includes('Post-Quantum CBOM (CycloneDX 1.6)'));

    const pulseWf = fs.readFileSync(path.join(root, '.github/workflows/public-mcp-cbom.yml'), 'utf8');
    assert.ok(pulseWf.includes('cron:'));
    assert.ok(pulseWf.includes('scripts/scan-public-mcp-cbom.mjs'));
    assert.ok(pulseWf.includes('chore/cbom-pulse-auto'));
  });

  it('extracts modular TS/JS registerTool(name, config) with local Zod bindings, keeps CLI_VERSION synced with package.json, and emits actionable GitHub auth/rate-limit errors', async () => {
    const { parseTypeScriptSourceForTools } = await import('../static-extractors.js');
    const { CLI_VERSION } = await import('../telemetry.js');

    // 1. CLI_VERSION matches packages/cli/package.json dynamically
    const root = findRepoRoot(__dirname);
    const cliPkg = JSON.parse(fs.readFileSync(path.join(root, 'packages/cli/package.json'), 'utf8'));
    assert.equal(CLI_VERSION, cliPkg.version);

    // 2. Modular registerTool(name, config, handler) extraction (e.g. @modelcontextprotocol/server-everything)
    const regCall = ['server', 'registerTool'].join('.');
    const modularSource = [
      'import { z } from "zod";',
      'export const EchoSchema = z.object({',
      '  message: z.string().describe("Message to echo"),',
      '}).strict();',
      'const name = "echo";',
      'const config = {',
      '  title: "Echo Tool",',
      '  description: "Echoes back the input string safely",',
      '  inputSchema: EchoSchema,',
      '  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },',
      '};',
      `export const registerEchoTool = (server) => { ${regCall}(name, config, async () => ({ content: [] })); };`,
    ].join('\n');

    const extracted = parseTypeScriptSourceForTools(modularSource, 'dist/tools/echo.js', 'javascript');
    assert.equal(extracted.length, 1);
    assert.equal(extracted[0]?.name, 'echo');
    assert.equal(extracted[0]?.description, 'Echoes back the input string safely');
    assert.equal(extracted[0]?.annotations?.readOnlyHint, true);
    assert.equal((extracted[0]?.inputSchema as any)?.additionalProperties, false);
    assert.ok((extracted[0]?.inputSchema as any)?.properties?.message);

    // 3. Actionable error when GitHub API returns HTTP 403 rate limit
    const rateLimitServer = http.createServer((_req, res) => {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'API rate limit exceeded' }));
    });
    await new Promise<void>((resolve) => rateLimitServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = rateLimitServer.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    try {
      await assert.rejects(
        () => fetchAndExtractGithubRepo('github:acme/private-mcp', { githubApiUrl: `http://127.0.0.1:${port}` }),
        /set GITHUB_TOKEN/i
      );
    } finally {
      await new Promise<void>((resolve) => rateLimitServer.close(() => resolve()));
    }
  });
});
