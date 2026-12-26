#!/usr/bin/env node
/**
 * ToolVeto — Reproducible Public Remote MCP Post-Quantum CBOM Scanner
 *
 * Performs strictly non-destructive, zero-credential TLS 1.3 hybrid PQC handshake
 * probing (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024) and OAuth
 * .well-known JWKS discovery across official public remote MCP endpoints, emitting:
 *   - benchmarks/public-mcp-cbom/cbom.cdx.json  (CycloneDX 1.6 CBOM)
 *   - benchmarks/public-mcp-cbom/results.json   (Machine-readable dataset)
 *   - benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md
 *
 * Every row is independently reproducible in 2 seconds via:
 *   npx toolveto@latest cbom <endpoint-url>
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import corePkg from '../packages/core/dist/index.js';

const {
  probeTlsPostQuantum,
  probeOAuthJwksPostQuantum,
  classifyServerDataSensitivity,
  classifyHndlPriority,
  buildCycloneDxCbom,
} = corePkg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

function parseCliArgs(argv) {
  const opts = {
    targetsFile: path.join(rootDir, 'benchmarks/public-mcp-cbom/targets.json'),
    outDir: path.join(rootDir, 'benchmarks/public-mcp-cbom'),
    concurrency: 4,
    timeoutMs: 5_000,
    offline: false,
    allowPrivate: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--targets' && argv[i + 1]) opts.targetsFile = path.resolve(process.cwd(), argv[++i]);
    else if (a === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(process.cwd(), argv[++i]);
    else if (a === '--concurrency' && argv[i + 1]) opts.concurrency = Math.max(1, Math.min(10, Number(argv[++i]) || 4));
    else if (a === '--timeout-ms' && argv[i + 1]) opts.timeoutMs = Math.max(500, Math.min(20_000, Number(argv[++i]) || 5_000));
    else if (a === '--offline') opts.offline = true;
    else if (a === '--allow-private') opts.allowPrivate = true;
  }
  return opts;
}

function escMd(value) {
  return String(value ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\|/g, '\\|')
    .trim();
}

export function renderCbomBenchmarkMarkdown(dataset) {
  const { generatedAt, offline, summary, endpoints } = dataset;
  const rows = endpoints.map((e) => {
    const tlsDisplay =
      e.transport === 'http-plaintext'
        ? 'PLAINTEXT HTTP'
        : e.tls?.probed
          ? `${e.tls.tlsVersion || 'TLS'} / \`${e.tls.kemGroup || 'unknown'}\``
          : e.tls?.error
            ? `Unreachable (${escMd(e.tls.error).slice(0, 32)})`
            : 'Offline (static)';
    const certDisplay = e.tls?.certKeyAlgorithm
      ? `${e.tls.certKeyAlgorithm}${e.tls.certKeyBits ? `-${e.tls.certKeyBits}` : ''}`
      : '—';
    const jwksDisplay = e.oauth?.signingAlgorithms?.length
      ? `\`${e.oauth.signingAlgorithms.slice(0, 3).join(', ')}\``
      : '—';
    const pqcBadge = e.tls?.pqcKemNegotiated
      ? '🟢 PQC Hybrid'
      : e.transport === 'http-plaintext'
        ? '🔴 Plaintext'
        : e.tls?.probed
          ? '🟡 Classical Only'
          : '⚪ Unprobed';

    return `| **${escMd(e.name)}** | ${escMd(e.category)} | \`${escMd(e.origin)}\` | ${tlsDisplay} | ${certDisplay} | ${jwksDisplay} | ${pqcBadge} | **${escMd(e.hndlPriority)}** |`;
  });

  return [
    `# State of Public MCP Cryptography & Post-Quantum Readiness (CBOM) — 2026`,
    ``,
    `*An Open, Independently Reproducible TLS 1.3 (\`X25519MLKEM768\`) & OAuth JWKS Cryptographic Bill of Materials Benchmark*`,
    ``,
    `- **Generated (UTC):** \`${generatedAt}\``,
    `- **Mode:** ${offline ? '`OFFLINE` (static manifest classification only)' : '`LIVE_PROBE` (non-destructive TLS 1.3 ClientHello + `.well-known` JWKS discovery; zero credentials, zero tool mutations)'}`,
    `- **Standard:** CycloneDX 1.6 CBOM (\`cbom.cdx.json\`) · NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)`,
    `- **Reproduce Any Row:** \`npx toolveto@latest cbom <endpoint-url>\``,
    ``,
    `## Summary`,
    ``,
    `| Metric | Result |`,
    `| :--- | :---: |`,
    `| **Public MCP Endpoints Cataloged** | **${summary.totalEndpoints}** |`,
    `| **Successfully Probed Over TLS** | **${summary.probedEndpoints}/${summary.totalEndpoints}** |`,
    `| **Hybrid Post-Quantum TLS 1.3 (\`X25519MLKEM768\` / ML-KEM)** | **${summary.pqcReadyCount}/${summary.probedEndpoints} (${summary.pqcReadinessPercent}%)** |`,
    `| **Classical-Only TLS (Harvest-Now-Decrypt-Later Exposed)** | **${summary.classicalOnlyCount}** |`,
    `| **OAuth JWKS Post-Quantum Signing (\`ML-DSA\`)** | **${summary.pqcJwtCount}/${summary.oauthDiscoveredCount}** |`,
    `| **Plaintext HTTP Endpoints** | **${summary.plaintextHttpCount}** |`,
    ``,
    `## Endpoint CBOM Matrix`,
    ``,
    `| MCP Server | Category | Origin | TLS / Key Exchange | X.509 Cert | OAuth JWKS | PQC Status | HNDL Priority |`,
    `| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |`,
    ...rows,
    ``,
    `## Reproduce Locally`,
    ``,
    '```bash',
    `# Reproduce the entire public MCP CBOM benchmark + CycloneDX 1.6 bundle:`,
    `node scripts/scan-public-mcp-cbom.mjs`,
    ``,
    `# Probe any single endpoint directly (zero clone, zero signup):`,
    `npx toolveto@latest cbom https://mcp.stripe.com -o stripe-cbom.cdx.json`,
    '```',
    ``,
  ].join('\n');
}

export async function scanPublicMcpCbom(options = {}) {
  const targetsData = options.targets
    ? { targets: options.targets }
    : JSON.parse(fs.readFileSync(options.targetsFile, 'utf8'));
  const targets = Array.isArray(targetsData.targets) ? targetsData.targets : [];
  const concurrency = options.concurrency ?? 4;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const offline = Boolean(options.offline);
  const allowPrivate = Boolean(options.allowPrivate);

  const results = new Array(targets.length);
  let cursor = 0;

  async function worker() {
    while (cursor < targets.length) {
      const idx = cursor++;
      const t = targets[idx];
      const parsed = new URL(t.url);
      const origin = parsed.origin;
      const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'http:' ? 80 : 443;
      const transport = parsed.protocol === 'http:' ? 'http-plaintext' : 'https-remote';
      const dataSensitivity = classifyServerDataSensitivity(t.name, `${t.category} ${origin}`);

      let tls;
      let oauth;
      if (!offline && transport === 'https-remote') {
        [tls, oauth] = await Promise.all([
          probeTlsPostQuantum(parsed.hostname, port, { timeoutMs, allowPrivate }),
          probeOAuthJwksPostQuantum(origin, { timeoutMs: Math.min(timeoutMs, 3_500), allowPrivate }),
        ]);
      }

      const hndl = classifyHndlPriority({
        transport,
        dataSensitivity,
        isWrapped: false,
        tls,
        oauth,
      });

      const manifestSha256 = crypto
        .createHash('sha256')
        .update(`${t.name}\0${origin}`)
        .digest('hex');

      results[idx] = {
        name: t.name,
        provider: t.provider || t.name,
        category: t.category || 'General',
        url: t.url,
        origin,
        transport,
        dataSensitivity,
        hndlPriority: hndl.hndlPriority,
        reasons: hndl.reasons,
        tls,
        oauth,
        manifestSha256,
        reproduceCommand: `npx toolveto@latest cbom ${origin}`,
      };
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, targets.length)) }, () => worker()));

  const probedEndpoints = results.filter((r) => r.tls?.probed).length;
  const pqcReadyCount = results.filter((r) => r.tls?.pqcKemNegotiated).length;
  const classicalOnlyCount = results.filter((r) => r.tls?.probed && !r.tls?.pqcKemNegotiated).length;
  const plaintextHttpCount = results.filter((r) => r.transport === 'http-plaintext').length;
  const oauthDiscoveredCount = results.filter((r) => r.oauth?.probed && (r.oauth.signingAlgorithms?.length || 0) > 0).length;
  const pqcJwtCount = results.filter((r) => r.oauth?.pqcJwtSupported).length;

  const scannedAt = Date.now();
  const cbom = buildCycloneDxCbom({
    hostHmac: 'PUBLIC_MCP_CBOM_BENCHMARK',
    scannedAt,
    servers: results.map((r) => ({
      serverName: r.name,
      ideClient: 'public-mcp-index',
      commandSignature: r.origin,
      isWrapped: false,
      hasPlaintextSecret: false,
      hasFloatingLatest: false,
      manifestSha256: r.manifestSha256,
      pqc: {
        transport: r.transport,
        remoteOrigin: r.origin,
        dataSensitivity: r.dataSensitivity,
        hndlPriority: r.hndlPriority,
        reasons: r.reasons,
        tls: r.tls,
        oauth: r.oauth,
      },
    })),
  });

  const dataset = {
    schemaVersion: 'toolveto-public-mcp-cbom-results/v1',
    generatedAt: new Date(scannedAt).toISOString(),
    offline,
    summary: {
      totalEndpoints: results.length,
      probedEndpoints,
      pqcReadyCount,
      classicalOnlyCount,
      plaintextHttpCount,
      oauthDiscoveredCount,
      pqcJwtCount,
      pqcReadinessPercent: probedEndpoints > 0 ? Math.round((pqcReadyCount / probedEndpoints) * 100) : 0,
    },
    endpoints: results,
  };

  const markdown = renderCbomBenchmarkMarkdown(dataset);

  if (options.outDir) {
    fs.mkdirSync(options.outDir, { recursive: true });
    fs.writeFileSync(path.join(options.outDir, 'cbom.cdx.json'), JSON.stringify(cbom, null, 2), 'utf8');
    fs.writeFileSync(path.join(options.outDir, 'results.json'), JSON.stringify(dataset, null, 2), 'utf8');
    fs.writeFileSync(path.join(options.outDir, 'STATE_OF_MCP_CRYPTO_CBOM_2026.md'), markdown, 'utf8');
  }

  return { dataset, cbom, markdown };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseCliArgs(process.argv.slice(2));
  const { dataset } = await scanPublicMcpCbom(opts);
  console.log(
    `Scanned ${dataset.summary.totalEndpoints} public MCP endpoints (${dataset.summary.probedEndpoints} TLS probed, ${dataset.summary.pqcReadyCount} PQC-ready).`
  );
  console.log(`Artifacts written to: ${opts.outDir}`);
}
