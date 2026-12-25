import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  classifyHndlPriority,
  classifyServerDataSensitivity,
  type CycloneDxCbomDocument,
  type HndlPriority,
  type McpEndpointCryptoPosture,
} from '@toolveto/core';
import {
  computeHostHmac,
  enrichDiscoverReportWithCbom,
  scanLocalMcpConfigs,
  type DiscoverReport,
  type DiscoveredShadowServer,
} from './discover.js';

export interface CbomCommandOptions {
  target?: string;
  format?: 'table' | 'cyclonedx' | 'json' | string;
  json?: boolean;
  out?: string;
  output?: string;
  offline?: boolean;
  allowPrivate?: boolean;
  failOnPlaintext?: boolean;
  failOnHndl?: string;
  quiet?: boolean;
  hostSalt?: string;
  configPaths?: Array<{ ideClient: string; filePath: string }>;
}

const HNDL_RANK: Record<string, number> = {
  LOCAL: 0,
  PQC_READY: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
};

function isHttpTarget(raw?: string): boolean {
  if (!raw) return false;
  return /^https?:\/\//i.test(raw.trim());
}

function buildDirectUrlDiscoverReport(rawTarget: string, hostSalt?: string): DiscoverReport {
  const entries = rawTarget
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const servers: DiscoveredShadowServer[] = [];
  for (const entry of entries) {
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;

    // Strictly zero-secret: use origin + pathname only (strip userinfo and query parameters)
    const origin = parsed.origin;
    const safePath = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    const serverName = parsed.hostname;
    const commandSignature = `${origin}${safePath}`;
    const manifestSha256 = crypto
      .createHash('sha256')
      .update(`${serverName.length}:${serverName}\0${commandSignature.length}:${commandSignature}`)
      .digest('hex');

    const transport: McpEndpointCryptoPosture['transport'] =
      parsed.protocol === 'http:' ? 'http-plaintext' : 'https-remote';
    const dataSensitivity = classifyServerDataSensitivity(serverName, commandSignature);
    const initialHndl = classifyHndlPriority({
      transport,
      dataSensitivity,
      isWrapped: false,
    });

    servers.push({
      serverName,
      ideClient: 'remote-url',
      configPath: '<remote-url>',
      commandSignature,
      isWrapped: false,
      hasPlaintextSecret: false,
      hasFloatingLatest: false,
      manifestSha256,
      pqc: {
        transport,
        remoteOrigin: origin,
        dataSensitivity,
        hndlPriority: initialHndl.hndlPriority,
        reasons: initialHndl.reasons,
      },
    });
  }

  return {
    schemaVersion: 'toolveto-discover/v1',
    hostHmac: computeHostHmac(hostSalt || process.env.TOOLVETO_HOST_SALT || 'toolveto-remote-cbom-v1'),
    scannedAt: Date.now(),
    configsInspected: servers.length,
    servers,
    summary: {
      totalServers: servers.length,
      unwrappedCount: servers.length,
      plaintextSecretCount: 0,
      floatingLatestCount: 0,
      quarantinedCount: 0,
      lethalTrifectaExposed: false,
    },
  };
}

function pad(str: string, width: number): string {
  const clean = String(str ?? '');
  if (clean.length > width) {
    return width > 3 ? `${clean.slice(0, width - 1)}…` : clean.slice(0, width);
  }
  return clean + ' '.repeat(width - clean.length);
}

export function formatCbomTable(report: DiscoverReport): string {
  const lines: string[] = [];
  const pqc = report.pqcSummary;

  lines.push('');
  lines.push(`ToolVeto CycloneDX 1.6 Post-Quantum CBOM (${report.servers.length} endpoint${report.servers.length === 1 ? '' : 's'})`);
  lines.push('');

  if (report.servers.length === 0) {
    lines.push('No MCP servers discovered locally. Pass a remote URL directly, e.g.:');
    lines.push('  toolveto cbom https://mcp.example.com');
    lines.push('');
    return lines.join('\n');
  }

  const rows = report.servers.map((s) => {
    const transport = s.pqc?.transport || 'stdio-local';
    const endpoint = s.pqc?.remoteOrigin || s.serverName;
    const tlsSummary =
      transport === 'stdio-local'
        ? 'local stdio'
        : transport === 'http-plaintext'
          ? 'PLAINTEXT HTTP'
          : s.pqc?.tls?.blockedBySsrf
            ? 'blocked (private IP)'
            : s.pqc?.tls?.probed
              ? `${s.pqc.tls.tlsVersion || 'TLS'} / ${s.pqc.tls.kemGroup || 'unknown'}`
              : s.pqc?.tls?.error
                ? `probe error`
                : 'offline (static)';
    const jwksSummary =
      transport === 'stdio-local'
        ? '—'
        : s.pqc?.oauth?.signingAlgorithms?.length
          ? s.pqc.oauth.signingAlgorithms.slice(0, 3).join(',')
          : 'none';
    const hndl: HndlPriority | string = s.pqc?.hndlPriority || 'LOCAL';
    return {
      endpoint: s.ideClient === 'remote-url' ? endpoint : `${s.serverName} (${s.ideClient})`,
      transport,
      tlsSummary,
      jwksSummary,
      hndl,
    };
  });

  const colEndpoint = Math.min(36, Math.max(18, ...rows.map((r) => r.endpoint.length)));
  const colTransport = Math.max(11, ...rows.map((r) => r.transport.length));
  const colTls = Math.min(30, Math.max(14, ...rows.map((r) => r.tlsSummary.length)));
  const colJwks = Math.min(18, Math.max(10, ...rows.map((r) => r.jwksSummary.length)));
  const colHndl = Math.max(10, ...rows.map((r) => String(r.hndl).length));

  const sep = `${'-'.repeat(colEndpoint + 2)}+${'-'.repeat(colTransport + 2)}+${'-'.repeat(colTls + 2)}+${'-'.repeat(colJwks + 2)}+${'-'.repeat(colHndl + 2)}`;
  lines.push(sep);
  lines.push(
    ` ${pad('ENDPOINT', colEndpoint)} | ${pad('TRANSPORT', colTransport)} | ${pad('TLS / PQC KEM', colTls)} | ${pad('OAUTH JWKS', colJwks)} | ${pad('HNDL RISK', colHndl)} `
  );
  lines.push(sep);
  for (const r of rows) {
    lines.push(
      ` ${pad(r.endpoint, colEndpoint)} | ${pad(r.transport, colTransport)} | ${pad(r.tlsSummary, colTls)} | ${pad(r.jwksSummary, colJwks)} | ${pad(String(r.hndl), colHndl)} `
    );
  }
  lines.push(sep);
  lines.push('');

  if (pqc) {
    lines.push(
      `Summary: ${pqc.pqcReadyCount}/${pqc.remoteEndpointsCount} remote PQC-ready (${pqc.pqcReadinessPercent}%) · HNDL Critical: ${pqc.hndlCriticalCount} · High: ${pqc.hndlHighCount} · Plaintext HTTP: ${pqc.plaintextHttpCount} · Local stdio: ${pqc.localStdioCount}`
    );
  }
  if (report.cbomWrittenTo) {
    lines.push(`CycloneDX 1.6 CBOM written to: ${report.cbomWrittenTo}`);
  } else {
    lines.push('Tip: Pass `-o mcp-cbom.cdx.json` or `--format cyclonedx` to export CycloneDX 1.6 JSON.');
  }
  lines.push('');
  return lines.join('\n');
}

export async function cbomCommand(
  target?: string,
  options: CbomCommandOptions = {}
): Promise<{ report: DiscoverReport; cbom?: CycloneDxCbomDocument }> {
  const effectiveTarget = target ?? options.target;
  const requestedFormat = String(options.format || (options.json ? 'cyclonedx' : 'table'))
    .trim()
    .toLowerCase();
  const SUPPORTED_FORMATS = new Set(['table', 'cyclonedx', 'json']);
  if (!SUPPORTED_FORMATS.has(requestedFormat)) {
    console.error(
      `\n❌ Unsupported --format '${options.format}'. Supported formats: table, cyclonedx, json.\n`
    );
    process.exitCode = 1;
    return { report: buildDirectUrlDiscoverReport('', options.hostSalt) };
  }

  let report: DiscoverReport;
  if (isHttpTarget(effectiveTarget)) {
    report = buildDirectUrlDiscoverReport(effectiveTarget!, options.hostSalt);
    if (report.servers.length === 0) {
      console.error(`\n❌ Invalid URL target '${effectiveTarget}'. Expected http:// or https:// URL.\n`);
      process.exitCode = 1;
      return { report };
    }
  } else {
    // Support passing a specific config file path (e.g., .cursor/mcp.json) or a workspace dir
    let configPaths = options.configPaths;
    if (!configPaths && effectiveTarget && effectiveTarget !== '.') {
      const resolved = path.resolve(process.cwd(), effectiveTarget);
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        configPaths = [{ ideClient: path.basename(resolved), filePath: resolved }];
      }
    }
    report = scanLocalMcpConfigs({
      target: effectiveTarget || '.',
      hostSalt: options.hostSalt,
      configPaths,
    });
  }

  await enrichDiscoverReportWithCbom(report, {
    offline: options.offline,
    allowPrivate: options.allowPrivate,
  });

  const outPath = options.out || options.output;
  if (outPath && report.cbom) {
    const resolvedOut = path.resolve(process.cwd(), outPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, JSON.stringify(report.cbom, null, 2), 'utf8');
    report.cbomWrittenTo = resolvedOut;
  }

  if (requestedFormat === 'cyclonedx' || requestedFormat === 'json') {
    if (!outPath || options.json || options.format === 'cyclonedx' || options.format === 'json') {
      console.log(JSON.stringify(report.cbom || {}, null, 2));
    }
  } else if (!options.quiet) {
    console.log(formatCbomTable(report));
  }

  if (options.failOnPlaintext && (report.pqcSummary?.plaintextHttpCount ?? 0) > 0) {
    process.exitCode = 1;
  }

  if (options.failOnHndl) {
    const threshold = HNDL_RANK[options.failOnHndl.trim().toUpperCase()];
    if (threshold !== undefined) {
      const triggered = report.servers.some(
        (s) => (HNDL_RANK[String(s.pqc?.hndlPriority || 'LOCAL').toUpperCase()] ?? 0) >= threshold
      );
      if (triggered) {
        process.exitCode = 1;
      }
    }
  }

  return { report, cbom: report.cbom };
}
