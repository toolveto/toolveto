import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  OrgCatalogPolicyClient,
  type OrgCatalogPolicyDocument,
  type McpEndpointCryptoPosture,
  type CycloneDxCbomDocument,
  extractRemoteOriginsFromMcpConfig,
  probeTlsPostQuantum,
  probeOAuthJwksPostQuantum,
  classifyServerDataSensitivity,
  classifyHndlPriority,
  buildCycloneDxCbom,
} from '@toolveto/core';
import { resolveCloudCredentials } from '../telemetry.js';

export interface DiscoverOptions {
  target?: string;
  json?: boolean;
  format?: 'terminal' | 'json' | 'soc2-dc200' | string;
  upload?: boolean;
  enforceCatalog?: boolean;
  policyFile?: string;
  apiUrl?: string;
  token?: string;
  hostSalt?: string;
  cbom?: boolean;
  out?: string;
  offline?: boolean;
  allowPrivate?: boolean;
  configPaths?: Array<{ ideClient: string; filePath: string }>;
}

export interface DiscoveredShadowServer {
  serverName: string;
  ideClient: string;
  configPath: string;
  commandSignature: string;
  isWrapped: boolean;
  hasPlaintextSecret: boolean;
  hasFloatingLatest: boolean;
  manifestSha256: string;
  catalogStatus?: string;
  catalogReason?: string;
  pqc?: McpEndpointCryptoPosture;
}

export interface DiscoverPqcSummary {
  remoteEndpointsCount: number;
  pqcReadyCount: number;
  classicalOnlyCount: number;
  plaintextHttpCount: number;
  hndlCriticalCount: number;
  hndlHighCount: number;
  hndlMediumCount: number;
  localStdioCount: number;
  pqcReadinessPercent: number;
}

export interface DiscoverReport {
  schemaVersion: 'toolveto-discover/v1';
  hostHmac: string;
  scannedAt: number;
  configsInspected: number;
  servers: DiscoveredShadowServer[];
  summary: {
    totalServers: number;
    unwrappedCount: number;
    plaintextSecretCount: number;
    floatingLatestCount: number;
    quarantinedCount: number;
    lethalTrifectaExposed: boolean;
  };
  pqcSummary?: DiscoverPqcSummary;
  cbom?: CycloneDxCbomDocument;
  cbomWrittenTo?: string;
  soc2Dc200?: Record<string, unknown>;
  soc2Dc200WrittenTo?: string;
  uploaded?: boolean;
  uploadError?: string;
}

/**
 * Generates an AICPA SOC 2 Description Criteria (DC / TSP 200, Nov 2026 AI draft)
 * Section III "AI System Boundary & Developer Endpoint MCP Inventory" artifact.
 * Strictly zero-secret and zero-raw-path (uses pseudonymized hostHmac + sanitized signatures).
 */
export function buildSoc2Dc200Inventory(report: DiscoverReport): {
  markdown: string;
  document: Record<string, unknown>;
} {
  const scannedIso = new Date(report.scannedAt).toISOString();
  const approvedCount = report.servers.filter((s) => s.catalogStatus === 'APPROVED').length;
  const quarantinedCount = report.summary.quarantinedCount;
  const unreviewedCount = Math.max(0, report.servers.length - approvedCount - quarantinedCount);
  const zeroSecretHygienePassed = report.summary.plaintextSecretCount === 0;

  const inventoryEntries = report.servers.map((s) => ({
    ideClient: s.ideClient,
    serverName: s.serverName,
    commandSignature: s.commandSignature,
    manifestSha256: s.manifestSha256,
    floatingLatestRisk: s.hasFloatingLatest,
    plaintextSecretFlagged: s.hasPlaintextSecret,
    runtimeShieldWrapped: s.isWrapped,
    catalogStatus: s.catalogStatus || 'UNREVIEWED',
    ...(s.catalogReason ? { catalogReason: s.catalogReason } : {}),
    transport: s.pqc?.transport || 'stdio-local',
    dataSensitivity: s.pqc?.dataSensitivity || 'STANDARD',
    hndlPriority: s.pqc?.hndlPriority || 'LOW',
    pqcKemNegotiated: Boolean(s.pqc?.tls?.pqcKemNegotiated),
  }));

  const document: Record<string, unknown> = {
    schemaVersion: 'toolveto-soc2-dc200/v1',
    standard: 'AICPA SOC 2 Description Criteria (DC / TSP 200 — Nov 2026 AI Draft, Section III System Boundary)',
    complianceFraming: 'Automated endpoint discovery evidence supporting CPA SOC 2 System Description review',
    generatedAt: scannedIso,
    hostPseudonym: report.hostHmac,
    zeroSecretHygieneAttestation: {
      passed: zeroSecretHygienePassed,
      plaintextSecretsFlaggedCount: report.summary.plaintextSecretCount,
      rawSecretsExported: 0,
      rawLocalPathsExported: 0,
    },
    boundarySummary: {
      configsInspected: report.configsInspected,
      totalDiscoveredMcpServers: report.summary.totalServers,
      approvedCatalogCount: approvedCount,
      quarantinedCatalogCount: quarantinedCount,
      unreviewedCount,
      shieldWrappedCount: report.summary.totalServers - report.summary.unwrappedCount,
      unwrappedCount: report.summary.unwrappedCount,
      floatingLatestRiskCount: report.summary.floatingLatestCount,
      lethalTrifectaExposed: report.summary.lethalTrifectaExposed,
      ...(report.pqcSummary ? { pqcSummary: report.pqcSummary } : {}),
    },
    servers: inventoryEntries,
  };

  const escMd = (raw: string): string =>
    String(raw || '')
      .replace(/[\r\n\t]+/g, ' ')
      .replace(/[|`<>[\]]/g, (ch) => (ch === '|' ? '\\|' : ch === '`' ? "'" : `\\${ch}`))
      .trim();

  const rows =
    inventoryEntries.length > 0
      ? inventoryEntries
          .map(
            (e) =>
              `| \`${escMd(e.ideClient)}\` | \`${escMd(e.serverName)}\` | \`${escMd(e.commandSignature)}\` | \`${escMd(e.manifestSha256.slice(0, 12))}\` | ${e.floatingLatestRisk ? '⚠️ FLOATING `@latest`' : '✅ Pinned'} | ${e.runtimeShieldWrapped ? '✅ Shielded' : '⚠️ Unwrapped'} | **${escMd(e.catalogStatus)}** | ${escMd(e.transport)} (${escMd(e.hndlPriority)}) |`
          )
          .join('\n')
      : '| *(none)* | *(no MCP servers discovered)* | — | — | — | — | — | — |';

  const markdown = [
    `# SOC 2 DC / TSP 200 — Section III: AI System Boundary & Developer Endpoint MCP Inventory`,
    ``,
    `- **Standard Reference:** AICPA Description Criteria (DC / TSP 200, Nov 2026 AI Draft) & CC6.8 Shadow AI Governance`,
    `- **Endpoint Pseudonym (HMAC):** \`${report.hostHmac}\``,
    `- **Inventory Timestamp (UTC):** \`${scannedIso}\``,
    `- **IDE Configurations Inspected:** ${report.configsInspected}`,
    `- **Zero-Secret Hygiene Attestation:** ${zeroSecretHygienePassed ? '✅ PASS (0 plaintext credentials detected in IDE MCP configs; 0 raw secrets or filesystem paths exported)' : `❌ ACTION REQUIRED (${report.summary.plaintextSecretCount} config(s) flagged with literal credentials — remediate via \`npx toolveto doctor --fix\`)`}`,
    ``,
    `## Boundary Summary`,
    `- **Total Discovered MCP Servers:** ${report.summary.totalServers}`,
    `- **Catalog Governance Status:** ${approvedCount} Approved • ${quarantinedCount} Quarantined • ${unreviewedCount} Unreviewed`,
    `- **Supply-Chain Pinning Risk (\`@latest\`):** ${report.summary.floatingLatestCount} server(s)`,
    `- **Runtime Shield Coverage:** ${report.summary.totalServers - report.summary.unwrappedCount}/${report.summary.totalServers} wrapped`,
    `- **Cross-MCP Lethal Trifecta Exposure:** ${report.summary.lethalTrifectaExposed ? '⚠️ DETECTED (Ingest + Private Data + Egress present on endpoint)' : '✅ Not detected'}`,
    ...(report.pqcSummary
      ? [
          `- **Post-Quantum TLS Posture (X25519MLKEM768):** ${report.pqcSummary.pqcReadyCount}/${report.pqcSummary.remoteEndpointsCount} remote endpoints (${report.pqcSummary.pqcReadinessPercent}%) • HNDL Critical: ${report.pqcSummary.hndlCriticalCount}`,
        ]
      : []),
    ``,
    `## Discovered AI Tool & MCP Server Inventory`,
    ``,
    `| IDE Client | Server Name | Sanitized Command Signature | Manifest SHA-256 | Version Pinning | Shield Status | Catalog Status | Transport (HNDL) |`,
    `|---|---|---|---|---|---|---|---|`,
    rows,
    ``,
    `> *Generated deterministically by \`npx toolveto discover --format soc2-dc200\`. Ready to paste into SOC 2 Section III (System Description — AI Components & Subservice Boundaries). Supports CPA review; not an independent CPA opinion.*`,
    ``,
  ].join('\n');

  return { markdown, document };
}

const SECRET_KEY_PATTERN = /(key|token|secret|password|passwd|auth|bearer|credential|dsn|private)/i;
const SECRET_VALUE_PATTERN =
  /(\b(?:sk_live|sk_test|rk_live|rk_test|ghp|gho|xoxb|xoxp|tv_live|tv_enroll)_[A-Za-z0-9_-]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-(?:proj|ant|live|test)?-?[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|\b(?:Bearer|Basic)\s+[A-Za-z0-9._+/=-]{12,})/gi;
const URL_USERINFO_PATTERN = /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+:[^/\s@]+)@/gi;
const URL_SENSITIVE_QUERY_PATTERN = /([?&](?:api[_-]?key|token|secret|password|passwd|auth|key|access_token|sig)=)[^&\s#]+/gi;
const SECRET_FLAG_NEXT_ARG_RE = /^--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|header|H|k|key|dsn|database[-_]?url)$/i;
const ENV_FLAG_NEXT_ARG_RE = /^(?:-e|--env)$/i;
const INLINE_ENV_FLAG_RE = /^(--env=|-e=?)([A-Za-z_][A-Za-z0-9_]*)=(.+)$/i;
const ENV_VAR_REF_RE = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/;
const STANDALONE_SECRET_KV_RE = /^([A-Za-z_][A-Za-z0-9_]*(?:key|token|secret|password|passwd|auth|bearer|credential|dsn|private)[A-Za-z0-9_]*)=(.+)$/i;
const LOCAL_USER_PATH_RE = /(?:\/(?:Users|home)\/[^/\s"']+(?:\/[^\s"']*)*|[A-Za-z]:\\Users\\[^\\\s"']+(?:\\[^\s"']*)*)/g;

function scrubLocalPaths(input: string): string {
  return input.replace(LOCAL_USER_PATH_RE, (matched) => {
    const clean = matched.replace(/\\/g, '/');
    const base = path.posix.basename(clean) || 'file';
    return `<LOCAL_PATH>/${base}`;
  });
}

function scrubUrlsAndSecrets(input: string): string {
  let out = String(input || '')
    .replace(URL_USERINFO_PATTERN, '$1[REDACTED]@')
    .replace(URL_SENSITIVE_QUERY_PATTERN, '$1[REDACTED]')
    .replace(SECRET_VALUE_PATTERN, '[REDACTED]');
  out = scrubLocalPaths(out);
  return out;
}

export function computeHostHmac(salt?: string): string {
  const configuredSalt = salt || process.env.TOOLVETO_HOST_SALT;
  if (!configuredSalt) {
    console.warn('[ToolVeto Discover] TOOLVETO_HOST_SALT is unset; falling back to default pseudonymization salt.');
  }
  const effectiveSalt = configuredSalt || 'toolveto-mdm-pseudonym-v1';
  const hostPart = os.hostname();
  const userPart = os.userInfo().username;
  const platPart = os.platform();
  const rawIdentity = `${hostPart.length}:${hostPart}\0${userPart.length}:${userPart}\0${platPart.length}:${platPart}`;
  const digest = crypto.createHmac('sha256', effectiveSalt).update(rawIdentity, 'utf8').digest('hex').slice(0, 24);
  return `HOST_${digest}`;
}

export function sanitizeCommandSignatureZeroSecret(command: string, args: string[]): string {
  const safeCommand = scrubUrlsAndSecrets(String(command || ''));
  const safeArgs: string[] = [];
  let redactNextMode: 'none' | 'secret' | 'env' = 'none';

  for (const rawArg of args) {
    const s = String(rawArg || '');
    if (redactNextMode !== 'none') {
      const mode = redactNextMode;
      redactNextMode = 'none';
      if (mode === 'env') {
        const eqIdx = s.indexOf('=');
        if (eqIdx > 0) {
          const envKey = s.slice(0, eqIdx);
          const envVal = s.slice(eqIdx + 1);
          const isRef = ENV_VAR_REF_RE.test(envVal.trim());
          const looksSensitive =
            SECRET_KEY_PATTERN.test(envKey) ||
            SECRET_VALUE_PATTERN.test(envVal) ||
            URL_USERINFO_PATTERN.test(envVal) ||
            URL_SENSITIVE_QUERY_PATTERN.test(envVal);
          SECRET_VALUE_PATTERN.lastIndex = 0;
          URL_USERINFO_PATTERN.lastIndex = 0;
          URL_SENSITIVE_QUERY_PATTERN.lastIndex = 0;
          if (!isRef && looksSensitive && envVal.trim().length > 0) {
            safeArgs.push(`${envKey}=[REDACTED]`);
          } else {
            safeArgs.push(scrubUrlsAndSecrets(s));
          }
        } else {
          safeArgs.push(scrubUrlsAndSecrets(s));
        }
        continue;
      }
      // Preserve header name if `-H "X-API-Key: secret"` format
      if (/^[A-Za-z0-9_-]+\s*:\s*.+$/.test(s)) {
        safeArgs.push(`${s.split(':')[0]}: [REDACTED]`);
      } else if (/^[A-Za-z_][A-Za-z0-9_]*=.+$/.test(s)) {
        const eqIdx = s.indexOf('=');
        const val = s.slice(eqIdx + 1);
        safeArgs.push(ENV_VAR_REF_RE.test(val.trim()) ? s : `${s.slice(0, eqIdx)}=[REDACTED]`);
      } else {
        safeArgs.push(ENV_VAR_REF_RE.test(s.trim()) ? s : '[REDACTED]');
      }
      continue;
    }
    if (ENV_FLAG_NEXT_ARG_RE.test(s)) {
      safeArgs.push(s);
      redactNextMode = 'env';
      continue;
    }
    const inlineEnv = s.match(INLINE_ENV_FLAG_RE);
    if (inlineEnv) {
      const [, prefix, envKey, envVal] = inlineEnv;
      const isRef = ENV_VAR_REF_RE.test(envVal.trim());
      const looksSensitive =
        SECRET_KEY_PATTERN.test(envKey) ||
        SECRET_VALUE_PATTERN.test(envVal) ||
        URL_USERINFO_PATTERN.test(envVal) ||
        URL_SENSITIVE_QUERY_PATTERN.test(envVal);
      SECRET_VALUE_PATTERN.lastIndex = 0;
      URL_USERINFO_PATTERN.lastIndex = 0;
      URL_SENSITIVE_QUERY_PATTERN.lastIndex = 0;
      if (!isRef && looksSensitive && envVal.trim().length > 0) {
        safeArgs.push(`${prefix}${envKey}=[REDACTED]`);
      } else {
        safeArgs.push(scrubUrlsAndSecrets(s));
      }
      continue;
    }
    if (SECRET_FLAG_NEXT_ARG_RE.test(s)) {
      safeArgs.push(s);
      redactNextMode = 'secret';
      continue;
    }
    if (/^--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|key|dsn|database[-_]?url)=.+/i.test(s)) {
      const eqIdx = s.indexOf('=');
      const val = s.slice(eqIdx + 1);
      safeArgs.push(ENV_VAR_REF_RE.test(val.trim()) ? s : `${s.slice(0, eqIdx)}=[REDACTED]`);
      continue;
    }
    if (/^(?:--header|-H)=.+/i.test(s)) {
      const eqIdx = s.indexOf('=');
      const flagPrefix = s.slice(0, eqIdx + 1);
      const headerBody = s.slice(eqIdx + 1);
      if (/^[A-Za-z0-9_-]+\s*:\s*.+$/.test(headerBody)) {
        const colonIdx = headerBody.indexOf(':');
        const hVal = headerBody.slice(colonIdx + 1).trim();
        safeArgs.push(
          ENV_VAR_REF_RE.test(hVal) ? s : `${flagPrefix}${headerBody.slice(0, colonIdx)}: [REDACTED]`
        );
      } else {
        safeArgs.push(ENV_VAR_REF_RE.test(headerBody.trim()) ? s : `${flagPrefix}[REDACTED]`);
      }
      continue;
    }
    const standaloneKv = s.match(STANDALONE_SECRET_KV_RE);
    if (standaloneKv) {
      const [, kvKey, kvVal] = standaloneKv;
      safeArgs.push(ENV_VAR_REF_RE.test(kvVal.trim()) ? s : `${kvKey}=[REDACTED]`);
      continue;
    }
    safeArgs.push(scrubUrlsAndSecrets(s));
  }

  return [safeCommand, ...safeArgs]
    .join(' ')
    .replace(URL_USERINFO_PATTERN, '$1[REDACTED]@')
    .replace(URL_SENSITIVE_QUERY_PATTERN, '$1[REDACTED]')
    .replace(SECRET_VALUE_PATTERN, '[REDACTED]')
    .trim()
    .slice(0, 320);
}

function detectPlaintextSecrets(envObj: unknown, args: string[], command = ''): boolean {
  if (envObj && typeof envObj === 'object' && !Array.isArray(envObj)) {
    for (const [k, v] of Object.entries(envObj as Record<string, unknown>)) {
      const val = String(v ?? '').trim();
      if (!val) continue;
      // References like ${ENV_VAR} or $ENV_VAR are safe; literal secret values are flagged
      if (ENV_VAR_REF_RE.test(val)) continue;
      if (SECRET_KEY_PATTERN.test(k) && val.length >= 8) return true;
      if (SECRET_VALUE_PATTERN.test(val) || URL_USERINFO_PATTERN.test(val)) {
        SECRET_VALUE_PATTERN.lastIndex = 0;
        URL_USERINFO_PATTERN.lastIndex = 0;
        return true;
      }
    }
  }
  const allTokens = [command, ...args];
  let expectMode: 'none' | 'secret' | 'env' = 'none';
  for (const tok of allTokens) {
    const s = String(tok || '');
    if (expectMode !== 'none') {
      const mode = expectMode;
      expectMode = 'none';
      if (mode === 'env') {
        const eqIdx = s.indexOf('=');
        if (eqIdx > 0) {
          const envKey = s.slice(0, eqIdx);
          const envVal = s.slice(eqIdx + 1).trim();
          if (envVal && !ENV_VAR_REF_RE.test(envVal)) {
            if (SECRET_KEY_PATTERN.test(envKey) && envVal.length >= 6) return true;
            if (SECRET_VALUE_PATTERN.test(envVal) || URL_USERINFO_PATTERN.test(envVal) || URL_SENSITIVE_QUERY_PATTERN.test(envVal)) {
              SECRET_VALUE_PATTERN.lastIndex = 0;
              URL_USERINFO_PATTERN.lastIndex = 0;
              URL_SENSITIVE_QUERY_PATTERN.lastIndex = 0;
              return true;
            }
          }
        }
        continue;
      }
      if (s && !ENV_VAR_REF_RE.test(s.trim())) return true;
      continue;
    }
    if (ENV_FLAG_NEXT_ARG_RE.test(s)) {
      expectMode = 'env';
      continue;
    }
    const inlineEnv = s.match(INLINE_ENV_FLAG_RE);
    if (inlineEnv) {
      const [, , envKey, rawVal] = inlineEnv;
      const envVal = rawVal.trim();
      if (envVal && !ENV_VAR_REF_RE.test(envVal)) {
        if (SECRET_KEY_PATTERN.test(envKey) && envVal.length >= 6) return true;
        if (SECRET_VALUE_PATTERN.test(envVal) || URL_USERINFO_PATTERN.test(envVal) || URL_SENSITIVE_QUERY_PATTERN.test(envVal)) {
          SECRET_VALUE_PATTERN.lastIndex = 0;
          URL_USERINFO_PATTERN.lastIndex = 0;
          URL_SENSITIVE_QUERY_PATTERN.lastIndex = 0;
          return true;
        }
      }
      continue;
    }
    if (SECRET_FLAG_NEXT_ARG_RE.test(s)) {
      expectMode = 'secret';
      continue;
    }
    if (/^--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|key|dsn|database[-_]?url)=.+/i.test(s)) {
      const val = s.slice(s.indexOf('=') + 1).trim();
      if (val && !ENV_VAR_REF_RE.test(val)) return true;
    }
    if (/^(?:--header|-H)=.+/i.test(s)) {
      const headerBody = s.slice(s.indexOf('=') + 1).trim();
      const hVal = headerBody.includes(':') ? headerBody.slice(headerBody.indexOf(':') + 1).trim() : headerBody;
      if (hVal && !ENV_VAR_REF_RE.test(hVal)) return true;
    }
    const standaloneKv = s.match(STANDALONE_SECRET_KV_RE);
    if (standaloneKv) {
      const kvVal = standaloneKv[2].trim();
      if (kvVal && kvVal.length >= 6 && !ENV_VAR_REF_RE.test(kvVal)) return true;
    }
    if (SECRET_VALUE_PATTERN.test(s) || URL_USERINFO_PATTERN.test(s) || URL_SENSITIVE_QUERY_PATTERN.test(s)) {
      SECRET_VALUE_PATTERN.lastIndex = 0;
      URL_USERINFO_PATTERN.lastIndex = 0;
      URL_SENSITIVE_QUERY_PATTERN.lastIndex = 0;
      return true;
    }
  }
  return false;
}

export function getDefaultIdeConfigCandidates(projectDir = process.cwd()): Array<{ ideClient: string; filePath: string }> {
  const home = os.homedir();
  const candidates: Array<{ ideClient: string; filePath: string }> = [
    { ideClient: 'cursor-project', filePath: path.join(projectDir, '.cursor', 'mcp.json') },
    { ideClient: 'vscode-project', filePath: path.join(projectDir, '.vscode', 'mcp.json') },
    { ideClient: 'cursor-global', filePath: path.join(home, '.cursor', 'mcp.json') },
    { ideClient: 'windsurf', filePath: path.join(home, '.codeium', 'windsurf', 'mcp_config.json') },
    { ideClient: 'claude-code', filePath: path.join(home, '.claude.json') },
    {
      ideClient: 'claude-desktop',
      filePath:
        process.platform === 'darwin'
          ? path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
          : process.platform === 'win32'
            ? path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json')
            : path.join(home, '.config', 'Claude', 'claude_desktop_config.json'),
    },
  ];
  return candidates;
}

function extractMcpServersMap(parsed: any): Record<string, any> {
  if (!parsed || typeof parsed !== 'object') return {};
  if (parsed.mcpServers && typeof parsed.mcpServers === 'object') return parsed.mcpServers;
  if (parsed.servers && typeof parsed.servers === 'object') return parsed.servers;
  return {};
}

export function scanLocalMcpConfigs(options: DiscoverOptions = {}): DiscoverReport {
  const targetDir = options.target ? path.resolve(process.cwd(), options.target) : process.cwd();
  const candidates =
    options.configPaths && options.configPaths.length > 0
      ? options.configPaths
      : getDefaultIdeConfigCandidates(targetDir);

  const servers: DiscoveredShadowServer[] = [];
  let configsInspected = 0;

  for (const cand of candidates) {
    if (!fs.existsSync(cand.filePath)) continue;
    configsInspected += 1;
    let parsed: any;
    try {
      parsed = JSON.parse(fs.readFileSync(cand.filePath, 'utf8'));
    } catch {
      continue;
    }

    const mcpMap = extractMcpServersMap(parsed);
    for (const [serverName, def] of Object.entries(mcpMap)) {
      if (!def || typeof def !== 'object') continue;
      const command = String(def.command || def.url || def.serverUrl || serverName);
      const args = Array.isArray(def.args) ? def.args.map(String) : [];
      const fullRaw = [command, ...args].join(' ');
      const isWrapped =
        Boolean(def._toolvetoOriginal) ||
        /\btoolveto\b.*\b(proxy|wrap)\b/i.test(fullRaw) ||
        /@toolveto\/shield/i.test(fullRaw);
      const hasPlaintextSecret = detectPlaintextSecrets(def.env, args, command);
      const runnerBase = path.basename(command).toLowerCase();
      let hasUnpinnedRunnerPkg = false;
      if (['npx', 'pnpx', 'bunx', 'uvx'].includes(runnerBase)) {
        for (let i = 0; i < args.length; i++) {
          const a = args[i].trim();
          if (!a || a === '-y' || a === '--yes' || a === '-q' || a === '--quiet' || a === '--no-install') continue;
          if ((a === '-p' || a === '--package' || a === '--from') && i + 1 < args.length) {
            const pkg = args[i + 1].trim();
            hasUnpinnedRunnerPkg = /@latest\b/i.test(pkg) || !(pkg.startsWith('@') ? /@\d+\.\d+\.\d+/.test(pkg.slice(pkg.indexOf('/') + 1)) : /(@|==)\d+\.\d+/.test(pkg));
            break;
          }
          const eqPkgMatch = a.match(/^--(?:package|from)=(.+)$/);
          if (eqPkgMatch && eqPkgMatch[1].trim()) {
            const pkg = eqPkgMatch[1].trim();
            hasUnpinnedRunnerPkg = /@latest\b/i.test(pkg) || !(pkg.startsWith('@') ? /@\d+\.\d+\.\d+/.test(pkg.slice(pkg.indexOf('/') + 1)) : /(@|==)\d+\.\d+/.test(pkg));
            break;
          }
          if (a.startsWith('-')) continue;
          hasUnpinnedRunnerPkg = /@latest\b/i.test(a) || !(a.startsWith('@') ? /@\d+\.\d+\.\d+/.test(a.slice(a.indexOf('/') + 1)) : /(@|==)\d+\.\d+/.test(a));
          break;
        }
      }
      const hasMutableDockerLatest = (() => {
        if (runnerBase !== 'docker' && runnerBase !== 'podman') return false;
        let idx = 0;
        if (args[idx] === 'container') idx += 1;
        if (args[idx] !== 'run') return false;
        idx += 1;
        const VALUE_FLAGS = new Set([
          '-e', '--env', '--env-file', '-v', '--volume', '-p', '--publish', '--name',
          '--network', '--net', '-w', '--workdir', '-u', '--user', '--platform',
          '--entrypoint', '--mount', '--label', '-l', '--add-host', '--pull', '--restart',
          '--memory', '-m', '--cpus', '--hostname', '-h', '--cap-add', '--cap-drop',
          '--security-opt', '--device', '--tmpfs', '--shm-size', '--cidfile', '--pid',
          '--ipc', '--ulimit', '--log-driver', '--log-opt', '--header', '-H',
        ]);
        const inspectContainerImage = (img: string): boolean => {
          if (/@sha256:[a-f0-9]{16,}/i.test(img)) return false;
          const lastSeg = img.slice(img.lastIndexOf('/') + 1);
          if (!lastSeg.includes(':')) return true; // Implicit :latest
          return /:latest$/i.test(lastSeg);
        };
        for (; idx < args.length; idx++) {
          const tok = args[idx].trim();
          if (!tok) continue;
          if (tok === '--') {
            for (let j = idx + 1; j < args.length; j++) {
              const afterDash = args[j].trim();
              if (afterDash) return inspectContainerImage(afterDash);
            }
            break;
          }
          if (tok.startsWith('-')) {
            if (!tok.includes('=') && VALUE_FLAGS.has(tok)) {
              idx += 1;
            }
            continue;
          }
          // First positional token after `run` flags is the container image reference
          return inspectContainerImage(tok);
        }
        return /:latest\b/i.test(fullRaw);
      })();
      const hasFloatingLatest = /@latest\b/i.test(fullRaw) || hasUnpinnedRunnerPkg || hasMutableDockerLatest;
      const commandSignature = sanitizeCommandSignatureZeroSecret(command, args) || serverName;
      const manifestSha256 = crypto
        .createHash('sha256')
        .update(`${serverName.length}:${serverName}\0${commandSignature.length}:${commandSignature}`)
        .digest('hex');

      const remoteOrigins = extractRemoteOriginsFromMcpConfig(def);
      const primaryRemote = remoteOrigins[0];
      const dataSensitivity = classifyServerDataSensitivity(serverName, commandSignature);
      const initialTransport: McpEndpointCryptoPosture['transport'] = !primaryRemote
        ? 'stdio-local'
        : primaryRemote.protocol === 'http:'
          ? 'http-plaintext'
          : 'https-remote';
      const initialHndl = classifyHndlPriority({
        transport: initialTransport,
        dataSensitivity,
        isWrapped,
      });

      servers.push({
        serverName,
        ideClient: cand.ideClient,
        configPath: cand.filePath,
        commandSignature,
        isWrapped,
        hasPlaintextSecret,
        hasFloatingLatest,
        manifestSha256,
        pqc: {
          transport: initialTransport,
          ...(primaryRemote ? { remoteOrigin: primaryRemote.origin } : {}),
          dataSensitivity,
          hndlPriority: initialHndl.hndlPriority,
          reasons: initialHndl.reasons,
        },
      });
    }
  }

  const hasIngest = servers.some((s) => /(github|fetch|web|browser|search|brave|firecrawl)/i.test(`${s.serverName} ${s.commandSignature}`));
  const hasPriv = servers.some((s) => /(postgres|supabase|neon|sqlite|mysql|mongo|filesystem|gdrive|hubspot|crm|memory)/i.test(`${s.serverName} ${s.commandSignature}`));
  const hasEgress = servers.some((s) => /(slack|email|gmail|twilio|stripe|webhook|github)/i.test(`${s.serverName} ${s.commandSignature}`));

  return {
    schemaVersion: 'toolveto-discover/v1',
    hostHmac: computeHostHmac(options.hostSalt),
    scannedAt: Date.now(),
    configsInspected,
    servers,
    summary: {
      totalServers: servers.length,
      unwrappedCount: servers.filter((s) => !s.isWrapped).length,
      plaintextSecretCount: servers.filter((s) => s.hasPlaintextSecret).length,
      floatingLatestCount: servers.filter((s) => s.hasFloatingLatest).length,
      quarantinedCount: 0,
      lethalTrifectaExposed: hasIngest && hasPriv && hasEgress && servers.length >= 2,
    },
  };
}

export async function enrichDiscoverReportWithCbom(
  report: DiscoverReport,
  options: { offline?: boolean; allowPrivate?: boolean; timeoutMs?: number } = {}
): Promise<DiscoverReport> {
  const probeCache = new Map<
    string,
    {
      tls: Awaited<ReturnType<typeof probeTlsPostQuantum>>;
      oauth: Awaited<ReturnType<typeof probeOAuthJwksPostQuantum>>;
    }
  >();

  for (const srv of report.servers) {
    const pqc = srv.pqc;
    if (!pqc) continue;
    if (pqc.transport === 'https-remote' && pqc.remoteOrigin && !options.offline) {
      let cached = probeCache.get(pqc.remoteOrigin);
      if (!cached) {
        try {
          const parsed = new URL(pqc.remoteOrigin);
          const port = parsed.port ? Number(parsed.port) : 443;
          const [tlsRes, oauthRes] = await Promise.all([
            probeTlsPostQuantum(parsed.hostname, port, {
              timeoutMs: options.timeoutMs ?? 3_000,
              allowPrivate: Boolean(options.allowPrivate),
            }),
            probeOAuthJwksPostQuantum(pqc.remoteOrigin, {
              timeoutMs: options.timeoutMs ?? 2_500,
              allowPrivate: Boolean(options.allowPrivate),
            }),
          ]);
          cached = { tls: tlsRes, oauth: oauthRes };
          probeCache.set(pqc.remoteOrigin, cached);
        } catch {
          // keep offline fallback classification
        }
      }
      if (cached) {
        pqc.tls = cached.tls;
        pqc.oauth = cached.oauth;
        const classified = classifyHndlPriority({
          transport: pqc.transport,
          dataSensitivity: pqc.dataSensitivity,
          isWrapped: srv.isWrapped,
          tls: cached.tls,
          oauth: cached.oauth,
        });
        pqc.hndlPriority = classified.hndlPriority;
        pqc.reasons = classified.reasons;
      }
    }
  }

  let remoteEndpointsCount = 0;
  let pqcReadyCount = 0;
  let classicalOnlyCount = 0;
  let plaintextHttpCount = 0;
  let hndlCriticalCount = 0;
  let hndlHighCount = 0;
  let hndlMediumCount = 0;
  let localStdioCount = 0;

  for (const srv of report.servers) {
    const pqc = srv.pqc;
    if (!pqc || pqc.transport === 'stdio-local') {
      localStdioCount += 1;
      continue;
    }
    remoteEndpointsCount += 1;
    if (pqc.transport === 'http-plaintext') plaintextHttpCount += 1;
    if (pqc.tls?.pqcKemNegotiated) pqcReadyCount += 1;
    else if (pqc.transport === 'https-remote') classicalOnlyCount += 1;

    if (pqc.hndlPriority === 'CRITICAL') hndlCriticalCount += 1;
    else if (pqc.hndlPriority === 'HIGH') hndlHighCount += 1;
    else if (pqc.hndlPriority === 'MEDIUM') hndlMediumCount += 1;
  }

  report.pqcSummary = {
    remoteEndpointsCount,
    pqcReadyCount,
    classicalOnlyCount,
    plaintextHttpCount,
    hndlCriticalCount,
    hndlHighCount,
    hndlMediumCount,
    localStdioCount,
    pqcReadinessPercent:
      remoteEndpointsCount > 0 ? Math.round((pqcReadyCount / remoteEndpointsCount) * 100) : 100,
  };

  report.cbom = buildCycloneDxCbom({
    hostHmac: report.hostHmac,
    scannedAt: report.scannedAt,
    servers: report.servers,
  });

  return report;
}

export async function discoverCommand(options: DiscoverOptions = {}): Promise<DiscoverReport> {
  const report = scanLocalMcpConfigs(options);
  const requestedFormat = String(options.format || (options.json ? 'json' : 'terminal')).trim().toLowerCase();
  const SUPPORTED_DISCOVER_FORMATS = new Set(['terminal', 'json', 'soc2-dc200', 'dc200']);
  if (!SUPPORTED_DISCOVER_FORMATS.has(requestedFormat)) {
    console.error(
      `\n❌ Unsupported --format '${options.format}'. Supported formats: terminal, json, soc2-dc200.\n`
    );
    process.exitCode = 1;
    return report;
  }
  const isSoc2Dc200 = requestedFormat === 'soc2-dc200' || requestedFormat === 'dc200';
  const wantsJson = Boolean(options.json) || requestedFormat === 'json';

  if (options.cbom || (options.out && !isSoc2Dc200)) {
    await enrichDiscoverReportWithCbom(report, {
      offline: options.offline,
      allowPrivate: options.allowPrivate,
    });
    if (options.out && report.cbom && !isSoc2Dc200) {
      const resolvedOut = path.resolve(process.cwd(), options.out);
      fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
      fs.writeFileSync(resolvedOut, JSON.stringify(report.cbom, null, 2), 'utf8');
      report.cbomWrittenTo = resolvedOut;
    }
  }

  const storedCreds = resolveCloudCredentials({
    apiUrl: options.apiUrl,
    licenseKey: options.token || process.env.TOOLVETO_ENROLL_TOKEN,
  });
  const apiUrl = storedCreds.apiUrl;
  const token = storedCreds.token;

  if (options.enforceCatalog || options.policyFile) {
    let loadedPolicy: OrgCatalogPolicyDocument | null = null;
    const policyClient = new OrgCatalogPolicyClient({
      apiUrl: token ? apiUrl : undefined,
      licenseKey: token || undefined,
      policyFile: options.policyFile,
    });
    loadedPolicy = await policyClient.syncNow();
    if (loadedPolicy) {
      let quarantinedCount = 0;
      for (const srv of report.servers) {
        const decision = policyClient.evaluate(srv.serverName, [srv.commandSignature], srv.pqc
          ? {
              transport: srv.pqc.transport,
              dataSensitivity: srv.pqc.dataSensitivity,
              pqcKemNegotiated: srv.pqc.tls?.pqcKemNegotiated,
            }
          : undefined);
        srv.catalogStatus = decision.status || (decision.allowed ? 'UNREVIEWED' : 'QUARANTINED');
        if (!decision.allowed) {
          quarantinedCount += 1;
          srv.catalogReason = decision.reason;
        }
      }
      report.summary.quarantinedCount = quarantinedCount;
      if (quarantinedCount > 0) {
        process.exitCode = 1;
      }
    } else {
      // Fail closed when catalog enforcement or an explicit policy file was requested
      // but the signed policy could not be fetched or verified.
      process.exitCode = 1;
      if (!wantsJson) {
        console.error(
          '\n❌ Error: Failed to load or verify organization catalog policy (--enforce-catalog / --policy-file). Failing closed.\n'
        );
      }
    }
  }

  if (options.upload) {
    if (!token) {
      report.uploaded = false;
      report.uploadError = 'Missing ToolVeto Cloud credential (run `npx toolveto login` or pass --token / TOOLVETO_LICENSE_KEY)';
      process.exitCode = 1;
    } else {
      try {
        // Strictly zero-secret upload payload (never includes raw env values or local file paths!)
        const uploadBody = {
          hostHmac: report.hostHmac,
          servers: report.servers.map((s) => ({
            serverName: s.serverName,
            ideClient: s.ideClient,
            commandSignature: s.commandSignature,
            isWrapped: s.isWrapped,
            hasPlaintextSecret: s.hasPlaintextSecret,
            hasFloatingLatest: s.hasFloatingLatest,
            manifestSha256: s.manifestSha256,
            ...(s.pqc
              ? {
                  pqc: {
                    transport: s.pqc.transport,
                    ...(s.pqc.remoteOrigin ? { remoteOrigin: s.pqc.remoteOrigin } : {}),
                    ...(s.pqc.tls?.tlsVersion ? { tlsVersion: s.pqc.tls.tlsVersion } : {}),
                    ...(s.pqc.tls?.kemGroup ? { kemGroup: s.pqc.tls.kemGroup } : {}),
                    ...(s.pqc.tls?.probed ? { pqcKemNegotiated: Boolean(s.pqc.tls.pqcKemNegotiated) } : {}),
                    hndlPriority: s.pqc.hndlPriority,
                    oauthJwksAlgs: s.pqc.oauth?.signingAlgorithms || [],
                  },
                }
              : {}),
          })),
        };
        const res = await fetch(`${apiUrl}/api/v1/fleet/inventory`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(uploadBody),
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) {
          report.uploaded = false;
          report.uploadError = `Upload failed (${res.status})`;
          process.exitCode = 1;
        } else {
          report.uploaded = true;
        }
      } catch (err: any) {
        report.uploaded = false;
        report.uploadError = err?.message || 'Network error';
        process.exitCode = 1;
      }
    }
  }

  if (isSoc2Dc200) {
    const dc200 = buildSoc2Dc200Inventory(report);
    report.soc2Dc200 = dc200.document;
    const outputText = wantsJson ? JSON.stringify(dc200.document, null, 2) : dc200.markdown;
    if (options.out) {
      const resolvedOut = path.resolve(process.cwd(), options.out);
      fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
      fs.writeFileSync(resolvedOut, outputText, 'utf8');
      report.soc2Dc200WrittenTo = resolvedOut;
      if (!wantsJson) {
        console.log(`\n✅ Wrote SOC 2 DC / TSP 200 AI System Boundary Inventory -> ${resolvedOut}\n`);
      }
    } else {
      console.log(outputText);
    }
    return report;
  }

  if (wantsJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\n🛡️  ToolVeto Shadow MCP Discovery${options.cbom ? ' + PQC CBOM' : ''} (${report.hostHmac})`);
    console.log(
      `   Configs scanned: ${report.configsInspected} • Servers found: ${report.summary.totalServers} • Unwrapped: ${report.summary.unwrappedCount} • Plaintext Secrets: ${report.summary.plaintextSecretCount} • Floating @latest: ${report.summary.floatingLatestCount}`
    );
    if (report.pqcSummary) {
      console.log(
        `   🔐 PQC Transport Ready (X25519MLKEM768): ${report.pqcSummary.pqcReadyCount}/${report.pqcSummary.remoteEndpointsCount} remote (${report.pqcSummary.pqcReadinessPercent}%) • HNDL Critical: ${report.pqcSummary.hndlCriticalCount} • High: ${report.pqcSummary.hndlHighCount} • Plaintext HTTP: ${report.pqcSummary.plaintextHttpCount}`
      );
    }
    if (report.summary.lethalTrifectaExposed) {
      console.log(`   ⚠️  CRITICAL: Cross-MCP Lethal Trifecta exposure detected across discovered IDE servers!`);
    }
    if (report.summary.quarantinedCount > 0) {
      console.log(`   ❌ BLOCKED: ${report.summary.quarantinedCount} server(s) quarantined by Enterprise Approved Catalog!`);
    }
    for (const s of report.servers) {
      const pqcTag = options.cbom && s.pqc
        ? `HNDL:${s.pqc.hndlPriority}${s.pqc.tls?.kemGroup ? ` (${s.pqc.tls.kemGroup})` : ''}`
        : null;
      const flags = [
        s.isWrapped ? 'SHIELDED' : 'UNWRAPPED',
        s.hasPlaintextSecret ? 'PLAINTEXT_SECRET' : null,
        s.hasFloatingLatest ? 'FLOATING_LATEST' : null,
        pqcTag,
        s.catalogStatus && s.catalogStatus !== 'UNREVIEWED' ? `CATALOG:${s.catalogStatus}` : null,
      ]
        .filter(Boolean)
        .join(', ');
      console.log(`   • [${s.ideClient}] ${s.serverName} — ${flags}`);
    }
    if (report.cbomWrittenTo) {
      console.log(`   📄 Wrote CycloneDX 1.6 CBOM -> ${report.cbomWrittenTo} (0 secrets, 0 raw paths)`);
    }
    console.log('');
  }

  return report;
}
