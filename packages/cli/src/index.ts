import { Command } from 'commander';
import { checkCommand } from './commands/check.js';
import { cbomCommand } from './commands/cbom.js';
import { fixCommand } from './commands/fix.js';
import { proxyCommand } from './commands/proxy.js';
import { badgeCommand } from './commands/badge.js';
import { evidenceCommand } from './commands/evidence.js';
import { loginCommand } from './commands/login.js';
import { ingestCommand } from './commands/ingest.js';
import { verifyCommand } from './commands/verify.js';
import { lockCommand } from './commands/lock.js';
import { exportPolicyCommand } from './commands/export-policy.js';
import { wrapCommand } from './commands/wrap.js';
import { doctorCommand } from './commands/doctor.js';
import { discoverCommand } from './commands/discover.js';
import { initCommand } from './commands/init.js';
import { CLI_VERSION } from './telemetry.js';

const CORE_COMMAND_NAMES = new Set(['check', 'cbom', 'wrap', 'discover', 'fix', 'init']);

export function createProgram(): Command {
  const program = new Command();

  program
    .name('toolveto')
    .description('Open-source MCP reliability gate, runtime shield & CycloneDX 1.6 Post-Quantum CBOM scanner')
    .enablePositionalOptions()
    .version(CLI_VERSION);

  program.configureHelp({
    formatHelp(cmd, helper) {
      if (cmd !== program) {
        return Object.getPrototypeOf(helper).formatHelp.call(helper, cmd, helper);
      }
      const termWidth = helper.padWidth(cmd, helper);
      const itemIndentWidth = 2;
      const itemSeparatorWidth = 2;
      const formatItem = (term: string, description: string) => {
        if (description) {
          return `${' '.repeat(itemIndentWidth)}${term.padEnd(termWidth + itemSeparatorWidth)}${description}`;
        }
        return `${' '.repeat(itemIndentWidth)}${term}`;
      };

      const output: string[] = [
        `Usage: ${helper.commandUsage(cmd)}`,
        '',
        helper.commandDescription(cmd),
        '',
        'Options:',
        ...helper.visibleOptions(cmd).map((opt) => formatItem(helper.optionTerm(opt), helper.optionDescription(opt))),
      ];

      const visibleCmds = helper.visibleCommands(cmd);
      const coreCmds = visibleCmds.filter((c) => CORE_COMMAND_NAMES.has(c.name()));
      const advancedCmds = visibleCmds.filter((c) => !CORE_COMMAND_NAMES.has(c.name()));

      if (coreCmds.length > 0) {
        output.push('', 'Core Commands:');
        for (const sub of coreCmds) {
          output.push(formatItem(helper.subcommandTerm(sub), helper.subcommandDescription(sub)));
        }
      }

      if (advancedCmds.length > 0) {
        output.push('', 'Advanced & Compliance Commands:');
        for (const sub of advancedCmds) {
          output.push(formatItem(helper.subcommandTerm(sub), helper.subcommandDescription(sub)));
        }
      }

      output.push(
        '',
        'Quickstart Examples:',
        '  $ toolveto check                                                  # Scan current MCP repo ($0, 0 LLM keys)',
        '  $ toolveto check npm:@modelcontextprotocol/server-filesystem      # Zero-clone static scan of any npm MCP server',
        '  $ toolveto check pypi:mcp-server-git                              # Zero-clone static scan of any Python PyPI MCP server',
        '  $ toolveto check github:modelcontextprotocol/servers/src/fetch    # Zero-clone static scan of any GitHub MCP repo/subpath',
        '  $ toolveto cbom https://mcp.example.com                           # Live TLS 1.3 ML-KEM-768 + OAuth JWKS CBOM',
        '  $ toolveto wrap --client cursor                                   # Protect local Cursor MCP servers with @toolveto/shield',
        ''
      );
      return output.join('\n');
    },
  });

  program
    .command('check')
    .description('Run 46 deterministic MCP checks (+4 doctor = 50 Free checks across 22 invariant families; <90s, $0, zero LLM)')
    .argument('[target]', 'Local MCP path, Streamable HTTP URL, npm:<pkg>, pypi:<pkg>, or github:<owner>/<repo>[@ref][/<subpath>]', '.')
    .option('--with-llm', 'Enable Stage 4 LLM E_heal self-heal judge (requires API key)')
    .option('--allow-destructive', 'Authorize live stateful replay and concurrent burst mutations (D1)')
    .option('--allow-exec', 'Authorize spawning local server entrypoint scripts or binaries discovered inside target directory')
    .option('--ephemeral-mock', 'Zero-setup ephemeral mock evaluation on static manifests with SIMULATED runtime evidence')
    .option('--registry-url <url>', 'Custom npm registry URL for zero-clone `npm:<package>` scanning')
    .option('--pypi-url <url>', 'Custom PyPI base URL for zero-clone `pypi:<package>` scanning')
    .option('--github-api-url <url>', 'Custom GitHub API base URL for zero-clone `github:<owner>/<repo>` scanning')
    .option('--json', 'Output machine-readable JSON report')
    .option('-f, --format <format>', 'Output format: table, detailed, terminal, json, github-pr, or sarif', 'table')
    .option('--profile <profile>', 'Certification profile: default or nvidia-nim (GPU waste & KV-cache bomb gate)', 'default')
    .option('-t, --threshold <score>', 'Minimum certification score threshold (0-100)')
    .option('--fail-on-severity <severity>', 'Fail with exit code 1 if any failed check meets or exceeds severity (LOW, MEDIUM, HIGH, CRITICAL)')
    .option('--fail-on-veto', 'Exit non-zero when fatal safety vetoes are triggered (default behavior)')
    .option('--no-fail-on-veto', 'Do not exit non-zero solely due to fatal safety vetoes')
    .option('--ignorefile <path>', 'Path to Trivy-style .toolvetoignore suppression file (defaults to .toolvetoignore)')
    .option('--no-ignore', 'Ignore .toolvetoignore suppressions and evaluate all checks')
    .option('-q, --quiet', 'Suppress terminal table output (exit code and --output files still apply)')
    .option('-o, --output <path>', 'Write formatted JSON/SARIF/PR report directly to file path (keeps stdout/stderr cleanly separated)')
    .option('--upload', 'Explicitly upload scorecard & drift telemetry to ToolVeto Cloud')
    .option('--no-upload', 'Disable ToolVeto Cloud scorecard & drift upload even if credentials or TOOLVETO_AUTO_UPLOAD are set')
    .option('--repo <slug>', 'Explicit owner/repo slug for Cloud scorecard & badge attribution')
    .option('--api-url <url>', 'ToolVeto Cloud API base URL')
    .option('--demo', 'Allow synthetic mock tools when target has zero tools (demo mode)')
    .option('--skip-update-check', 'Skip checking for new ToolVeto CLI versions and update notices (Trivy/Grype compatible)')
    .option('--no-telemetry', 'Disable anonymous CLI run telemetry (or set DO_NOT_TRACK=1 / TOOLVETO_NO_TELEMETRY=1)')
    .option('--telemetry-dry-run', 'Print the exact anonymized telemetry JSON payload to stderr and make zero network calls (or set TOOLVETO_TELEMETRY_DRY_RUN=1)')
    .option('--contribute-genome', 'Opt in to share anonymized public-package behavioral risk signatures (protocol, fatal veto count) with the ToolVeto Public Risk Genome')
    .action(async (target, options) => {
      await checkCommand(target || '.', options);
    });

  program
    .command('cbom')
    .description('Generate a CycloneDX 1.6 Post-Quantum CBOM for any remote MCP URL or local IDE/workspace fleet')
    .argument('[target]', 'Remote MCP URL (https://...) or local workspace / MCP config file', '.')
    .option('-f, --format <format>', 'Output format: table, cyclonedx, or json', 'table')
    .option('--json', 'Emit raw CycloneDX 1.6 CBOM JSON to stdout')
    .option('-o, --out <path>', 'Write CycloneDX 1.6 CBOM JSON to file')
    .option('--offline', 'Skip live remote TLS/OAuth probes (static extraction only)')
    .option('--allow-private', 'Allow live TLS probing of private/internal corporate MCP hosts')
    .option('--fail-on-plaintext', 'Exit non-zero if any plaintext HTTP remote MCP endpoint is detected')
    .option('--fail-on-hndl <level>', 'Exit non-zero if any endpoint meets or exceeds HNDL priority (MEDIUM, HIGH, CRITICAL)')
    .option('-q, --quiet', 'Suppress terminal table output')
    .action(async (target, options) => {
      await cbomCommand(target, options);
    });

  program
    .command('wrap')
    .description('Wrap MCP servers in Cursor, VS Code, Claude Desktop, or Windsurf config with @toolveto/shield runtime protection')
    .argument('[target]', 'Path to MCP client config file (.cursor/mcp.json, claude_desktop_config.json) or directory')
    .option('-c, --client <client>', 'Target MCP client: cursor | vscode | claude | windsurf | auto', 'auto')
    .option('--token-budget <tokens>', 'Max response tokens per tool call', '4000')
    .option('--strict', 'Enable fail-closed strict mode on Shield proxy')
    .option('--lockfile <path>', 'Pin tool definitions against cryptographic lockfile at runtime')
    .option('--unwrap', 'Restore original unwrapped server commands from _toolvetoOriginal metadata or .bak backup')
    .option('--dry-run', 'Print the wrapped configuration JSON without writing to disk')
    .option('--api-url <url>', 'ToolVeto Cloud API base URL')
    .action(async (target, options) => {
      await wrapCommand(target, options);
    });

  program
    .command('discover')
    .description('Zero-secret MDM/laptop sweep for Shadow MCP servers + optional CycloneDX 1.6 Post-Quantum CBOM')
    .argument('[target]', 'Optional project workspace directory to include alongside global IDE configs', '.')
    .option('--json', 'Output machine-readable JSON for Jamf Pro / Kandji / Microsoft Intune / CrowdStrike')
    .option('-f, --format <format>', 'Output format: terminal, json, or soc2-dc200 (SOC 2 DC / TSP 200 Section III AI System Boundary Inventory)')
    .option('--cbom', 'Emit CycloneDX 1.6 Post-Quantum Cryptographic Bill of Materials (TLS 1.3 X25519MLKEM768 + OAuth JWKS + HNDL priority)')
    .option('-o, --out <path>', 'Write CycloneDX 1.6 CBOM or SOC 2 DC200 inventory to a file')
    .option('--offline', 'Skip active remote TLS/OAuth handshake probes during --cbom (static extraction only)')
    .option('--allow-private', 'Allow active --cbom TLS probing of private/internal corporate MCP hosts')
    .option('--upload', 'Push zero-secret inventory (and PQC CBOM posture) to ToolVeto Cloud (POST /api/v1/fleet/inventory)')
    .option('--enforce-catalog', 'Verify discovered servers against the organization Approved Catalog and exit non-zero on quarantined servers')
    .option('--policy-file <path>', 'Local signed org catalog policy JSON file for offline enforcement')
    .option('--token <token>', 'ToolVeto Cloud license key (or authenticate once via `toolveto login`)')
    .option('--api-url <url>', 'ToolVeto Cloud API base URL')
    .action(async (target, options) => {
      await discoverCommand({ ...options, target });
    });

  program
    .command('fix')
    .description('Auto-apply deterministic AST schema fixes + optional LLM handler code synthesis (--with-llm)')
    .argument('[target]', 'Path to schema file or server directory')
    .option('--apply', 'Directly modify local JSON schema or source code files on disk')
    .option('--suggest', 'Print multi-language AST remediation suggestions (dry-run)')
    .option('-o, --output <path>', 'Write unified git remediation patch to explicit file path')
    .option('-c, --check <checkId>', 'Target a specific check ID for remediation (e.g., TC-IDEMP-001)')
    .option('-l, --lang <lang>', 'Filter source files by language: typescript | python | fastmcp | go | auto', 'auto')
    .option('--with-llm', 'Enable Tier-2 LLM code patch synthesis for imperative tool handler bodies (uses ANTHROPIC_API_KEY, OPENAI_API_KEY, or GEMINI_API_KEY)')
    .option('--llm-provider <provider>', 'LLM provider for handler synthesis: anthropic | openai | gemini | auto', 'auto')
    .option('--model <model>', 'Override LLM model identifier for handler code synthesis')
    .action(async (target, options) => {
      await fixCommand(target, options);
    });

  program
    .command('init')
    .description('Initialize ToolVeto CI workflows (GitHub Actions / GitLab CI / pre-commit), CBOM export & .toolvetoignore')
    .argument('[target]', 'Target repository root directory', '.')
    .option('--ci <provider>', 'CI provider: github-actions | gitlab | pre-commit', 'github-actions')
    .option('-o, --output <path>', 'Custom output path for CI workflow or config file')
    .option('-f, --force', 'Overwrite existing CI workflow or config file')
    .option('--with-cbom', 'Include CycloneDX 1.6 Post-Quantum CBOM generation & artifact upload in generated CI config')
    .option('--cbom-target <target>', 'Remote MCP URL or path to scan during CI CBOM step (implies --with-cbom)')
    .option('--pre-commit', 'Also scaffold .pre-commit-config.yaml using ToolVeto pre-commit hooks')
    .option('--with-ignore', 'Also scaffold a starter .toolvetoignore file with expiration date syntax')
    .option('--api-url <url>', 'ToolVeto Cloud API base URL')
    .action(async (target, options) => {
      await initCommand(target, options);
    });

  program
    .command('doctor')
    .description('Audit local IDE MCP configs (Cursor, Claude Desktop, Windsurf, VS Code) for floating @latest versions, plaintext secrets, and unwrapped servers')
    .argument('[target]', 'Path to MCP client config file or workspace directory')
    .option('--ide <ide>', 'Target IDE config: cursor | claude | windsurf | vscode | auto', 'auto')
    .option('--fix', 'Pin floating @latest versions, migrate plaintext secrets to ~/.toolveto/secrets.env (0600), wrap servers with @toolveto/shield, and emit toolveto-ide.lock.json')
    .option('--registry-url <url>', 'Custom npm registry URL for resolving @latest versions')
    .option('--json', 'Output machine-readable JSON report')
    .action(async (target, options) => {
      await doctorCommand(target, options);
    });

  program
    .command('proxy')
    .description('Launch ToolVeto Shield runtime reverse proxy gateway (Streamable HTTP/SSE or stdio)')
    .passThroughOptions()
    .argument('[commandArgs...]', 'Upstream stdio server command and arguments (after `--`)')
    .option('-p, --port <port>', 'Proxy port to listen on (HTTP mode)', '8080')
    .option('-H, --host <host>', 'Host interface to bind on (HTTP mode)', '127.0.0.1')
    .option('--server <name>', 'Scoped MCP server name for ~/.toolveto/secrets.env lookup')
    .option('-u, --upstream <url>', 'Upstream MCP Streamable HTTP server URL')
    .option('-t, --token-budget <tokens>', 'Maximum token ceiling for response truncation', '4000')
    .option('--loop-limit <count>', 'Maximum identical calls within 30s before circuit breaker trips', '5')
    .option('--stdio', 'Run as a stdio-to-stdio (or stdio-to-HTTP) MCP Shield proxy')
    .option('--strict', 'Fail closed (-32004 / -32000) on rug-pull drift or circuit-breaker trips')
    .option('--lockfile <path>', 'Path to toolveto.lock.json for runtime rug-pull verification')
    .option('--cmd <command>', 'Explicit child stdio server executable')
    .option('--api-url <url>', 'ToolVeto Cloud API URL for runtime span & drift sync')
    .option('--license-key <key>', 'ToolVeto Cloud license key for telemetry authentication')
    .option('--repo <name>', 'Repository / service label for Cloud telemetry')
    .option('--pass-env <keys>', 'Comma-separated allowlist of parent env var names to forward to stdio upstream')
    .action(async (commandArgs, options) => {
      await proxyCommand(options, Array.isArray(commandArgs) ? commandArgs : []);
    });

  program
    .command('lock')
    .description('Generate cryptographic toolveto.lock.json pinning SHA-256 hashes of tool schemas & descriptions')
    .argument('[target]', 'Target MCP server directory, Streamable HTTP URL, or tool manifest', '.')
    .option('-o, --output <path>', 'Output lockfile path')
    .option('--verify', 'Verify current tool definitions against an existing lockfile')
    .option('--allow-exec', 'Authorize spawning local server entrypoint scripts discovered inside target directory')
    .option('--demo', 'Allow synthetic demo tool when target has zero tools')
    .option('--weaveproof', 'Emit WeaveProof Enterprise Genome import instructions for L3-L7 runtime enforcement')
    .option('--sync-cloud', 'Check or register schema baseline against ToolVeto Cloud (/api/v1/drift/check)')
    .option('--approve-cloud', 'Promote current tool definitions as the certified ToolVeto Cloud baseline (/api/v1/drift/approve)')
    .option('--repo <name>', 'Repository / service slug for Cloud baseline sync (e.g. acme/fintech-mcp)')
    .option('--api-url <url>', 'ToolVeto Cloud API URL')
    .option('--license-key <key>', 'ToolVeto Cloud license key or API token')
    .action(async (target, options) => {
      await lockCommand(target, options);
    });

  program
    .command('badge')
    .description('Generate an official ToolVeto SVG trust badge and GitHub / Hugging Face Space README embed snippets')
    .option('-s, --score <score>', 'Evaluated score (0-100)')
    .option('-t, --tier <tier>', 'Certification tier (Platinum, Gold, Silver, Bronze, Failed)')
    .option('-o, --output <path>', 'Output SVG file path', 'toolveto-badge.svg')
    .option('--label <label>', 'Custom badge left-hand label (e.g. ToolVeto, ToolVeto NIM)')
    .option('--huggingface', 'Emit Hugging Face Space README.md badge markdown and YAML frontmatter tags')
    .option('--space <org/space>', 'Hugging Face Space ID or URL (e.g. Agents-MCP-Hackathon/Graphify)')
    .option('--repo <owner/repo>', 'GitHub repository slug for live README badge markdown')
    .option('--profile <profile>', 'Badge profile: default or nvidia-nim')
    .option('--nim', 'Emit NVIDIA NIM GPU/KV-Cache certified badge variant')
    .action(async (options) => {
      await badgeCommand(options);
    });

  program
    .command('evidence')
    .description('Generate a SOC 2 AI (TQA 9561 / 2027 TSC), AIUC-1, OWASP, or OSCAL 1.1.2 JWS-signed evidence packet')
    .argument('[target]', 'Target server path, Streamable HTTP URL, report JSON, or schema file')
    .option('-f, --format <format>', 'Output format: aiuc1, owasp, soc2, soc2-aiuc1, oscal, json', 'aiuc1')
    .option('-t, --target <path>', 'Target server path or schema file', '.')
    .option('-o, --output <path>', 'Output file destination')
    .option('-s, --secret <secret>', 'Signing secret (>= 32 chars) for HS256 JWS attestation')
    .option('--alg <alg>', 'JWS signing algorithm: hs256, ed25519 (EdDSA), or es256 (auto-detected when --private-key is set)')
    .option('--private-key <path>', 'Private key PEM/JWK path (or inline PEM) for Ed25519/ES256 signing')
    .option('--emit-public-key <path>', 'Write matching public key JWK to file for offline verification')
    .option('--allow-exec', 'Authorize spawning local server entrypoint scripts discovered inside target directory')
    .option('--demo', 'Generate non-production preview attestation with ephemeral key / demo fallback tools')
    .option('--period <window>', 'Evidence validity window (e.g. 30d, 90d, 1y)', '90d')
    .action(async (target, options) => {
      await evidenceCommand(target, options);
    });

  program
    .command('ingest')
    .description('Ingest OTel/JSONL production MCP failure traces and synthesize deterministic CI regression test cases')
    .argument('<traceFile>', 'Path to JSON or JSONL trace spans file')
    .option('-o, --output <path>', 'Write synthesized regression corpus to file')
    .option('-f, --format <format>', 'Output format: text or json', 'text')
    .option('--max-latency-ms <ms>', 'Latency spike threshold in ms', '3000')
    .option('--max-tokens <tokens>', 'Unbounded payload token threshold', '8000')
    .action(async (traceFile, options) => {
      await ingestCommand(traceFile, {
        output: options.output,
        format: options.format === 'json' ? 'json' : 'text',
        maxLatencyMs: Number(options.maxLatencyMs) || 3000,
        maxTokens: Number(options.maxTokens) || 8000,
      });
    });

  program
    .command('verify')
    .description('Verify an RFC 7515 detached JWS compliance token and inspect audit claims')
    .argument('[token]', 'RFC 7515 JWS token string')
    .option('--jws <token>', 'RFC 7515 JWS token string')
    .option('-f, --file <path>', 'Read JWS token from certificate file')
    .option('-s, --secret <secret>', 'Shared HMAC secret for offline HS256 verification')
    .option('-k, --public-key <key>', 'Public key (PEM, JWK, or path) for ES256 / Ed25519 (EdDSA) / ML-DSA-65 verification')
    .option('--api-url <url>', 'ToolVeto Cloud API URL for automatic JWKS ES256 public key discovery')
    .option('--allow-no-exp', 'Allow verifying legacy JWS tokens that omit an exp expiration claim')
    .action(async (token, options) => {
      await verifyCommand(token, options);
    });

  program
    .command('export-policy')
    .description(
      'Generate AWS Cedar, OPA/Rego, NVIDIA OpenShell YAML, NVIDIA NeMo Guardrails (YAML+Colang), WeaveProof Cedar, or WeaveProof Genome SHA-256 hash-pin manifests from MCP tool definitions'
    )
    .argument('[target]', 'Target MCP server directory, Streamable HTTP URL, or tool manifest', '.')
    .option(
      '-f, --format <format>',
      'Policy language: cedar, opa, nvidia-openshell, nemo-guardrails, weaveproof, or weaveproof-genome',
      'cedar'
    )
    .option('-o, --output <path>', 'Output policy file path (or config directory for nemo-guardrails)')
    .option('--evidence <path>', 'Optional signed ToolVeto evidence JSON to embed into weaveproof-genome/v1 preDeployAttestation')
    .option('-s, --secret <secret>', 'Optional signing secret (>= 32 chars) for weaveproof-genome/v1 preDeployAttestation JWS')
    .option('--alg <alg>', 'Optional JWS signing algorithm (hs256, ed25519, es256) for weaveproof-genome/v1')
    .option('--private-key <path>', 'Optional Ed25519/ES256 private key path/PEM for weaveproof-genome/v1')
    .option('-k, --public-key <path>', 'Optional Ed25519/ES256 public key path/PEM/JWK to verify --evidence JWS signature')
    .option('--allow-exec', 'Authorize spawning local server entrypoint scripts discovered inside target directory')
    .option('--demo', 'Allow synthetic demo tools when target has zero tools')
    .option('--api-url <url>', 'ToolVeto Cloud API base URL')
    .action(async (target, options) => {
      await exportPolicyCommand(target, options);
    });

  program
    .command('login')
    .description('Authenticate CLI with ToolVeto Cloud using your license token')
    .argument('[token]', 'Your ToolVeto license token (tv_live_...)')
    .option('-t, --token <token>', 'Your ToolVeto license token (tv_live_...)')
    .option('--api-url <url>', 'ToolVeto Cloud API URL')
    .action(async (token, options) => {
      await loginCommand(token, options);
    });

  return program;
}

export * from './telemetry.js';
export * from './stdio-proxy.js';
export * from './discovery.js';
export * from './commands/cbom.js';
export * from './npm-scanner.js';
export * from './remote-registry-scanner.js';
export * from './commands/init.js';
