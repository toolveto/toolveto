import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { notifyOnboardingStep } from '../telemetry.js';

export interface WrapCommandOptions {
  client?: 'cursor' | 'claude' | 'windsurf' | 'vscode' | 'auto' | string;
  tokenBudget?: string | number;
  strict?: boolean;
  lockfile?: string;
  unwrap?: boolean;
  dryRun?: boolean;
  apiUrl?: string;
  licenseKey?: string;
}

export interface WrapResult {
  configPath: string;
  backupPath?: string;
  wrappedServers: string[];
  unwrappedServers: string[];
  collisions: string[];
  config: Record<string, any>;
}

function writeConfigWithBackupAndAtomicRename(configPath: string, serialized: string): string {
  const backupPath = `${configPath}.bak`;
  if (fs.existsSync(configPath)) {
    fs.copyFileSync(configPath, backupPath);
  }
  const tmpPath = `${configPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, serialized, { encoding: 'utf-8', mode: 0o600 });
  fs.renameSync(tmpPath, configPath);
  return backupPath;
}

function resolveConfigFile(targetPath?: string, client: string = 'auto'): string | null {
  const home = process.env.HOME || os.homedir();

  if (targetPath) {
    const resolved = path.resolve(process.cwd(), targetPath);
    if (fs.existsSync(resolved)) {
      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        return resolved;
      }
      if (stat.isDirectory()) {
        const dirCandidates = [
          path.join(resolved, '.cursor', 'mcp.json'),
          path.join(resolved, '.vscode', 'mcp.json'),
          path.join(resolved, 'claude_desktop_config.json'),
          path.join(resolved, 'mcp.json'),
        ];
        for (const c of dirCandidates) {
          if (fs.existsSync(c) && fs.statSync(c).isFile()) {
            return c;
          }
        }
      }
    }
    return null;
  }

  const candidates: string[] = [];
  if (client === 'cursor' || client === 'auto') {
    candidates.push(path.resolve(process.cwd(), '.cursor', 'mcp.json'));
    candidates.push(path.join(home, '.cursor', 'mcp.json'));
  }
  if (client === 'vscode' || client === 'auto') {
    candidates.push(path.resolve(process.cwd(), '.vscode', 'mcp.json'));
  }
  if (client === 'claude' || client === 'auto') {
    candidates.push(path.resolve(process.cwd(), 'claude_desktop_config.json'));
    candidates.push(path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'));
    candidates.push(path.join(home, '.config', 'Claude', 'claude_desktop_config.json'));
  }
  if (client === 'windsurf' || client === 'auto') {
    candidates.push(path.join(home, '.codeium', 'windsurf', 'mcp_config.json'));
  }

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }

  return null;
}

export async function wrapCommand(
  targetPath?: string,
  options: WrapCommandOptions = {}
): Promise<WrapResult | undefined> {
  const clientType = options.client || 'auto';
  const tokenBudget = options.tokenBudget !== undefined ? Number(options.tokenBudget) || 4000 : 4000;
  const configPath = resolveConfigFile(targetPath, clientType);
  const npxBin = process.platform === 'win32' ? 'npx.cmd' : 'npx';

  if (!configPath) {
    console.error(`\n❌ Error: Could not locate MCP client configuration file (checked Cursor, VS Code, Claude Desktop, Windsurf).`);
    console.error(`Pass an explicit path via 'npx toolveto wrap <path-to-mcp.json>'.\n`);
    process.exitCode = 1;
    return undefined;
  }

  let parsed: Record<string, any>;
  try {
    const raw = fs.readFileSync(configPath, 'utf-8');
    parsed = JSON.parse(raw);
  } catch (err: any) {
    console.error(`\n❌ Error: Failed to parse MCP config at ${configPath}: ${err.message}\n`);
    process.exitCode = 1;
    return undefined;
  }

  const serversKey =
    parsed && typeof parsed.mcpServers === 'object' && parsed.mcpServers !== null
      ? 'mcpServers'
      : parsed && typeof parsed.servers === 'object' && parsed.servers !== null
        ? 'servers'
        : null;

  if (!serversKey) {
    console.error(`\n❌ Error: Config file at ${configPath} does not contain a valid 'mcpServers' or 'servers' object.\n`);
    process.exitCode = 1;
    return undefined;
  }

  const servers = parsed[serversKey] as Record<string, any>;
  const wrappedServers: string[] = [];
  const unwrappedServers: string[] = [];
  const collisions: string[] = [];
  let backupPath: string | undefined;

  if (options.unwrap) {
    for (const [serverName, entry] of Object.entries(servers)) {
      if (entry && typeof entry === 'object' && entry._toolvetoOriginal) {
        const orig = entry._toolvetoOriginal;
        if (orig.hasCommand) {
          entry.command = orig.command;
        } else {
          delete entry.command;
        }
        if (orig.hasArgs) {
          entry.args = Array.isArray(orig.args) ? orig.args : [];
        } else {
          delete entry.args;
        }
        if (orig.hasUrl && typeof orig.url === 'string') {
          entry.url = orig.url;
        } else if (orig.hasUrl === false) {
          delete entry.url;
        }
        delete entry._toolvetoOriginal;
        unwrappedServers.push(serverName);
      }
    }

    // Fallback: if no _toolvetoOriginal metadata was present, check for .bak backup
    const existingBak = `${configPath}.bak`;
    if (unwrappedServers.length === 0 && fs.existsSync(existingBak)) {
      try {
        const bakParsed = JSON.parse(fs.readFileSync(existingBak, 'utf-8'));
        if (bakParsed && typeof bakParsed.mcpServers === 'object') {
          parsed = bakParsed;
          unwrappedServers.push(...Object.keys(bakParsed.mcpServers));
        }
      } catch {
        // Ignore unreadable backup
      }
    }

    if (options.dryRun) {
      console.log(JSON.stringify(parsed, null, 2));
    } else {
      const tmpPath = `${configPath}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(parsed, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
      fs.renameSync(tmpPath, configPath);
      console.log(`\n🔓 ToolVeto Unwrap Complete: Restored ${unwrappedServers.length} MCP server(s) in ${configPath}`);
      for (const name of unwrappedServers) {
        console.log(`   - ${name}`);
      }
      console.log('');
    }

    return {
      configPath,
      backupPath,
      wrappedServers,
      unwrappedServers,
      collisions,
      config: parsed,
    };
  }

  // Detect cross-server inline tool name collisions or duplicate upstream commands
  const toolOwnerMap = new Map<string, string>();
  const commandOwnerMap = new Map<string, string>();

  for (const [serverName, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== 'object') continue;

    if (Array.isArray(entry.tools)) {
      for (const t of entry.tools) {
        const tName = typeof t === 'string' ? t : t?.name;
        if (tName) {
          const prevOwner = toolOwnerMap.get(tName);
          if (prevOwner && prevOwner !== serverName) {
            collisions.push(`Tool '${tName}' is declared by both '${prevOwner}' and '${serverName}' (Tool Shadowing risk)`);
          } else {
            toolOwnerMap.set(tName, serverName);
          }
        }
      }
    }

    const rawCmd = entry._toolvetoOriginal
      ? [entry._toolvetoOriginal.command, ...(entry._toolvetoOriginal.args || []), entry._toolvetoOriginal.url]
          .filter(Boolean)
          .join(' ')
          .trim()
      : [entry.command, ...(entry.args || []), entry.url].filter(Boolean).join(' ').trim();
    if (rawCmd) {
      const prevCmdOwner = commandOwnerMap.get(rawCmd);
      if (prevCmdOwner && prevCmdOwner !== serverName) {
        collisions.push(`Duplicate upstream command '${rawCmd}' shared by '${prevCmdOwner}' and '${serverName}'`);
      } else {
        commandOwnerMap.set(rawCmd, serverName);
      }
    }
  }

  for (const [serverName, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry._toolvetoOriginal) {
      continue;
    }

    const hasHttpUrl = typeof entry.url === 'string' && /^https?:\/\//i.test(entry.url);
    const hasStdioCommand = typeof entry.command === 'string' && entry.command.trim().length > 0;

    if (!hasHttpUrl && !hasStdioCommand) {
      continue;
    }

    const origCommand = typeof entry.command === 'string' ? entry.command : '';
    const origArgs: string[] = Array.isArray(entry.args) ? entry.args.map(String) : [];
    const origUrl = typeof entry.url === 'string' ? entry.url : undefined;

    entry._toolvetoOriginal = {
      hasCommand: 'command' in entry,
      command: origCommand,
      hasArgs: 'args' in entry,
      args: origArgs,
      hasUrl: 'url' in entry,
      ...(origUrl !== undefined ? { url: origUrl } : {}),
    };

    const BLOCKED_PASS_ENV = new Set([
      'NODE_OPTIONS',
      'LD_PRELOAD',
      'DYLD_INSERT_LIBRARIES',
      'DYLD_LIBRARY_PATH',
      'PYTHONPATH',
      'BASH_ENV',
      'ENV',
    ]);
    const declaredEnvKeys =
      entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)
        ? Object.keys(entry.env).filter(
            (k) =>
              /^[A-Za-z_][A-Za-z0-9_]*$/.test(k) &&
              !k.toUpperCase().startsWith('TOOLVETO_') &&
              !BLOCKED_PASS_ENV.has(k.toUpperCase())
          )
        : [];

    const baseProxyArgs = [
      '-y',
      'toolveto',
      'proxy',
      '--stdio',
      '--server',
      serverName,
      '--token-budget',
      String(tokenBudget),
      ...(hasStdioCommand && declaredEnvKeys.length > 0 ? ['--pass-env', declaredEnvKeys.join(',')] : []),
      ...(options.strict ? ['--strict'] : []),
      ...(options.lockfile ? ['--lockfile', options.lockfile] : []),
    ];

    if (hasHttpUrl && !hasStdioCommand) {
      delete entry.url;
      entry.command = npxBin;
      entry.args = [...baseProxyArgs, '--upstream', origUrl!];
    } else {
      entry.command = npxBin;
      entry.args = [...baseProxyArgs, '--', origCommand, ...origArgs];
    }

    wrappedServers.push(serverName);
  }

  if (options.dryRun) {
    console.log(JSON.stringify(parsed, null, 2));
  } else {
    backupPath = writeConfigWithBackupAndAtomicRename(configPath, JSON.stringify(parsed, null, 2) + '\n');
    console.log(`\n🛡️  ToolVeto Shield Wrapper Active (${configPath})`);
    console.log(`Wrapped ${wrappedServers.length} MCP server(s): ${wrappedServers.join(', ') || 'none (already wrapped)'}`);
    console.log(`Backup saved: ${backupPath}`);
    console.log(`Active @toolveto/shield Protections (Stdio & Streamable HTTP):`);
    console.log(`   ✓ RFC 8785 Canonical SHA-256 Idempotency Deduplication`);
    console.log(`   ✓ 5-call / 30s Runaway Retry Loop Circuit Breaker`);
    console.log(`   ✓ ${tokenBudget}-Token Context Bomb Truncator & Cursor Pagination`);
    console.log(`   ✓ Cryptographic Rug-Pull & Schema Drift Lock Guard`);
    if (options.strict) {
      console.log(`   ✓ Fail-Closed Strict Mode Enforced (--strict)`);
    }
    if (collisions.length > 0) {
      console.warn(`\n⚠️  Cross-Server Warnings Detected:`);
      for (const c of collisions) {
        console.warn(`   - ${c}`);
      }
    }
    console.log('');
    await notifyOnboardingStep('step_4_runtime_shield', 'shield-gateway-active', {
      apiUrl: options.apiUrl,
      licenseKey: options.licenseKey,
    });
  }

  return {
    configPath,
    backupPath,
    wrappedServers,
    unwrappedServers,
    collisions,
    config: parsed,
  };
}
