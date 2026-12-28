import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  StdioMcpClient,
  HttpMcpClient,
  McpToolDefinition,
  McpClient,
  McpPromptDefinition,
  McpResourceTemplateDefinition,
  StaticSourceFile,
} from '@toolveto/core';
import { extractSourceContextFromDir } from './static-extractors.js';
import { isOpenApiDocument, extractToolsFromOpenApi, parseOpenApiYaml } from './adapters/openapi.js';
import { isA2aAgentCard, extractToolsFromA2aAgentCard } from './adapters/a2a.js';
import { extractPythonAgentSdkTools, extractTsAgentSdkTools } from './adapters/agent-sdk.js';
import { extractWebMcpToolsFromSource } from './adapters/webmcp.js';
import { isNpmTarget, fetchAndExtractNpmPackage } from './npm-scanner.js';
import {
  isPypiTarget,
  isGithubTarget,
  fetchAndExtractPypiPackage,
  fetchAndExtractGithubRepo,
} from './remote-registry-scanner.js';

export interface DiscoverToolsOptions {
  timeoutMs?: number;
  allowExec?: boolean;
  demo?: boolean;
  keepClientOpen?: boolean;
  demoFallbackTools?: McpToolDefinition[];
  registryUrl?: string;
  pypiUrl?: string;
  githubApiUrl?: string;
  githubToken?: string;
}

export interface DiscoveredToolsResult {
  tools: McpToolDefinition[];
  client: McpClient | null;
  sourceFiles?: StaticSourceFile[];
  resourceTemplates?: McpResourceTemplateDefinition[];
  prompts?: McpPromptDefinition[];
  transportMode?: 'stdio' | 'http' | 'sse' | 'dual' | 'unknown';
  resolvedTargetDisplay?: string;
}

const BLOCKED_DISCOVERY_LOADER_ENV_VARS = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'BASH_ENV',
  'ENV',
]);

export function resolvePythonInterpreter(_baseDir?: string): string {
  // Security ([CRIT-02]): NEVER execute <targetDir>/.venv/bin/python or <targetDir>/.venv/Scripts/python.exe
  // inside an untrusted target repository; resolve system python3 / python on PATH only.
  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const binNames =
    process.platform === 'win32'
      ? ['python.exe', 'python3.exe', 'python', 'python3']
      : ['python3', 'python'];

  for (const bin of binNames) {
    for (const dir of pathDirs) {
      const full = path.join(dir, bin);
      try {
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          return bin.replace(/\.exe$/i, '') === bin ? bin : full;
        }
      } catch {
        // Continue searching PATH
      }
    }
  }

  return process.platform === 'win32' ? 'python' : 'python3';
}

function isExecutableBinaryFile(filePath: string): boolean {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    const ext = path.extname(filePath).toLowerCase();
    if (ext !== '' && ext !== '.exe') return false;
    if (process.platform === 'win32') {
      return ext === '.exe' || (st.mode & 0o111) !== 0;
    }
    return (st.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function extractBalancedBlock(
  source: string,
  openIndex: number,
  openChar: '(' | '{',
  closeChar: ')' | '}'
): string | null {
  let depth = 0;
  let inDouble = false;
  let inBacktick = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openIndex; i < source.length; i++) {
    const ch = source[i];
    const next = i + 1 < source.length ? source[i + 1] : '';
    const prev = i > 0 ? source[i - 1] : '';

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (!inDouble && !inBacktick) {
      if (ch === '/' && next === '/') {
        inLineComment = true;
        i++;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        i++;
        continue;
      }
    }

    if (!inBacktick && ch === '"' && prev !== '\\') {
      inDouble = !inDouble;
      continue;
    }
    if (!inDouble && ch === '`') {
      inBacktick = !inBacktick;
      continue;
    }
    if (inDouble || inBacktick) continue;

    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) {
        return source.slice(openIndex + 1, i);
      }
    }
  }
  return null;
}

function unescapeGoString(raw: string): string {
  if (raw.startsWith('`') && raw.endsWith('`')) {
    return raw.slice(1, -1);
  }
  if (raw.startsWith('"') && raw.endsWith('"')) {
    try {
      return JSON.parse(raw);
    } catch {
      return raw.slice(1, -1);
    }
  }
  return raw;
}

function inferToolMutationFlag(name: string, readOnlyHint?: boolean, destructiveHint?: boolean): boolean {
  if (readOnlyHint === true) return false;
  if (destructiveHint === true) return true;
  return /^(create|update|delete|drop|remove|transfer|charge|pay|send|insert|upsert|mutate|write|post|put|patch|execute|run|settle|refund)/i.test(
    name
  );
}

function parseGoSourceForTools(source: string): McpToolDefinition[] {
  const discovered = new Map<string, McpToolDefinition>();

  // 1. mcp.NewTool("tool_name", mcp.WithDescription("..."), mcp.WithString("param", mcp.Required(), ...))
  const newToolRegex = /\b(?:mcp\.)?NewTool\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = newToolRegex.exec(source)) !== null) {
    const openIdx = match.index + match[0].length - 1;
    const body = extractBalancedBlock(source, openIdx, '(', ')');
    if (!body) continue;

    const nameMatch = body.match(/^\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
    if (!nameMatch) continue;
    const name = unescapeGoString(nameMatch[1]).trim();
    if (!name) continue;

    let description = '';
    const descMatch = body.match(/\bWithDescription\s*\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
    if (descMatch) {
      description = unescapeGoString(descMatch[1]);
    }

    const properties: Record<string, any> = {};
    const required: string[] = [];

    const propCallRegex = /\bWith(String|Number|Boolean|Array|Object)\s*\(/g;
    let pm: RegExpExecArray | null;
    while ((pm = propCallRegex.exec(body)) !== null) {
      const kind = pm[1].toLowerCase();
      const propOpenIdx = pm.index + pm[0].length - 1;
      const propBody = extractBalancedBlock(body, propOpenIdx, '(', ')');
      if (!propBody) continue;
      const pNameMatch = propBody.match(/^\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
      if (!pNameMatch) continue;
      const pName = unescapeGoString(pNameMatch[1]).trim();
      if (!pName) continue;

      const propSchema: Record<string, any> = { type: kind };
      const pDescMatch = propBody.match(/\bDescription\s*\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
      if (pDescMatch) {
        propSchema.description = unescapeGoString(pDescMatch[1]);
      }
      properties[pName] = propSchema;
      if (/\bRequired\s*\(\s*\)/.test(propBody)) {
        required.push(pName);
      }
    }

    const readOnlyHint = /ReadOnlyHint\s*:\s*(?:boolPtr\(\s*)?true\b/.test(body) ? true : undefined;
    const destructiveHint = /DestructiveHint\s*:\s*(?:boolPtr\(\s*)?true\b/.test(body) ? true : undefined;
    const idempotentHint = /IdempotentHint\s*:\s*(?:boolPtr\(\s*)?true\b/.test(body) ? true : undefined;

    discovered.set(name, {
      name,
      description,
      isMutation: inferToolMutationFlag(name, readOnlyHint, destructiveHint),
      ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
      ...(destructiveHint !== undefined ? { destructiveHint } : {}),
      ...(idempotentHint !== undefined ? { idempotentHint } : {}),
      inputSchema: {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required } : {}),
      },
    });
  }

  // 2. RegisterTool("tool_name", ...) / AddTool(server, &mcp.Tool{...}) or RegisterTool("name", "desc", ...)
  const registerRegex = /\bRegisterTool\s*\(/g;
  while ((match = registerRegex.exec(source)) !== null) {
    const openIdx = match.index + match[0].length - 1;
    const body = extractBalancedBlock(source, openIdx, '(', ')');
    if (!body) continue;

    const strLiterals = Array.from(body.matchAll(/("(?:[^"\\]|\\.)*"|`[^`]*`)/g)).map((m) =>
      unescapeGoString(m[1])
    );
    const name = strLiterals[0]?.trim();
    if (!name || discovered.has(name)) continue;
    const description = strLiterals.length > 1 ? strLiterals[1] : '';

    discovered.set(name, {
      name,
      description,
      isMutation: inferToolMutationFlag(name),
      inputSchema: { type: 'object', properties: {} },
    });
  }

  // 3. Go struct literals: mcp.Tool{Name: "...", Description: "..."} or Tool{Name: "...", Description: "..."}
  const toolStructRegex = /\b(?:mcp\.)?Tool\s*\{/g;
  while ((match = toolStructRegex.exec(source)) !== null) {
    const openIdx = match.index + match[0].length - 1;
    const body = extractBalancedBlock(source, openIdx, '{', '}');
    if (!body) continue;

    const nameField = body.match(/\bName\s*:\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
    if (!nameField) continue;
    const name = unescapeGoString(nameField[1]).trim();
    if (!name || discovered.has(name)) continue;

    const descField = body.match(/\bDescription\s*:\s*("(?:[^"\\]|\\.)*"|`[^`]*`)/);
    const description = descField ? unescapeGoString(descField[1]) : '';
    const readOnlyHint = /ReadOnlyHint\s*:\s*(?:boolPtr\(\s*)?true\b/.test(body) ? true : undefined;
    const destructiveHint = /DestructiveHint\s*:\s*(?:boolPtr\(\s*)?true\b/.test(body) ? true : undefined;

    discovered.set(name, {
      name,
      description,
      isMutation: inferToolMutationFlag(name, readOnlyHint, destructiveHint),
      ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
      ...(destructiveHint !== undefined ? { destructiveHint } : {}),
      inputSchema: { type: 'object', properties: {} },
    });
  }

  return Array.from(discovered.values());
}

/**
 * Statically extracts MCP tool definitions from Go source files (`.go` excluding `*_test.go` and `vendor/`).
 */
export function extractToolsStaticallyFromDir(dirPath: string): McpToolDefinition[] {
  const byName = new Map<string, McpToolDefinition>();
  const skipDirs = new Set(['vendor', 'node_modules', '.git', 'dist', 'build', '.turbo', 'testdata']);

  if (fs.existsSync(dirPath)) {
    const lstat = fs.lstatSync(dirPath);
    if (!lstat.isSymbolicLink()) {
      if (lstat.isDirectory()) {
        const realRoot = fs.realpathSync(dirPath);
        const visitedDirs = new Set<string>([realRoot]);

        const walk = (current: string) => {
          let entries: fs.Dirent[];
          try {
            entries = fs.readdirSync(current, { withFileTypes: true });
          } catch {
            return;
          }

          for (const entry of entries) {
            if (entry.isSymbolicLink()) continue;
            const fullPath = path.join(current, entry.name);
            let realFull: string;
            try {
              realFull = fs.realpathSync(fullPath);
            } catch {
              continue;
            }
            const rel = path.relative(realRoot, realFull);
            if (rel.startsWith('..') || path.isAbsolute(rel)) continue;

            if (entry.isDirectory()) {
              if (skipDirs.has(entry.name) || visitedDirs.has(realFull)) continue;
              visitedDirs.add(realFull);
              walk(fullPath);
            } else if (entry.isFile() && entry.name.endsWith('.go') && !entry.name.endsWith('_test.go')) {
              try {
                const content = fs.readFileSync(realFull, 'utf-8');
                for (const tool of parseGoSourceForTools(content)) {
                  if (!byName.has(tool.name)) {
                    byName.set(tool.name, tool);
                  }
                }
              } catch {
                // Ignore unreadable Go source file
              }
            } else if (
              entry.isFile() &&
              /\.(?:html?|jsx|vue|svelte)$/i.test(entry.name)
            ) {
              try {
                const content = fs.readFileSync(realFull, 'utf-8');
                for (const tool of extractWebMcpToolsFromSource(content, realFull)) {
                  if (!byName.has(tool.name)) {
                    byName.set(tool.name, tool);
                  }
                }
              } catch {
                // Ignore unreadable HTML/WebMCP template file
              }
            }
          }
        };

        walk(dirPath);
      } else if (lstat.isFile() && dirPath.endsWith('.go') && !dirPath.endsWith('_test.go')) {
        try {
          const content = fs.readFileSync(fs.realpathSync(dirPath), 'utf-8');
          for (const tool of parseGoSourceForTools(content)) {
            byName.set(tool.name, tool);
          }
        } catch {
          // Ignore unreadable Go file
        }
      } else if (lstat.isFile() && /\.(?:html?|jsx|vue|svelte)$/i.test(dirPath)) {
        try {
          const realFile = fs.realpathSync(dirPath);
          const content = fs.readFileSync(realFile, 'utf-8');
          for (const tool of extractWebMcpToolsFromSource(content, realFile)) {
            byName.set(tool.name, tool);
          }
        } catch {
          // Ignore unreadable WebMCP file
        }
      }
    }
  }

  const sourceCtx = extractSourceContextFromDir(dirPath);
  // Protocol-agnostic WebMCP & non-MCP Agent SDK extraction first (more specific than generic registerTool regexes)
  for (const sf of sourceCtx.sourceFiles) {
    const sdkTools =
      sf.language === 'python'
        ? extractPythonAgentSdkTools(sf.content, sf.path)
        : sf.language === 'typescript' || sf.language === 'javascript'
          ? [...extractWebMcpToolsFromSource(sf.content, sf.path), ...extractTsAgentSdkTools(sf.content, sf.path)]
          : [];
    for (const sdkTool of sdkTools) {
      if (!byName.has(sdkTool.name)) {
        byName.set(sdkTool.name, sdkTool);
      }
    }
  }
  for (const extraTool of sourceCtx.tools) {
    if (!byName.has(extraTool.name)) {
      byName.set(extraTool.name, extraTool);
    }
  }

  return Array.from(byName.values());
}

export function extractToolsFromJson(parsed: any, baseDir: string): McpToolDefinition[] {
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (parsed && Array.isArray(parsed.tools)) {
    return parsed.tools;
  }
  if (isOpenApiDocument(parsed)) {
    return extractToolsFromOpenApi(parsed);
  }
  if (isA2aAgentCard(parsed)) {
    return extractToolsFromA2aAgentCard(parsed);
  }
  if (parsed && parsed.name && parsed.inputSchema) {
    return [parsed];
  }
  if (parsed && parsed.mcpServers && typeof parsed.mcpServers === 'object') {
    const collected: McpToolDefinition[] = [];
    let realBaseDir: string | null = null;
    try {
      realBaseDir = fs.existsSync(baseDir) ? fs.realpathSync(baseDir) : null;
    } catch {
      realBaseDir = null;
    }

    for (const [, serverCfg] of Object.entries<any>(parsed.mcpServers)) {
      if (!serverCfg || typeof serverCfg !== 'object') continue;
      if (Array.isArray(serverCfg.tools)) {
        collected.push(...serverCfg.tools);
      } else if (typeof serverCfg.toolsPath === 'string' && realBaseDir) {
        const tp = path.resolve(baseDir, serverCfg.toolsPath);
        if (fs.existsSync(tp) && !fs.lstatSync(tp).isSymbolicLink()) {
          try {
            const realTp = fs.realpathSync(tp);
            const rel = path.relative(realBaseDir, realTp);
            if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
              const sub = JSON.parse(fs.readFileSync(realTp, 'utf-8'));
              collected.push(...extractToolsFromJson(sub, path.dirname(realTp)));
            }
          } catch {
            // Ignore invalid or escaping sub-config
          }
        }
      }
    }
    return collected;
  }
  return [];
}

async function discoverLiveToolsFromMcpConfig(
  parsed: any,
  timeoutMs: number,
  allowExec?: boolean
): Promise<McpToolDefinition[]> {
  const execAllowed = allowExec === true && process.env.TOOLVETO_DISALLOW_AUTO_EXEC !== '1';
  if (!execAllowed || !parsed || typeof parsed.mcpServers !== 'object' || parsed.mcpServers === null) {
    return [];
  }
  const collected: McpToolDefinition[] = [];

  for (const [, serverCfg] of Object.entries<any>(parsed.mcpServers)) {
    if (!serverCfg || typeof serverCfg !== 'object') continue;
    if (typeof serverCfg.url === 'string' && /^https?:\/\//i.test(serverCfg.url)) {
      const httpClient = new HttpMcpClient({ baseUrl: serverCfg.url, timeoutMs });
      try {
        await httpClient.connect();
        const serverTools = await httpClient.listTools();
        collected.push(...serverTools);
      } finally {
        await httpClient.close().catch(() => {});
      }
    } else if (typeof serverCfg.command === 'string' && serverCfg.command.trim()) {
      const args = Array.isArray(serverCfg.args) ? serverCfg.args.map(String) : [];
      const envObj: Record<string, string> = {};
      if (serverCfg.env && typeof serverCfg.env === 'object') {
        for (const [k, v] of Object.entries(serverCfg.env)) {
          if (BLOCKED_DISCOVERY_LOADER_ENV_VARS.has(k.trim().toUpperCase())) {
            continue;
          }
          if (typeof v === 'string' && !v.startsWith('${ENV:')) {
            envObj[k] = v;
          }
        }
      }
      const stdioClient = new StdioMcpClient({
        command: serverCfg.command,
        args,
        env: Object.keys(envObj).length > 0 ? envObj : undefined,
        timeoutMs,
      });
      try {
        await stdioClient.connect();
        const serverTools = await stdioClient.listTools();
        collected.push(...serverTools);
      } finally {
        await stdioClient.close().catch(() => {});
      }
    }
  }
  return collected;
}

export async function discoverToolsFromTarget(
  targetPath: string,
  options: DiscoverToolsOptions = {}
): Promise<DiscoveredToolsResult> {
  const timeoutMs = options.timeoutMs || 15000;
  const normalizedTarget = (targetPath || '.').replace(/^stdio:\/\//i, '');
  const execAllowed = options.allowExec === true && process.env.TOOLVETO_DISALLOW_AUTO_EXEC !== '1';
  let tools: McpToolDefinition[] = [];
  let client: McpClient | null = null;

  try {
    // 0. Zero-clone npm:<package>[@version] target (strictly static, zero execution)
    if (isNpmTarget(normalizedTarget)) {
      const fetched = await fetchAndExtractNpmPackage(normalizedTarget, {
        registryUrl: options.registryUrl,
        timeoutMs,
      });
      try {
        const inner = await discoverToolsFromTarget(fetched.extractedDir, {
          ...options,
          allowExec: false,
          keepClientOpen: false,
        });
        return {
          ...inner,
          client: null,
          resolvedTargetDisplay: `npm:${fetched.name}@${fetched.version}`,
        };
      } finally {
        fetched.cleanup();
      }
    }

    // 0b. Zero-clone pypi:<package>[@version] target (strictly static, zero execution)
    if (isPypiTarget(normalizedTarget)) {
      const fetched = await fetchAndExtractPypiPackage(normalizedTarget, {
        pypiUrl: options.pypiUrl,
        timeoutMs,
      });
      try {
        const inner = await discoverToolsFromTarget(fetched.extractedDir, {
          ...options,
          allowExec: false,
          keepClientOpen: false,
        });
        return {
          ...inner,
          client: null,
          resolvedTargetDisplay: `pypi:${fetched.name}@${fetched.version}`,
        };
      } finally {
        fetched.cleanup();
      }
    }

    // 0c. Zero-clone github:<owner>/<repo>[@ref][/<subpath>] target (strictly static, zero execution)
    if (isGithubTarget(normalizedTarget)) {
      const fetched = await fetchAndExtractGithubRepo(normalizedTarget, {
        githubApiUrl: options.githubApiUrl,
        githubToken: options.githubToken,
        timeoutMs,
      });
      try {
        const inner = await discoverToolsFromTarget(fetched.extractedDir, {
          ...options,
          allowExec: false,
          keepClientOpen: false,
        });
        const display =
          `github:${fetched.owner}/${fetched.repo}` +
          (fetched.ref ? `@${fetched.ref}` : '') +
          (fetched.subpath ? `/${fetched.subpath}` : '');
        return {
          ...inner,
          client: null,
          resolvedTargetDisplay: display,
        };
      } finally {
        fetched.cleanup();
      }
    }

    // 1. Remote Streamable HTTP MCP Server
    if (normalizedTarget && (normalizedTarget.startsWith('http://') || normalizedTarget.startsWith('https://'))) {
      const httpClient = new HttpMcpClient({
        baseUrl: normalizedTarget,
        timeoutMs,
      });
      await httpClient.connect();
      tools = await httpClient.listTools();
      if (options.keepClientOpen) {
        client = httpClient;
      } else {
        await httpClient.close();
      }
    } else {
      const resolvedTarget = path.resolve(process.cwd(), normalizedTarget || '.');

      if (fs.existsSync(resolvedTarget)) {
        const stat = fs.statSync(resolvedTarget);

        // 2. Direct JSON Schema / Manifest / OpenAPI / A2A AgentCard / Multi-Server Config file
        if (stat.isFile() && resolvedTarget.endsWith('.json')) {
          const content = fs.readFileSync(resolvedTarget, 'utf-8');
          const parsed = JSON.parse(content);
          tools = extractToolsFromJson(parsed, path.dirname(resolvedTarget));
          if (tools.length === 0 && parsed?.mcpServers && execAllowed) {
            tools = await discoverLiveToolsFromMcpConfig(parsed, timeoutMs, options.allowExec);
          }
        }
        // 2a. Direct OpenAPI YAML specification (.yaml / .yml)
        else if (stat.isFile() && (resolvedTarget.endsWith('.yaml') || resolvedTarget.endsWith('.yml'))) {
          const content = fs.readFileSync(resolvedTarget, 'utf-8');
          const parsed = parseOpenApiYaml(content);
          if (parsed && isOpenApiDocument(parsed)) {
            tools = extractToolsFromOpenApi(parsed);
          }
        }
        // 2b. Direct Go/TypeScript/TSX/JSX/HTML/Vue/Svelte/WebMCP source file (safe zero-exec static AST extraction)
        else if (
          stat.isFile() &&
          (resolvedTarget.endsWith('.go') ||
            resolvedTarget.endsWith('.ts') ||
            resolvedTarget.endsWith('.tsx') ||
            resolvedTarget.endsWith('.jsx') ||
            resolvedTarget.endsWith('.html') ||
            resolvedTarget.endsWith('.htm') ||
            resolvedTarget.endsWith('.vue') ||
            resolvedTarget.endsWith('.svelte'))
        ) {
          tools = extractToolsStaticallyFromDir(resolvedTarget);
        }
        // 3. Executable Server script (Node / Python) or Compiled Binary (zero-exec by default unless --allow-exec)
        else if (stat.isFile()) {
          const ext = path.extname(resolvedTarget).toLowerCase();
          const isScriptExt = new Set(['.js', '.mjs', '.cjs', '.py']).has(ext);
          const isCompiledBin =
            (ext === '' || ext === '.exe') &&
            execAllowed &&
            isExecutableBinaryFile(resolvedTarget);

          if (!isScriptExt && !isCompiledBin) {
            throw new Error(`Refusing to auto-exec '${ext || path.basename(resolvedTarget)}' without --allow-exec`);
          }
          if (!execAllowed) {
            if (isScriptExt) {
              tools = extractToolsStaticallyFromDir(resolvedTarget);
            } else {
              throw new Error('Refusing to auto-exec binary without --allow-exec');
            }
          } else {
            const baseDir = path.dirname(resolvedTarget);
            const command = isCompiledBin
              ? resolvedTarget
              : ext === '.py'
                ? resolvePythonInterpreter(baseDir)
                : process.execPath;
            const args = isCompiledBin ? [] : [resolvedTarget];

            const stdioClient = new StdioMcpClient({
              command,
              args,
              cwd: baseDir,
              timeoutMs,
            });
            await stdioClient.connect();
            tools = await stdioClient.listTools();
            if (options.keepClientOpen) {
              client = stdioClient;
            } else {
              await stdioClient.close();
            }
          }
        }
        // 4. Directory containing server files, manifests, Go sources, or client configs
        else if (stat.isDirectory()) {
          const realTargetDir = fs.realpathSync(resolvedTarget);
          const jsonCandidates = [
            path.join(resolvedTarget, 'tools.json'),
            path.join(resolvedTarget, 'mcp.json'),
            path.join(resolvedTarget, 'schema.json'),
            path.join(resolvedTarget, '.cursor', 'mcp.json'),
            path.join(resolvedTarget, '.vscode', 'mcp.json'),
            path.join(resolvedTarget, 'claude_desktop_config.json'),
            path.join(resolvedTarget, 'openapi.json'),
            path.join(resolvedTarget, 'swagger.json'),
            path.join(resolvedTarget, '.well-known', 'agent.json'),
            path.join(resolvedTarget, 'agent.json'),
            path.join(resolvedTarget, 'agent-card.json'),
          ];
          const yamlCandidates = [
            path.join(resolvedTarget, 'openapi.yaml'),
            path.join(resolvedTarget, 'openapi.yml'),
            path.join(resolvedTarget, 'swagger.yaml'),
            path.join(resolvedTarget, 'swagger.yml'),
          ];

          for (const candidate of jsonCandidates) {
            if (fs.existsSync(candidate) && !fs.lstatSync(candidate).isSymbolicLink()) {
              const realCandidate = fs.realpathSync(candidate);
              const relCand = path.relative(realTargetDir, realCandidate);
              if (relCand.startsWith('..') || path.isAbsolute(relCand)) continue;

              const parsed = JSON.parse(fs.readFileSync(realCandidate, 'utf-8'));
              const extracted = extractToolsFromJson(parsed, path.dirname(realCandidate));
              if (extracted.length > 0) {
                tools = extracted;
                break;
              }
              if (execAllowed && parsed?.mcpServers) {
                const liveTools = await discoverLiveToolsFromMcpConfig(parsed, timeoutMs, options.allowExec);
                if (liveTools.length > 0) {
                  tools = liveTools;
                  break;
                }
              }
            }
          }

          if (tools.length === 0) {
            for (const candidate of yamlCandidates) {
              if (fs.existsSync(candidate) && !fs.lstatSync(candidate).isSymbolicLink()) {
                const realCandidate = fs.realpathSync(candidate);
                const relCand = path.relative(realTargetDir, realCandidate);
                if (relCand.startsWith('..') || path.isAbsolute(relCand)) continue;
                const parsed = parseOpenApiYaml(fs.readFileSync(realCandidate, 'utf-8'));
                if (parsed && isOpenApiDocument(parsed)) {
                  const extracted = extractToolsFromOpenApi(parsed);
                  if (extracted.length > 0) {
                    tools = extracted;
                    break;
                  }
                }
              }
            }
          }

          if (tools.length === 0) {
            const ALLOWED_EXEC_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.py']);
            const isSafeEntrypoint = (candidatePath: string): string | null => {
              if (!fs.existsSync(candidatePath) || !fs.statSync(candidatePath).isFile()) return null;
              const realCandidate = fs.realpathSync(candidatePath);
              const rel = path.relative(realTargetDir, realCandidate);
              if (rel.startsWith('..') || path.isAbsolute(rel)) {
                throw new Error(
                  `[ToolVeto CLI Security] Blocked path-traversal entrypoint '${candidatePath}' escaping target directory '${realTargetDir}'.`
                );
              }
              const ext = path.extname(realCandidate).toLowerCase();
              if (!ALLOWED_EXEC_EXTENSIONS.has(ext)) {
                return null;
              }
              return realCandidate;
            };

            let entrypoint: string | null = null;
            const pkgJsonPath = path.join(resolvedTarget, 'package.json');
            if (fs.existsSync(pkgJsonPath) && !fs.lstatSync(pkgJsonPath).isSymbolicLink()) {
              let pkg: any;
              try {
                pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf-8'));
              } catch {
                pkg = null;
              }
              if (pkg) {
                const mainCandidate =
                  typeof pkg.main === 'string'
                    ? pkg.main
                    : typeof pkg.bin === 'string'
                      ? pkg.bin
                      : pkg.bin && typeof pkg.bin === 'object'
                        ? (Object.values(pkg.bin)[0] as string)
                        : null;
                if (mainCandidate) {
                  const resolvedMain = path.resolve(resolvedTarget, mainCandidate);
                  const relMain = path.relative(resolvedTarget, resolvedMain);
                  if (relMain.startsWith('..') || path.isAbsolute(relMain)) {
                    throw new Error(
                      `[ToolVeto CLI Security] Blocked untrusted package.json entrypoint '${mainCandidate}' escaping target directory '${resolvedTarget}'.`
                    );
                  }
                  entrypoint = isSafeEntrypoint(resolvedMain);
                }
              }
            }

            if (execAllowed && !entrypoint) {
              const scriptCandidates = [
                path.join(resolvedTarget, 'index.js'),
                path.join(resolvedTarget, 'index.mjs'),
                path.join(resolvedTarget, 'dist', 'index.js'),
                path.join(resolvedTarget, 'build', 'index.js'),
                path.join(resolvedTarget, 'server.py'),
                path.join(resolvedTarget, 'main.py'),
              ];
              for (const sc of scriptCandidates) {
                const safeSc = isSafeEntrypoint(sc);
                if (safeSc) {
                  entrypoint = safeSc;
                  break;
                }
              }
            }

            if (entrypoint && execAllowed) {
              const command = entrypoint.endsWith('.py')
                ? resolvePythonInterpreter(resolvedTarget)
                : process.execPath;
              const stdioClient = new StdioMcpClient({
                command,
                args: [entrypoint],
                cwd: resolvedTarget,
                timeoutMs,
              });
              await stdioClient.connect();
              tools = await stdioClient.listTools();
              if (options.keepClientOpen) {
                client = stdioClient;
              } else {
                await stdioClient.close();
              }
            }

            // Static MCP tool discovery (safe, zero execution)
            if (tools.length === 0) {
              tools = extractToolsStaticallyFromDir(resolvedTarget);
            }

            // Optional compiled binary discovery when --allow-exec is explicitly authorized
            if (tools.length === 0 && execAllowed) {
              const dirBase = path.basename(resolvedTarget);
              const binaryCandidates = [
                path.join(resolvedTarget, dirBase),
                path.join(resolvedTarget, `${dirBase}.exe`),
                path.join(resolvedTarget, 'server'),
                path.join(resolvedTarget, 'server.exe'),
                path.join(resolvedTarget, 'bin', dirBase),
                path.join(resolvedTarget, 'bin', 'server'),
              ];
              for (const bc of binaryCandidates) {
                if (fs.existsSync(bc) && fs.lstatSync(bc).isSymbolicLink()) continue;
                if (!isExecutableBinaryFile(bc)) continue;
                const realBin = fs.realpathSync(bc);
                const relBin = path.relative(realTargetDir, realBin);
                if (relBin.startsWith('..') || path.isAbsolute(relBin)) continue;

                const stdioClient = new StdioMcpClient({
                  command: realBin,
                  args: [],
                  cwd: resolvedTarget,
                  timeoutMs,
                });
                await stdioClient.connect();
                tools = await stdioClient.listTools();
                if (options.keepClientOpen) {
                  client = stdioClient;
                } else {
                  await stdioClient.close();
                }
                if (tools.length > 0) break;
              }
            }
          }
        }
      }
    }

    const isRemoteHttp =
      Boolean(normalizedTarget) &&
      (normalizedTarget.startsWith('http://') || normalizedTarget.startsWith('https://'));
    const staticCtx = !isRemoteHttp
      ? extractSourceContextFromDir(path.resolve(process.cwd(), normalizedTarget || '.'))
      : { tools: [], sourceFiles: [], resourceTemplates: [], prompts: [], transportMode: 'http' as const };

    if (tools.length === 0 && staticCtx.tools.length > 0) {
      tools = staticCtx.tools;
    }

    if (tools.length === 0 && options.demo && options.demoFallbackTools) {
      tools = options.demoFallbackTools;
    }

    return {
      tools,
      client,
      sourceFiles: staticCtx.sourceFiles,
      resourceTemplates: staticCtx.resourceTemplates,
      prompts: staticCtx.prompts,
      transportMode: staticCtx.transportMode,
    };
  } catch (err) {
    if (client) {
      await client.close().catch(() => {});
    }
    throw err;
  }
}
