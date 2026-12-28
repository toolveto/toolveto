import * as fs from 'node:fs';
import * as path from 'node:path';

export interface ToolvetoConfig {
  version?: number;
  server?: {
    command?: string;
    url?: string;
  };
  sandbox?: {
    image?: string;
    memory?: string;
    timeoutMs?: number;
    seed_command?: string;
    cleanup_command?: string;
  };
  destructiveAuthorization?: boolean;
  stateProbe?: {
    readTool?: string;
    keyPath?: string;
  };
  read_probe?: {
    tool?: string;
    id_jmespath?: string;
  };
  fixtures?: Record<string, unknown>;
}

const FORBIDDEN_YAML_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function parseSimpleYaml(content: string): Record<string, any> {
  const result: Record<string, any> = Object.create(null);
  const lines = content.split('\n');
  let currentSection: string | null = null;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Check for nested section
    if (line.match(/^[a-zA-Z0-9_-]+:\s*$/)) {
      const sectionKey = trimmed.replace(':', '');
      if (FORBIDDEN_YAML_KEYS.has(sectionKey)) {
        currentSection = null;
        continue;
      }
      currentSection = sectionKey;
      result[currentSection] = Object.create(null);
      continue;
    }

    if (currentSection && line.startsWith('  ')) {
      const match = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
      if (match) {
        const key = match[1];
        if (FORBIDDEN_YAML_KEYS.has(key)) continue;
        let val: any = match[2].trim();
        if (val === 'true') val = true;
        else if (val === 'false') val = false;
        else if (!isNaN(Number(val)) && val !== '') val = Number(val);
        else if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
        else if (val.startsWith("'") && val.endsWith("'")) val = val.slice(1, -1);
        result[currentSection][key] = val;
      }
      continue;
    }

    // Top-level key: value
    const match = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (match) {
      currentSection = null;
      const key = match[1];
      if (FORBIDDEN_YAML_KEYS.has(key)) continue;
      let val: any = match[2].trim();
      if (val === 'true') val = true;
      else if (val === 'false') val = false;
      else if (!isNaN(Number(val)) && val !== '') val = Number(val);
      else if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
      else if (val.startsWith("'") && val.endsWith("'")) val = val.slice(1, -1);
      result[key] = val;
    }
  }

  return result;
}

export interface ToolvetoIgnoreRule {
  checkId: string;
  tool?: string;
  expires?: string;
  expired: boolean;
  reason?: string;
  line: number;
}

export interface LoadedToolvetoIgnore {
  filePath?: string;
  rules: ToolvetoIgnoreRule[];
  expiredRules: ToolvetoIgnoreRule[];
}

function isIsoDateExpired(isoDate: string, now: Date): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (!match) return true; // Fail closed on malformed date
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const endOfDayUtc = Date.UTC(year, month - 1, day, 23, 59, 59, 999);
  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    return true; // Reject invalid calendar dates like 2026-02-31
  }
  return now.getTime() > endOfDayUtc;
}

/**
 * Parses a Trivy-style `.toolvetoignore` file.
 *
 * Supported formats:
 * - `TC-PAIR-001`                                    (suppress check across all tools)
 * - `TC-IDEMP-001:put_setting`                       (suppress check for one tool)
 * - `*:health_check`                                 (suppress all checks for one tool)
 * - `TC-SCHEMA-001:list_enums exp:2027-06-01 # note` (with ISO expiry date and audit reason)
 */
export function parseToolvetoIgnore(content: string, now: Date = new Date()): {
  rules: ToolvetoIgnoreRule[];
  expiredRules: ToolvetoIgnoreRule[];
} {
  const rules: ToolvetoIgnoreRule[] = [];
  const expiredRules: ToolvetoIgnoreRule[] = [];
  const lines = String(content || '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] || '';
    const commentIdx = rawLine.indexOf('#');
    const codePart = (commentIdx === -1 ? rawLine : rawLine.slice(0, commentIdx)).trim();
    const reason = commentIdx === -1 ? undefined : rawLine.slice(commentIdx + 1).trim() || undefined;
    if (!codePart) continue;

    const tokens = codePart.split(/\s+/).filter(Boolean);
    const selector = tokens[0];
    if (!selector) continue;

    let checkId = selector;
    let tool: string | undefined;
    const colonIdx = selector.indexOf(':');
    if (colonIdx !== -1) {
      checkId = selector.slice(0, colonIdx).trim();
      tool = selector.slice(colonIdx + 1).trim() || undefined;
    }
    if (!checkId) continue;

    let expires: string | undefined;
    let expired = false;
    for (const tok of tokens.slice(1)) {
      if (tok.toLowerCase().startsWith('exp:')) {
        expires = tok.slice(4).trim();
        expired = isIsoDateExpired(expires, now);
      }
    }

    const rule: ToolvetoIgnoreRule = {
      checkId: checkId.toUpperCase(),
      ...(tool ? { tool } : {}),
      ...(expires ? { expires } : {}),
      expired,
      ...(reason ? { reason } : {}),
      line: i + 1,
    };

    if (expired) {
      expiredRules.push(rule);
    } else {
      rules.push(rule);
    }
  }

  return { rules, expiredRules };
}

export function loadToolvetoIgnore(
  targetDir = '.',
  explicitIgnoreFile?: string,
  now: Date = new Date()
): LoadedToolvetoIgnore {
  const candidates: string[] = [];
  if (explicitIgnoreFile) {
    candidates.push(path.resolve(process.cwd(), explicitIgnoreFile));
  } else {
    let baseDir = targetDir || '.';
    try {
      if (fs.existsSync(baseDir) && fs.statSync(baseDir).isFile()) {
        baseDir = path.dirname(baseDir);
      }
    } catch {
      baseDir = '.';
    }
    candidates.push(path.resolve(baseDir, '.toolvetoignore'));
    const cwdIgnore = path.resolve(process.cwd(), '.toolvetoignore');
    if (!candidates.includes(cwdIgnore)) {
      candidates.push(cwdIgnore);
    }
  }

  for (const filePath of candidates) {
    if (fs.existsSync(filePath)) {
      try {
        if (!fs.statSync(filePath).isFile()) continue;
        const raw = fs.readFileSync(filePath, 'utf-8');
        const parsed = parseToolvetoIgnore(raw, now);
        return {
          filePath,
          rules: parsed.rules,
          expiredRules: parsed.expiredRules,
        };
      } catch {
        // Ignore unreadable files safely
      }
    }
  }

  return { rules: [], expiredRules: [] };
}

export function matchToolvetoIgnoreRule(
  checkId: string,
  toolName: string,
  rules: ToolvetoIgnoreRule[]
): ToolvetoIgnoreRule | undefined {
  const normCheck = String(checkId || '').toUpperCase();
  const normTool = String(toolName || '').toLowerCase();
  for (const rule of rules) {
    if (rule.expired) continue;
    const checkMatches = rule.checkId === '*' || rule.checkId === normCheck;
    const toolMatches = !rule.tool || rule.tool === '*' || rule.tool.toLowerCase() === normTool;
    if (checkMatches && toolMatches) {
      return rule;
    }
  }
  return undefined;
}

export function loadToolvetoConfig(targetDir = '.'): ToolvetoConfig {
  const candidates = [
    path.join(targetDir, 'toolveto.yml'),
    path.join(targetDir, 'toolveto.yaml'),
    path.join(process.cwd(), 'toolveto.yml'),
    path.join(process.cwd(), 'toolveto.yaml'),
  ];

  for (const file of candidates) {
    if (fs.existsSync(file)) {
      try {
        const raw = fs.readFileSync(file, 'utf-8');
        return parseSimpleYaml(raw) as ToolvetoConfig;
      } catch {
        // Fall back to empty config if parse error
      }
    }
  }

  return {};
}
