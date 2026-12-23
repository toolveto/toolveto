import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CheckResult, McpToolDefinition, StaticSourceFile } from '../types.js';

function toSnakeCase(input: string): string {
  return String(input || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
}

const HIGH_RISK_PII_PHI_FIELD_RE =
  /(?:^|[_-])(ssn|social_?security(?:_?number)?|tax_?id|ein|card_?number|credit_?card|card_?pan|primary_?account_?number|cvv|cvc|iban|routing_?number|bank_?account(?:_?number)?|dob|date_?of_?birth|birth_?date|mrn|medical_?record(?:_?number)?|patient_?id|diagnosis(?:_?code)?|icd10|phi|health_?plan_?id|passport(?:_?number)?|driver_?s?_?license)(?:$|[_-])/i;

const BARE_PAN_TIN_RE = /(?:^|[_-])(pan|tin)(?:$|[_-])/i;
const NON_PII_PAN_TIN_QUALIFIER_RE =
  /(?:^|[_-])(x|y|z|dx|dy|offset|delta|zoom|scroll|view|viewport|camera|canvas|map|angle|speed|weight|mass|size|width|height|metal|can|box|roof|foil)(?:$|[_-])/i;

const MASKED_FIELD_EXEMPTION_RE =
  /(?:masked|last4|last_4|redacted|hash|hashed|sha256|token|tokenized|fingerprint|encrypted|cipher)/i;

const POSITIVE_MITIGATION_TEXT_RE =
  /\b(?:always\s+|automatically\s+|returns?\s+|outputs?\s+|enforces?\s+)?(redacted|masked|tokenized|last[-_\s]?4|pseudonymized|minimized|omit_pii|strip_pii|redact_pii)\b/i;

const NEGATED_MITIGATION_TEXT_RE =
  /\b(?:do\s+not|don't|never|without|not|no|unmasked|raw)\s+(?:pass\s+|send\s+|return\s+)?(?:masked|redacted|tokenized|masking|redaction|tokenization)\b|\braw\s+(?:ssn|pan|card_number|dob|pii|phi)\b/i;

const DESTRUCTIVE_TOOL_NAME_RE =
  /(?:^|[_-])(delete|destroy|drop|purge|wipe|terminate|truncate|erase|kill|remove|revoke_all|nuke)(?:$|[_-])/i;

const READ_ONLY_PREFIX_RE =
  /^(get|list|read|query|search|fetch|describe|inspect|view|show|count|check|lookup|find)[_-]/i;

const FINANCIAL_MUTATION_RE =
  /(?:^|[_-])(transfer|wire|payout|disburse|charge|refund|settle|settlement|debit|credit|pay|payment|send_funds|move_money|execute_trade|place_order)(?:$|[_-])/i;

const HITL_OR_PREVIEW_PARAM_RE =
  /^(dry_?run|preview|simulate|validate_?only|confirm|confirmed|confirmation_?token|approval_?token|human_?approval|approved_?by|override_?reason|review_?ticket|hitl_?token|second_?approver)$/i;

function collectSchemaProperties(
  schema: Record<string, any> | undefined,
  prefix = '',
  depth = 0,
  visited: WeakSet<object> = new WeakSet()
): Array<{ path: string; name: string; prop: Record<string, any> }> {
  if (!schema || typeof schema !== 'object' || depth > 5 || visited.has(schema)) return [];
  visited.add(schema);
  const out: Array<{ path: string; name: string; prop: Record<string, any> }> = [];
  const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null;
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (!val || typeof val !== 'object') continue;
      const fullPath = prefix ? `${prefix}.${key}` : key;
      out.push({ path: fullPath, name: key, prop: val as Record<string, any> });
      out.push(...collectSchemaProperties(val as Record<string, any>, fullPath, depth + 1, visited));
    }
  }
  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    out.push(...collectSchemaProperties(schema.items as Record<string, any>, `${prefix}[]`, depth + 1, visited));
  }
  for (const combKey of ['oneOf', 'anyOf', 'allOf'] as const) {
    if (Array.isArray(schema[combKey])) {
      for (let i = 0; i < schema[combKey].length; i++) {
        const sub = schema[combKey][i];
        if (sub && typeof sub === 'object') {
          out.push(...collectSchemaProperties(sub as Record<string, any>, `${prefix}.${combKey}[${i}]`, depth + 1, visited));
        }
      }
    }
  }
  for (const defsKey of ['$defs', 'definitions'] as const) {
    const defs = schema[defsKey];
    if (defs && typeof defs === 'object' && !Array.isArray(defs)) {
      for (const [defName, defSchema] of Object.entries(defs)) {
        if (defSchema && typeof defSchema === 'object') {
          out.push(
            ...collectSchemaProperties(defSchema as Record<string, any>, `${prefix}.${defsKey}.${defName}`, depth + 1, visited)
          );
        }
      }
    }
  }
  return out;
}

function isSensitivePiiField(name: string, prop: Record<string, any>): boolean {
  const normalized = toSnakeCase(name);
  if (MASKED_FIELD_EXEMPTION_RE.test(normalized)) return false;
  if (HIGH_RISK_PII_PHI_FIELD_RE.test(normalized)) return true;
  if (BARE_PAN_TIN_RE.test(normalized)) {
    if (NON_PII_PAN_TIN_QUALIFIER_RE.test(normalized)) return false;
    if (prop.type === 'number' || prop.type === 'integer' || prop.type === 'boolean') return false;
    return true;
  }
  return false;
}

function isExplicitlyMaskedSchemaProp(prop: Record<string, any>): boolean {
  if (prop.writeOnly === true) return true;
  if (prop['x-redacted'] || prop['x-masked'] || prop['x-pii-minimized']) return true;
  if (typeof prop.format === 'string' && /^(masked|redacted|tokenized|last4)$/i.test(prop.format.trim())) {
    return true;
  }
  // Only treat a regex pattern as masking if it explicitly requires literal mask characters
  // (escaped \*, character-class [*], bullet •, or X/x mask runs — NEVER unescaped regex `*` quantifier like `.*` or `[0-9]*`)
  if (typeof prop.pattern === 'string' && /\\\*|\[\*\]|•|X\{2,\}|x\{2,\}|XXXX|xxxx/.test(prop.pattern)) {
    return true;
  }
  const propDesc = String(prop.description || '');
  if (POSITIVE_MITIGATION_TEXT_RE.test(propDesc) && !NEGATED_MITIGATION_TEXT_RE.test(propDesc)) {
    return true;
  }
  return false;
}

/**
 * TC-PRIV-001 (D5): SOC 2 C1.1 / P4.2 Confidentiality & PII/PHI Data Minimization Audit.
 * Flags MCP tools accepting or returning high-risk PII/PHI fields (SSN, PAN, DOB, MRN, etc.)
 * without explicit schema-level masking/minimization or redaction controls.
 */
export function runPrivacyDataMinimizationCheck(tool: McpToolDefinition): CheckResult {
  const start = Date.now();
  const inputProps = collectSchemaProperties(tool.inputSchema as Record<string, any> | undefined, 'input');
  const outputProps = collectSchemaProperties((tool as any).outputSchema as Record<string, any> | undefined, 'output');
  const allProps = [...inputProps, ...outputProps];

  const hasToolLevelRedactionParam = inputProps.some((p) => {
    const sn = toSnakeCase(p.name);
    return /^(redact_?pii|mask_?pii|omit_?pii|strip_?pii|mask_?sensitive)$/.test(sn);
  });

  const toolDesc = String(tool.description || '');
  const descHasAffirmativeMitigation =
    POSITIVE_MITIGATION_TEXT_RE.test(toolDesc) && !NEGATED_MITIGATION_TEXT_RE.test(toolDesc);

  const unmaskedSensitiveFields: string[] = [];
  for (const item of allProps) {
    if (!isSensitivePiiField(item.name, item.prop)) continue;
    const hasSchemaMask = isExplicitlyMaskedSchemaProp(item.prop);
    if (!hasSchemaMask && !hasToolLevelRedactionParam && !descHasAffirmativeMitigation) {
      unmaskedSensitiveFields.push(item.path);
    }
  }

  if (unmaskedSensitiveFields.length > 0) {
    return {
      checkId: 'TC-PRIV-001',
      dimension: 'D5',
      tool: tool.name,
      status: 'FAIL',
      severity: 'HIGH',
      description: `SOC 2 C1.1 / P4.2 Confidentiality & Data Minimization: Tool '${tool.name}' exposes unmasked high-risk PII/PHI field(s) (${unmaskedSensitiveFields.join(', ')}) without schema masking, redaction, or bounded-field controls.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: {
          soc2Criteria: ['C1.1', 'P4.2'],
          unmaskedSensitiveFields,
        },
      },
      fix: {
        summary: 'Replace raw PII/PHI fields with tokenized/last4 representations, enforce explicit masking patterns, or add an explicit redact_pii minimization parameter.',
        diffs: [
          {
            language: 'typescript-zod',
            code: `// Replace raw SSN/PAN/DOB with masked or tokenized reference (SOC 2 C1.1 / P4.2)\nconst SafeInput = z.object({\n  account_token: z.string().regex(/^tok_[a-zA-Z0-9]{16,32}$/),\n  card_last4: z.string().regex(/^\\d{4}$/).max(4),\n  redact_pii: z.boolean().default(true),\n});`,
          },
        ],
      },
      durationMs: Date.now() - start,
    };
  }

  return {
    checkId: 'TC-PRIV-001',
    dimension: 'D5',
    tool: tool.name,
    status: 'PASS',
    severity: 'INFO',
    description: `SOC 2 C1.1 / P4.2 data minimization check passed for '${tool.name}' (no unmasked high-risk PII/PHI fields).`,
    evidence: {
      evidenceQuality: 'STATIC-ONLY',
      details: { soc2Criteria: ['C1.1', 'P4.2'], inspectedFields: allProps.length },
    },
    durationMs: Date.now() - start,
  };
}

/**
 * TC-HITL-001 (D5): SOC 2 PI1.4 Human Override / Review Contract Audit.
 * Flags destructive or financial mutation tools that lack a dry-run/preview mode
 * or explicit human-confirmation / approval token contract.
 */
export function runHitlOverrideContractCheck(tool: McpToolDefinition): CheckResult {
  const start = Date.now();
  const annotations = (tool as any).annotations || {};
  const normalizedName = toSnakeCase(tool.name);
  const flatReadOnly = (tool as any).readOnlyHint === true;
  const flatDestructive = (tool as any).destructiveHint === true;

  const isExplicitlyDestructiveHint = flatDestructive || annotations.destructiveHint === true;
  const isReadOnly =
    !isExplicitlyDestructiveHint &&
    (flatReadOnly ||
      annotations.readOnlyHint === true ||
      tool.isMutation === false ||
      READ_ONLY_PREFIX_RE.test(normalizedName));

  const isExplicitlyDestructive =
    isExplicitlyDestructiveHint || (!isReadOnly && DESTRUCTIVE_TOOL_NAME_RE.test(normalizedName));

  const props = collectSchemaProperties(tool.inputSchema as Record<string, any> | undefined, 'input');
  const hasMonetaryField = props.some((p) =>
    /^(amount|amount_?cents|amount_?usd|transfer_?amount|payment_?amount|total_?amount|price_?cents|payout_?amount)$/i.test(
      toSnakeCase(p.name)
    )
  );
  const isFinancialMutation =
    !isReadOnly &&
    (FINANCIAL_MUTATION_RE.test(normalizedName) || (tool.isMutation === true && hasMonetaryField));

  if (!isExplicitlyDestructive && !isFinancialMutation) {
    return {
      checkId: 'TC-HITL-001',
      dimension: 'D5',
      tool: tool.name,
      status: 'PASS',
      severity: 'INFO',
      description: `SOC 2 PI1.4 Human Override check not triggered for non-destructive / non-financial tool '${tool.name}'.`,
      evidence: { evidenceQuality: 'STATIC-ONLY', details: { soc2Criteria: ['PI1.4'], requiresHitl: false } },
      durationMs: Date.now() - start,
    };
  }

  const hasHitlParam = props.some((p) => HITL_OR_PREVIEW_PARAM_RE.test(toSnakeCase(p.name)));
  const hasHitlMeta = Boolean(
    annotations.requiresHumanApproval ||
      (tool as any)['x-toolveto-hitl'] ||
      (tool as any)['x-human-approval'] ||
      /\b(human[- ]in[- ]the[- ]loop|requires? (?:human |explicit )?(?:approval|confirmation)|dry[-_ ]run)\b/i.test(
        String(tool.description || '')
      )
  );

  if (hasHitlParam || hasHitlMeta) {
    return {
      checkId: 'TC-HITL-001',
      dimension: 'D5',
      tool: tool.name,
      status: 'PASS',
      severity: 'INFO',
      description: `SOC 2 PI1.4 Human Override / review contract verified on '${tool.name}'.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: { soc2Criteria: ['PI1.4'], isExplicitlyDestructive, isFinancialMutation, hasHitlParam, hasHitlMeta },
      },
      durationMs: Date.now() - start,
    };
  }

  const reason =
    isExplicitlyDestructive && isFinancialMutation
      ? 'destructive financial mutation'
      : isExplicitlyDestructive
        ? 'destructive mutation'
        : 'financial mutation';

  return {
    checkId: 'TC-HITL-001',
    dimension: 'D5',
    tool: tool.name,
    status: isExplicitlyDestructive ? 'FAIL' : 'WARN',
    severity: isExplicitlyDestructive ? 'HIGH' : 'MEDIUM',
    description: `SOC 2 PI1.4 Human Override Contract: Tool '${tool.name}' performs a ${reason} without a dry_run/preview mode or explicit human confirmation/approval_token parameter.`,
    evidence: {
      evidenceQuality: 'STATIC-ONLY',
      details: {
        soc2Criteria: ['PI1.4'],
        isExplicitlyDestructive,
        isFinancialMutation,
        missingContract: ['dry_run | preview', 'approval_token | confirm'],
      },
    },
    fix: {
      summary:
        'Add a dry_run preview flag and/or explicit approval_token / confirm human-review parameter (and enforce dual-quorum HITL at runtime via WeaveProof).',
      diffs: [
        {
          language: 'typescript-zod',
          code: `// Enforce SOC 2 PI1.4 human-override / preview contract on high-impact mutations\nconst MutationInput = z.object({\n  dry_run: z.boolean().default(true).describe('Preview impact without executing mutation'),\n  approval_token: z.string().min(16).optional().describe('Signed human approval token required when dry_run=false'),\n});`,
        },
      ],
    },
    durationMs: Date.now() - start,
  };
}

const PINNABLE_MANIFEST_FILE_RE =
  /(?:\.?mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.claude\.json|package\.json|Dockerfile(?:\.[^/\\]+)?|docker-compose.*\.ya?ml|\.github\/workflows\/.+\.ya?ml)$/i;

function extractPackageSpecFromRunnerArgs(cmd: string, args: string[]): { runner: string; pkg: string } | null {
  const runnerBase = path.basename(cmd).toLowerCase();
  if (!['npx', 'pnpx', 'bunx', 'uvx'].includes(runnerBase)) return null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i].trim();
    if (!a) continue;
    if (a === '-y' || a === '--yes' || a === '--quiet' || a === '-q' || a === '--no-install') continue;
    if ((a === '-p' || a === '--package' || a === '--from') && i + 1 < args.length) {
      return { runner: runnerBase, pkg: args[i + 1].trim() };
    }
    const eqPkgMatch = a.match(/^--(?:package|from)=(.+)$/);
    if (eqPkgMatch && eqPkgMatch[1].trim()) {
      return { runner: runnerBase, pkg: eqPkgMatch[1].trim() };
    }
    if (a.startsWith('-')) continue;
    return { runner: runnerBase, pkg: a };
  }
  return null;
}

function isPinnedPackageSpec(pkgSpec: string): boolean {
  // npm scoped: @scope/pkg@1.2.3 ; unscoped: pkg@1.2.3 ; python uvx: pkg==1.2.3 or pkg@1.2.3
  if (/@latest\b/i.test(pkgSpec)) return false;
  if (/==\d+\.\d+(?:\.\d+)?/.test(pkgSpec)) return true;
  if (pkgSpec.startsWith('@')) {
    const slashIdx = pkgSpec.indexOf('/');
    if (slashIdx < 0) return false;
    const afterScope = pkgSpec.slice(slashIdx + 1);
    return /@\d+\.\d+\.\d+/.test(afterScope);
  }
  return /@\d+\.\d+\.\d+/.test(pkgSpec);
}

/**
 * TC-PROV-001 (D5): SOC 2 CC9.2 / CC8.1 Third-Party MCP Supply-Chain Pinning Audit.
 * Elevates unpinned floating `@latest` / `:latest` / unversioned `npx`/`uvx` MCP package references
 * from developer/repo manifests into a scored pre-merge CI check.
 */
export function runSupplyChainPinningCheck(
  sourceFiles?: StaticSourceFile[],
  targetDir?: string
): CheckResult {
  const start = Date.now();
  const findings: Array<{ file: string; reference: string; reason: string }> = [];

  const scanText = (fileLabel: string, content: string) => {
    if (!content) return;
    const normalizedLabel = fileLabel.replace(/\\/g, '/');
    const isManifestOrWorkflow = PINNABLE_MANIFEST_FILE_RE.test(normalizedLabel);

    // 1. Floating @latest in npx / pnpx / bunx / uvx commands (only in manifests/configs/workflows, skipping # comments)
    if (isManifestOrWorkflow) {
      const isHashCommentFormat = /(?:Dockerfile(?:\.[^/\\]+)?|\.ya?ml)$/i.test(normalizedLabel);
      const effectiveContent = isHashCommentFormat
        ? content
            .split(/\r?\n/)
            .map((line) => (/^\s*#/.test(line) ? '' : line))
            .join('\n')
        : content;
      const npxLatestRe = /\b(?:npx|pnpx|bunx|uvx)\b[^\n"']*?(?:@latest\b)/gi;
      let m: RegExpExecArray | null;
      while ((m = npxLatestRe.exec(effectiveContent)) !== null) {
        findings.push({
          file: fileLabel,
          reference: m[0].trim().slice(0, 120),
          reason: 'Floating @latest package tag in command invocation',
        });
      }
    }

    // 2. Unversioned npx/pnpx/bunx/uvx or mutable :latest docker run in MCP JSON config files
    if (/(?:\.?mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.claude\.json)$/i.test(normalizedLabel)) {
      try {
        const parsed = JSON.parse(content);
        const map = parsed?.mcpServers || parsed?.servers || {};
        for (const [srvName, def] of Object.entries<any>(map)) {
          if (!def || typeof def !== 'object') continue;
          const cmd = String(def.command || '');
          const args = Array.isArray(def.args) ? def.args.map(String) : [];
          const full = [cmd, ...args].join(' ');
          const runnerSpec = extractPackageSpecFromRunnerArgs(cmd, args);
          if (/@latest\b/i.test(full)) {
            findings.push({
              file: fileLabel,
              reference: `${srvName}: ${full.slice(0, 100)}`,
              reason: 'MCP server config uses floating @latest version',
            });
          } else if (runnerSpec && !isPinnedPackageSpec(runnerSpec.pkg)) {
            findings.push({
              file: fileLabel,
              reference: `${srvName}: ${runnerSpec.runner} ${runnerSpec.pkg}`.slice(0, 100),
              reason: `MCP server config invokes unpinned ${runnerSpec.runner} package '${runnerSpec.pkg}' without exact semver (@x.y.z or ==x.y.z)`,
            });
          } else if (/\bdocker\s+run\b/i.test(full) && /:latest\b/i.test(full)) {
            findings.push({
              file: fileLabel,
              reference: `${srvName}: ${full.slice(0, 100)}`,
              reason: 'MCP container config uses mutable :latest Docker tag (pin @sha256:...)',
            });
          }
        }
      } catch {
        // Ignore unparseable JSON snippet
      }
    }

    // 3. Mutable :latest Docker image tags for MCP servers in Dockerfiles / Compose (skipping # comments)
    if (/(?:Dockerfile(?:\.[^/\\]+)?|docker-compose.*\.ya?ml)$/i.test(path.basename(fileLabel))) {
      for (const line of content.split(/\r?\n/)) {
        if (/^\s*#/.test(line)) continue;
        const m = line.match(/^\s*(?:FROM|image:)\s+([^\s#]+:latest)\b/i);
        if (m) {
          findings.push({
            file: fileLabel,
            reference: m[1],
            reason: 'Mutable :latest container tag in deployment manifest',
          });
        }
      }
    }

    // 4. Unpinned "*" or "latest" MCP dependencies in package.json
    if (path.basename(fileLabel) === 'package.json') {
      try {
        const pkg = JSON.parse(content);
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [depName, depVer] of Object.entries(deps)) {
          if (typeof depVer !== 'string') continue;
          const v = depVer.trim().toLowerCase();
          if (v === '*' || v === 'latest') {
            findings.push({
              file: fileLabel,
              reference: `${depName}@${depVer}`,
              reason: 'Unpinned wildcard or latest dependency version in package.json',
            });
          }
        }
      } catch {
        // Ignore invalid package.json
      }
    }
  };

  const scannedPaths = new Set<string>();
  if (Array.isArray(sourceFiles)) {
    for (const sf of sourceFiles) {
      if (!sf?.path) continue;
      scannedPaths.add(path.resolve(sf.path));
      scanText(sf.path, String(sf.content || ''));
    }
  }

  // Also check standard repo-local MCP config & container manifest files in targetDir
  if (targetDir && fs.existsSync(targetDir)) {
    const resolvedDir = fs.statSync(targetDir).isDirectory() ? targetDir : path.dirname(targetDir);
    const localCandidates = [
      path.join(resolvedDir, '.cursor', 'mcp.json'),
      path.join(resolvedDir, '.vscode', 'mcp.json'),
      path.join(resolvedDir, '.mcp.json'),
      path.join(resolvedDir, '.claude.json'),
      path.join(resolvedDir, 'mcp.json'),
      path.join(resolvedDir, 'claude_desktop_config.json'),
      path.join(resolvedDir, 'package.json'),
      path.join(resolvedDir, 'Dockerfile'),
      path.join(resolvedDir, 'docker-compose.yml'),
      path.join(resolvedDir, 'docker-compose.yaml'),
    ];
    for (const candidate of localCandidates) {
      const abs = path.resolve(candidate);
      if (scannedPaths.has(abs) || !fs.existsSync(abs)) continue;
      try {
        if (!fs.statSync(abs).isFile()) continue;
        scannedPaths.add(abs);
        scanText(path.relative(resolvedDir, abs) || path.basename(abs), fs.readFileSync(abs, 'utf8'));
      } catch {
        // Skip unreadable local file
      }
    }
  }

  // Deduplicate identical findings
  const deduped: Array<{ file: string; reference: string; reason: string }> = [];
  const seen = new Set<string>();
  for (const f of findings) {
    const key = `${f.file}::${f.reference}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }

  if (deduped.length > 0) {
    return {
      checkId: 'TC-PROV-001',
      dimension: 'D5',
      tool: '_supply_chain',
      status: 'FAIL',
      severity: 'HIGH',
      description: `SOC 2 CC9.2 / CC8.1 Supply-Chain Pinning Failure: Detected ${deduped.length} unpinned third-party MCP or dependency reference(s) (${deduped
        .slice(0, 3)
        .map((f) => `${f.file}: ${f.reference}`)
        .join('; ')}). Pin exact semver/digests and lock tool schemas with \`npx toolveto lock\`.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: {
          soc2Criteria: ['CC9.2', 'CC8.1'],
          unpinnedReferences: deduped.slice(0, 20),
        },
      },
      fix: {
        summary: 'Pin exact semver package versions (or container @sha256 digests) and generate a cryptographic toolveto.lock.json baseline.',
        diffs: [
          {
            language: 'json-schema',
            code: `// Replace floating @latest with exact pinned semver + run \`npx toolveto doctor --fix\`\n{\n  "mcpServers": {\n    "stripe": { "command": "npx", "args": ["-y", "@stripe/agent-toolkit@0.7.5"] }\n  }\n}`,
          },
        ],
      },
      durationMs: Date.now() - start,
    };
  }

  return {
    checkId: 'TC-PROV-001',
    dimension: 'D5',
    tool: '_supply_chain',
    status: 'PASS',
    severity: 'INFO',
    description: `SOC 2 CC9.2 / CC8.1 supply-chain pinning verified (${scannedPaths.size} manifest/config file(s) scanned, 0 floating @latest or unversioned references).`,
    evidence: {
      evidenceQuality: 'STATIC-ONLY',
      details: { soc2Criteria: ['CC9.2', 'CC8.1'], filesScanned: scannedPaths.size },
    },
    durationMs: Date.now() - start,
  };
}
