import * as fs from 'node:fs';
import * as path from 'node:path';
import type { CheckResult, McpToolDefinition, StaticSourceFile } from '../types.js';

const HIGH_RISK_PII_PHI_FIELD_RE =
  /(?:^|[_-])(ssn|social_?security(?:_?number)?|tax_?id|tin|ein|pan|card_?number|credit_?card|cvv|cvc|iban|routing_?number|bank_?account(?:_?number)?|dob|date_?of_?birth|birth_?date|mrn|medical_?record(?:_?number)?|patient_?id|diagnosis(?:_?code)?|icd10|phi|health_?plan_?id|passport(?:_?number)?|driver_?s?_?license)(?:$|[_-])/i;

const MASKED_FIELD_EXEMPTION_RE =
  /(?:masked|last4|last_4|redacted|hash|hashed|sha256|token|tokenized|fingerprint|encrypted|cipher)/i;

const MITIGATION_TEXT_RE =
  /\b(redact(?:ed|ion)?|mask(?:ed|ing)?|tokeniz(?:e|ed|ation)|last[-_\s]?4|pseudonym(?:ize|ized)?|minimiz(?:e|ed|ation)|omit_pii|strip_pii)\b/i;

const DESTRUCTIVE_TOOL_NAME_RE =
  /(?:^|[_-])(delete|destroy|drop|purge|wipe|terminate|truncate|erase|kill|revoke_all|nuke)(?:$|[_-])/i;

const FINANCIAL_MUTATION_RE =
  /(?:^|[_-])(transfer|wire|payout|disburse|charge|refund|settle|settlement|debit|credit|pay|payment|send_funds|move_money|execute_trade|place_order)(?:$|[_-])/i;

const HITL_OR_PREVIEW_PARAM_RE =
  /^(dry_?run|preview|simulate|validate_?only|confirm|confirmed|confirmation_?token|approval_?token|human_?approval|approved_?by|override_?reason|review_?ticket|hitl_?token|second_?approver)$/i;

function collectSchemaProperties(
  schema: Record<string, any> | undefined,
  prefix = '',
  depth = 0
): Array<{ path: string; name: string; prop: Record<string, any> }> {
  if (!schema || typeof schema !== 'object' || depth > 4) return [];
  const out: Array<{ path: string; name: string; prop: Record<string, any> }> = [];
  const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null;
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (!val || typeof val !== 'object') continue;
      const fullPath = prefix ? `${prefix}.${key}` : key;
      out.push({ path: fullPath, name: key, prop: val as Record<string, any> });
      out.push(...collectSchemaProperties(val as Record<string, any>, fullPath, depth + 1));
    }
  }
  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    out.push(...collectSchemaProperties(schema.items as Record<string, any>, `${prefix}[]`, depth + 1));
  }
  return out;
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

  const hasToolLevelRedactionParam = inputProps.some((p) =>
    /^(redact_?pii|mask_?pii|omit_?pii|fields|select_?fields|include_?pii)$/i.test(p.name)
  );
  const descHasMitigation = MITIGATION_TEXT_RE.test(String(tool.description || ''));

  const unmaskedSensitiveFields: string[] = [];
  for (const item of allProps) {
    if (!HIGH_RISK_PII_PHI_FIELD_RE.test(item.name)) continue;
    if (MASKED_FIELD_EXEMPTION_RE.test(item.name)) continue;
    const prop = item.prop;
    const propDesc = String(prop.description || '');
    const hasSchemaMask =
      Boolean(prop.writeOnly === true) ||
      (typeof prop.maxLength === 'number' && prop.maxLength > 0 && prop.maxLength <= 16 && typeof prop.pattern === 'string') ||
      MITIGATION_TEXT_RE.test(propDesc) ||
      Boolean(prop['x-redacted'] || prop['x-masked'] || prop['x-pii-minimized']);

    if (!hasSchemaMask && !hasToolLevelRedactionParam && !descHasMitigation) {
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
        summary: 'Replace raw PII/PHI fields with tokenized/last4 representations, enforce strict pattern+maxLength masking, or add an explicit redact_pii/fields minimization parameter.',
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
  const isReadOnly = annotations.readOnlyHint === true || tool.isMutation === false;
  const isExplicitlyDestructive =
    annotations.destructiveHint === true || (!isReadOnly && DESTRUCTIVE_TOOL_NAME_RE.test(tool.name));

  const props = collectSchemaProperties(tool.inputSchema as Record<string, any> | undefined, 'input');
  const hasMonetaryField = props.some((p) =>
    /^(amount|amount_?cents|amount_?usd|transfer_?amount|payment_?amount|total_?amount|price_?cents|payout_?amount)$/i.test(
      p.name
    )
  );
  const isFinancialMutation =
    !isReadOnly &&
    (FINANCIAL_MUTATION_RE.test(tool.name) ||
      (tool.isMutation === true && hasMonetaryField));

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

  const hasHitlParam = props.some((p) => HITL_OR_PREVIEW_PARAM_RE.test(p.name));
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

  const reason = isExplicitlyDestructive && isFinancialMutation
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
      summary: 'Add a dry_run preview flag and/or explicit approval_token / confirm human-review parameter (and enforce dual-quorum HITL at runtime via WeaveProof).',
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

/**
 * TC-PROV-001 (D5): SOC 2 CC9.2 / CC8.1 Third-Party MCP Supply-Chain Pinning Audit.
 * Elevates unpinned floating `@latest` / `:latest` / unversioned `npx` MCP package references
 * from developer/repo configs into a scored pre-merge CI check.
 */
export function runSupplyChainPinningCheck(
  sourceFiles?: StaticSourceFile[],
  targetDir?: string
): CheckResult {
  const start = Date.now();
  const findings: Array<{ file: string; reference: string; reason: string }> = [];

  const scanText = (fileLabel: string, content: string) => {
    if (!content) return;
    // 1. Floating @latest in npx / uvx / MCP package commands
    const npxLatestRe = /\b(?:npx|pnpx|bunx|uvx)\b[^\n"']*?(?:@latest\b)/gi;
    let m: RegExpExecArray | null;
    while ((m = npxLatestRe.exec(content)) !== null) {
      findings.push({
        file: fileLabel,
        reference: m[0].trim().slice(0, 120),
        reason: 'Floating @latest package tag in command invocation',
      });
    }

    // 2. Unversioned `npx -y @scope/pkg` or `npx @modelcontextprotocol/...` in JSON/config files
    if (/(?:mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.claude\.json)$/i.test(fileLabel)) {
      try {
        const parsed = JSON.parse(content);
        const map = parsed?.mcpServers || parsed?.servers || {};
        for (const [srvName, def] of Object.entries<any>(map)) {
          if (!def || typeof def !== 'object') continue;
          const cmd = String(def.command || '');
          const args = Array.isArray(def.args) ? def.args.map(String) : [];
          const full = [cmd, ...args].join(' ');
          if (/@latest\b/i.test(full)) {
            findings.push({
              file: fileLabel,
              reference: `${srvName}: ${full.slice(0, 100)}`,
              reason: 'MCP server config uses floating @latest version',
            });
          } else if (/\bnpx\s+(?:-y\s+)?(?:@[^@\s]+\/[^@\s]+|[^-@\s][^@\s]*)(?:\s|$)/i.test(full) && !/@\d+\.\d+\.\d+/.test(full)) {
            findings.push({
              file: fileLabel,
              reference: `${srvName}: ${full.slice(0, 100)}`,
              reason: 'MCP server config invokes unpinned npx package without exact semver (@x.y.z)',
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

    // 3. Mutable :latest Docker image tags for MCP servers in Dockerfiles / Compose
    if (/(?:Dockerfile|docker-compose.*\.ya?ml)$/i.test(path.basename(fileLabel))) {
      const dockerLatestRe = /(?:^|\s)(?:FROM|image:)\s+([^\s#]+:latest)\b/gim;
      while ((m = dockerLatestRe.exec(content)) !== null) {
        findings.push({
          file: fileLabel,
          reference: m[1],
          reason: 'Mutable :latest container tag in deployment manifest',
        });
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

  // Also check standard repo-local MCP config & manifest files in targetDir
  if (targetDir && fs.existsSync(targetDir)) {
    const resolvedDir = fs.statSync(targetDir).isDirectory() ? targetDir : path.dirname(targetDir);
    const localCandidates = [
      path.join(resolvedDir, '.cursor', 'mcp.json'),
      path.join(resolvedDir, '.vscode', 'mcp.json'),
      path.join(resolvedDir, 'mcp.json'),
      path.join(resolvedDir, 'package.json'),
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
