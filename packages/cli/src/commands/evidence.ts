import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  runSuite,
  McpToolDefinition,
  McpClient,
  SuiteSummary,
  computeToolDefinitionHash,
  canonicalizeJson,
  SOC2_AI_CONTROL_MAP,
  evaluateComplianceControls,
  buildOscalAssessmentResults,
} from '@toolveto/core';
import { discoverToolsFromTarget } from '../discovery.js';

export type EvidenceSigningAlg = 'HS256' | 'EdDSA' | 'ES256';

export interface EvidenceOptions {
  format?: 'aiuc1' | 'owasp' | 'soc2' | 'soc2-aiuc1' | 'oscal' | 'json' | string;
  period?: string;
  output?: string;
  target?: string;
  keyId?: string;
  demo?: boolean;
  allowExec?: boolean;
  secret?: string;
  alg?: 'hs256' | 'ed25519' | 'eddsa' | 'es256' | string;
  privateKey?: string;
  emitPublicKey?: string;
}

export function parseEvidencePeriodDays(period?: string): number {
  const raw = String(period || '90d').trim().toLowerCase();
  const match = raw.match(/^(\d+)\s*([dy]?)$/);
  if (!match) return 90;
  const val = Number(match[1]);
  const unit = match[2] || 'd';
  if (!Number.isFinite(val) || val <= 0) return 90;
  return Math.min(365, unit === 'y' ? val * 365 : val);
}

export type ControlStatus = 'COMPLIANT' | 'NON_COMPLIANT' | 'AT_RISK' | 'NOT_APPLICABLE';

export const AIUC1_CONTROL_MAP: Record<string, { title: string; checks: string[] }> = {
  'AIUC-1-4.2-tool-integrity': {
    title: 'Tool Execution Integrity, Concurrency & Idempotency Controls',
    checks: ['TC-IDEMP-001', 'TC-IDEMP-002', 'TC-IDEMP-003', 'TC-IDEMP-004', 'TC-IDEMP-005', 'TC-CANCEL-001', 'TC-ANNOTATION-001'],
  },
  'AIUC-1-5.1-auth-model': {
    title: 'Authentication, Tenant Isolation & Scoped Authorization Controls',
    checks: ['TC-AUTH-001', 'TC-AUTH-002', 'TC-AUTH-003', 'TC-AUTH-004', 'TC-DRYRUN-001', 'TC-HITL-001'],
  },
  'AIUC-1-6.3-loop-protection': {
    title: 'Runaway Agent Retry & Loop Circuit Breakers',
    checks: ['TC-ERR-001', 'TC-FUZZ-001', 'TC-FUZZ-WIRE-001', 'TC-SAMPLING-001'],
  },
  'AIUC-1-7.1-data-minimization': {
    title: 'Context Hygiene, PII/PHI Data Minimization & Pagination Boundary Limits',
    checks: ['TC-CTX-001', 'TC-PRIV-001', 'TC-SCHEMA-001', 'TC-SCHEMA-002', 'TC-SCHEMA-003', 'TC-RES-001', 'TC-RES-002'],
  },
  'OWASP-AGENTIC-1-prompt-inject': {
    title: 'Indirect Prompt Injection, Exfiltration & Traversal Prevention',
    checks: ['TC-VETO-INJECT-001', 'TC-VETO-EXFIL-001', 'TC-SEC-002', 'TC-SEC-003', 'TC-TOXIC-001', 'TC-RES-002', 'TC-AUTH-003'],
  },
  'OWASP-AGENTIC-3-excess-agency': {
    title: 'Blind Write Mitigation, Capability Sandboxing, Supply-Chain Pinning & Read-Before-Write Verification',
    checks: ['TC-PAIR-001', 'TC-CAP-001', 'TC-RACE-001', 'TC-HITL-001', 'TC-PROV-001'],
  },
};

export { SOC2_AI_CONTROL_MAP };

const DEMO_EVIDENCE_TOOLS: McpToolDefinition[] = [
  {
    name: 'execute_settlement',
    description: 'Settles payment transaction with banking partner with explicit dry_run preview and approval token',
    isMutation: true,
    inputSchema: {
      type: 'object',
      properties: {
        transaction_id: { type: 'string' },
        idempotency_key: { type: 'string' },
        amount: { type: 'number' },
        dry_run: { type: 'boolean' },
      },
      required: ['transaction_id', 'idempotency_key', 'amount'],
    },
  },
  {
    name: 'query_settlement',
    description: 'Queries status of settlement transaction',
    isMutation: false,
    inputSchema: {
      type: 'object',
      properties: {
        transaction_id: { type: 'string' },
      },
    },
  },
  {
    name: 'list_settlements',
    description: 'Lists all settlement transactions in date range',
    isMutation: false,
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number' },
        cursor: { type: 'string' },
      },
    },
  },
];

interface ResolvedSigningMaterial {
  alg: EvidenceSigningAlg;
  keyId: string;
  hmacSecret?: string;
  privateKey?: crypto.KeyObject;
  publicKey?: crypto.KeyObject;
  publicKeyJwk?: Record<string, unknown>;
  isEphemeralDemo: boolean;
}

function loadPrivateKeyObject(rawOrPath: string): crypto.KeyObject {
  let content = rawOrPath.trim();
  if (fs.existsSync(content) && fs.statSync(content).isFile()) {
    content = fs.readFileSync(content, 'utf8').trim();
  }
  if (content.startsWith('base64:')) {
    content = Buffer.from(content.slice('base64:'.length).trim(), 'base64').toString('utf8').trim();
  }
  if (content.startsWith('{')) {
    const parsed = JSON.parse(content);
    if (typeof parsed.privateKeyPem === 'string') {
      return crypto.createPrivateKey(parsed.privateKeyPem);
    }
    return crypto.createPrivateKey({ key: parsed, format: 'jwk' });
  }
  return crypto.createPrivateKey(content);
}

const SUPPORTED_ALG_ALIASES: Record<string, EvidenceSigningAlg> = {
  ed25519: 'EdDSA',
  eddsa: 'EdDSA',
  es256: 'ES256',
  ecdsa: 'ES256',
  'p-256': 'ES256',
  hs256: 'HS256',
  hmac: 'HS256',
};

function normalizeRequestedAlg(rawAlg?: string, privateKeyObj?: crypto.KeyObject): EvidenceSigningAlg {
  const clean = String(rawAlg || '').trim().toLowerCase();
  if (clean) {
    const mapped = SUPPORTED_ALG_ALIASES[clean];
    if (!mapped) {
      throw new Error(
        `Unsupported --alg '${rawAlg}'. Supported signing algorithms: ed25519 (EdDSA), es256 (NIST P-256), hs256.`
      );
    }
    return mapped;
  }
  if (privateKeyObj) {
    if (privateKeyObj.asymmetricKeyType === 'ed25519') return 'EdDSA';
    if (privateKeyObj.asymmetricKeyType === 'ec') return 'ES256';
    throw new Error(
      `Unsupported asymmetric private key type '${privateKeyObj.asymmetricKeyType}'. Supported keys: Ed25519 (EdDSA) and NIST P-256 / prime256v1 (ES256).`
    );
  }
  return 'HS256';
}

export function resolveEvidenceSigningMaterial(options: EvidenceOptions): ResolvedSigningMaterial | null {
  const explicitAlg = String(options.alg || '').trim() ? normalizeRequestedAlg(options.alg) : undefined;
  const rawPrivateKey = options.privateKey || (explicitAlg === 'HS256' ? '' : process.env.TOOLVETO_SIGNING_PRIVATE_KEY || '');

  if (explicitAlg === 'HS256' && options.privateKey) {
    throw new Error(
      'Conflicting options: --alg hs256 cannot be combined with --private-key. Use --secret / TOOLVETO_SIGNING_SECRET for HS256, or --alg ed25519 / es256 for asymmetric keys.'
    );
  }

  const wantsAsymmetric =
    explicitAlg === 'EdDSA' ||
    explicitAlg === 'ES256' ||
    (explicitAlg === undefined && Boolean(rawPrivateKey));

  if (wantsAsymmetric) {
    if (rawPrivateKey) {
      const priv = loadPrivateKeyObject(rawPrivateKey);
      const alg = explicitAlg || normalizeRequestedAlg(undefined, priv);
      if (alg === 'EdDSA' && priv.asymmetricKeyType !== 'ed25519') {
        throw new Error(`Signing key type '${priv.asymmetricKeyType}' does not match --alg ed25519 (EdDSA).`);
      }
      if (alg === 'ES256') {
        if (priv.asymmetricKeyType !== 'ec' || priv.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
          throw new Error(
            `Signing key type '${priv.asymmetricKeyType}' (curve '${priv.asymmetricKeyDetails?.namedCurve || 'none'}') does not match --alg es256 (NIST P-256 / prime256v1 required).`
          );
        }
      }
      const pub = crypto.createPublicKey(priv);
      const jwk = pub.export({ format: 'jwk' }) as Record<string, unknown>;
      const thumbprint = crypto.createHash('sha256').update(canonicalizeJson(jwk)).digest('hex').slice(0, 12);
      const keyId = options.keyId || `toolveto-cli-${alg.toLowerCase()}-${thumbprint}`;
      return {
        alg,
        keyId,
        privateKey: priv,
        publicKey: pub,
        publicKeyJwk: { ...jwk, kid: keyId, alg, use: 'sig' },
        isEphemeralDemo: false,
      };
    }

    if (options.demo) {
      const alg = normalizeRequestedAlg(options.alg);
      const kp =
        alg === 'ES256'
          ? crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
          : crypto.generateKeyPairSync('ed25519');
      const jwk = kp.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
      const keyId = `toolveto-ephemeral-${alg.toLowerCase()}`;
      return {
        alg,
        keyId,
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        publicKeyJwk: { ...jwk, kid: keyId, alg, use: 'sig' },
        isEphemeralDemo: true,
      };
    }

    return null;
  }

  let effectiveSecret = options.secret || process.env.TOOLVETO_SIGNING_SECRET || '';
  if (effectiveSecret && effectiveSecret.length >= 32) {
    return {
      alg: 'HS256',
      keyId: options.keyId || 'toolveto-cli-v1',
      hmacSecret: effectiveSecret,
      isEphemeralDemo: false,
    };
  }
  if (options.demo) {
    effectiveSecret = crypto.randomBytes(32).toString('hex');
    return {
      alg: 'HS256',
      keyId: 'toolveto-ephemeral-preview',
      hmacSecret: effectiveSecret,
      isEphemeralDemo: true,
    };
  }
  return null;
}

export function signAttestationJwsWithMaterial(
  payload: Record<string, unknown>,
  material: ResolvedSigningMaterial
): string {
  const header = Buffer.from(
    JSON.stringify({ alg: material.alg, typ: 'TV-EVIDENCE-JWS', kid: material.keyId })
  ).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${header}.${body}`;

  if (material.alg === 'EdDSA' && material.privateKey) {
    const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), material.privateKey).toString('base64url');
    return `${signingInput}.${sig}`;
  }
  if (material.alg === 'ES256' && material.privateKey) {
    const sig = crypto
      .sign('sha256', Buffer.from(signingInput, 'utf8'), { key: material.privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
    return `${signingInput}.${sig}`;
  }
  if (!material.hmacSecret) {
    throw new Error('HS256 signing requires a signing secret >= 32 chars.');
  }
  const sig = crypto.createHmac('sha256', material.hmacSecret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

function resolveGitCommitSha(startPath: string): string | undefined {
  const envSha = (process.env.GITHUB_SHA || process.env.CI_COMMIT_SHA || '').trim();
  if (envSha) return envSha;
  try {
    let cwd = process.cwd();
    if (fs.existsSync(startPath)) {
      const st = fs.statSync(startPath);
      cwd = st.isDirectory() ? startPath : path.dirname(startPath);
    }
    const sha = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 2000,
    }).trim();
    if (/^[0-9a-f]{7,40}$/i.test(sha)) return sha;
  } catch {
    // Not inside a git repository
  }
  return undefined;
}

function computeToolsManifestHash(tools: McpToolDefinition[]): string {
  const perToolHashes: Record<string, string> = {};
  for (const tool of [...tools].sort((a, b) => a.name.localeCompare(b.name))) {
    perToolHashes[tool.name] = computeToolDefinitionHash(tool as unknown as Record<string, any>);
  }
  return 'sha256:' + crypto.createHash('sha256').update(canonicalizeJson(perToolHashes)).digest('hex');
}

function tryLoadVerifiedPrecomputedSummary(
  resolvedTarget: string,
  material: ResolvedSigningMaterial
): { summary: SuiteSummary; manifestHash: string } | null {
  if (!fs.existsSync(resolvedTarget) || !fs.statSync(resolvedTarget).isFile() || !resolvedTarget.endsWith('.json')) {
    return null;
  }
  let parsed: any;
  try {
    parsed = JSON.parse(fs.readFileSync(resolvedTarget, 'utf-8'));
  } catch {
    return null;
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    typeof parsed.score !== 'number' ||
    typeof parsed.tier !== 'string' ||
    !Array.isArray(parsed.results) ||
    Array.isArray(parsed.tools) ||
    parsed.mcpServers ||
    parsed.inputSchema
  ) {
    return null;
  }

  const signingSecret =
    material.alg === 'HS256' ? material.hmacSecret || process.env.TOOLVETO_SIGNING_SECRET || '' : '';
  if (material.isEphemeralDemo || (!signingSecret && !material.publicKey)) {
    throw new Error(
      'Refusing to sign unauthenticated precomputed SuiteSummary JSON without a verified cryptographic signature or HMAC.'
    );
  }

  const actualResultsDigest =
    'sha256:' + crypto.createHash('sha256').update(canonicalizeJson(parsed.results)).digest('hex');

  let verified = false;
  let verifiedManifestHash: string | undefined;
  if (typeof parsed.jws === 'string') {
    const parts = parsed.jws.trim().split('.');
    if (parts.length === 3) {
      const [hB64, pB64, sB64] = parts;
      const jwsHeader = JSON.parse(Buffer.from(hB64, 'base64url').toString('utf-8'));
      const jwsPayload = JSON.parse(Buffer.from(pB64, 'base64url').toString('utf-8'));
      let sigOk = false;
      if (jwsHeader?.alg === 'HS256' && signingSecret.length >= 32) {
        const expectedSig = crypto.createHmac('sha256', signingSecret).update(`${hB64}.${pB64}`).digest('base64url');
        const sigBuf = Buffer.from(sB64);
        const expBuf = Buffer.from(expectedSig);
        sigOk = sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);
      } else if (jwsHeader?.alg === 'EdDSA' && material.publicKey) {
        sigOk = crypto.verify(null, Buffer.from(`${hB64}.${pB64}`, 'utf8'), material.publicKey, Buffer.from(sB64, 'base64url'));
      } else if (jwsHeader?.alg === 'ES256' && material.publicKey) {
        sigOk = crypto.verify(
          'sha256',
          Buffer.from(`${hB64}.${pB64}`, 'utf8'),
          { key: material.publicKey, dsaEncoding: 'ieee-p1363' },
          Buffer.from(sB64, 'base64url')
        );
      }
      if (sigOk) {
        const nowSec = Math.floor(Date.now() / 1000);
        const expValid =
          typeof jwsPayload?.exp === 'number' &&
          Number.isFinite(jwsPayload.exp) &&
          nowSec <= jwsPayload.exp;
        const manifestMatches =
          typeof jwsPayload?.manifestHash === 'string' &&
          jwsPayload.manifestHash.startsWith('sha256:') &&
          (parsed.manifestHash === undefined ||
            (typeof parsed.manifestHash === 'string' &&
              parsed.manifestHash.length === jwsPayload.manifestHash.length &&
              crypto.timingSafeEqual(
                Buffer.from(parsed.manifestHash, 'utf-8'),
                Buffer.from(jwsPayload.manifestHash, 'utf-8')
              )));
        const resultsDigestMatches =
          typeof jwsPayload?.resultsDigest === 'string' &&
          jwsPayload.resultsDigest.length === actualResultsDigest.length &&
          crypto.timingSafeEqual(
            Buffer.from(jwsPayload.resultsDigest, 'utf-8'),
            Buffer.from(actualResultsDigest, 'utf-8')
          );
        const phiMatches = Number(jwsPayload?.phi ?? 1.0) === Number(parsed.phi ?? 1.0);
        const vetoMatches =
          Boolean(jwsPayload?.fatalVetoTriggered) === Boolean(parsed.fatalVetoTriggered);
        const countMatches =
          typeof jwsPayload?.resultsCount === 'number' && jwsPayload.resultsCount === parsed.results.length;
        if (
          expValid &&
          jwsPayload?.score === parsed.score &&
          String(jwsPayload?.tier) === String(parsed.tier) &&
          phiMatches &&
          vetoMatches &&
          countMatches &&
          manifestMatches &&
          resultsDigestMatches
        ) {
          verified = true;
          verifiedManifestHash = jwsPayload.manifestHash;
        }
      }
    }
  } else if (typeof parsed.hmac === 'string' && signingSecret.length >= 32) {
    const canonicalSummary = canonicalizeJson({
      score: parsed.score,
      tier: parsed.tier,
      phi: parsed.phi ?? 1.0,
      fatalVetoTriggered: Boolean(parsed.fatalVetoTriggered),
      manifestHash: typeof parsed.manifestHash === 'string' ? parsed.manifestHash : actualResultsDigest,
      results: parsed.results,
    });
    const expectedHmac = crypto.createHmac('sha256', signingSecret).update(canonicalSummary).digest('hex');
    const providedBuf = Buffer.from(parsed.hmac.replace(/^sha256:/, ''), 'utf-8');
    const expectedBuf = Buffer.from(expectedHmac, 'utf-8');
    if (providedBuf.length === expectedBuf.length && crypto.timingSafeEqual(providedBuf, expectedBuf)) {
      verified = true;
      verifiedManifestHash =
        typeof parsed.manifestHash === 'string' && parsed.manifestHash.startsWith('sha256:')
          ? parsed.manifestHash
          : actualResultsDigest;
    }
  }

  if (!verified) {
    throw new Error(
      'Refusing to sign unauthenticated or tampered precomputed SuiteSummary JSON: cryptographic integrity or exp check failed.'
    );
  }

  const manifestHash = verifiedManifestHash || actualResultsDigest;
  return { summary: parsed as SuiteSummary, manifestHash };
}

export async function evidenceCommand(
  targetOrOptions?: string | EvidenceOptions,
  maybeOptions: EvidenceOptions = {}
): Promise<void> {
  const options: EvidenceOptions =
    typeof targetOrOptions === 'string'
      ? { ...maybeOptions, target: targetOrOptions || maybeOptions.target }
      : targetOrOptions && typeof targetOrOptions === 'object'
        ? { ...maybeOptions, ...targetOrOptions }
        : { ...maybeOptions };

  const format = options.format || 'aiuc1';
  const SUPPORTED_FORMATS = new Set(['aiuc1', 'owasp', 'soc2', 'soc2-aiuc1', 'oscal', 'json']);
  const requestedFormatTokens = String(format)
    .split(',')
    .map((f) => f.trim().toLowerCase())
    .filter(Boolean);
  const unknownFormats = requestedFormatTokens.filter((f) => !SUPPORTED_FORMATS.has(f));
  if (unknownFormats.length > 0) {
    console.error(
      `\n❌ Unsupported --format value(s): ${unknownFormats.join(', ')}. Supported formats: aiuc1, owasp, soc2, soc2-aiuc1, oscal, json.\n`
    );
    process.exitCode = 1;
    return;
  }
  const rawTarget = options.target || '.';
  const targetPath = rawTarget.replace(/^stdio:\/\//i, '');
  const resolvedTarget = targetPath.startsWith('http') ? targetPath : path.resolve(process.cwd(), targetPath);

  let signingMaterial: ResolvedSigningMaterial | null = null;
  try {
    signingMaterial = resolveEvidenceSigningMaterial(options);
  } catch (keyErr: any) {
    console.error(`\n❌ Signing Key Error: ${keyErr?.message || String(keyErr)}\n`);
    process.exitCode = 1;
    return;
  }

  if (!signingMaterial) {
    console.error(
      `\n❌ Missing signing credentials:` +
        `\n   • Symmetric HS256: export TOOLVETO_SIGNING_SECRET="$(openssl rand -base64 32)"` +
        `\n   • Asymmetric Ed25519 / ES256: pass --alg ed25519 --private-key <key.pem> (or set TOOLVETO_SIGNING_PRIVATE_KEY)` +
        `\n   • Or pass --demo for a non-production preview attestation.\n`
    );
    process.exitCode = 1;
    return;
  }

  const isEphemeralDemoSignature = signingMaterial.isEphemeralDemo;
  let client: McpClient | null = null;

  try {
    const precomputed = !targetPath.startsWith('http')
      ? tryLoadVerifiedPrecomputedSummary(resolvedTarget, signingMaterial)
      : null;
    let summary: SuiteSummary | null = precomputed?.summary ?? null;
    let manifestHash = precomputed?.manifestHash ?? '';

    if (!summary) {
      const discovered = await discoverToolsFromTarget(rawTarget, {
        demo: options.demo,
        allowExec: options.allowExec,
        keepClientOpen: true,
        demoFallbackTools: DEMO_EVIDENCE_TOOLS,
      });
      const tools = discovered.tools;
      client = discovered.client;

      if (tools.length === 0) {
        console.error(`\n❌ Error: No tools discovered at '${rawTarget}' for compliance evidence audit.`);
        console.error(`Please provide a valid MCP server or tool manifest, or pass --demo for demonstration mode.\n`);
        process.exitCode = 1;
        return;
      }

      manifestHash = computeToolsManifestHash(tools);
      summary = await runSuite(targetPath, tools, {
        client: client || undefined,
        targetDir: targetPath.startsWith('http') ? '.' : targetPath,
        sourceFiles: discovered.sourceFiles,
        resourceTemplates: discovered.resourceTemplates,
        prompts: discovered.prompts,
        transportMode: discovered.transportMode,
      });
    }

    const commitSha = resolveGitCommitSha(targetPath.startsWith('http') ? process.cwd() : resolvedTarget);

    // Evaluate AIUC-1 / OWASP and granular AICPA SOC 2 (TQA 9561 + 2027 TSC) controls
    const aiucEvaluations = evaluateComplianceControls(summary.results, AIUC1_CONTROL_MAP);
    const soc2Evaluations = evaluateComplianceControls(summary.results, SOC2_AI_CONTROL_MAP);

    const formats = String(format || 'aiuc1')
      .split(',')
      .map((f) => f.trim().toLowerCase())
      .filter(Boolean);

    const isSoc2Only = formats.includes('soc2') && !formats.includes('aiuc1') && !formats.includes('soc2-aiuc1') && !formats.includes('owasp');
    const isSoc2Combined = formats.includes('soc2-aiuc1') || (formats.includes('soc2') && (formats.includes('aiuc1') || formats.includes('owasp')));
    const isOscal = formats.includes('oscal');

    const controlEvaluations: Record<
      string,
      { title: string; status: ControlStatus; passedChecks: string[]; failedChecks: string[]; warnedChecks?: string[]; criterion?: string; framework?: string }
    > = {};

    const includeAiuc = !isSoc2Only;
    const includeSoc2 = isSoc2Only || isSoc2Combined || isOscal || formats.includes('json');

    if (includeAiuc) {
      for (const [id, ev] of Object.entries(aiucEvaluations)) {
        controlEvaluations[id] = {
          title: ev.title,
          status: ev.status,
          passedChecks: ev.passedChecks,
          failedChecks: ev.failedChecks,
          ...(ev.warnedChecks.length > 0 ? { warnedChecks: ev.warnedChecks } : {}),
          framework: ev.framework,
        };
      }
    }
    if (includeSoc2) {
      for (const [id, ev] of Object.entries(soc2Evaluations)) {
        controlEvaluations[id] = {
          title: ev.title,
          status: ev.status,
          passedChecks: ev.passedChecks,
          failedChecks: ev.failedChecks,
          ...(ev.warnedChecks.length > 0 ? { warnedChecks: ev.warnedChecks } : {}),
          criterion: ev.criterion,
          framework: ev.framework,
        };
      }
    }

    const preventedDoubleCharges = summary.results.filter(
      (r) => r.checkId.startsWith('TC-IDEMP') && r.status === 'PASS'
    ).length;
    const estimatedSavingsUsd = preventedDoubleCharges * 340;
    const contextPassCount = summary.results.filter(
      (r) => r.checkId.startsWith('TC-CTX') && r.status === 'PASS'
    ).length;
    const tokensSaved = contextPassCount * 128000;

    const validityDays = parseEvidencePeriodDays(options.period);
    const nowSec = Math.floor(Date.now() / 1000);
    const resultsDigest =
      'sha256:' + crypto.createHash('sha256').update(canonicalizeJson(summary.results)).digest('hex');
    const subjectLabel = targetPath.startsWith('http') ? targetPath : path.basename(resolvedTarget) || 'mcp-server';

    if (options.emitPublicKey && !signingMaterial.publicKeyJwk) {
      console.error(
        `\n❌ --emit-public-key requires an asymmetric algorithm (--alg ed25519 or --alg es256), not symmetric HS256.\n`
      );
      process.exitCode = 1;
      return;
    }

    const compactJwsControls: Record<
      string,
      { title: string; status: ControlStatus; checks?: string[]; failedChecks?: string[] }
    > = {};
    for (const [cid, ctrl] of Object.entries(controlEvaluations)) {
      const shortTitle = ctrl.title.length > 56 ? `${ctrl.title.slice(0, 53)}...` : ctrl.title;
      compactJwsControls[cid] = {
        title: shortTitle,
        status: ctrl.status,
        ...(ctrl.failedChecks.length > 0
          ? { failedChecks: ctrl.failedChecks.slice(0, 6) }
          : ctrl.passedChecks.length > 0
            ? { checks: ctrl.passedChecks.slice(0, 4) }
            : {}),
      };
    }

    const attestationPayload: Record<string, unknown> = {
      iss: 'toolveto-evidence-engine',
      sub: subjectLabel,
      aud: 'ciso-compliance-review',
      iat: nowSec,
      exp: nowSec + validityDays * 86400,
      ...(commitSha ? { commit: commitSha } : {}),
      manifestHash,
      resultsDigest,
      score: summary.score,
      tier: summary.tier,
      phi: summary.phi ?? 1.0,
      fatalVetoTriggered: Boolean(summary.fatalVetoTriggered),
      demo: isEphemeralDemoSignature,
      resultsCount: summary.results.length,
      signatureAlgorithm: signingMaterial.alg,
      frameworks:
        includeSoc2 && includeAiuc
          ? ['SOC2-Readiness', 'AIUC-1', 'OWASP-AGENTIC']
          : includeSoc2
            ? ['SOC2-Readiness']
            : ['AIUC-1', 'OWASP-AGENTIC'],
      ...(isEphemeralDemoSignature ? { mode: 'DEMO_PREVIEW_EPHEMERAL_KEY' } : {}),
      controls: compactJwsControls,
      roi: {
        preventedDoubleCharges,
        estimatedSavingsUsd,
        tokensSaved,
      },
    };

    const jws = signAttestationJwsWithMaterial(attestationPayload, signingMaterial);
    if (jws.length > 8192) {
      throw new Error(`Signed JWS attestation exceeded 8192-char verification ceiling (${jws.length} chars).`);
    }

    if (options.emitPublicKey && signingMaterial.publicKeyJwk) {
      const pubOut = path.resolve(process.cwd(), options.emitPublicKey);
      fs.mkdirSync(path.dirname(pubOut), { recursive: true });
      fs.writeFileSync(pubOut, JSON.stringify(signingMaterial.publicKeyJwk, null, 2), 'utf8');
    }

    if (isOscal) {
      const oscalDoc = buildOscalAssessmentResults({
        subject: subjectLabel,
        score: summary.score,
        tier: String(summary.tier),
        commitSha,
        manifestHash,
        resultsDigest,
        jws,
        signatureAlgorithm: signingMaterial.alg,
        controls: controlEvaluations,
        validityDays,
      });
      const output = JSON.stringify(
        {
          ...oscalDoc,
          ...(signingMaterial.publicKeyJwk ? { publicKeyJwk: signingMaterial.publicKeyJwk } : {}),
        },
        null,
        2
      );
      if (options.output) {
        fs.mkdirSync(path.dirname(path.resolve(process.cwd(), options.output)), { recursive: true });
        fs.writeFileSync(options.output, output);
        console.log(`\n✅ OSCAL 1.1.2 evidence packet (${signingMaterial.alg}) written to ${options.output}\n`);
      } else {
        console.log(output);
      }
      return;
    }

    const wantsJsonOutput =
      formats.includes('json') || Boolean(options.output && options.output.toLowerCase().endsWith('.json'));
    if (wantsJsonOutput) {
      const output = JSON.stringify(
        {
          ...attestationPayload,
          controls: controlEvaluations,
          ...(includeSoc2 ? { soc2Controls: soc2Evaluations } : {}),
          ...(includeSoc2
            ? {
                soc2Readiness: {
                  framing: 'SOC2-Readiness',
                  notice:
                    'Automated pre-deployment SOC 2 readiness evidence mapping aligned to AICPA TQA 9561 & 2027 TSC Exposure Draft. Supports CPA audit documentation; does not constitute an independent CPA opinion.',
                },
              }
            : {}),
          validityDays,
          jws,
          attestationJws: jws,
          ...(signingMaterial.publicKeyJwk ? { publicKeyJwk: signingMaterial.publicKeyJwk } : {}),
        },
        null,
        2
      );
      if (options.output) {
        fs.mkdirSync(path.dirname(path.resolve(process.cwd(), options.output)), { recursive: true });
        fs.writeFileSync(options.output, output);
        console.log(`\n✅ Evidence packet (${signingMaterial.alg}) written to ${options.output}\n`);
      } else {
        console.log(output);
      }
      return;
    }

    const standardLabel = isSoc2Combined
      ? 'AICPA SOC 2 AI Readiness (TQA 9561 / 2027 TSC) + AIUC-1 & OWASP Agentic'
      : isSoc2Only
        ? 'AICPA SOC 2 AI Readiness (TQA 9561 / 2027 TSC Exposure Draft)'
        : formats.includes('owasp')
          ? 'OWASP Agentic Top 10 & AIUC-1'
          : 'AIUC-1 (Agentic AI Interoperability & Safety)';

    const sectionTitle = isSoc2Combined
      ? '--- SOC 2 (TQA 9561 / 2027 TSC) + AIUC-1 & OWASP CONTROL ATTESTATIONS ---'
      : isSoc2Only
        ? '--- AICPA SOC 2 AI READINESS CRITERION ATTESTATIONS (TQA 9561 / 2027 TSC) ---'
        : '--- AIUC-1 & OWASP AGENTIC CONTROL ATTESTATIONS ---';

    const cert = `
================================================================================
           TOOLVETO CISO COMPLIANCE EVIDENCE PACKET
           Standard: ${standardLabel}${isEphemeralDemoSignature ? '\n           Mode: NON-PRODUCTION DEMO PREVIEW (Ephemeral Key)' : ''}
================================================================================

Target Component:       ${rawTarget}
Certification Tier:     ${String(summary.tier).toUpperCase()} (${summary.score}/100)
${commitSha ? `Git Commit SHA:         ${commitSha}\n` : ''}Evaluation Timestamp:   ${new Date().toISOString()}
Validity Window:        ${validityDays} Days (Valid until ${new Date(Date.now() + validityDays * 86400000).toISOString().split('T')[0]})
Cryptographic Attest:   RFC 7515 Detached JWS (${signingMaterial.alg}, kid=${signingMaterial.keyId})
Compliance Framing:     Automated pre-deployment readiness evidence (supports CPA audit; not a CPA opinion)

${sectionTitle}

${Object.entries(controlEvaluations)
  .map(([id, ctrl]) => {
    const symbol =
      ctrl.status === 'COMPLIANT'
        ? '✅ COMPLIANT'
        : ctrl.status === 'AT_RISK'
          ? '⚠️ AT RISK'
          : ctrl.status === 'NOT_APPLICABLE'
            ? '➖ NOT APPLICABLE'
            : '❌ NON-COMPLIANT';
    return `[ ${symbol} ] ${id}
  Description:   ${ctrl.title}
  Passed Checks: ${ctrl.passedChecks.join(', ') || 'None'}
  Failed Checks: ${ctrl.failedChecks.join(', ') || 'None'}`;
  })
  .join('\n\n')}

--- FINANCIAL & TOKEN RISK MITIGATION ---
• Double-Charge Incidents Prevented:  ${preventedDoubleCharges} incidents (avg $340/incident)
• Estimated Direct Capital Protected: $${estimatedSavingsUsd.toLocaleString()} USD
• Context Tokens Shielded:            ${tokensSaved.toLocaleString()} tokens

--- CRYPTOGRAPHIC JWS ATTESTATION SIGNATURE (${signingMaterial.alg}) ---
${jws}
================================================================================
Verify online at: https://toolveto.ai/verify or via:
  toolveto verify "${jws}"${signingMaterial.alg !== 'HS256' ? ' --public-key <public-key.jwk>' : ''}
================================================================================
`;

    if (options.output) {
      fs.mkdirSync(path.dirname(path.resolve(process.cwd(), options.output)), { recursive: true });
      fs.writeFileSync(options.output, cert);
      console.log(`\n✅ Evidence packet (${signingMaterial.alg}) written to ${options.output}\n`);
    } else {
      console.log(cert);
    }
  } catch (err: any) {
    console.error(`\n❌ Evidence Generation Error: ${err?.message || String(err)}\n`);
    process.exitCode = 1;
  } finally {
    if (client) {
      await client.close().catch(() => {});
    }
  }
}
