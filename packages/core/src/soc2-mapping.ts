import * as crypto from 'node:crypto';
import type { CheckResult } from './types.js';

export type ComplianceControlStatus = 'COMPLIANT' | 'NON_COMPLIANT' | 'AT_RISK' | 'NOT_APPLICABLE';

export interface ComplianceControlDefinition {
  id: string;
  framework: 'SOC2-TQA9561-2027' | 'AIUC-1' | 'OWASP-AGENTIC';
  criterion: string;
  title: string;
  description: string;
  checks: string[];
}

export interface EvaluatedComplianceControl {
  id: string;
  framework: 'SOC2-TQA9561-2027' | 'AIUC-1' | 'OWASP-AGENTIC';
  criterion: string;
  title: string;
  status: ComplianceControlStatus;
  passedChecks: string[];
  failedChecks: string[];
  warnedChecks: string[];
  applicableCheckCount: number;
}

/**
 * Granular AICPA SOC 2 AI mapping aligned with TQA 9561, Oct 2026 TSC Exposure Draft
 * (2027 TSC), and Nov 2026 Description Criteria (DC / TSP 200) pre-deployment,
 * supply-chain, and developer-endpoint controls.
 *
 * Note: Maps deterministic automated evidence for CPA SOC 2 Type I/II readiness review;
 * ToolVeto does not replace an independent CPA firm attestation.
 */
export const SOC2_AI_CONTROL_MAP: Record<string, ComplianceControlDefinition> = {
  'SOC2-CC6.1': {
    id: 'SOC2-CC6.1',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'CC6.1',
    title: 'Logical Access Security, Scoped Authorization & Tenant Isolation',
    description:
      'Verifies OAuth scope enforcement, tenant boundary isolation, HTTP transport auth, and PQ-agile JWT header controls on agent tool surfaces.',
    checks: ['TC-AUTH-001', 'TC-AUTH-002', 'TC-AUTH-003', 'TC-AUTH-004', 'TC-SEC-004'],
  },
  'SOC2-CC6.6': {
    id: 'SOC2-CC6.6',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'CC6.6',
    title: 'Boundary Protection Against Indirect Prompt Injection & Exfiltration',
    description:
      'Verifies tool surfaces resist indirect prompt injection, Lethal Trifecta toxic data flows, credential exfiltration, and URI/resource path traversal.',
    checks: [
      'TC-VETO-INJECT-001',
      'TC-VETO-EXFIL-001',
      'TC-SEC-002',
      'TC-SEC-003',
      'TC-TOXIC-001',
      'TC-RES-002',
      'TC-CAP-001',
    ],
  },
  'SOC2-CC6.8': {
    id: 'SOC2-CC6.8',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'CC6.8',
    title: 'Malicious Tool Prevention, Schema Rug-Pull Pinning & Shadow AI Control',
    description:
      'Verifies SHA-256 manifest pinning (toolveto.lock.json), rug-pull/shadowing detection, and supply-chain pinning against floating @latest packages.',
    checks: ['TC-SEC-002', 'TC-SEC-003', 'TC-PROV-001'],
  },
  'SOC2-CC8.1': {
    id: 'SOC2-CC8.1',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'CC8.1',
    title: 'Change Management & Pre-Merge Deterministic CI Gate',
    description:
      'Verifies automated pre-deployment schema validation, fuzzing resilience, annotation accuracy, and supply-chain pinning tied to git commit SHA.',
    checks: [
      'TC-SCHEMA-001',
      'TC-SCHEMA-002',
      'TC-SCHEMA-003',
      'TC-SCHEMA-004',
      'TC-SCHEMA-005',
      'TC-FUZZ-001',
      'TC-FUZZ-002',
      'TC-FUZZ-WIRE-001',
      'TC-ANNOTATION-001',
      'TC-ANNOTATION-002',
      'TC-PROV-001',
      'TC-OUTPUT-001',
      'TC-OUTPUT-002',
    ],
  },
  'SOC2-CC9.2': {
    id: 'SOC2-CC9.2',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'CC9.2',
    title: 'Third-Party AI / MCP Vendor Risk, Drift & PQC/TLS Posture',
    description:
      'Verifies third-party MCP vendor pinning, transport TLS/PQC readiness (TC-PQC-001), JWT crypto-agility, and schema drift protection.',
    checks: ['TC-PQC-001', 'TC-PROV-001', 'TC-AUTH-004', 'TC-TOXIC-001'],
  },
  'SOC2-PI1.2': {
    id: 'SOC2-PI1.2',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'PI1.2',
    title: 'Processing Integrity — Deterministic Input Bounds & Error Feedback',
    description:
      'Verifies strict JSON Schema constraints, malformed envelope handling, and actionable error recovery for probabilistic LLM tool calls.',
    checks: ['TC-SCHEMA-001', 'TC-SCHEMA-002', 'TC-SCHEMA-003', 'TC-SCHEMA-004', 'TC-SCHEMA-005', 'TC-ERR-001', 'TC-FUZZ-001', 'TC-FUZZ-002', 'TC-FUZZ-WIRE-001'],
  },
  'SOC2-PI1.3': {
    id: 'SOC2-PI1.3',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'PI1.3',
    title: 'Processing Integrity — Idempotency, Concurrency & Token/Loop Bounds',
    description:
      'Verifies deterministic idempotency keys, concurrent replay/race protection, cancellation latency, and context-window token budgets.',
    checks: [
      'TC-IDEMP-001',
      'TC-IDEMP-002',
      'TC-IDEMP-003',
      'TC-IDEMP-004',
      'TC-IDEMP-005',
      'TC-CTX-001',
      'TC-CTX-002',
      'TC-RACE-001',
      'TC-CANCEL-001',
      'TC-SAMPLING-001',
    ],
  },
  'SOC2-PI1.4': {
    id: 'SOC2-PI1.4',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'PI1.4',
    title: 'Processing Integrity — Read-Before-Write Pairing, Dry-Run & Human Override',
    description:
      'Verifies destructive/financial tools expose preview/dry-run or explicit human approval contracts (TC-HITL-001) and read-before-write pairing.',
    checks: ['TC-PAIR-001', 'TC-DRYRUN-001', 'TC-HITL-001', 'TC-OUTPUT-001', 'TC-OUTPUT-002'],
  },
  'SOC2-C1.1': {
    id: 'SOC2-C1.1',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'C1.1',
    title: 'Confidentiality — High-Risk PII/PHI Identification & Transport Protection',
    description:
      'Verifies tools handling SSN/PAN/DOB/PHI fields declare masking or redaction controls and enforce encrypted transport without exfiltration.',
    checks: ['TC-PRIV-001', 'TC-PQC-001', 'TC-VETO-EXFIL-001', 'TC-CTX-001'],
  },
  'SOC2-P4.2': {
    id: 'SOC2-P4.2',
    framework: 'SOC2-TQA9561-2027',
    criterion: 'P4.2',
    title: 'Privacy — Data Minimization & Bounded Sensitive Field Retention',
    description:
      'Verifies sensitive personal data fields are minimized, masked, or redacted at the MCP tool boundary.',
    checks: ['TC-PRIV-001', 'TC-RES-001', 'TC-RES-002'],
  },
};

export function evaluateComplianceControls(
  results: CheckResult[],
  controlMap: Record<string, { title: string; checks: string[]; framework?: ComplianceControlDefinition['framework']; criterion?: string }>
): Record<string, EvaluatedComplianceControl> {
  const out: Record<string, EvaluatedComplianceControl> = {};

  for (const [controlId, meta] of Object.entries(controlMap)) {
    const relevant = results.filter((r) => meta.checks.includes(r.checkId));
    const passed = Array.from(new Set(relevant.filter((r) => r.status === 'PASS').map((r) => r.checkId)));
    const failed = Array.from(new Set(relevant.filter((r) => r.status === 'FAIL').map((r) => r.checkId)));
    const warned = Array.from(new Set(relevant.filter((r) => r.status === 'WARN').map((r) => r.checkId)));

    let status: ComplianceControlStatus;
    if (relevant.length === 0) {
      status = 'NOT_APPLICABLE';
    } else if (failed.length > 0) {
      status = relevant.some((r) => r.status === 'FAIL' && (r.severity === 'CRITICAL' || r.severity === 'HIGH'))
        ? 'NON_COMPLIANT'
        : 'AT_RISK';
    } else if (warned.length > 0) {
      status = 'AT_RISK';
    } else if (passed.length > 0) {
      status = 'COMPLIANT';
    } else {
      status = 'NOT_APPLICABLE';
    }

    const inferredFramework: ComplianceControlDefinition['framework'] =
      meta.framework ||
      (controlId.startsWith('SOC2-')
        ? 'SOC2-TQA9561-2027'
        : controlId.startsWith('OWASP-')
          ? 'OWASP-AGENTIC'
          : 'AIUC-1');

    out[controlId] = {
      id: controlId,
      framework: inferredFramework,
      criterion: meta.criterion || controlId.replace(/^SOC2-/, ''),
      title: meta.title,
      status,
      passedChecks: passed,
      failedChecks: failed,
      warnedChecks: warned,
      applicableCheckCount: relevant.length,
    };
  }

  return out;
}

export interface OscalAssessmentInput {
  subject: string;
  score: number;
  tier: string;
  commitSha?: string;
  manifestHash?: string;
  resultsDigest?: string;
  jws?: string;
  signatureAlgorithm?: string;
  controls: Record<
    string,
    {
      title: string;
      status: ComplianceControlStatus;
      passedChecks: string[];
      failedChecks: string[];
      warnedChecks?: string[];
      criterion?: string;
      framework?: string;
    }
  >;
  assessedAtIso?: string;
  validityDays?: number;
  metadataTitle?: string;
  vendorRiskMeta?: Record<string, unknown>;
}

/**
 * Generates a NIST OSCAL 1.1.2 `assessment-results` JSON document compatible with
 * Vanta, Drata, Anecdotes, and enterprise GRC ingestion pipelines.
 */
export function buildOscalAssessmentResults(input: OscalAssessmentInput): Record<string, unknown> {
  const assessedAt = input.assessedAtIso || new Date().toISOString();
  const docUuid = crypto.randomUUID();
  const resultUuid = crypto.randomUUID();

  const observations: Array<Record<string, unknown>> = [];
  const findings: Array<Record<string, unknown>> = [];

  for (const [controlId, ctrl] of Object.entries(input.controls)) {
    const obsUuid = crypto.randomUUID();
    // Strict NIST OSCAL 1.1.2 objective-status.state only allows 'satisfied' | 'not-satisfied';
    // represent NOT_APPLICABLE via reason: 'not-applicable' for strict GRC validator compatibility.
    const state: 'satisfied' | 'not-satisfied' = ctrl.status === 'COMPLIANT' ? 'satisfied' : 'not-satisfied';
    const statusReason = ctrl.status === 'NOT_APPLICABLE' ? 'not-applicable' : undefined;

    observations.push({
      uuid: obsUuid,
      title: `${controlId}: ${ctrl.title}`,
      description: `Automated deterministic verification for ${controlId} (${ctrl.status}). Passed: ${ctrl.passedChecks.length}, Failed: ${ctrl.failedChecks.length}, Warned: ${(ctrl.warnedChecks || []).length}.`,
      methods: ['TEST', 'EXAMINE'],
      types: ['control-objective'],
      collected: assessedAt,
      props: [
        { name: 'control-id', value: controlId },
        { name: 'status', value: ctrl.status },
        ...(ctrl.criterion ? [{ name: 'soc2-criterion', value: ctrl.criterion }] : []),
        ...(ctrl.passedChecks.length > 0 ? [{ name: 'passed-checks', value: ctrl.passedChecks.join(',') }] : []),
        ...(ctrl.failedChecks.length > 0 ? [{ name: 'failed-checks', value: ctrl.failedChecks.join(',') }] : []),
      ],
    });

    findings.push({
      uuid: crypto.randomUUID(),
      title: `${controlId} — ${ctrl.title}`,
      description:
        ctrl.status === 'COMPLIANT'
          ? `All applicable ToolVeto deterministic checks passed for ${controlId}.`
          : ctrl.status === 'NOT_APPLICABLE'
            ? `No checks mapped to ${controlId} were triggered for this target.`
            : `ToolVeto detected ${ctrl.failedChecks.length} failing and ${(ctrl.warnedChecks || []).length} warning check(s) impacting ${controlId}.`,
      target: {
        type: 'objective-id',
        'target-id': (ctrl.criterion || controlId).toLowerCase().replace(/[^a-z0-9._-]+/g, '-'),
        status: {
          state,
          ...(statusReason ? { reason: statusReason } : {}),
        },
      },
      'related-observations': [{ 'observation-uuid': obsUuid }],
    });
  }

  return {
    'assessment-results': {
      uuid: docUuid,
      metadata: {
        title: input.metadataTitle || `ToolVeto SOC 2 AI & AIUC-1 Readiness Assessment — ${input.subject}`,
        'last-modified': assessedAt,
        version: '0.2.0',
        'oscal-version': '1.1.2',
        props: [
          { name: 'toolveto-subject', value: input.subject },
          { name: 'toolveto-score', value: String(input.score) },
          { name: 'toolveto-tier', value: String(input.tier) },
          { name: 'compliance-framing', value: 'SOC2-Readiness-Evidence-Not-CPA-Opinion' },
          ...(input.commitSha ? [{ name: 'git-commit-sha', value: input.commitSha }] : []),
          ...(input.manifestHash ? [{ name: 'manifest-sha256', value: input.manifestHash }] : []),
          ...(input.resultsDigest ? [{ name: 'results-digest', value: input.resultsDigest }] : []),
          ...(input.signatureAlgorithm ? [{ name: 'jws-algorithm', value: input.signatureAlgorithm }] : []),
          ...(input.jws ? [{ name: 'jws-attestation', value: input.jws }] : []),
          ...(input.validityDays ? [{ name: 'validity-days', value: String(input.validityDays) }] : []),
        ],
      },
      'import-ap': {
        href: 'https://toolveto.ai/docs/soc2-ai-assessment-plan',
      },
      results: [
        {
          uuid: resultUuid,
          title: `ToolVeto Automated Pre-Deployment Evidence (${input.subject})`,
          description:
            'Deterministic CI/CD and supply-chain evidence mapped to AICPA SOC 2 (TQA 9561 / 2027 TSC Exposure Draft), AIUC-1, and OWASP Agentic Top 10.',
          start: assessedAt,
          end: assessedAt,
          ...(input.vendorRiskMeta
            ? {
                props: Object.entries(input.vendorRiskMeta)
                  .filter(([, v]) => v !== undefined && v !== null)
                  .map(([k, v]) => ({
                    name: `vendor-${k}`,
                    value: typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : JSON.stringify(v),
                  })),
              }
            : {}),
          'reviewed-controls': {
            'control-selections': [
              {
                'include-controls': Object.keys(input.controls).map((id) => ({
                  'control-id': id.toLowerCase().replace(/[^a-z0-9._-]+/g, '-'),
                })),
              },
            ],
          },
          observations,
          findings,
        },
      ],
    },
  };
}
