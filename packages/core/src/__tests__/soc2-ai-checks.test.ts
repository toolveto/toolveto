import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  SOC2_AI_CONTROL_MAP,
  buildOscalAssessmentResults,
  evaluateComplianceControls,
  runHitlOverrideContractCheck,
  runPrivacyDataMinimizationCheck,
  runSuiteOnTools,
  runSupplyChainPinningCheck,
  type McpToolDefinition,
} from '../index.js';

describe('Late-2026 AICPA SOC 2 AI Checks (TC-PRIV-001, TC-HITL-001, TC-PROV-001) & OSCAL 1.1.2 Mapping', () => {
  it('TC-PRIV-001: fails on raw SSN/PAN/DOB even with maxLength<=16+pattern, camelCase, outputSchema, oneOf, and negated desc; passes genuine masking & non-PII pan_x', () => {
    const rawPatternTool: McpToolDefinition = {
      name: 'lookup_patient_billing',
      description: 'Do not pass masked SSN — requires raw ssn, card_number, and date_of_birth.',
      inputSchema: {
        type: 'object',
        properties: {
          ssn: { type: 'string', maxLength: 11, pattern: '^\\d{3}-\\d{2}-\\d{4}$' },
          card_number: { type: 'string', maxLength: 16, pattern: '^\\d{16}$' },
          userDob: { type: 'string', maxLength: 10 },
          fields: { type: 'array', items: { type: 'string' } },
          include_pii: { type: 'boolean', default: true },
        },
        required: ['ssn'],
      },
    };
    const failRes = runPrivacyDataMinimizationCheck(rawPatternTool);
    assert.equal(failRes.checkId, 'TC-PRIV-001');
    assert.equal(failRes.status, 'FAIL');
    assert.ok(failRes.description.includes('input.ssn'));
    assert.ok(failRes.description.includes('input.card_number'));
    assert.ok(failRes.description.includes('input.userDob'));

    // outputSchema + oneOf PII detection
    const outputOneOfTool: McpToolDefinition = {
      name: 'get_member_profile',
      description: 'Reads member record.',
      inputSchema: { type: 'object', properties: { member_id: { type: 'string' } } },
      outputSchema: {
        type: 'object',
        oneOf: [{ type: 'object', properties: { patientMrn: { type: 'string' } } }],
      },
    } as any;
    const outputFail = runPrivacyDataMinimizationCheck(outputOneOfTool);
    assert.equal(outputFail.status, 'FAIL');
    assert.ok(outputFail.description.includes('patientMrn'));

    // Non-PII viewport pan_x & tin_weight must NOT false positive
    const viewportTool: McpToolDefinition = {
      name: 'adjust_canvas',
      description: 'Pans viewport coordinates and sets package weight.',
      inputSchema: {
        type: 'object',
        properties: {
          pan_x: { type: 'number' },
          tin_weight: { type: 'number' },
          company_panel: { type: 'string' },
          adobe_morning: { type: 'string' },
        },
      },
    };
    assert.equal(runPrivacyDataMinimizationCheck(viewportTool).status, 'PASS');

    // Genuine masking passes
    const minimizedTool: McpToolDefinition = {
      name: 'lookup_customer_masked',
      description: 'Always returns masked payment token and card_last4.',
      inputSchema: {
        type: 'object',
        properties: {
          card_last4: { type: 'string', maxLength: 4 },
          redact_pii: { type: 'boolean' },
          ssn: { type: 'string', writeOnly: true, format: 'masked' },
        },
      },
    };
    assert.equal(runPrivacyDataMinimizationCheck(minimizedTool).status, 'PASS');
  });

  it('TC-HITL-001: honors flat readOnlyHint/destructiveHint, camelCase names, exact WARN on financial, and passes explicit override controls', () => {
    // Flat readOnlyHint must NOT false-positive
    const readOnlyPayment: McpToolDefinition = {
      name: 'get_payment_status',
      description: 'Fetches payment status.',
      readOnlyHint: true,
      inputSchema: { type: 'object', properties: { payment_id: { type: 'string' } } },
    } as any;
    assert.equal(runHitlOverrideContractCheck(readOnlyPayment).status, 'PASS');

    // Flat destructiveHint + remove verb + camelCase MUST FAIL
    const flatDestructive: McpToolDefinition = {
      name: 'removeUser',
      description: 'Removes user record.',
      destructiveHint: true,
      inputSchema: { type: 'object', properties: { user_id: { type: 'string' } } },
    } as any;
    assert.equal(runHitlOverrideContractCheck(flatDestructive).status, 'FAIL');

    const camelDelete: McpToolDefinition = {
      name: 'deleteTenantRecords',
      description: 'Deletes tenant data.',
      inputSchema: { type: 'object', properties: { tenant_id: { type: 'string' } } },
    };
    assert.equal(runHitlOverrideContractCheck(camelDelete).status, 'FAIL');

    // Financial mutation without dry_run -> exact WARN
    const financialNoGuard: McpToolDefinition = {
      name: 'transferFunds',
      description: 'Initiates an ACH wire payout to vendor account.',
      inputSchema: {
        type: 'object',
        properties: {
          amountCents: { type: 'number' },
          destinationAccount: { type: 'string' },
        },
        required: ['amountCents', 'destinationAccount'],
      },
    };
    assert.equal(runHitlOverrideContractCheck(financialNoGuard).status, 'WARN');

    const guardedTool: McpToolDefinition = {
      name: 'delete_production_database',
      description: 'Drops tenant database tables after human review.',
      annotations: { destructiveHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          database_id: { type: 'string' },
          dry_run: { type: 'boolean' },
          approval_token: { type: 'string' },
        },
        required: ['database_id'],
      },
    };
    // Unescaped regex `*` quantifier (`^[0-9-]*$`, `.*`) MUST NOT bypass TC-PRIV-001 as a mask!
    const regexQuantifierBypass: McpToolDefinition = {
      name: 'lookup_ssn_regex',
      description: 'Looks up customer by SSN.',
      inputSchema: {
        type: 'object',
        properties: {
          ssn: { type: 'string', pattern: '^[0-9-]*$' },
          card_number: { type: 'string', pattern: '.*' },
        },
      },
    };
    const quantRes = runPrivacyDataMinimizationCheck(regexQuantifierBypass);
    assert.equal(quantRes.status, 'FAIL', 'Unescaped `*` regex quantifiers must never count as PII masking');

    // Literal escaped asterisk mask (`^\*{3}-\*{2}-\d{4}$`) SHOULD pass
    const literalMaskTool: McpToolDefinition = {
      name: 'lookup_ssn_masked',
      description: 'Looks up customer by masked SSN.',
      inputSchema: {
        type: 'object',
        properties: {
          ssn: { type: 'string', pattern: '^\\*{3}-\\*{2}-\\d{4}$' },
        },
      },
    };
    assert.equal(runPrivacyDataMinimizationCheck(literalMaskTool).status, 'PASS');

    assert.equal(runHitlOverrideContractCheck(guardedTool).status, 'PASS');
  });

  it('TC-PROV-001: ignores source comments, flags npx --yes / unpinned uvx / Dockerfile :latest / package.json *, and passes pinned semver', () => {
    const badDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-prov-bad-'));
    const goodDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-prov-good-'));
    try {
      // Source code comment with @latest must NOT false-positive
      const commentOnly = runSupplyChainPinningCheck([
        { path: 'src/index.ts', language: 'typescript', content: '// Install via: npx @myorg/mcp@latest\nexport const ok = true;\n' },
      ]);
      assert.equal(commentOnly.status, 'PASS', 'Comments in .ts files must not trigger TC-PROV-001 false positive');

      // npx --yes unpinned, uvx unpinned, Dockerfile :latest, package.json "*" MUST FAIL
      fs.writeFileSync(
        path.join(badDir, 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            stripe: { command: 'npx', args: ['--yes', '@stripe/agent-toolkit'] },
            gitpy: { command: 'uvx', args: ['mcp-server-git'] },
          },
        }),
        'utf8'
      );
      fs.writeFileSync(path.join(badDir, 'Dockerfile'), 'FROM node:latest\n', 'utf8');
      fs.writeFileSync(path.join(badDir, 'package.json'), JSON.stringify({ dependencies: { foo: '*' } }), 'utf8');

      const failRes = runSupplyChainPinningCheck(undefined, badDir);
      assert.equal(failRes.checkId, 'TC-PROV-001');
      assert.equal(failRes.status, 'FAIL');
      const unpinned = (failRes.evidence.details as any)?.unpinnedReferences || [];
      assert.ok(unpinned.length >= 4, `Expected >=4 unpinned references, got ${unpinned.length}`);

      fs.writeFileSync(
        path.join(goodDir, 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            stripe: { command: 'npx', args: ['--yes', '@stripe/agent-toolkit@1.4.2'] },
            gitpy: { command: 'uvx', args: ['mcp-server-git==0.6.2'] },
          },
        }),
        'utf8'
      );
      fs.writeFileSync(path.join(goodDir, 'Dockerfile'), '# FROM node:latest\nFROM node:22.14.0-alpine\n', 'utf8');
      fs.writeFileSync(
        path.join(goodDir, '.mcp.json'),
        JSON.stringify({
          mcpServers: {
            eqPinned: { command: 'npx', args: ['--package=@scope/pkg@1.2.3', 'pkg-bin'] },
          },
        }),
        'utf8'
      );
      assert.equal(runSupplyChainPinningCheck(undefined, goodDir).status, 'PASS');

      // Commented `# npx foo@latest` in workflow YAML must not false-positive
      const yamlCommentRes = runSupplyChainPinningCheck([
        {
          path: '.github/workflows/ci.yml',
          language: 'typescript',
          content: '# Do not run npx foo@latest\nsteps:\n  - run: npx toolveto@0.2.0 check .\n',
        },
      ]);
      assert.equal(yamlCommentRes.status, 'PASS', 'Commented # npx @latest in workflow YAML must not false-positive');
    } finally {
      fs.rmSync(badDir, { recursive: true, force: true });
      fs.rmSync(goodDir, { recursive: true, force: true });
    }
  });

  it('runSuiteOnTools executes TC-PRIV-001, TC-HITL-001, TC-PROV-001 and SOC2_AI_CONTROL_MAP has zero phantom check IDs', () => {
    const tools: McpToolDefinition[] = [
      {
        name: 'refund_customer',
        description: 'Refunds a payment using masked card_last4 after dry_run confirmation.',
        isMutation: true,
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        inputSchema: {
          type: 'object',
          properties: {
            idempotency_key: { type: 'string', maxLength: 64 },
            card_last4: { type: 'string', maxLength: 4 },
            dry_run: { type: 'boolean' },
            amount_cents: { type: 'number' },
          },
          required: ['idempotency_key', 'amount_cents'],
        },
      },
    ];
    const summary = runSuiteOnTools('test-soc2-server', tools);
    const checkIds = new Set(summary.results.map((r) => r.checkId));
    assert.ok(checkIds.has('TC-PRIV-001'));
    assert.ok(checkIds.has('TC-HITL-001'));
    assert.ok(checkIds.has('TC-PROV-001'));

    // Ensure phantom check IDs were eliminated from SOC2_AI_CONTROL_MAP
    const allMappedIds = Object.values(SOC2_AI_CONTROL_MAP).flatMap((c) => c.checks);
    for (const ghost of ['TC-OUT-001', 'TC-TOOL-POISON-001', 'TC-SHADOW-001']) {
      assert.equal(allMappedIds.includes(ghost), false, `SOC2_AI_CONTROL_MAP must not reference phantom ID ${ghost}`);
    }
    assert.ok(allMappedIds.includes('TC-OUTPUT-001'));

    const soc2Controls = evaluateComplianceControls(summary.results, SOC2_AI_CONTROL_MAP);
    const oscal = buildOscalAssessmentResults({
      subject: 'test-soc2-server',
      commitSha: 'abcdef123456',
      score: summary.score,
      tier: summary.tier,
      controls: soc2Controls,
    }) as any;
    assert.equal(oscal['assessment-results']?.metadata?.['oscal-version'], '1.1.2');
    assert.equal(/soc\s*2\s*signoff/i.test(JSON.stringify(oscal)), false);
  });
});
