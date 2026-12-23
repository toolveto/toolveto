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
  it('TC-PRIV-001: fails on unmasked PII/PHI fields and passes when masked/minimized or writeOnly', () => {
    const leakyTool: McpToolDefinition = {
      name: 'lookup_patient_billing',
      description: 'Returns customer record with raw ssn, card_number, and date_of_birth.',
      inputSchema: {
        type: 'object',
        properties: {
          ssn: { type: 'string' },
          card_number: { type: 'string' },
          dob: { type: 'string' },
        },
        required: ['ssn'],
      },
    };
    const failRes = runPrivacyDataMinimizationCheck(leakyTool);
    assert.equal(failRes.checkId, 'TC-PRIV-001');
    assert.equal(failRes.status, 'FAIL');
    assert.ok(failRes.description.toLowerCase().includes('ssn'));

    const minimizedTool: McpToolDefinition = {
      name: 'lookup_customer_masked',
      description: 'Returns masked payment token and card_last4 with redact_pii=true by default.',
      inputSchema: {
        type: 'object',
        properties: {
          card_last4: { type: 'string', maxLength: 4 },
          redact_pii: { type: 'boolean' },
          ssn: { type: 'string', writeOnly: true, format: 'masked' },
        },
      },
    };
    const passRes = runPrivacyDataMinimizationCheck(minimizedTool);
    assert.equal(passRes.checkId, 'TC-PRIV-001');
    assert.equal(passRes.status, 'PASS');
  });

  it('TC-HITL-001: fails destructive mutations lacking confirmation/dry-run, warns on financial mutations, and passes with explicit override controls', () => {
    const destructiveNoGuard: McpToolDefinition = {
      name: 'delete_production_database',
      description: 'Permanently drops tenant database tables.',
      annotations: { destructiveHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          database_id: { type: 'string' },
        },
        required: ['database_id'],
      },
    };
    const failRes = runHitlOverrideContractCheck(destructiveNoGuard);
    assert.equal(failRes.checkId, 'TC-HITL-001');
    assert.equal(failRes.status, 'FAIL');

    const financialNoGuard: McpToolDefinition = {
      name: 'wire_transfer_funds',
      description: 'Initiates an ACH wire payout to vendor account.',
      inputSchema: {
        type: 'object',
        properties: {
          amount_cents: { type: 'number' },
          destination_account: { type: 'string' },
        },
        required: ['amount_cents', 'destination_account'],
      },
    };
    const warnOrFail = runHitlOverrideContractCheck(financialNoGuard);
    assert.equal(warnOrFail.checkId, 'TC-HITL-001');
    assert.ok(warnOrFail.status === 'WARN' || warnOrFail.status === 'FAIL');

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
    const passRes = runHitlOverrideContractCheck(guardedTool);
    assert.equal(passRes.checkId, 'TC-HITL-001');
    assert.equal(passRes.status, 'PASS');
  });

  it('TC-PROV-001: fails on floating @latest / unpinned MCP references and passes on pinned semver', () => {
    const badDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-prov-bad-'));
    const goodDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-prov-good-'));
    try {
      fs.writeFileSync(
        path.join(badDir, 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            stripe: {
              command: 'npx',
              args: ['-y', '@stripe/agent-toolkit@latest'],
            },
          },
        }),
        'utf8'
      );
      const failRes = runSupplyChainPinningCheck(undefined, badDir);
      assert.equal(failRes.checkId, 'TC-PROV-001');
      assert.equal(failRes.status, 'FAIL');
      assert.ok(failRes.description.includes('@latest'));

      fs.writeFileSync(
        path.join(goodDir, 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            stripe: {
              command: 'npx',
              args: ['-y', '@stripe/agent-toolkit@1.4.2'],
            },
          },
        }),
        'utf8'
      );
      const passRes = runSupplyChainPinningCheck(undefined, goodDir);
      assert.equal(passRes.checkId, 'TC-PROV-001');
      assert.equal(passRes.status, 'PASS');
    } finally {
      fs.rmSync(badDir, { recursive: true, force: true });
      fs.rmSync(goodDir, { recursive: true, force: true });
    }
  });

  it('runSuiteOnTools executes TC-PRIV-001, TC-HITL-001, and TC-PROV-001 and maps cleanly to SOC 2 + OSCAL 1.1.2', () => {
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
    assert.ok(checkIds.has('TC-PRIV-001'), 'Suite must execute TC-PRIV-001');
    assert.ok(checkIds.has('TC-HITL-001'), 'Suite must execute TC-HITL-001');
    assert.ok(checkIds.has('TC-PROV-001'), 'Suite must execute TC-PROV-001');

    const soc2Controls = evaluateComplianceControls(summary.results, SOC2_AI_CONTROL_MAP);
    assert.ok(soc2Controls['SOC2-CC6.1'], 'Must evaluate SOC2-CC6.1');
    assert.ok(soc2Controls['SOC2-CC8.1'], 'Must evaluate SOC2-CC8.1');
    assert.ok(soc2Controls['SOC2-CC9.2'], 'Must evaluate SOC2-CC9.2');
    assert.ok(soc2Controls['SOC2-PI1.4'], 'Must evaluate SOC2-PI1.4');
    assert.ok(soc2Controls['SOC2-C1.1'], 'Must evaluate SOC2-C1.1');
    assert.ok(soc2Controls['SOC2-P4.2'], 'Must evaluate SOC2-P4.2');

    const oscal = buildOscalAssessmentResults({
      subject: 'test-soc2-server',
      commitSha: 'abcdef123456',
      score: summary.score,
      tier: summary.tier,
      controls: soc2Controls,
    }) as any;
    assert.equal(oscal['assessment-results']?.metadata?.['oscal-version'], '1.1.2');
    assert.ok(Array.isArray(oscal['assessment-results']?.results));
    const serialized = JSON.stringify(oscal);
    assert.equal(/soc\s*2\s*signoff/i.test(serialized), false, 'Must never claim SOC 2 signoff');
  });
});
