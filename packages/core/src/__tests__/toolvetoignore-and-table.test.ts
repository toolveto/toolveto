import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  parseToolvetoIgnore,
  matchToolvetoIgnoreRule,
  runSuite,
  formatTerminalReport,
  type McpToolDefinition,
} from '../index.js';

describe('.toolvetoignore & Compact Table Reporter', () => {
  it('parses global, tool-scoped, wildcard, expiry, and malformed-date rules fail-closed', () => {
    const now = new Date('2026-12-25T12:00:00Z');
    const content = [
      '# Comment header',
      'TC-PAIR-001 # Internal helper',
      'TC-IDEMP-001:put_setting exp:2027-06-01 # Natural upsert',
      '*:health_check',
      'TC-SCHEMA-001:list_items exp:2026-01-01 # Expired waiver',
      'TC-DRYRUN-001:delete_temp exp:2026-02-31 # Invalid calendar date must fail closed',
    ].join('\n');

    const { rules, expiredRules } = parseToolvetoIgnore(content, now);
    assert.equal(rules.length, 3);
    assert.equal(expiredRules.length, 2);

    assert.ok(matchToolvetoIgnoreRule('TC-PAIR-001', 'any_tool', rules));
    assert.ok(matchToolvetoIgnoreRule('TC-IDEMP-001', 'put_setting', rules));
    assert.equal(matchToolvetoIgnoreRule('TC-IDEMP-001', 'create_payment', rules), undefined);
    assert.ok(matchToolvetoIgnoreRule('TC-ANY-999', 'health_check', rules));
    assert.equal(matchToolvetoIgnoreRule('TC-SCHEMA-001', 'list_items', rules), undefined);
    assert.equal(matchToolvetoIgnoreRule('TC-DRYRUN-001', 'delete_temp', rules), undefined);
  });

  it('suppresses matching checks in runSuite, preserves expired warnings, and honors noIgnore', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-ignore-test-'));
    try {
      const ignorePath = path.join(tmpDir, '.toolvetoignore');
      fs.writeFileSync(
        ignorePath,
        [
          'TC-IDEMP-001:create_payment exp:2028-01-01 # Protected upstream by Shield',
          'TC-IDEMP-002:create_payment exp:2028-01-01 # Protected upstream by Shield',
          'TC-IDEMP-003:create_payment exp:2028-01-01 # Protected upstream by Shield',
          'TC-IDEMP-005:create_payment exp:2028-01-01 # Protected upstream by Shield',
          'TC-PAIR-001:create_payment exp:2025-01-01 # Expired exception',
        ].join('\n'),
        'utf8'
      );

      const tools: McpToolDefinition[] = [
        {
          name: 'create_payment',
          description: 'Creates a payment intent for a customer order with strict amount validation.',
          isMutation: true,
          inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: {
              amount: { type: 'integer', minimum: 1, maximum: 100000, description: 'Amount in cents' },
            },
            required: ['amount'],
          },
        },
      ];

      const withIgnore = await runSuite(tmpDir, tools, { targetDir: tmpDir });
      assert.ok((withIgnore.ignored ?? 0) >= 4, `Expected >=4 ignored checks, got ${withIgnore.ignored}`);
      assert.equal(withIgnore.ignoreFile, ignorePath);
      assert.equal(withIgnore.expiredIgnoreRules?.length, 1);
      assert.equal(withIgnore.expiredIgnoreRules?.[0]?.checkId, 'TC-PAIR-001');
      assert.equal(
        withIgnore.results.find((r) => r.checkId === 'TC-IDEMP-001')?.status,
        'SKIPPED'
      );
      // Expired rule must NOT suppress TC-PAIR-001
      assert.notEqual(
        withIgnore.results.find((r) => r.checkId === 'TC-PAIR-001')?.status,
        'SKIPPED'
      );

      const tableOut = formatTerminalReport(withIgnore);
      assert.ok(tableOut.includes('| TOOL'));
      assert.ok(tableOut.includes('| CHECK'));
      assert.ok(tableOut.includes('| SEVERITY'));
      assert.ok(tableOut.includes('ignored (.toolvetoignore)'));
      assert.ok(tableOut.includes('Expired .toolvetoignore rule(s)'));

      const detailedOut = formatTerminalReport(withIgnore, { detailed: true });
      assert.ok(detailedOut.includes('ToolVeto Score:'));

      const bypassed = await runSuite(tmpDir, tools, { targetDir: tmpDir, noIgnore: true });
      assert.equal(bypassed.ignored, undefined);
      assert.equal(
        bypassed.results.find((r) => r.checkId === 'TC-IDEMP-001')?.status,
        'FAIL'
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
