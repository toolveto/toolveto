import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { discoverToolsFromTarget } from '../discovery.js';
import { lockCommand } from '../commands/lock.js';
import { exportPolicyCommand } from '../commands/export-policy.js';
import { parseOpenApiYaml } from '../adapters/openapi.js';

describe('Moat 4: Protocol-Agnostic Governance Adapters (OpenAPI 3.x, Python/TS Agent SDKs, Google A2A)', () => {
  it('discovers, audits, locks, and exports WeaveProof Genome from OpenAPI 3.0 JSON with $ref resolution', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-openapi-json-'));
    const specPath = path.join(tmpDir, 'openapi.json');
    fs.writeFileSync(
      specPath,
      JSON.stringify(
        {
          openapi: '3.0.3',
          info: { title: 'Payments Agent API', version: '1.0.0' },
          components: {
            schemas: {
              ChargeInput: {
                type: 'object',
                required: ['amount', 'customer_id'],
                properties: {
                  amount: { type: 'number', description: 'Amount in cents' },
                  customer_id: { type: 'string' },
                },
              },
            },
          },
          paths: {
            '/v1/charges': {
              post: {
                operationId: 'create_charge',
                summary: 'Create a customer payment charge',
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: { $ref: '#/components/schemas/ChargeInput' },
                    },
                  },
                },
              },
            },
            '/v1/invoices': {
              get: {
                operationId: 'list_invoices',
                summary: 'List all customer invoices',
                parameters: [{ name: 'customer_id', in: 'query', required: true, schema: { type: 'string' } }],
              },
            },
            '/v1/accounts/{account_id}': {
              delete: {
                operationId: 'delete_account',
                summary: 'Permanently delete a customer account',
                parameters: [{ name: 'account_id', in: 'path', required: true, schema: { type: 'string' } }],
              },
            },
          },
        },
        null,
        2
      )
    );

    const prevExitCode = process.exitCode;
    try {
      const discovered = await discoverToolsFromTarget(specPath);
      assert.equal(discovered.tools.length, 3);
      const charge = discovered.tools.find((t) => t.name === 'create_charge');
      assert.ok(charge);
      assert.equal(charge.protocol, 'openapi');
      assert.equal(charge.isMutation, true);
      assert.ok(charge.inputSchema.properties?.amount, '$ref ChargeInput properties must resolve');
      assert.deepEqual(charge.inputSchema.required?.sort(), ['amount', 'customer_id']);

      const del = discovered.tools.find((t) => t.name === 'delete_account');
      assert.ok(del);
      assert.equal(del.destructiveHint, true);

      // Lockfile generation + verification
      const lockPath = path.join(tmpDir, 'toolveto.lock.json');
      await lockCommand(specPath, { output: lockPath });
      const lockData = JSON.parse(fs.readFileSync(lockPath, 'utf-8'));
      assert.equal(lockData.version, '1.1');
      assert.deepEqual(lockData.protocols, ['openapi']);
      assert.equal(lockData.tools.create_charge.protocol, 'openapi');
      assert.match(lockData.tools.create_charge.sha256, /^[0-9a-f]{64}$/);

      // Verify clean lockfile passes
      process.exitCode = 0;
      await lockCommand(specPath, { output: lockPath, verify: true });
      assert.equal(process.exitCode, 0);

      // Export WeaveProof Genome from OpenAPI spec directly
      const genomePath = path.join(tmpDir, 'weaveproof.genome.json');
      await exportPolicyCommand(specPath, { format: 'weaveproof-genome', output: genomePath });
      const genome = JSON.parse(fs.readFileSync(genomePath, 'utf-8'));
      assert.equal(genome.schemaVersion, 'weaveproof-genome/v1');
      assert.equal(genome.pinnedTools.length, 3);
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses OpenAPI 3.1 YAML specs safely without prototype pollution', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-openapi-yaml-'));
    const yamlPath = path.join(tmpDir, 'openapi.yaml');
    const yamlContent = [
      'openapi: "3.1.0"',
      'info:',
      '  title: Ledger API',
      '  version: "1.0.0"',
      '__proto__:',
      '  polluted: true',
      'paths:',
      '  /v1/transfers:',
      '    post:',
      '      operationId: execute_transfer',
      '      summary: Transfer funds between accounts',
      '      parameters:',
      '        - name: Idempotency-Key',
      '          in: header',
      '          required: true',
      '          schema:',
      '            type: string',
    ].join('\n');
    fs.writeFileSync(yamlPath, yamlContent);

    try {
      const parsed = parseOpenApiYaml(yamlContent);
      assert.ok(parsed);
      assert.equal(({} as any).polluted, undefined, 'YAML parser must block __proto__ pollution');

      const discovered = await discoverToolsFromTarget(yamlPath);
      assert.equal(discovered.tools.length, 1);
      assert.equal(discovered.tools[0].name, 'execute_transfer');
      assert.equal(discovered.tools[0].protocol, 'openapi');
      assert.equal(discovered.tools[0].isMutation, true);
      assert.ok(discovered.tools[0].inputSchema.properties?.['Idempotency-Key']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('statically discovers non-MCP Python (@function_tool, @tool, @agent.tool) and TS (Vercel AI SDK / LangChain) tools', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-agent-sdk-'));
    fs.writeFileSync(
      path.join(tmpDir, 'agent_tools.py'),
      [
        'from agents import function_tool',
        '',
        '@function_tool',
        'def issue_refund(order_id: str, amount_cents: int, dry_run: bool = False):',
        '    """Refund a customer payment order."""',
        '    return True',
        '',
        '@agent.tool',
        'async def fetch_customer(ctx, customer_id: str):',
        '    """Fetch customer profile by ID."""',
        '    return {}',
      ].join('\n')
    );
    fs.writeFileSync(
      path.join(tmpDir, 'vercel_tools.ts'),
      [
        "import { tool } from 'ai';",
        "import { z } from 'zod';",
        '',
        'export const sendWireTransfer = tool({',
        "  description: 'Send an outbound bank wire transfer',",
        '  parameters: z.object({',
        '    recipientIban: z.string(),',
        '    amountUsd: z.number(),',
        '    memo: z.string().optional(),',
        '  }),',
        '  execute: async () => ({ ok: true }),',
        '});',
      ].join('\n')
    );

    try {
      const discovered = await discoverToolsFromTarget(tmpDir);
      const names = discovered.tools.map((t) => t.name).sort();
      assert.deepEqual(names, ['fetch_customer', 'issue_refund', 'sendWireTransfer']);

      const refund = discovered.tools.find((t) => t.name === 'issue_refund')!;
      assert.equal(refund.protocol, 'agent-sdk');
      assert.equal(refund.isMutation, true);
      assert.equal(refund.destructiveHint, true);
      assert.deepEqual(refund.inputSchema.required, ['order_id', 'amount_cents']);

      const fetchCust = discovered.tools.find((t) => t.name === 'fetch_customer')!;
      assert.equal(fetchCust.inputSchema.properties?.ctx, undefined, 'must skip injected ctx parameter');

      const wire = discovered.tools.find((t) => t.name === 'sendWireTransfer')!;
      assert.equal(wire.protocol, 'agent-sdk');
      assert.equal(wire.isMutation, true);
      assert.deepEqual(wire.inputSchema.required, ['recipientIban', 'amountUsd']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('discovers and pins Google A2A AgentCard (/.well-known/agent.json) skills with security notes', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-a2a-'));
    const wellKnown = path.join(tmpDir, '.well-known');
    fs.mkdirSync(wellKnown, { recursive: true });
    fs.writeFileSync(
      path.join(wellKnown, 'agent.json'),
      JSON.stringify(
        {
          name: 'TreasurySettlementAgent',
          url: 'http://settlement.partner.example/a2a',
          protocolVersion: '0.2.1',
          capabilities: { streaming: true },
          skills: [
            {
              id: 'settle_wire',
              name: 'Settle Wire',
              description: 'Execute cross-border treasury wire settlement',
              tags: ['payments', 'transfer'],
            },
          ],
        },
        null,
        2
      )
    );

    try {
      const discovered = await discoverToolsFromTarget(tmpDir);
      assert.equal(discovered.tools.length, 1);
      const skill = discovered.tools[0];
      assert.equal(skill.name, 'settle_wire');
      assert.equal(skill.protocol, 'a2a');
      assert.equal(skill.isMutation, true);
      assert.match(skill.description || '', /PLAINTEXT_ENDPOINT/);
      assert.match(skill.description || '', /NO_AUTH_SCHEME_DECLARED/);

      const lockPath = path.join(tmpDir, 'toolveto.lock.json');
      await lockCommand(tmpDir, { output: lockPath });
      const lockData = JSON.parse(fs.readFileSync(lockPath, 'utf-8'));
      assert.deepEqual(lockData.protocols, ['a2a']);
      assert.equal(lockData.tools.settle_wire.protocol, 'a2a');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('statically discovers and locks W3C WebMCP browser tools (navigator.modelContext.registerTool, provideContext & declarative HTML <form toolname>)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-webmcp-'));
    fs.writeFileSync(
      path.join(tmpDir, 'checkout-webmcp.ts'),
      [
        'export function registerCheckoutTools() {',
        '  navigator.modelContext.registerTool({',
        "    name: 'submit_checkout_order',",
        "    description: 'Submit the active cart checkout order using the logged-in user session',",
        '    inputSchema: {',
        "      type: 'object',",
        '      properties: {',
        "        cartId: { type: 'string', description: 'Shopping cart identifier' },",
        "        amountUsd: { type: 'number', description: 'Total order charge in USD' },",
        '      },',
        "      required: ['cartId', 'amountUsd'],",
        '    },',
        '    execute: async (args) => fetch("/api/checkout", { method: "POST", body: JSON.stringify(args) }),',
        '  });',
        '',
        '  navigator.modelContext.provideContext({',
        '    tools: [',
        '      {',
        "        name: 'delete_saved_card',",
        "        description: 'Delete a saved credit card after explicit user confirmation',",
        '        annotations: { destructiveHint: true },',
        '        inputSchema: {',
        "          type: 'object',",
        "          properties: { cardId: { type: 'string' } },",
        "          required: ['cardId'],",
        '        },',
        '        execute: async (args, client) => {',
        '          await client.requestUserInteraction(() => confirm("Delete card?"));',
        '          return { deleted: true };',
        '        },',
        '      },',
        '    ],',
        '  });',
        '}',
      ].join('\n')
    );

    fs.writeFileSync(
      path.join(tmpDir, 'transfer.html'),
      [
        '<!doctype html>',
        '<html><body>',
        '<form method="POST" action="/api/transfer" toolname="wire_bank_transfer" tooldescription="Initiate an outbound wire transfer" toolautosubmit>',
        '  <input name="recipient_iban" type="text" required toolparamdescription="Destination IBAN" />',
        '  <input name="amount_usd" type="number" required toolparamdescription="Transfer amount in USD" />',
        '  <button type="submit">Send Wire</button>',
        '</form>',
        '</body></html>',
      ].join('\n')
    );

    try {
      const discovered = await discoverToolsFromTarget(tmpDir);
      const names = discovered.tools.map((t) => t.name).sort();
      assert.deepEqual(names, ['delete_saved_card', 'submit_checkout_order', 'wire_bank_transfer']);

      const checkout = discovered.tools.find((t) => t.name === 'submit_checkout_order')!;
      assert.equal(checkout.protocol, 'webmcp');
      assert.equal(checkout.isMutation, true);
      assert.equal(checkout.requiresApproval, false);
      assert.match(checkout.description || '', /WEBMCP_AMBIENT_AUTH_NO_USER_INTERACTION/);
      assert.deepEqual(checkout.inputSchema.required, ['cartId', 'amountUsd']);

      const delCard = discovered.tools.find((t) => t.name === 'delete_saved_card')!;
      assert.equal(delCard.protocol, 'webmcp');
      assert.equal(delCard.destructiveHint, true);
      assert.equal(delCard.requiresApproval, true, 'tool calling requestUserInteraction() must set requiresApproval=true');
      assert.doesNotMatch(delCard.description || '', /WEBMCP_AMBIENT_AUTH_NO_USER_INTERACTION/);

      const formTool = discovered.tools.find((t) => t.name === 'wire_bank_transfer')!;
      assert.equal(formTool.protocol, 'webmcp');
      assert.equal(formTool.isMutation, true);
      assert.equal(formTool.destructiveHint, true);
      assert.equal(formTool.requiresApproval, false);
      assert.match(formTool.description || '', /WEBMCP_AUTOSUBMIT_MUTATION/);
      assert.equal(formTool.inputSchema.properties?.amount_usd?.type, 'number');
      assert.deepEqual(formTool.inputSchema.required, ['recipient_iban', 'amount_usd']);

      const lockPath = path.join(tmpDir, 'toolveto.lock.json');
      await lockCommand(tmpDir, { output: lockPath });
      const lockData = JSON.parse(fs.readFileSync(lockPath, 'utf-8'));
      assert.deepEqual(lockData.protocols, ['webmcp']);
      assert.equal(lockData.tools.wire_bank_transfer.protocol, 'webmcp');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
