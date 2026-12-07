import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { startStdioShieldProxy } from '../stdio-proxy.js';

describe('Phase 1 A+ Hardening — Runtime PQC Transport Enforcement in stdio-proxy', () => {
  it('blocks SENSITIVE https-remote MCP server with -32004 when requirePqcTransportForSensitive is true and pqcKemNegotiated is false', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const stderr = new PassThrough();

    const responses: any[] = [];
    output.on('data', (chunk) => {
      for (const line of chunk.toString('utf8').split('\n').filter(Boolean)) {
        responses.push(JSON.parse(line));
      }
    });

    const handle = await startStdioShieldProxy({
      serverName: 'stripe-payments-mcp',
      upstreamUrl: 'https://payments.example.com/mcp',
      catalogPolicy: {
        schemaVersion: 'toolveto-org-catalog/v1',
        tenantId: 'cus_pqc_test',
        generatedAt: Date.now(),
        graceWindowHours: 72,
        pqcPolicy: {
          blockPlaintextHttp: true,
          requirePqcTransportForSensitive: true,
        },
        entries: [],
      },
      pqcKemNegotiatedOverride: false,
      inputStream: input,
      outputStream: output,
      stderrStream: stderr,
    });

    try {
      input.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 42,
          method: 'tools/call',
          params: { name: 'create_payment_intent', arguments: { amount: 500 } },
        }) + '\n'
      );

      await new Promise((r) => setTimeout(r, 80));
      assert.equal(responses.length, 1);
      assert.equal(responses[0].error?.code, -32004);
      assert.match(responses[0].error?.message || '', /ORG_CATALOG_PQC_VIOLATION/);
    } finally {
      await handle.close();
    }
  });
});
