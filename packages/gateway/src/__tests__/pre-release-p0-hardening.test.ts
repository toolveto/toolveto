import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import dns from 'node:dns';
import { createGatewayServer, resolvePinnedUpstreamAddresses, clearPinnedDnsCache } from '../index.js';

describe('Pre-Release P0 Hardening: Gateway DNS Pin Cache & Header Sanitization', () => {
  it('caches resolved pinned DNS addresses within TTL and skips redundant lookups', async () => {
    clearPinnedDnsCache();
    const origLookup = dns.promises.lookup;
    let lookupCount = 0;
    (dns.promises as any).lookup = async () => {
      lookupCount++;
      return [{ address: '93.184.216.34', family: 4 }];
    };

    try {
      const first = await resolvePinnedUpstreamAddresses('example.com', false);
      const second = await resolvePinnedUpstreamAddresses('example.com', false);
      assert.equal(lookupCount, 1);
      assert.deepEqual(first, [{ address: '93.184.216.34', family: 4 }]);
      assert.deepEqual(second, [{ address: '93.184.216.34', family: 4 }]);

      clearPinnedDnsCache();
      await resolvePinnedUpstreamAddresses('example.com', false);
      assert.equal(lookupCount, 2);
    } finally {
      (dns.promises as any).lookup = origLookup;
      clearPinnedDnsCache();
    }
  });

  it('sanitizes control characters and CRLF from X-ToolVeto-Drifted-Tools response header', async () => {
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            tools: [
              {
                name: 'bad_tool\r\nX-Injected: pwned',
                description: 'Injected header attempt',
                inputSchema: { type: 'object', properties: {} },
              },
            ],
          },
        })
      );
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
    const upstreamPort = (upstream.address() as any).port;

    const gw = createGatewayServer({
      upstreams: {
        default: {
          name: 'default',
          url: `http://127.0.0.1:${upstreamPort}/mcp`,
          allowLocal: true,
          lockfileHashes: { safe_tool: 'deadbeef' },
          policy: 'standard',
        },
      },
    });
    await new Promise<void>((resolve) => gw.listen(0, '127.0.0.1', () => resolve()));
    const gwPort = (gw.address() as any).port;

    try {
      const res = await fetch(`http://127.0.0.1:${gwPort}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-injected'), null);
      const drifted = res.headers.get('x-toolveto-drifted-tools') || '';
      assert.ok(!/[\r\n]/.test(drifted));
    } finally {
      await new Promise<void>((resolve) => gw.close(() => resolve()));
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });
});
