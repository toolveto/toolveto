import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { discoverCommand } from '../commands/discover.js';
import { verifyCommand } from '../commands/verify.js';
import { loadMlDsa65 } from '@toolveto/core';

describe('Sprint 1 CLI: discover --cbom, zero-secret PQC telemetry upload & ML-DSA-65 verify', () => {
  it('discover --cbom --offline writes CycloneDX 1.6 CBOM, enforces Org Catalog PQC policy, and uploads zero-secret PQC posture', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cbom-cli-'));
    const cfgPath = path.join(tmpDir, 'mcp.json');
    const cbomPath = path.join(tmpDir, 'cbom.json');
    const policyPath = path.join(tmpDir, 'policy.json');
    const fakeSecret = ['sk', 'live', '99NeverLeakIntoCbomOrUpload'].join('_');

    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        mcpServers: {
          'plaintext-db': {
            command: 'npx',
            args: ['-y', 'mcp-remote', `http://admin:${fakeSecret}@legacy-db.example:8080/mcp?token=${fakeSecret}`],
            env: { DB_SECRET: fakeSecret },
          },
          'cloudflare-remote': {
            url: 'https://mcp.cloudflare.com/mcp',
          },
          'local-git': {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-git@0.6.0'],
          },
        },
      }),
      'utf8'
    );

    fs.writeFileSync(
      policyPath,
      JSON.stringify({
        policy: {
          schemaVersion: 'toolveto-org-catalog/v1',
          generatedAt: Date.now(),
          graceWindowHours: 72,
          pqcPolicy: {
            blockPlaintextHttp: true,
            requirePqcTransportForSensitive: false,
          },
          entries: [],
        },
      }),
      'utf8'
    );

    let capturedUploadBody = '';
    const mockApi = http.createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/api/v1/fleet/inventory') {
        let raw = '';
        req.on('data', (chunk) => {
          raw += chunk;
        });
        req.on('end', () => {
          capturedUploadBody = raw;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, ingested: 3 }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => mockApi.listen(0, '127.0.0.1', () => resolve()));
    const port = (mockApi.address() as any).port as number;

    const prevExitCode = process.exitCode;
    try {
      const report = await discoverCommand({
        configPaths: [{ ideClient: 'cursor', filePath: cfgPath }],
        cbom: true,
        offline: true,
        out: cbomPath,
        policyFile: policyPath,
        enforceCatalog: true,
        upload: true,
        apiUrl: `http://127.0.0.1:${port}`,
        token: 'tv_test_enroll_token',
        json: true,
      });

      assert.strictEqual(report.uploaded, true);
      assert.strictEqual(report.cbomWrittenTo, cbomPath);
      assert.ok(fs.existsSync(cbomPath), 'CBOM JSON file must be written to disk');

      const cbomDisk = fs.readFileSync(cbomPath, 'utf8');
      assert.ok(!cbomDisk.includes(fakeSecret), 'CBOM file must NEVER leak raw secrets');
      const parsedCbom = JSON.parse(cbomDisk);
      assert.strictEqual(parsedCbom.bomFormat, 'CycloneDX');
      assert.strictEqual(parsedCbom.specVersion, '1.6');

      // Org Catalog PQC enforcement must block plaintext HTTP server
      const plaintextServer = report.servers.find((s) => s.serverName === 'plaintext-db');
      assert.ok(plaintextServer);
      assert.strictEqual(plaintextServer.pqc?.transport, 'http-plaintext');
      assert.strictEqual(plaintextServer.pqc?.hndlPriority, 'CRITICAL');
      assert.strictEqual(plaintextServer.catalogStatus, 'BLOCKED');
      assert.match(plaintextServer.catalogReason || '', /ORG_CATALOG_PQC_VIOLATION/);
      assert.strictEqual(report.summary.quarantinedCount, 1);

      // Zero-secret upload check
      assert.ok(capturedUploadBody.length > 0);
      assert.ok(!capturedUploadBody.includes(fakeSecret), 'Upload payload must NEVER leak raw secrets');
      const uploadedJson = JSON.parse(capturedUploadBody);
      assert.strictEqual(uploadedJson.servers.length, 3);
      const uploadedPlaintext = uploadedJson.servers.find((s: any) => s.serverName === 'plaintext-db');
      assert.strictEqual(uploadedPlaintext.pqc.transport, 'http-plaintext');
      assert.strictEqual(uploadedPlaintext.pqc.remoteOrigin, 'http://legacy-db.example:8080');
      assert.strictEqual(uploadedPlaintext.pqc.hndlPriority, 'CRITICAL');
    } finally {
      process.exitCode = prevExitCode;
      await new Promise<void>((resolve) => mockApi.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('verifyCommand verifies real ML-DSA-65 (NIST FIPS 204) JWS tokens using an AKP JWK public key file and rejects tampering', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-mldsa-verify-'));
    const pubJwkPath = path.join(tmpDir, 'mldsa65.jwk.json');

    const mlDsa = loadMlDsa65();
    const kp = mlDsa.keygen();
    const pubB64 = Buffer.from(kp.publicKey).toString('base64url');
    fs.writeFileSync(
      pubJwkPath,
      JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-65', kid: 'toolveto-mldsa65-primary', use: 'sig', pub: pubB64 }),
      'utf8'
    );

    const headerB64 = Buffer.from(
      JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'toolveto-mldsa65-primary' })
    ).toString('base64url');
    const payloadB64 = Buffer.from(
      JSON.stringify({
        sub: 'acme/quantum-safe-mcp',
        score: 97,
        tier: 'PLATINUM',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      })
    ).toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigB64 = Buffer.from(mlDsa.sign(Uint8Array.from(Buffer.from(signingInput, 'utf8')), kp.secretKey)).toString(
      'base64url'
    );
    const validJws = `${signingInput}.${sigB64}`;

    const prevExitCode = process.exitCode;
    try {
      process.exitCode = 0;
      await verifyCommand(validJws, { publicKey: pubJwkPath });
      assert.strictEqual(process.exitCode, 0, 'Valid ML-DSA-65 JWS must exit 0');

      const tampered = `${headerB64}.${payloadB64}.${sigB64.slice(0, -4)}AAAA`;
      process.exitCode = 0;
      await verifyCommand(tampered, { publicKey: pubJwkPath });
      assert.strictEqual(process.exitCode, 1, 'Tampered ML-DSA-65 JWS must set process.exitCode = 1');
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
