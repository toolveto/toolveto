import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import * as tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  buildCycloneDxCbom,
  buildTls13PqcClientHello,
  classifyHndlPriority,
  classifyServerDataSensitivity,
  evaluateOrgCatalogAccess,
  extractRemoteOriginsFromMcpConfig,
  loadMlDsa65,
  parseTlsServerHello,
  probeTlsPostQuantum,
  runPqcReadinessCheck,
  runPqJwtHeaderAgilityCheck,
  verifyMlDsa65DetachedJws,
  type OrgCatalogPolicyDocument,
} from '../index.js';

function buildSyntheticTls13ServerHelloRecord(selectedGroupHex: number): Buffer {
  // Extension 0x002b (supported_versions): TLS 1.3 (0x0304)
  const extSupportedVersion = Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
  // Extension 0x0033 (key_share): selected named group (2 bytes, HRR format)
  const extKeyShare = Buffer.from([
    0x00, 0x33, 0x00, 0x02,
    (selectedGroupHex >> 8) & 0xff,
    selectedGroupHex & 0xff,
  ]);
  const exts = Buffer.concat([extSupportedVersion, extKeyShare]);
  const extLen = Buffer.alloc(2);
  extLen.writeUInt16BE(exts.length, 0);

  // HelloRetryRequest magic random
  const hrrRandom = Buffer.from(
    'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
    'hex'
  );
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), // legacy_version TLS 1.2
    hrrRandom,
    Buffer.from([0x00]), // session_id_len = 0
    Buffer.from([0x13, 0x01]), // TLS_AES_128_GCM_SHA256
    Buffer.from([0x00]), // compression = null
    extLen,
    exts,
  ]);
  const hsHeader = Buffer.from([
    0x02, // ServerHello
    (body.length >> 16) & 0xff,
    (body.length >> 8) & 0xff,
    body.length & 0xff,
  ]);
  const hs = Buffer.concat([hsHeader, body]);
  const recHeader = Buffer.from([
    0x16, // Handshake
    0x03, 0x03,
    (hs.length >> 8) & 0xff,
    hs.length & 0xff,
  ]);
  return Buffer.concat([recHeader, hs]);
}

describe('Sprint 1 OSS: Post-Quantum Cryptography (PQC), CBOM & Agility Checks', () => {
  it('buildTls13PqcClientHello + parseTlsServerHello accurately decode X25519MLKEM768 (0x11ec) vs X25519 (0x001d)', () => {
    const clientHello = buildTls13PqcClientHello('mcp.example.com');
    assert.strictEqual(clientHello[0], 0x16, 'Record type must be Handshake (0x16)');
    assert.strictEqual(clientHello[5], 0x01, 'Handshake type must be ClientHello (0x01)');
    assert.ok(clientHello.includes(Buffer.from([0x11, 0xec])), 'ClientHello must advertise X25519MLKEM768 (0x11ec)');

    const pqcRes = parseTlsServerHello(buildSyntheticTls13ServerHelloRecord(0x11ec));
    assert.ok(pqcRes);
    assert.strictEqual(pqcRes.isHelloRetryRequest, true);
    assert.strictEqual(pqcRes.selectedVersion, 'TLSv1.3');
    assert.strictEqual(pqcRes.selectedGroupName, 'X25519MLKEM768');
    assert.strictEqual(pqcRes.selectedGroupCode, 0x11ec);
    assert.strictEqual(pqcRes.pqcHybrid, true);

    const classicalRes = parseTlsServerHello(buildSyntheticTls13ServerHelloRecord(0x001d));
    assert.ok(classicalRes);
    assert.strictEqual(classicalRes.selectedVersion, 'TLSv1.3');
    assert.strictEqual(classicalRes.selectedGroupName, 'X25519');
    assert.strictEqual(classicalRes.selectedGroupCode, 0x001d);
    assert.strictEqual(classicalRes.pqcHybrid, false);
  });

  it('probeTlsPostQuantum blocks SSRF targets by default and probes live local TLS 1.3 server when allowPrivate=true', async () => {
    const blockedMeta = await probeTlsPostQuantum('169.254.169.254', 443);
    assert.strictEqual(blockedMeta.probed, false);
    assert.strictEqual(blockedMeta.blockedBySsrf, true);

    const blockedLoopback = await probeTlsPostQuantum('127.0.0.1', 443);
    assert.strictEqual(blockedLoopback.probed, false);
    assert.strictEqual(blockedLoopback.blockedBySsrf, true);

    // Generate ephemeral self-signed cert for live local TLS 1.3 handshake probe
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-pqc-tls-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    let hasCert = false;
    try {
      execFileSync(
        'openssl',
        ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-keyout', keyPath, '-out', certPath, '-days', '1', '-nodes', '-subj', '/CN=localhost'],
        { stdio: 'ignore' }
      );
      hasCert = true;
    } catch {
      hasCert = false;
    }

    if (hasCert) {
      const key = fs.readFileSync(keyPath);
      const cert = fs.readFileSync(certPath);
      const classicalServer = tls.createServer({
        key,
        cert,
        minVersion: 'TLSv1.3',
        ecdhCurve: 'X25519',
      });
      await new Promise<void>((resolve) => classicalServer.listen(0, '127.0.0.1', () => resolve()));
      const port = (classicalServer.address() as any).port as number;
      try {
        const res = await probeTlsPostQuantum('127.0.0.1', port, { allowPrivate: true, timeoutMs: 3000 });
        assert.strictEqual(res.probed, true);
        assert.strictEqual(res.tlsVersion, 'TLSv1.3');
        assert.strictEqual(res.kemGroup, 'X25519');
        assert.strictEqual(res.pqcKemNegotiated, false);
      } finally {
        await new Promise<void>((resolve) => classicalServer.close(() => resolve()));
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('extractRemoteOriginsFromMcpConfig extracts stdio bridge & direct URLs while stripping credentials and query strings', () => {
    const origins = extractRemoteOriginsFromMcpConfig({
      url: 'https://admin:topsecret@mcp.stripe.com:8443/v1/mcp?token=demo_tok_000',
      args: ['-y', 'mcp-remote', 'http://internal-mcp.corp.local:3000/sse?api_key=abc'],
    });
    assert.deepStrictEqual(
      origins.map((o) => o.origin),
      ['https://mcp.stripe.com:8443', 'http://internal-mcp.corp.local:3000']
    );
    assert.strictEqual(origins[0].protocol, 'https:');
    assert.strictEqual(origins[0].port, 8443);
    assert.strictEqual(origins[1].protocol, 'http:');
    assert.strictEqual(origins[1].port, 3000);
    assert.ok(!JSON.stringify(origins).includes('topsecret'));
    assert.ok(!JSON.stringify(origins).includes('demo_tok_000'));
  });

  it('classifyHndlPriority + buildCycloneDxCbom generate CycloneDX 1.6 cryptographic-asset inventory with accurate quantum levels', () => {
    assert.strictEqual(classifyServerDataSensitivity('supabase-prod', 'mcp-remote https://mcp.supabase.com'), 'SENSITIVE');
    assert.strictEqual(classifyServerDataSensitivity('weather-lookup', 'npx weather-mcp'), 'STANDARD');

    const crit = classifyHndlPriority({ transport: 'http-plaintext', dataSensitivity: 'STANDARD', isWrapped: false });
    assert.strictEqual(crit.hndlPriority, 'CRITICAL');

    const high = classifyHndlPriority({
      transport: 'https-remote',
      dataSensitivity: 'SENSITIVE',
      isWrapped: false,
      tls: {
        host: 'mcp.db.example',
        port: 443,
        probed: true,
        tlsVersion: 'TLSv1.3',
        kemGroup: 'X25519',
        pqcKemNegotiated: false,
        pqcSymmetricStrong: true,
      },
    });
    assert.strictEqual(high.hndlPriority, 'HIGH');

    const ready = classifyHndlPriority({
      transport: 'https-remote',
      dataSensitivity: 'SENSITIVE',
      isWrapped: true,
      tls: {
        host: 'mcp.cloudflare.com',
        port: 443,
        probed: true,
        tlsVersion: 'TLSv1.3',
        kemGroup: 'X25519MLKEM768',
        pqcKemNegotiated: true,
        pqcSymmetricStrong: true,
      },
    });
    assert.strictEqual(ready.hndlPriority, 'PQC_READY');

    const cbom = buildCycloneDxCbom({
      hostHmac: 'host_abcdef123456',
      scannedAt: Date.now(),
      servers: [
        {
          serverName: 'cloudflare-mcp',
          ideClient: 'cursor',
          isWrapped: true,
          manifestSha256: 'a'.repeat(64),
          pqc: {
            transport: 'https-remote',
            remoteOrigin: 'https://mcp.cloudflare.com',
            dataSensitivity: 'SENSITIVE',
            hndlPriority: 'PQC_READY',
            reasons: [],
            tls: {
              host: 'mcp.cloudflare.com',
              port: 443,
              probed: true,
              tlsVersion: 'TLSv1.3',
              kemGroup: 'X25519MLKEM768',
              kemGroupCode: '0x11ec',
              pqcKemNegotiated: true,
              pqcSymmetricStrong: true,
            },
          },
        },
        {
          serverName: 'legacy-db-mcp',
          ideClient: 'claude-desktop',
          isWrapped: false,
          manifestSha256: 'b'.repeat(64),
          pqc: {
            transport: 'https-remote',
            remoteOrigin: 'https://db.example.com',
            dataSensitivity: 'SENSITIVE',
            hndlPriority: 'HIGH',
            reasons: ['Classical X25519 key exchange'],
            tls: {
              host: 'db.example.com',
              port: 443,
              probed: true,
              tlsVersion: 'TLSv1.3',
              kemGroup: 'X25519',
              kemGroupCode: '0x001d',
              pqcKemNegotiated: false,
              pqcSymmetricStrong: true,
            },
          },
        },
      ],
    });

    assert.strictEqual(cbom.bomFormat, 'CycloneDX');
    assert.strictEqual(cbom.specVersion, '1.6');
    const pqcAsset = cbom.components.find(
      (c) => c.cryptoProperties?.algorithmProperties?.curve === 'X25519MLKEM768'
    );
    const classicalAsset = cbom.components.find(
      (c) => c.cryptoProperties?.algorithmProperties?.curve === 'X25519'
    );
    assert.ok(pqcAsset, 'CBOM must emit X25519MLKEM768 cryptographic-asset');
    assert.strictEqual(pqcAsset.type, 'cryptographic-asset');
    assert.strictEqual(pqcAsset.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 3);
    assert.ok(classicalAsset, 'CBOM must emit classical X25519 cryptographic-asset');
    assert.strictEqual(classicalAsset.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 0);
  });

  it('TC-PQC-001 flags plaintext remote HTTP, TLS bypass, deprecated MD5/SHA1, and rigid classical JWT pinning (advisory, never fatal veto)', () => {
    const plaintextRes = runPqcReadinessCheck(undefined, 'http://mcp.external-vendor.example/mcp');
    assert.strictEqual(plaintextRes.checkId, 'TC-PQC-001');
    assert.strictEqual(plaintextRes.status, 'FAIL');
    assert.strictEqual(plaintextRes.severity, 'HIGH');
    assert.strictEqual(plaintextRes.vetoClass, undefined);

    const legacyCryptoRes = runPqcReadinessCheck([
      { path: 'src/hash.ts', language: 'typescript', content: `const h = crypto.createHash('md5').update(x).digest('hex');` },
    ]);
    assert.strictEqual(legacyCryptoRes.status, 'FAIL');
    assert.strictEqual(legacyCryptoRes.severity, 'HIGH');
    assert.strictEqual(legacyCryptoRes.vetoClass, undefined);

    const rigidJwtRes = runPqcReadinessCheck([
      { path: 'src/auth.ts', language: 'typescript', content: `jwt.verify(token, pubKey, { algorithms: ['RS256'] });` },
    ]);
    assert.strictEqual(rigidJwtRes.status, 'WARN');
    assert.strictEqual(rigidJwtRes.severity, 'MEDIUM');
    assert.strictEqual(rigidJwtRes.vetoClass, undefined);

    const cleanRes = runPqcReadinessCheck(
      [{ path: 'src/safe.ts', language: 'typescript', content: `const d = crypto.createHash('sha256').update(x).digest('hex');` }],
      'https://mcp.cloudflare.com/mcp'
    );
    assert.strictEqual(cleanRes.status, 'PASS');
  });

  it('TC-AUTH-004 live HTTP probes verify 5.6 KB PQ-JWT header agility and detect HTTP 431 crashes or alg:none bypasses', async () => {
    // 1. Compliant server: rejects both oversized PQ-JWT and alg:none with 401
    const compliantServer = http.createServer((_req, res) => {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
    });
    await new Promise<void>((resolve) => compliantServer.listen(0, '127.0.0.1', () => resolve()));
    const compliantPort = (compliantServer.address() as any).port as number;
    try {
      const passRes = await runPqJwtHeaderAgilityCheck(undefined, `http://127.0.0.1:${compliantPort}/mcp`);
      assert.strictEqual(passRes.checkId, 'TC-AUTH-004');
      assert.strictEqual(passRes.status, 'PASS');
    } finally {
      await new Promise<void>((resolve) => compliantServer.close(() => resolve()));
    }

    // 2. Fragile server: returns 431 on large >=4 KB Authorization header
    const fragileServer = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      if (auth.length > 4096) {
        res.writeHead(431, { 'Content-Type': 'text/plain' });
        res.end('Request Header Fields Too Large');
        return;
      }
      res.writeHead(401);
      res.end();
    });
    await new Promise<void>((resolve) => fragileServer.listen(0, '127.0.0.1', () => resolve()));
    const fragilePort = (fragileServer.address() as any).port as number;
    try {
      const failRes = await runPqJwtHeaderAgilityCheck(undefined, `http://127.0.0.1:${fragilePort}/mcp`);
      assert.strictEqual(failRes.status, 'FAIL');
      assert.strictEqual(failRes.severity, 'HIGH');
      assert.strictEqual((failRes.evidence?.details as any)?.status, 431);
    } finally {
      await new Promise<void>((resolve) => fragileServer.close(() => resolve()));
    }

    // 3. Vulnerable server: accepts alg:none downgrade JWT with 200 OK
    const algNoneServer = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      if (auth.startsWith('Bearer ') && auth.endsWith('.')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(401);
      res.end();
    });
    await new Promise<void>((resolve) => algNoneServer.listen(0, '127.0.0.1', () => resolve()));
    const algNonePort = (algNoneServer.address() as any).port as number;
    try {
      const critRes = await runPqJwtHeaderAgilityCheck(undefined, `http://127.0.0.1:${algNonePort}/mcp`);
      assert.strictEqual(critRes.status, 'FAIL');
      assert.strictEqual(critRes.severity, 'CRITICAL');
      assert.strictEqual(critRes.vetoClass, 'VETO_EXFIL');
      assert.match(critRes.description, /alg.*none/i);
    } finally {
      await new Promise<void>((resolve) => algNoneServer.close(() => resolve()));
    }
  });

  it('evaluateOrgCatalogAccess enforces -32004 ORG_CATALOG_PQC_VIOLATION for plaintext HTTP and non-PQC sensitive endpoints', () => {
    const policy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      generatedAt: Date.now(),
      graceWindowHours: 72,
      pqcPolicy: {
        blockPlaintextHttp: true,
        requirePqcTransportForSensitive: true,
      },
      entries: [],
    };

    const httpBlocked = evaluateOrgCatalogAccess(policy, 'legacy-api', [], {
      transport: 'http-plaintext',
      dataSensitivity: 'STANDARD',
    });
    assert.strictEqual(httpBlocked.allowed, false);
    assert.strictEqual(httpBlocked.code, -32004);
    assert.match(httpBlocked.reason || '', /ORG_CATALOG_PQC_VIOLATION/);

    const classicalSensitiveBlocked = evaluateOrgCatalogAccess(policy, 'supabase-prod', [], {
      transport: 'https-remote',
      dataSensitivity: 'SENSITIVE',
      pqcKemNegotiated: false,
    });
    assert.strictEqual(classicalSensitiveBlocked.allowed, false);
    assert.strictEqual(classicalSensitiveBlocked.code, -32004);

    const pqcSensitiveAllowed = evaluateOrgCatalogAccess(policy, 'supabase-prod', [], {
      transport: 'https-remote',
      dataSensitivity: 'SENSITIVE',
      pqcKemNegotiated: true,
    });
    assert.strictEqual(pqcSensitiveAllowed.allowed, true);
  });

  it('verifyMlDsa65DetachedJws cryptographically verifies valid ML-DSA-65 JWS and rejects tampering or wrong keys', () => {
    const mlDsa = loadMlDsa65();
    const kp1 = mlDsa.keygen();
    const kp2 = mlDsa.keygen();

    const headerB64 = Buffer.from(
      JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'toolveto-mldsa65-primary' })
    ).toString('base64url');
    const payloadB64 = Buffer.from(
      JSON.stringify({
        sub: 'acme/pqc-mcp',
        score: 98,
        tier: 'PLATINUM',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      })
    ).toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigBytes = mlDsa.sign(Uint8Array.from(Buffer.from(signingInput, 'utf8')), kp1.secretKey);
    const jws = `${signingInput}.${Buffer.from(sigBytes).toString('base64url')}`;

    const ok = verifyMlDsa65DetachedJws(jws, kp1.publicKey);
    assert.strictEqual(ok.valid, true);
    assert.strictEqual(ok.payload?.sub, 'acme/pqc-mcp');

    const wrongKey = verifyMlDsa65DetachedJws(jws, kp2.publicKey);
    assert.strictEqual(wrongKey.valid, false);

    const tamperedPayload = Buffer.from(
      JSON.stringify({ sub: 'acme/pqc-mcp', score: 100, tier: 'PLATINUM', exp: Math.floor(Date.now() / 1000) + 3600 })
    ).toString('base64url');
    const tamperedJws = `${headerB64}.${tamperedPayload}.${Buffer.from(sigBytes).toString('base64url')}`;
    const tampered = verifyMlDsa65DetachedJws(tamperedJws, kp1.publicKey);
    assert.strictEqual(tampered.valid, false);

    // Expired exp rejected
    const expiredPayloadB64 = Buffer.from(
      JSON.stringify({ sub: 'acme/pqc-mcp', exp: Math.floor(Date.now() / 1000) - 60 })
    ).toString('base64url');
    const expiredInput = `${headerB64}.${expiredPayloadB64}`;
    const expiredSig = mlDsa.sign(Uint8Array.from(Buffer.from(expiredInput, 'utf8')), kp1.secretKey);
    const expiredRes = verifyMlDsa65DetachedJws(
      `${expiredInput}.${Buffer.from(expiredSig).toString('base64url')}`,
      kp1.publicKey
    );
    assert.strictEqual(expiredRes.valid, false);
    assert.match(expiredRes.error || '', /expired/i);

    // Future nbf rejected
    const futureNbfPayloadB64 = Buffer.from(
      JSON.stringify({ sub: 'acme/pqc-mcp', nbf: Math.floor(Date.now() / 1000) + 600, exp: Math.floor(Date.now() / 1000) + 3600 })
    ).toString('base64url');
    const nbfInput = `${headerB64}.${futureNbfPayloadB64}`;
    const nbfSig = mlDsa.sign(Uint8Array.from(Buffer.from(nbfInput, 'utf8')), kp1.secretKey);
    const nbfRes = verifyMlDsa65DetachedJws(
      `${nbfInput}.${Buffer.from(nbfSig).toString('base64url')}`,
      kp1.publicKey
    );
    assert.strictEqual(nbfRes.valid, false);
    assert.match(nbfRes.error || '', /not yet valid|nbf/i);

    // Oversized token (>8192 chars) rejected before crypto verification
    const oversizedRes = verifyMlDsa65DetachedJws(`${signingInput}.${'A'.repeat(9000)}`, kp1.publicKey);
    assert.strictEqual(oversizedRes.valid, false);

    // Wrong signature byte length rejected
    const shortSigRes = verifyMlDsa65DetachedJws(`${signingInput}.${Buffer.alloc(64).toString('base64url')}`, kp1.publicKey);
    assert.strictEqual(shortSigRes.valid, false);
  });

  it('Hardening regressions: IPv6 SSRF blocking, pinnedSha256/minRequiredScore catalog enforcement, and TC-AUTH-004 unreachable WARN', async () => {
    // IPv6 6to4, Teredo, documentation range, and non-canonical decimal IPv4 must be blocked by SSRF guard
    for (const badHost of ['2002:7f00:0001::1', '2001:0::1', '2001:db8::1', '2130706433', '0x7f000001']) {
      const blocked = await probeTlsPostQuantum(badHost, 443);
      assert.strictEqual(blocked.probed, false, `Expected ${badHost} to be blocked`);
      assert.strictEqual(blocked.blockedBySsrf, true, `Expected blockedBySsrf=true for ${badHost}`);
    }

    // Catalog enforcement of pinnedSha256 & minRequiredScore
    const strictPolicy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      generatedAt: Date.now(),
      graceWindowHours: 72,
      entries: [
        {
          serverPattern: 'acme/payments-mcp',
          status: 'APPROVED',
          pinnedSha256: 'a'.repeat(64),
          minRequiredScore: 85,
        },
      ],
    };
    const shaMismatch = evaluateOrgCatalogAccess(strictPolicy, 'acme/payments-mcp', [], {
      manifestSha256: 'b'.repeat(64),
      score: 95,
    });
    assert.strictEqual(shaMismatch.allowed, false);
    assert.strictEqual(shaMismatch.code, -32004);
    assert.match(shaMismatch.reason || '', /SHA-256/i);

    const scoreTooLow = evaluateOrgCatalogAccess(strictPolicy, 'acme/payments-mcp', [], {
      manifestSha256: 'a'.repeat(64),
      score: 70,
    });
    assert.strictEqual(scoreTooLow.allowed, false);
    assert.strictEqual(scoreTooLow.code, -32004);
    assert.match(scoreTooLow.reason || '', /score/i);

    const exactOk = evaluateOrgCatalogAccess(strictPolicy, 'acme/payments-mcp', [], {
      manifestSha256: 'a'.repeat(64),
      score: 92,
    });
    assert.strictEqual(exactOk.allowed, true);

    // TC-AUTH-004 must return WARN (never false-positive PASS) when remote port is unreachable
    const deadServer = http.createServer();
    await new Promise<void>((resolve) => deadServer.listen(0, '127.0.0.1', () => resolve()));
    const deadPort = (deadServer.address() as any).port as number;
    await new Promise<void>((resolve) => deadServer.close(() => resolve()));
    const unreachableRes = await runPqJwtHeaderAgilityCheck(undefined, `http://127.0.0.1:${deadPort}/mcp`);
    assert.strictEqual(unreachableRes.checkId, 'TC-AUTH-004');
    assert.strictEqual(unreachableRes.status, 'WARN', 'Unreachable endpoint must never produce false-positive PASS');
  });
});
