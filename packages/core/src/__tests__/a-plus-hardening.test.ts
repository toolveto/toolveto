import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  computeCatalogPolicyDigest,
  evaluateOrgCatalogAccess,
  loadMlDsa65,
  OrgCatalogPolicyClient,
  type OrgCatalogPolicyDocument,
  verifyMlDsa65DetachedJws,
  verifySignedCatalogPolicyBundle,
} from '../index.js';

function signEs256Jws(payload: Record<string, unknown>, privateKey: crypto.KeyObject): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'test-es256' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${headerB64}.${payloadB64}.${sig.toString('base64url')}`;
}

function signMlDsa65Jws(payload: Record<string, unknown>, secretKey: Uint8Array): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'test-pqc' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = loadMlDsa65().sign(new Uint8Array(Buffer.from(`${headerB64}.${payloadB64}`, 'utf8')), secretKey);
  return `${headerB64}.${payloadB64}.${Buffer.from(sig).toString('base64url')}`;
}

describe('Phase 1 A+ Hardening — Compact ML-DSA-65 Catalog JWS, Policy File Integrity & VPC Controls', () => {
  it('verifies a compact ML-DSA-65 + ES256 catalog policy bundle with 100 entries well under the 8192-char JWS cap and rejects tampering', () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pqc = loadMlDsa65().keygen(crypto.randomBytes(32));

    const entries = Array.from({ length: 100 }, (_, i) => ({
      serverPattern: `@acme-corp/mcp-server-${String(i).padStart(3, '0')}`,
      status: i % 10 === 0 ? ('QUARANTINED' as const) : ('APPROVED' as const),
      reason: `Enterprise governance rule #${i}`,
    }));
    const policy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      tenantId: 'cus_enterprise_100',
      generatedAt: Date.now(),
      graceWindowHours: 72,
      pqcPolicy: {
        blockPlaintextHttp: true,
        requirePqcTransportForSensitive: true,
      },
      entries,
    };

    const policyDigest = computeCatalogPolicyDigest(policy);
    const compactClaims = {
      typ: 'toolveto-org-catalog/v2',
      tenantId: policy.tenantId,
      policyDigest,
      pqcPolicy: policy.pqcPolicy,
      entryCount: entries.length,
      graceWindowHours: 72,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    const signatureJws = signEs256Jws(compactClaims, ec.privateKey);
    const pqcSignatureJws = signMlDsa65Jws(compactClaims, pqc.secretKey);

    assert.ok(
      pqcSignatureJws.length < 5200,
      `Compact ML-DSA-65 catalog JWS must stay well under 8192 chars even with 100 entries, got ${pqcSignatureJws.length}`
    );

    const verified = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws,
      pqcSignatureJws,
      es256Key: ec.publicKey,
      mlDsa65Pub: pqc.publicKey,
      requirePqc: true,
    });
    assert.equal(verified.valid, true, `Expected 100-entry compact bundle to verify: ${verified.error}`);

    // Tampering with even one entry MUST invalidate the policyDigest commitment
    const tamperedPolicy: OrgCatalogPolicyDocument = {
      ...policy,
      entries: entries.map((e, idx) => (idx === 0 ? { ...e, status: 'APPROVED' } : e)),
    };
    const tamperedRes = verifySignedCatalogPolicyBundle({
      policy: tamperedPolicy,
      signatureJws,
      pqcSignatureJws,
      es256Key: ec.publicKey,
      mlDsa65Pub: pqc.publicKey,
      requirePqc: true,
    });
    assert.equal(tamperedRes.valid, false, 'Tampering with catalog entries must fail policyDigest verification');
  });

  it('rejects tampered signed --policy-file bundles on OrgCatalogPolicyClient construction and accepts valid signed bundles', () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pqc = loadMlDsa65().keygen(crypto.randomBytes(32));
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cat-file-'));

    try {
      const policy: OrgCatalogPolicyDocument = {
        schemaVersion: 'toolveto-org-catalog/v1',
        tenantId: 'cus_file_test',
        generatedAt: Date.now(),
        graceWindowHours: 72,
        entries: [{ serverPattern: 'evil-mcp', status: 'BLOCKED', reason: 'CISO kill switch' }],
      };
      const compactClaims = {
        typ: 'toolveto-org-catalog/v2',
        tenantId: policy.tenantId,
        policyDigest: computeCatalogPolicyDigest(policy),
        entryCount: 1,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      };
      const signatureJws = signEs256Jws(compactClaims, ec.privateKey);
      const pqcSignatureJws = signMlDsa65Jws(compactClaims, pqc.secretKey);

      const validFile = path.join(tmpDir, 'valid-policy.json');
      fs.writeFileSync(validFile, JSON.stringify({ policy, signatureJws, pqcSignatureJws }), 'utf8');

      const okClient = new OrgCatalogPolicyClient({
        policyFile: validFile,
        es256PublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        mlDsa65PublicKeyB64Url: Buffer.from(pqc.publicKey).toString('base64url'),
      });
      assert.equal(okClient.evaluate('evil-mcp').allowed, false);

      // Tamper with entries on disk while keeping signatures
      const tamperedFile = path.join(tmpDir, 'tampered-policy.json');
      fs.writeFileSync(
        tamperedFile,
        JSON.stringify({
          policy: { ...policy, entries: [{ serverPattern: 'evil-mcp', status: 'APPROVED' }] },
          signatureJws,
          pqcSignatureJws,
        }),
        'utf8'
      );
      assert.throws(
        () =>
          new OrgCatalogPolicyClient({
            policyFile: tamperedFile,
            es256PublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
            mlDsa65PublicKeyB64Url: Buffer.from(pqc.publicKey).toString('base64url'),
          }),
        /signature verification failed/i
      );

      // Unsigned file must fail when requireSignedPolicyFile is true
      const unsignedFile = path.join(tmpDir, 'unsigned-policy.json');
      fs.writeFileSync(unsignedFile, JSON.stringify({ policy }), 'utf8');
      assert.throws(
        () =>
          new OrgCatalogPolicyClient({
            policyFile: unsignedFile,
            requireSignedPolicyFile: true,
          }),
        /signature verification failed/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('surfaces explicit lastSyncError when SSRF guard blocks private VPC control plane URL by default', async () => {
    const client = new OrgCatalogPolicyClient({
      apiUrl: 'https://control-plane.corp.internal',
      licenseKey: 'tv_live_test_key',
    });
    await client.syncNow();
    const err = client.getLastSyncError();
    assert.ok(err && err.includes('TOOLVETO_ALLOW_PRIVATE_CLOUD_URL'), `Expected VPC opt-in guidance, got: ${err}`);
  });

  it('verifyMlDsa65DetachedJws distinguishes expired token cleanly with ignoreExpiry vs default fail-closed', () => {
    const pqc = loadMlDsa65().keygen(crypto.randomBytes(32));
    const expiredToken = signMlDsa65Jws(
      { sub: 'acme/mcp', score: 95, iat: 1_700_000_000, exp: 1_700_000_060 },
      pqc.secretKey
    );
    const strictRes = verifyMlDsa65DetachedJws(expiredToken, pqc.publicKey);
    assert.equal(strictRes.valid, false);
    assert.match(strictRes.error || '', /expired/i);

    const sigOnlyRes = verifyMlDsa65DetachedJws(expiredToken, pqc.publicKey, { allowNoExp: true, ignoreExpiry: true });
    assert.equal(sigOnlyRes.valid, true);
  });

  it('[Round 2 P1-6] rejects mutated pqcPolicy on signed bundle, requires numeric exp on ES256 & ML-DSA-65, and uses 64-hex canonical digest', () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pqc = loadMlDsa65().keygen(crypto.randomBytes(32));

    const policy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      tenantId: 'cus_pqc_strict',
      generatedAt: 1790000000000,
      graceWindowHours: 72,
      pqcPolicy: {
        blockPlaintextHttp: true,
        requirePqcTransportForSensitive: true,
      },
      entries: [{ serverPattern: 'payments-mcp', status: 'APPROVED' }],
    };

    const digest = computeCatalogPolicyDigest(policy);
    assert.match(digest, /^[0-9a-f]{64}$/, 'policyDigest must be full 256-bit (64-hex-char) SHA-256');

    // RFC 8785 key-order invariance
    const reordered: OrgCatalogPolicyDocument = {
      entries: [{ status: 'APPROVED', serverPattern: 'payments-mcp' }],
      pqcPolicy: {
        requirePqcTransportForSensitive: true,
        blockPlaintextHttp: true,
      },
      graceWindowHours: 72,
      generatedAt: 1790000000000,
      tenantId: 'cus_pqc_strict',
      schemaVersion: 'toolveto-org-catalog/v1',
    };
    assert.equal(computeCatalogPolicyDigest(reordered), digest, 'RFC 8785 canonical digest must be key-order invariant');

    const nowSec = Math.floor(Date.now() / 1000);
    const validClaims = {
      typ: 'toolveto-org-catalog/v2',
      tenantId: policy.tenantId,
      policyDigest: digest,
      pqcPolicy: policy.pqcPolicy,
      entryCount: 1,
      iat: nowSec,
      exp: nowSec + 3600,
    };
    const sigEs256 = signEs256Jws(validClaims, ec.privateKey);
    const sigPqc = signMlDsa65Jws(validClaims, pqc.secretKey);

    // Mutating pqcPolicy MUST fail verification (no legacy pqcPolicy-omitting fallback bypass)
    const downgradedPolicy: OrgCatalogPolicyDocument = {
      ...policy,
      pqcPolicy: { blockPlaintextHttp: false, requirePqcTransportForSensitive: false },
    };
    const downgradedRes = verifySignedCatalogPolicyBundle({
      policy: downgradedPolicy,
      signatureJws: sigEs256,
      pqcSignatureJws: sigPqc,
      es256Key: ec.publicKey,
      mlDsa65Pub: pqc.publicKey,
      requirePqc: true,
    });
    assert.equal(downgradedRes.valid, false, 'Mutated pqcPolicy must be rejected');

    // Missing exp on ES256 or ML-DSA-65 must fail closed
    const noExpClaims = {
      typ: 'toolveto-org-catalog/v2',
      tenantId: policy.tenantId,
      policyDigest: digest,
      iat: nowSec,
    };
    const noExpEs256Res = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws: signEs256Jws(noExpClaims, ec.privateKey),
      es256Key: ec.publicKey,
      mlDsa65Pub: null,
      requirePqc: false,
    });
    assert.equal(noExpEs256Res.valid, false, 'ES256 catalog JWS missing exp must be rejected');

    const noExpPqcRes = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws: sigEs256,
      pqcSignatureJws: signMlDsa65Jws(noExpClaims, pqc.secretKey),
      es256Key: ec.publicKey,
      mlDsa65Pub: pqc.publicKey,
      requirePqc: true,
    });
    assert.equal(noExpPqcRes.valid, false, 'ML-DSA-65 catalog JWS missing exp must be rejected');
  });

  it('[Round 2 P1-6] verifySignedCatalogPolicyBundle resolves rotated ES256 and ML-DSA-65 JWKS keys by kid and rejects unknown kids', () => {
    const ecOld = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecNew = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pqcOld = loadMlDsa65().keygen(crypto.randomBytes(32));
    const pqcNew = loadMlDsa65().keygen(crypto.randomBytes(32));

    const policy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      tenantId: 'cus_jwks_rot',
      generatedAt: Date.now(),
      graceWindowHours: 72,
      pqcPolicy: { blockPlaintextHttp: true, requirePqcTransportForSensitive: false },
      entries: [{ serverPattern: 'blocked-mcp', status: 'BLOCKED', reason: 'Rotated key test' }],
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const claims = {
      typ: 'toolveto-org-catalog/v2',
      tenantId: policy.tenantId,
      policyDigest: computeCatalogPolicyDigest(policy),
      pqcPolicy: policy.pqcPolicy,
      entryCount: 1,
      iat: nowSec,
      exp: nowSec + 3600,
    };

    const signEs = (kid: string, priv: crypto.KeyObject): string => {
      const h = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })).toString('base64url');
      const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const s = crypto.sign('sha256', Buffer.from(`${h}.${p}`, 'utf8'), { key: priv, dsaEncoding: 'ieee-p1363' });
      return `${h}.${p}.${s.toString('base64url')}`;
    };
    const signPqc = (kid: string, sk: Uint8Array): string => {
      const h = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT', kid })).toString('base64url');
      const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const s = loadMlDsa65().sign(new Uint8Array(Buffer.from(`${h}.${p}`, 'utf8')), sk);
      return `${h}.${p}.${Buffer.from(s).toString('base64url')}`;
    };

    const es256KeysByKid = new Map<string, crypto.KeyObject>([
      ['es256-k1', ecOld.publicKey],
      ['es256-k2', ecNew.publicKey],
    ]);
    const mlDsa65KeysByKid = new Map<string, Uint8Array>([
      ['pqc-k1', pqcOld.publicKey],
      ['pqc-k2', pqcNew.publicKey],
    ]);

    // Signed with rotated SECOND keys (es256-k2 + pqc-k2) while default fallback points to OLD keys!
    const rotatedOk = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws: signEs('es256-k2', ecNew.privateKey),
      pqcSignatureJws: signPqc('pqc-k2', pqcNew.secretKey),
      es256Key: ecOld.publicKey,
      mlDsa65Pub: pqcOld.publicKey,
      es256KeysByKid,
      mlDsa65KeysByKid,
      requirePqc: true,
    });
    assert.equal(rotatedOk.valid, true, `Expected rotated kid keys to verify: ${rotatedOk.error}`);

    // Unknown kid with mismatched signature MUST fail closed
    const unknownKidRes = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws: signEs('es256-unknown', ecNew.privateKey),
      pqcSignatureJws: signPqc('pqc-k2', pqcNew.secretKey),
      es256Key: ecOld.publicKey,
      mlDsa65Pub: pqcOld.publicKey,
      es256KeysByKid,
      mlDsa65KeysByKid,
      requirePqc: true,
    });
    assert.equal(unknownKidRes.valid, false, 'Unknown kid signed by unpinned key must fail closed');
  });

  it('[RSI-R1] anchors glob patterns in evaluateOrgCatalogAccess so stripe/* cannot approve evil/not-stripe/pwn', () => {
    const policy: OrgCatalogPolicyDocument = {
      schemaVersion: 'toolveto-org-catalog/v1',
      tenantId: 'cus_glob_strict',
      generatedAt: 1790000000000,
      graceWindowHours: 72,
      entries: [{ serverPattern: 'stripe/*', status: 'APPROVED' }],
    };

    const legit = evaluateOrgCatalogAccess(policy, 'stripe/agent-toolkit');
    assert.equal(legit.allowed, true, 'Legitimate prefix stripe/agent-toolkit must match stripe/*');
    assert.equal(legit.status, 'APPROVED');
    assert.equal(legit.matchedPattern, 'stripe/*');

    const spoofedPrefix = evaluateOrgCatalogAccess(policy, 'evil/not-stripe/pwn');
    assert.notEqual(spoofedPrefix.status, 'APPROVED', 'Prefix-spoofed evil/not-stripe/pwn must NOT match stripe/*');
    assert.equal(spoofedPrefix.matchedPattern, undefined);

    const spoofedExactPrefix = evaluateOrgCatalogAccess(policy, 'attacker/stripe/pwn');
    assert.notEqual(spoofedExactPrefix.status, 'APPROVED', 'Leading-segment spoof attacker/stripe/pwn must NOT match stripe/*');
    assert.equal(spoofedExactPrefix.matchedPattern, undefined);
  });
});
