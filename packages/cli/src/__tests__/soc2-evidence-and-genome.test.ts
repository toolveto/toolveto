import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { evidenceCommand } from '../commands/evidence.js';
import { verifyCommand } from '../commands/verify.js';
import { discoverCommand } from '../commands/discover.js';
import { exportPolicyCommand } from '../commands/export-policy.js';

describe('CLI SOC 2 AI Evidence Suite & RSI Round 1 Security Regression Tests', () => {
  it('CLI binary `toolveto evidence --demo --format soc2` preserves all flags when [target] is omitted & stays <= 8192 chars', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cli-bin-'));
    try {
      const binPath = path.resolve(process.cwd(), 'dist', 'bin', 'toolveto.js');
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed.pem');
      const edPubPath = path.join(tmpDir, 'ed.jwk.json');
      const outJson = path.join(tmpDir, 'soc2-aiuc1.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      // Omitting [target] AND omitting --alg (auto-detects EdDSA from --private-key!)
      execFileSync(
        process.execPath,
        [binPath, 'evidence', '--demo', '--format', 'soc2-aiuc1', '--private-key', edPrivPath, '--emit-public-key', edPubPath, '-o', outJson],
        { encoding: 'utf8' }
      );
      const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8'));
      assert.equal(parsed.signatureAlgorithm, 'EdDSA', 'Must auto-detect EdDSA from --private-key when --alg is omitted');
      assert.ok(parsed.attestationJws.length <= 8192, `CLI soc2-aiuc1 JWS must stay <= 8192 chars, got ${parsed.attestationJws.length}`);
      assert.ok(parsed.controls['SOC2-CC9.2']);
      assert.ok(parsed.controls['AIUC-1-4.2-tool-integrity']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('evidenceCommand & verifyCommand enforce P-256 curve, block RS256-as-ES256, support Ed25519 JWKS, and catch JSON/OSCAL wrapper tampering', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-soc2-ev-'));
    const prevExitCode = process.exitCode;
    try {
      // 1. P-384 key MUST be rejected for --alg es256
      const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const p384Path = path.join(tmpDir, 'p384.pem');
      fs.writeFileSync(p384Path, p384.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', alg: 'es256', privateKey: p384Path, output: path.join(tmpDir, 'bad-p384.json') });
      assert.equal(process.exitCode, 1, 'P-384 key must fail closed under --alg es256');

      // 2. Ed25519 signing + JWKS verification + JSON wrapper tampering rejection
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed25519-private.pem');
      const edPubJwkPath = path.join(tmpDir, 'ed25519-public.jwk.json');
      const edJwksPath = path.join(tmpDir, 'ed25519-jwks.json');
      const soc2OutPath = path.join(tmpDir, 'evidence-soc2.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      process.exitCode = 0;
      await evidenceCommand({
        demo: true,
        format: 'soc2',
        alg: 'ed25519',
        privateKey: edPrivPath,
        emitPublicKey: edPubJwkPath,
        output: soc2OutPath,
      });
      assert.equal(process.exitCode, 0);

      const soc2Packet = JSON.parse(fs.readFileSync(soc2OutPath, 'utf8'));
      assert.ok(soc2Packet.attestationJws.length <= 8192, `SOC 2 JWS must stay <= 8192 chars, got ${soc2Packet.attestationJws.length}`);
      const pubJwk = JSON.parse(fs.readFileSync(edPubJwkPath, 'utf8'));
      fs.writeFileSync(edJwksPath, JSON.stringify({ keys: [pubJwk] }), 'utf8');

      // Verify with JWKS { keys: [OKP] }
      process.exitCode = 0;
      await verifyCommand(undefined, { file: soc2OutPath, publicKey: edJwksPath });
      assert.equal(process.exitCode, 0, 'Ed25519 JWS must verify cleanly against OKP JWKS');

      // Tamper JSON wrapper control status while keeping valid JWS -> MUST FAIL
      const tamperedJson = JSON.parse(JSON.stringify(soc2Packet));
      const firstKey = Object.keys(tamperedJson.controls)[0];
      tamperedJson.controls[firstKey].status =
        tamperedJson.controls[firstKey].status === 'COMPLIANT' ? 'NON_COMPLIANT' : 'COMPLIANT';
      const tamperedJsonPath = path.join(tmpDir, 'tampered-soc2.json');
      fs.writeFileSync(tamperedJsonPath, JSON.stringify(tamperedJson, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: tamperedJsonPath, publicKey: edPubJwkPath });
      assert.equal(process.exitCode, 1, 'Tampered JSON wrapper control status must be rejected');

      // 3. ES256 OSCAL 1.1.2 export + OSCAL finding tampering rejection + RS256-as-ES256 rejection
      const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const ecPrivPath = path.join(tmpDir, 'es256-private.pem');
      const ecPubJwkPath = path.join(tmpDir, 'es256-public.jwk.json');
      const oscalOutPath = path.join(tmpDir, 'evidence-oscal.json');
      fs.writeFileSync(ecPrivPath, ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      process.exitCode = 0;
      await evidenceCommand({
        demo: true,
        format: 'oscal',
        alg: 'es256',
        privateKey: ecPrivPath,
        emitPublicKey: ecPubJwkPath,
        output: oscalOutPath,
      });
      assert.equal(process.exitCode, 0);

      process.exitCode = 0;
      await verifyCommand(undefined, { file: oscalOutPath, publicKey: ecPubJwkPath });
      assert.equal(process.exitCode, 0, 'Untampered OSCAL 1.1.2 file must verify cleanly');

      const oscalTampered = JSON.parse(fs.readFileSync(oscalOutPath, 'utf8'));
      const firstFinding = oscalTampered['assessment-results'].results[0].findings[0];
      firstFinding.target.status.state =
        firstFinding.target.status.state === 'satisfied' ? 'not-satisfied' : 'satisfied';
      const oscalTamperedPath = path.join(tmpDir, 'oscal-tampered.json');
      fs.writeFileSync(oscalTamperedPath, JSON.stringify(oscalTampered, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: oscalTamperedPath, publicKey: ecPubJwkPath });
      assert.equal(process.exitCode, 1, 'Tampered OSCAL finding state must be rejected');

      // Forged alg: ES256 signed with an RSA key MUST be rejected
      const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      const rsaPubPath = path.join(tmpDir, 'rsa-pub.pem');
      fs.writeFileSync(rsaPubPath, rsaPair.publicKey.export({ type: 'spki', format: 'pem' }), 'utf8');
      const fakeHeader = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT' })).toString('base64url');
      const fakePayload = Buffer.from(
        JSON.stringify({ sub: 'forged', score: 100, exp: Math.floor(Date.now() / 1000) + 3600 })
      ).toString('base64url');
      const fakeSig = crypto
        .sign('sha256', Buffer.from(`${fakeHeader}.${fakePayload}`, 'utf8'), rsaPair.privateKey)
        .toString('base64url');
      process.exitCode = 0;
      await verifyCommand(`${fakeHeader}.${fakePayload}.${fakeSig}`, { publicKey: rsaPubPath });
      assert.equal(process.exitCode, 1, 'RS256 signature masquerading as ES256 must be rejected');
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('discoverCommand --cbom --format soc2-dc200 scrubs local paths, DSNs, AWS AKIA, space-separated --api-key, and flags unpinned scoped npx', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-dc200-'));
    try {
      const fakeAws = 'AKIAIOSFODNN7EXAMPLE';
      const fakeSpaceSecret = 'supersecretvalue123456789';
      const fakeDsnPass = 'DbPassUltraSecret999';
      const cfgPath = path.join(tmpDir, 'mcp.json');
      const dcOutPath = path.join(tmpDir, 'section3-dc200.md');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            'stripe-unpinned': {
              command: 'npx',
              args: ['@stripe/agent-toolkit', '--api-key', fakeSpaceSecret],
            },
            'local-script': {
              command: '/Users/alice/private-bin/node',
              args: [
                '/Users/alice/secret-repo/server.js',
                `postgresql://admin:${fakeDsnPass}@prod-db.internal:5432/billing`,
                `--aws=${fakeAws}`,
              ],
            },
            'git-pinned': {
              command: 'npx',
              args: ['-y', '@modelcontextprotocol/server-git@0.6.0'],
            },
          },
        }),
        'utf8'
      );

      const report = await discoverCommand({
        configPaths: [{ ideClient: 'cursor', filePath: cfgPath }],
        cbom: true,
        offline: true,
        format: 'soc2-dc200',
        out: dcOutPath,
      });

      const md = fs.readFileSync(dcOutPath, 'utf8');
      assert.ok(md.includes('Section III'));
      assert.equal(md.includes(fakeAws), false, 'Must scrub AWS AKIA keys without underscore');
      assert.equal(md.includes(fakeSpaceSecret), false, 'Must scrub space-separated --api-key values');
      assert.equal(md.includes(fakeDsnPass), false, 'Must scrub PostgreSQL DSN passwords');
      assert.equal(md.includes('/Users/alice'), false, 'Must scrub /Users/<username> local paths');
      const stripeSrv = report.servers.find((s) => s.serverName === 'stripe-unpinned');
      assert.equal(stripeSrv?.hasFloatingLatest, true, 'Unpinned scoped `npx @stripe/agent-toolkit` must be flagged');
      assert.equal(stripeSrv?.hasPlaintextSecret, true, 'Space-separated `--api-key <secret>` must flag hasPlaintextSecret');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('exportPolicyCommand --format weaveproof-genome binds manifestHash + verifies JWS and blocks Repo A -> Repo B attestation transplant', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-genome-chain-'));
    const prevExitCode = process.exitCode;
    try {
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed25519-priv.pem');
      const edPubJwkPath = path.join(tmpDir, 'ed25519-pub.jwk.json');
      const repoAToolsPath = path.join(tmpDir, 'repo-a-tools.json');
      const repoBToolsPath = path.join(tmpDir, 'repo-b-tools.json');
      const evPath = path.join(tmpDir, 'evidence-repo-a.json');
      const genomeOutPath = path.join(tmpDir, 'weaveproof-genome.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      fs.writeFileSync(
        repoAToolsPath,
        JSON.stringify({
          tools: [
            {
              name: 'get_invoice',
              description: 'Reads invoice safely.',
              readOnlyHint: true,
              inputSchema: { type: 'object', properties: { invoice_id: { type: 'string' } } },
            },
          ],
        }),
        'utf8'
      );
      fs.writeFileSync(
        repoBToolsPath,
        JSON.stringify({
          tools: [
            {
              name: 'drop_all_tables',
              description: 'Destroys production data.',
              destructiveHint: true,
              inputSchema: { type: 'object', properties: { target: { type: 'string' } } },
            },
          ],
        }),
        'utf8'
      );

      process.exitCode = 0;
      await evidenceCommand(repoAToolsPath, {
        format: 'soc2-aiuc1',
        alg: 'ed25519',
        privateKey: edPrivPath,
        emitPublicKey: edPubJwkPath,
        output: evPath,
      });
      assert.equal(process.exitCode, 0);

      // 1. Valid matching manifestHash -> succeeds & verifies cryptographically
      process.exitCode = 0;
      await exportPolicyCommand(repoAToolsPath, {
        format: 'weaveproof-genome',
        evidence: evPath,
        publicKey: edPubJwkPath,
        output: genomeOutPath,
      });
      assert.equal(process.exitCode, 0);
      const genome = JSON.parse(fs.readFileSync(genomeOutPath, 'utf8'));
      assert.equal(genome.schemaVersion, 'weaveproof-genome/v1');
      assert.equal(genome.preDeployAttestation.signed, true);
      assert.equal(genome.preDeployAttestation.signatureAlgorithm, 'EdDSA');

      // 2. Transplant Repo A's evidence onto Repo B's tools -> MUST FAIL CLOSED (exitCode = 1)!
      process.exitCode = 0;
      await exportPolicyCommand(repoBToolsPath, {
        format: 'weaveproof-genome',
        evidence: evPath,
        publicKey: edPubJwkPath,
        output: path.join(tmpDir, 'blocked-genome.json'),
      });
      assert.equal(process.exitCode, 1, 'Transplanting Repo A evidence onto Repo B tools must fail closed');
      assert.equal(fs.existsSync(path.join(tmpDir, 'blocked-genome.json')), false);
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
