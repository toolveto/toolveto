import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { evidenceCommand } from '../commands/evidence.js';
import { verifyCommand } from '../commands/verify.js';
import { discoverCommand } from '../commands/discover.js';
import { exportPolicyCommand } from '../commands/export-policy.js';

describe('CLI SOC 2 AI Evidence Suite: --format soc2/soc2-aiuc1/oscal, Ed25519/ES256 signing, discover --format soc2-dc200 & WeaveProof Genome chain', () => {
  it('evidenceCommand generates SOC 2, SOC2+AIUC1, and OSCAL 1.1.2 packets signed with Ed25519 & ES256 and verified via verifyCommand', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-soc2-ev-'));
    const prevExitCode = process.exitCode;
    try {
      // 1. Ed25519 asymmetric signing + public key JWK export + verifyCommand roundtrip
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed25519-private.pem');
      const edPubJwkPath = path.join(tmpDir, 'ed25519-public.jwk.json');
      const soc2OutPath = path.join(tmpDir, 'evidence-soc2.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      await evidenceCommand({
        demo: true,
        format: 'soc2',
        alg: 'ed25519',
        privateKey: edPrivPath,
        emitPublicKey: edPubJwkPath,
        output: soc2OutPath,
      });

      const soc2Packet = JSON.parse(fs.readFileSync(soc2OutPath, 'utf8'));
      assert.equal(soc2Packet.signatureAlgorithm, 'EdDSA');
      assert.ok(soc2Packet.attestationJws && soc2Packet.attestationJws.split('.').length === 3);
      assert.ok(soc2Packet.publicKeyJwk && soc2Packet.publicKeyJwk.kty === 'OKP');
      assert.ok(soc2Packet.controls['SOC2-CC6.1'], 'SOC 2 packet must contain SOC2-CC6.1');
      assert.ok(soc2Packet.controls['SOC2-CC8.1'], 'SOC 2 packet must contain SOC2-CC8.1');
      assert.ok(soc2Packet.controls['SOC2-CC9.2'], 'SOC 2 packet must contain SOC2-CC9.2');
      assert.ok(soc2Packet.controls['SOC2-PI1.4'], 'SOC 2 packet must contain SOC2-PI1.4');
      assert.ok(soc2Packet.controls['SOC2-C1.1'], 'SOC 2 packet must contain SOC2-C1.1');
      assert.equal(fs.existsSync(edPubJwkPath), true);

      process.exitCode = 0;
      await verifyCommand(soc2Packet.attestationJws, { publicKey: edPubJwkPath });
      assert.equal(process.exitCode, 0, 'Ed25519 JWS must verify cleanly with emitted public JWK');

      // Tamper detection check
      const parts = String(soc2Packet.attestationJws).split('.');
      const tamperedPayload = Buffer.from(JSON.stringify({ sub: 'tampered', score: 100 })).toString('base64url');
      const tamperedJws = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
      process.exitCode = 0;
      await verifyCommand(tamperedJws, { publicKey: edPubJwkPath });
      assert.equal(process.exitCode, 1, 'Tampered Ed25519 JWS must set process.exitCode = 1');

      // 2. ES256 asymmetric signing + soc2-aiuc1 combined format + OSCAL 1.1.2 export
      const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const ecPrivPath = path.join(tmpDir, 'es256-private.pem');
      const ecPubJwkPath = path.join(tmpDir, 'es256-public.jwk.json');
      const combinedOutPath = path.join(tmpDir, 'evidence-soc2-aiuc1.json');
      const oscalOutPath = path.join(tmpDir, 'evidence-oscal.json');
      fs.writeFileSync(ecPrivPath, ecPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      await evidenceCommand({
        demo: true,
        format: 'soc2-aiuc1',
        alg: 'es256',
        privateKey: ecPrivPath,
        emitPublicKey: ecPubJwkPath,
        output: combinedOutPath,
      });
      const combinedPacket = JSON.parse(fs.readFileSync(combinedOutPath, 'utf8'));
      assert.equal(combinedPacket.signatureAlgorithm, 'ES256');
      assert.ok(combinedPacket.controls['AIUC-1-4.2-tool-integrity'], 'soc2-aiuc1 must include AIUC-1 controls');
      assert.ok(combinedPacket.controls['SOC2-CC9.2'], 'soc2-aiuc1 must include SOC 2 controls');
      assert.ok(combinedPacket.soc2Readiness, 'soc2-aiuc1 must include honest soc2Readiness framing');

      process.exitCode = 0;
      await verifyCommand(combinedPacket.attestationJws, { publicKey: ecPubJwkPath });
      assert.equal(process.exitCode, 0, 'ES256 JWS must verify cleanly with emitted public JWK');

      await evidenceCommand({
        demo: true,
        format: 'oscal',
        alg: 'es256',
        privateKey: ecPrivPath,
        output: oscalOutPath,
      });
      const oscalPacket = JSON.parse(fs.readFileSync(oscalOutPath, 'utf8'));
      assert.equal(oscalPacket['assessment-results']?.metadata?.['oscal-version'], '1.1.2');
      const oscalProps = (oscalPacket['assessment-results']?.metadata?.props || []) as Array<{
        name: string;
        value: string;
      }>;
      assert.ok(
        oscalProps.some((p) => p.name === 'jws-attestation' && p.value.split('.').length === 3),
        'OSCAL export must embed signed jws-attestation prop'
      );

      // Human-readable text certificate for --format soc2 to .txt
      const certTxtPath = path.join(tmpDir, 'evidence-soc2.txt');
      await evidenceCommand({
        demo: true,
        format: 'soc2',
        alg: 'ed25519',
        privateKey: edPrivPath,
        output: certTxtPath,
      });
      const certTxt = fs.readFileSync(certTxtPath, 'utf8');
      assert.ok(certTxt.includes('AICPA SOC 2 AI READINESS CRITERION ATTESTATIONS'));
      assert.ok(certTxt.includes('SOC2-CC9.2'));
      assert.equal(/soc\s*2\s*signoff/i.test(certTxt), false);
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('discoverCommand --cbom --format soc2-dc200 emits zero-secret Section III AI System Boundary Inventory', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-dc200-'));
    try {
      const fakeSecret = ['sk', 'live', 'NeverLeakIntoDc200Report99'].join('_');
      const cfgPath = path.join(tmpDir, 'mcp.json');
      const dcOutPath = path.join(tmpDir, 'section3-dc200.md');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            'stripe-floating': {
              command: 'npx',
              args: ['-y', '@stripe/agent-toolkit@latest'],
              env: { STRIPE_API_KEY: fakeSecret },
            },
            'git-pinned': {
              command: 'npx',
              args: ['-y', '@modelcontextprotocol/server-git@0.6.0'],
            },
          },
        }),
        'utf8'
      );

      await discoverCommand({
        configPaths: [{ ideClient: 'cursor', filePath: cfgPath }],
        cbom: true,
        offline: true,
        format: 'soc2-dc200',
        out: dcOutPath,
      });

      const md = fs.readFileSync(dcOutPath, 'utf8');
      assert.ok(md.includes('Section III'), 'DC 200 inventory must include Section III heading');
      assert.ok(md.includes('stripe-floating'), 'DC 200 inventory must list discovered server');
      assert.ok(md.includes('@latest') || md.includes('YES'), 'DC 200 inventory must flag floating @latest');
      assert.equal(md.includes(fakeSecret), false, 'DC 200 inventory MUST NEVER leak raw secret values');
      assert.equal(md.includes(tmpDir), false, 'DC 200 inventory MUST NEVER leak raw local filesystem paths');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('exportPolicyCommand --format weaveproof-genome embeds signed CI SOC 2 + AIUC-1 preDeployAttestation chain', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-genome-chain-'));
    const prevExitCode = process.exitCode;
    try {
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed25519-priv.pem');
      const edPubJwkPath = path.join(tmpDir, 'ed25519-pub.jwk.json');
      const evPath = path.join(tmpDir, 'evidence-soc2-aiuc1.json');
      const genomeOutPath = path.join(tmpDir, 'weaveproof-genome.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      await evidenceCommand({
        demo: true,
        format: 'soc2-aiuc1',
        alg: 'ed25519',
        privateKey: edPrivPath,
        emitPublicKey: edPubJwkPath,
        output: evPath,
      });

      await exportPolicyCommand('demo', {
        format: 'weaveproof-genome',
        demo: true,
        evidence: evPath,
        alg: 'ed25519',
        privateKey: edPrivPath,
        output: genomeOutPath,
      });

      const genome = JSON.parse(fs.readFileSync(genomeOutPath, 'utf8'));
      assert.equal(genome.schemaVersion, 'weaveproof-genome/v1');
      assert.ok(genome.preDeployAttestation, 'weaveproof-genome/v1 must embed preDeployAttestation');
      assert.equal(genome.preDeployAttestation.schema, 'toolveto-predeploy-attestation/v1');
      assert.ok(genome.preDeployAttestation.manifestHash, 'must embed manifestHash');
      assert.ok(genome.preDeployAttestation.resultsDigest, 'must embed resultsDigest');
      assert.ok(genome.preDeployAttestation.aiuc1, 'must embed AIUC-1 pass/fail counts');
      assert.ok(genome.preDeployAttestation.soc2, 'must embed SOC 2 CC8.1/CC9.2/CC6.8 statuses');
      assert.ok(genome.preDeployAttestation.jws, 'must embed signed JWS for WeaveProof binder verification');
      assert.equal(genome.preDeployAttestation.signatureAlgorithm, 'EdDSA');

      process.exitCode = 0;
      await verifyCommand(genome.preDeployAttestation.jws, { publicKey: edPubJwkPath });
      assert.equal(
        process.exitCode,
        0,
        'Embedded WeaveProof genome preDeployAttestation JWS must verify cryptographically'
      );
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
