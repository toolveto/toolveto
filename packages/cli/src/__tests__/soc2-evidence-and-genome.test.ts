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

      // 3. R2-P0-1 Cross-algorithm downgrade (forged HS256 JWS supplied when --public-key is passed) -> MUST FAIL CLOSED!
      const realEvidence = JSON.parse(fs.readFileSync(evPath, 'utf8'));
      const realPayload = JSON.parse(Buffer.from(realEvidence.attestationJws.split('.')[1], 'base64url').toString('utf8'));
      const forgedHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'TV-EVIDENCE-JWS' })).toString('base64url');
      const forgedPayload = Buffer.from(
        JSON.stringify({ ...realPayload, score: 100, tier: 'PLATINUM', fatalVetoTriggered: false })
      ).toString('base64url');
      const forgedEvPath = path.join(tmpDir, 'forged-hs256-evidence.json');
      fs.writeFileSync(forgedEvPath, JSON.stringify({ attestationJws: `${forgedHeader}.${forgedPayload}.ZmFrZQ` }), 'utf8');

      process.exitCode = 0;
      await exportPolicyCommand(repoAToolsPath, {
        format: 'weaveproof-genome',
        evidence: forgedEvPath,
        publicKey: edPubJwkPath,
        output: path.join(tmpDir, 'forged-genome.json'),
      });
      assert.equal(process.exitCode, 1, 'HS256 cross-algorithm downgrade when --public-key is supplied must fail closed');
      assert.equal(fs.existsSync(path.join(tmpDir, 'forged-genome.json')), false);

      // 4. R2-P0-1 Fail-open unverified acceptance (no key material at all) -> MUST FAIL CLOSED!
      const prevPubEnv = process.env.TOOLVETO_PUBLIC_KEY;
      const prevPrivEnv = process.env.TOOLVETO_SIGNING_PRIVATE_KEY;
      const prevSecEnv = process.env.TOOLVETO_SIGNING_SECRET;
      delete process.env.TOOLVETO_PUBLIC_KEY;
      delete process.env.TOOLVETO_SIGNING_PRIVATE_KEY;
      delete process.env.TOOLVETO_SIGNING_SECRET;
      try {
        process.exitCode = 0;
        await exportPolicyCommand(repoAToolsPath, {
          format: 'weaveproof-genome',
          evidence: evPath,
          output: path.join(tmpDir, 'unverified-genome.json'),
        });
        assert.equal(process.exitCode, 1, 'Providing --evidence without verification key material must fail closed');
      } finally {
        if (prevPubEnv !== undefined) process.env.TOOLVETO_PUBLIC_KEY = prevPubEnv;
        if (prevPrivEnv !== undefined) process.env.TOOLVETO_SIGNING_PRIVATE_KEY = prevPrivEnv;
        if (prevSecEnv !== undefined) process.env.TOOLVETO_SIGNING_SECRET = prevSecEnv;
      }
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('RSI Round 2 regressions: evidence --alg dispatch, discover --format json & docker -e secret scrubbing, OSCAL finding deletion & soc2Controls tampering', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-r2-reg-'));
    const prevExitCode = process.exitCode;
    const prevPrivEnv = process.env.TOOLVETO_SIGNING_PRIVATE_KEY;
    try {
      // 1. evidence --alg hs256 --secret works even when TOOLVETO_SIGNING_PRIVATE_KEY is in env
      const edPair = crypto.generateKeyPairSync('ed25519');
      process.env.TOOLVETO_SIGNING_PRIVATE_KEY = edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const hsOut = path.join(tmpDir, 'hs256.json');
      process.exitCode = 0;
      await evidenceCommand({
        demo: true,
        format: 'soc2',
        alg: 'hs256',
        secret: 'a'.repeat(40),
        output: hsOut,
      });
      assert.equal(process.exitCode, 0, '--alg hs256 with --secret must succeed even when TOOLVETO_SIGNING_PRIVATE_KEY is set in env');
      assert.equal(JSON.parse(fs.readFileSync(hsOut, 'utf8')).signatureAlgorithm, 'HS256');

      // Unknown --alg must fail closed
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', alg: 'rs256', output: path.join(tmpDir, 'bad-alg.json') });
      assert.equal(process.exitCode, 1, 'Unknown --alg rs256 must fail closed');

      // RSA private key without --alg must fail closed
      const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      const rsaPrivPath = path.join(tmpDir, 'rsa.pem');
      fs.writeFileSync(rsaPrivPath, rsaPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', privateKey: rsaPrivPath, output: path.join(tmpDir, 'rsa.json') });
      assert.equal(process.exitCode, 1, 'RSA private key must be rejected by evidenceCommand');

      // 2. verifyCommand catches tampered soc2Controls AND deleted OSCAL finding
      delete process.env.TOOLVETO_SIGNING_PRIVATE_KEY;
      const edPrivPath = path.join(tmpDir, 'ed.pem');
      const edPubPath = path.join(tmpDir, 'ed.jwk.json');
      const soc2Path = path.join(tmpDir, 'ev-soc2.json');
      const oscalPath = path.join(tmpDir, 'ev-oscal.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', privateKey: edPrivPath, emitPublicKey: edPubPath, output: soc2Path });
      assert.equal(process.exitCode, 0);
      const soc2Doc = JSON.parse(fs.readFileSync(soc2Path, 'utf8'));
      const firstSoc2Key = Object.keys(soc2Doc.soc2Controls)[0];
      soc2Doc.soc2Controls[firstSoc2Key].status =
        soc2Doc.soc2Controls[firstSoc2Key].status === 'COMPLIANT' ? 'NON_COMPLIANT' : 'COMPLIANT';
      const tamperedSoc2Path = path.join(tmpDir, 'tampered-soc2-field.json');
      fs.writeFileSync(tamperedSoc2Path, JSON.stringify(soc2Doc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: tamperedSoc2Path, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Tampered wrapper.soc2Controls must be rejected');

      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'oscal', privateKey: edPrivPath, output: oscalPath });
      assert.equal(process.exitCode, 0);
      const oscalDoc = JSON.parse(fs.readFileSync(oscalPath, 'utf8'));
      oscalDoc['assessment-results'].results[0].findings.pop();
      const deletedFindingPath = path.join(tmpDir, 'oscal-deleted-finding.json');
      fs.writeFileSync(deletedFindingPath, JSON.stringify(oscalDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: deletedFindingPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Deleting a signed control from OSCAL findings must be rejected');

      // 3. discover --format json outputs pure JSON + docker run -e POSTGRES_PASSWORD=... is scrubbed & flagged
      const dockerCfgPath = path.join(tmpDir, 'docker-mcp.json');
      fs.writeFileSync(
        dockerCfgPath,
        JSON.stringify({
          mcpServers: {
            pg: {
              command: 'docker',
              args: ['run', '-i', '--rm', '-e', 'NODE_ENV=production', '-e', 'POSTGRES_PASSWORD=UltraSecretPass99', 'mcp/postgres@sha256:abc'],
            },
            safeEnv: {
              command: 'docker',
              args: ['run', '-i', '--rm', '-e', 'NODE_ENV=production', '-e', 'POSTGRES_PASSWORD=${PG_PASS}', 'mcp/postgres@sha256:abc'],
            },
          },
        }),
        'utf8'
      );

      let capturedStdout = '';
      const origLog = console.log;
      console.log = (...args: any[]) => {
        capturedStdout += args.join(' ') + '\n';
      };
      try {
        process.exitCode = 0;
        const discReport = await discoverCommand({
          configPaths: [{ ideClient: 'cursor', filePath: dockerCfgPath }],
          format: 'json',
        });
        assert.equal(process.exitCode, 0);
        const parsedStdout = JSON.parse(capturedStdout);
        assert.equal(parsedStdout.hostHmac, discReport.hostHmac, '--format json must emit pure JSON stdout');
        const pgSrv = discReport.servers.find((s) => s.serverName === 'pg');
        const safeSrv = discReport.servers.find((s) => s.serverName === 'safeEnv');
        assert.equal(pgSrv?.commandSignature.includes('UltraSecretPass99'), false, 'docker -e POSTGRES_PASSWORD must be scrubbed');
        assert.equal(pgSrv?.hasPlaintextSecret, true, 'docker -e POSTGRES_PASSWORD=<literal> must flag hasPlaintextSecret');
        assert.equal(safeSrv?.hasPlaintextSecret, false, 'docker -e NODE_ENV=production & ${PG_PASS} must not false-positive');
      } finally {
        console.log = origLog;
      }

      // Unknown discover --format must fail closed
      process.exitCode = 0;
      await discoverCommand({ configPaths: [{ ideClient: 'cursor', filePath: dockerCfgPath }], format: 'xml' as any });
      assert.equal(process.exitCode, 1, 'Unknown discover --format must exit 1');
    } finally {
      process.exitCode = prevExitCode;
      if (prevPrivEnv !== undefined) process.env.TOOLVETO_SIGNING_PRIVATE_KEY = prevPrivEnv;
      else delete process.env.TOOLVETO_SIGNING_PRIVATE_KEY;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('RSI Round 3 regressions: plain-text cert tampering/deletion, JSON key deletion, OSCAL reason tamper, verify HS256 downgrade block, inline docker --env=/-e= scrubbing & export-policy unknown format', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-r3-reg-'));
    const prevExitCode = process.exitCode;
    const prevSecretEnv = process.env.TOOLVETO_SIGNING_SECRET;
    try {
      const edPair = crypto.generateKeyPairSync('ed25519');
      const edPrivPath = path.join(tmpDir, 'ed.pem');
      const edPubPath = path.join(tmpDir, 'ed.jwk.json');
      const txtCertPath = path.join(tmpDir, 'cert.txt');
      const jsonCertPath = path.join(tmpDir, 'cert.json');
      const oscalCertPath = path.join(tmpDir, 'cert.oscal.json');
      fs.writeFileSync(edPrivPath, edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');

      // 1. Real plain-text .txt certificate: untampered passes, status flip fails, control deletion fails
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', privateKey: edPrivPath, emitPublicKey: edPubPath, output: txtCertPath });
      assert.equal(process.exitCode, 0);
      const origTxt = fs.readFileSync(txtCertPath, 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: txtCertPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 0, 'Untampered plain-text certificate must verify cleanly');

      const flippedTxt = origTxt.replace(/\[ ❌ NON-COMPLIANT \]|\[ ✅ COMPLIANT \]/, (m) =>
        m.includes('NON-COMPLIANT') ? '[ ✅ COMPLIANT ]' : '[ ❌ NON-COMPLIANT ]'
      );
      assert.notEqual(flippedTxt, origTxt, 'Certificate text must contain at least one control status line');
      const flippedTxtPath = path.join(tmpDir, 'cert-flipped.txt');
      fs.writeFileSync(flippedTxtPath, flippedTxt, 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: flippedTxtPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Tampered plain-text certificate control status must be rejected');

      const deletedLineTxt = origTxt.replace(/^.*\[ (?:✅|❌|⚠️|➖) [^\]]+\] SOC2-CC6\.1.*$/m, '');
      const deletedLinePath = path.join(tmpDir, 'cert-deleted-ctrl.txt');
      fs.writeFileSync(deletedLinePath, deletedLineTxt, 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: deletedLinePath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Deleting a signed control from plain-text certificate must be rejected');

      // 2. JSON wrapper deleted control key MUST be rejected
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'soc2', privateKey: edPrivPath, output: jsonCertPath });
      assert.equal(process.exitCode, 0);
      const jsonDoc = JSON.parse(fs.readFileSync(jsonCertPath, 'utf8'));
      const keyToDelete = Object.keys(jsonDoc.controls)[0];
      delete jsonDoc.controls[keyToDelete];
      const deletedJsonPath = path.join(tmpDir, 'cert-deleted-key.json');
      fs.writeFileSync(deletedJsonPath, JSON.stringify(jsonDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: deletedJsonPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Deleting a signed control key from JSON wrapper.controls must be rejected');

      // 3. OSCAL reason: 'not-applicable' forgery on non-N/A control MUST be rejected
      process.exitCode = 0;
      await evidenceCommand({ demo: true, format: 'oscal', privateKey: edPrivPath, output: oscalCertPath });
      assert.equal(process.exitCode, 0);
      const oscalDoc = JSON.parse(fs.readFileSync(oscalCertPath, 'utf8'));
      const nonNaFinding = oscalDoc['assessment-results'].results[0].findings.find(
        (f: any) => f.target?.status?.reason !== 'not-applicable'
      );
      assert.ok(nonNaFinding, 'Expected at least one non-N/A OSCAL finding');
      nonNaFinding.target.status.reason = 'not-applicable';
      const forgedReasonPath = path.join(tmpDir, 'oscal-forged-reason.json');
      fs.writeFileSync(forgedReasonPath, JSON.stringify(oscalDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: forgedReasonPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Adding reason=not-applicable to non-N/A OSCAL finding must be rejected');

      // 4. verifyCommand --public-key rejects HS256 downgrade even when TOOLVETO_SIGNING_SECRET is set in env
      const hsSecret = 's'.repeat(40);
      process.env.TOOLVETO_SIGNING_SECRET = hsSecret;
      const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'TV-EVIDENCE-JWS' })).toString('base64url');
      const p = Buffer.from(JSON.stringify({ sub: 'hs', score: 100, exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url');
      const s = crypto.createHmac('sha256', hsSecret).update(`${h}.${p}`).digest('base64url');
      process.exitCode = 0;
      await verifyCommand(`${h}.${p}.${s}`, { publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'verifyCommand --public-key must block HS256 cross-algorithm downgrade');

      // 5. discover inline Docker --env=KEY=SECRET, -e=KEY=SECRET, -eKEY=SECRET scrubbing & --package= pinning
      const inlineDockerCfg = path.join(tmpDir, 'inline-docker-mcp.json');
      fs.writeFileSync(
        inlineDockerCfg,
        JSON.stringify({
          mcpServers: {
            inlinePg: {
              command: 'docker',
              args: ['run', '--env=POSTGRES_PASSWORD=InlineSecret99', '-e=API_SECRET=DashEqSecret88', '-eAUTH_TOKEN=ShortFlagTok77', 'mcp/pg@sha256:1'],
            },
            inlineSafe: {
              command: 'docker',
              args: ['run', '--env=NODE_ENV=production', '-e=POSTGRES_PASSWORD=${PG_PASS}', 'mcp/pg@sha256:1'],
            },
            eqPinnedNpx: {
              command: 'npx',
              args: ['--package=@scope/pkg@1.2.3', 'pkg-bin'],
            },
          },
        }),
        'utf8'
      );
      const disc = await discoverCommand({ configPaths: [{ ideClient: 'cursor', filePath: inlineDockerCfg }], format: 'json' });
      const inlinePg = disc.servers.find((srv) => srv.serverName === 'inlinePg');
      const inlineSafe = disc.servers.find((srv) => srv.serverName === 'inlineSafe');
      const eqPinned = disc.servers.find((srv) => srv.serverName === 'eqPinnedNpx');
      assert.equal(inlinePg?.commandSignature.includes('InlineSecret99'), false);
      assert.equal(inlinePg?.commandSignature.includes('DashEqSecret88'), false);
      assert.equal(inlinePg?.commandSignature.includes('ShortFlagTok77'), false);
      assert.equal(inlinePg?.hasPlaintextSecret, true);
      assert.equal(inlineSafe?.hasPlaintextSecret, false);
      assert.equal(eqPinned?.hasFloatingLatest, false, 'npx --package=@scope/pkg@1.2.3 must be recognized as pinned');

      // 6. exportPolicyCommand rejects unknown --format with exitCode = 1
      process.exitCode = 0;
      await exportPolicyCommand(undefined, { demo: true, format: 'bogus-format' as any });
      assert.equal(process.exitCode, 1, 'exportPolicyCommand must fail closed on unknown --format');

      // 7. R4-P1-1: Prepending `{` to tampered .txt cert, deleting ALL control lines, or replacing/deleting JSON wrapper.controls MUST FAIL
      const bracePrefixedPath = path.join(tmpDir, 'brace-tampered.txt');
      fs.writeFileSync(bracePrefixedPath, `{${flippedTxt}`, 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: bracePrefixedPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Malformed `{`-prefixed wrapper must fail closed instead of skipping checks');

      const allDeletedTxt = origTxt.replace(/^.*\[ (?:✅|❌|⚠️|➖|ℹ️) [^\]]+\].*$/gm, '');
      const allDeletedPath = path.join(tmpDir, 'all-controls-deleted.txt');
      fs.writeFileSync(allDeletedPath, allDeletedTxt, 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: allDeletedPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Deleting ALL control lines from plain-text certificate must fail closed');

      const arrayControlsDoc = JSON.parse(fs.readFileSync(jsonCertPath, 'utf8'));
      arrayControlsDoc.controls = [{ id: 'SOC2-CC6.1', status: 'COMPLIANT' }];
      const arrayControlsPath = path.join(tmpDir, 'array-controls.json');
      fs.writeFileSync(arrayControlsPath, JSON.stringify(arrayControlsDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: arrayControlsPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Replacing JSON wrapper.controls with an array must fail closed');

      const missingControlsDoc = JSON.parse(fs.readFileSync(jsonCertPath, 'utf8'));
      delete missingControlsDoc.controls;
      const missingControlsPath = path.join(tmpDir, 'missing-controls.json');
      fs.writeFileSync(missingControlsPath, JSON.stringify(missingControlsDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: missingControlsPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Deleting wrapper.controls from JSON evidence packet must fail closed');

      // 8. R4-P2: Inline --header= scrubbing & docker run :latest floating tag detection
      const headerDockerCfg = path.join(tmpDir, 'header-docker-mcp.json');
      fs.writeFileSync(
        headerDockerCfg,
        JSON.stringify({
          mcpServers: {
            hdrSrv: {
              command: 'docker',
              args: ['run', '--header=X-API-Key: MyCustomHeaderSecret99', 'mcp/server:latest'],
            },
          },
        }),
        'utf8'
      );
      const discR4 = await discoverCommand({ configPaths: [{ ideClient: 'cursor', filePath: headerDockerCfg }], format: 'json' });
      const hdrSrv = discR4.servers.find((srv) => srv.serverName === 'hdrSrv');
      assert.equal(hdrSrv?.commandSignature.includes('MyCustomHeaderSecret99'), false, 'Inline --header= secret must be scrubbed');
      assert.equal(hdrSrv?.hasPlaintextSecret, true, 'Inline --header= secret must flag hasPlaintextSecret');
      assert.equal(hdrSrv?.hasFloatingLatest, true, 'docker run :latest must flag hasFloatingLatest');

      // 9. R5-P1-1: Top-level JSON array wrapper `[ { ...tampered... } ]` MUST fail closed
      const arrayWrapperDoc = JSON.parse(fs.readFileSync(jsonCertPath, 'utf8'));
      arrayWrapperDoc.score = 100;
      arrayWrapperDoc.tier = 'PLATINUM';
      const arrayWrapperPath = path.join(tmpDir, 'array-wrapper.json');
      fs.writeFileSync(arrayWrapperPath, JSON.stringify([arrayWrapperDoc], null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: arrayWrapperPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Top-level JSON array wrapper must fail closed');

      // 10. R5-P1-2: Truthy non-object wrapper["assessment-results"] MUST fail closed
      const badOscalDoc = JSON.parse(fs.readFileSync(jsonCertPath, 'utf8'));
      delete badOscalDoc.controls;
      badOscalDoc['assessment-results'] = true;
      const badOscalPath = path.join(tmpDir, 'bad-oscal-type.json');
      fs.writeFileSync(badOscalPath, JSON.stringify(badOscalDoc, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: badOscalPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'Truthy non-object wrapper["assessment-results"] must fail closed');

      // 11. R5-P2-1 & R6-P2-1: OSCAL finding with mismatched title vs target-id (incl. colon separator) or unrecognized target-id MUST fail closed
      const mismatchedOscal = JSON.parse(fs.readFileSync(oscalCertPath, 'utf8'));
      const findingsArr = mismatchedOscal['assessment-results'].results[0].findings;
      const compliantFinding = findingsArr.find((f: any) => f.target?.status?.state === 'satisfied');
      const otherFinding = findingsArr.find((f: any) => f !== compliantFinding);
      assert.ok(compliantFinding && otherFinding, 'Expected compliant and non-compliant OSCAL findings for mismatch test');
      findingsArr.push({
        ...compliantFinding,
        uuid: '00000000-0000-4000-8000-000000009999',
        target: {
          ...compliantFinding.target,
          'target-id': otherFinding.target['target-id'],
        },
      });
      const mismatchOscalPath = path.join(tmpDir, 'mismatch-oscal.json');
      fs.writeFileSync(mismatchOscalPath, JSON.stringify(mismatchedOscal, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: mismatchOscalPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'OSCAL finding with mismatched title vs target-id must fail closed');

      // Colon separator title mismatch & unrecognized target-id
      const colonMismatchOscal = JSON.parse(fs.readFileSync(oscalCertPath, 'utf8'));
      const colonFindings = colonMismatchOscal['assessment-results'].results[0].findings;
      const cTarget = colonFindings.find((f: any) => f.target?.status?.state === 'satisfied');
      const cOther = colonFindings.find((f: any) => f !== cTarget);
      colonFindings.push({
        ...cTarget,
        uuid: '00000000-0000-4000-8000-000000009998',
        title: `${String(cTarget.title).split(/\s+[—-]\s+/)[0]}: Spoofed Colon Title`,
        target: { ...cTarget.target, 'target-id': cOther.target['target-id'] },
      });
      const colonMismatchPath = path.join(tmpDir, 'colon-mismatch-oscal.json');
      fs.writeFileSync(colonMismatchPath, JSON.stringify(colonMismatchOscal, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: colonMismatchPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'OSCAL finding with colon-separated title mismatch must fail closed');

      const fakeTidOscal = JSON.parse(fs.readFileSync(oscalCertPath, 'utf8'));
      fakeTidOscal['assessment-results'].results[0].findings[0].target['target-id'] = 'FAKE-UNSIGNED-CTRL-99';
      const fakeTidPath = path.join(tmpDir, 'fake-tid-oscal.json');
      fs.writeFileSync(fakeTidPath, JSON.stringify(fakeTidOscal, null, 2), 'utf8');
      process.exitCode = 0;
      await verifyCommand(undefined, { file: fakeTidPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 1, 'OSCAL finding with unrecognized target-id must fail closed');

      // 12. R5-P2-1 (Track 2): Cloud array-form payload.controls verified cleanly by CLI verifyCommand
      const edPubJwk = JSON.parse(fs.readFileSync(edPubPath, 'utf8'));
      const cloudHeader = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: edPubJwk.kid })).toString('base64url');
      const cloudPayload = Buffer.from(
        JSON.stringify({
          iss: 'toolveto-cloud-control-plane',
          sub: 'acme/cloud-array-mcp',
          score: 96,
          tier: 'PLATINUM',
          fatalVetoTriggered: false,
          controls: [
            { id: 'SOC2-CC6.1', status: 'COMPLIANT', detail: 'Access controls verified' },
            { id: 'SOC2-C1.1', status: 'COMPLIANT', detail: 'PII minimization verified' },
          ],
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 3600,
        })
      ).toString('base64url');
      const cloudSig = crypto
        .sign(null, Buffer.from(`${cloudHeader}.${cloudPayload}`), edPair.privateKey)
        .toString('base64url');
      const cloudJws = `${cloudHeader}.${cloudPayload}.${cloudSig}`;
      const cloudArrayPacketPath = path.join(tmpDir, 'cloud-array-controls.json');
      fs.writeFileSync(
        cloudArrayPacketPath,
        JSON.stringify(
          {
            score: 96,
            tier: 'PLATINUM',
            controls: {
              'SOC2-CC6.1': { status: 'COMPLIANT' },
              'SOC2-C1.1': { status: 'COMPLIANT' },
            },
            attestationJws: cloudJws,
          },
          null,
          2
        ),
        'utf8'
      );
      process.exitCode = 0;
      await verifyCommand(undefined, { file: cloudArrayPacketPath, publicKey: edPubPath });
      assert.equal(process.exitCode, 0, 'Cloud array-form payload.controls packet must verify cleanly');

      // 13. R5-P2: --bearer= secret detection + untagged docker / podman :latest detection vs pinned tags
      const containerCfgPath = path.join(tmpDir, 'container-r5.json');
      fs.writeFileSync(
        containerCfgPath,
        JSON.stringify({
          mcpServers: {
            bearerSrv: { command: 'node', args: ['server.js', '--bearer=CustomOpaqueToken123'] },
            untaggedDocker: { command: 'docker', args: ['run', '-i', '--rm', 'mcp/postgres'] },
            doubleDashUntagged: { command: 'docker', args: ['run', '--rm', '--', 'mcp/postgres'] },
            doubleDashPinned: { command: 'docker', args: ['run', '--rm', '--', 'mcp/postgres:1.2.3'] },
            podmanLatest: { command: 'podman', args: ['run', '--rm', 'ghcr.io/org/mcp:latest'] },
            pinnedDocker: { command: 'docker', args: ['run', '-i', '--rm', '-e', 'NODE_ENV=production', 'ghcr.io/org/mcp:1.2.3'] },
            digestDocker: { command: 'docker', args: ['run', '-i', '--rm', 'ghcr.io/org/mcp@sha256:0123456789abcdef0123456789abcdef'] },
          },
        }),
        'utf8'
      );
      const discR5 = await discoverCommand({ configPaths: [{ ideClient: 'cursor', filePath: containerCfgPath }], format: 'json' });
      const bearerSrv = discR5.servers.find((s) => s.serverName === 'bearerSrv');
      const untaggedDocker = discR5.servers.find((s) => s.serverName === 'untaggedDocker');
      const podmanLatest = discR5.servers.find((s) => s.serverName === 'podmanLatest');
      const pinnedDocker = discR5.servers.find((s) => s.serverName === 'pinnedDocker');
      const digestDocker = discR5.servers.find((s) => s.serverName === 'digestDocker');
      assert.equal(bearerSrv?.commandSignature.includes('CustomOpaqueToken123'), false, '--bearer= must be scrubbed');
      assert.equal(bearerSrv?.hasPlaintextSecret, true, '--bearer= must flag hasPlaintextSecret');
      assert.equal(untaggedDocker?.hasFloatingLatest, true, 'Untagged docker run image must flag hasFloatingLatest');
      assert.equal(
        discR5.servers.find((s) => s.serverName === 'doubleDashUntagged')?.hasFloatingLatest,
        true,
        'Untagged docker image after `--` must flag hasFloatingLatest'
      );
      assert.equal(
        discR5.servers.find((s) => s.serverName === 'doubleDashPinned')?.hasFloatingLatest,
        false,
        'Pinned docker image after `--` must not flag hasFloatingLatest'
      );
      assert.equal(podmanLatest?.hasFloatingLatest, true, 'podman run :latest must flag hasFloatingLatest');
      assert.equal(pinnedDocker?.hasFloatingLatest, false, 'Version-pinned docker image must not flag hasFloatingLatest');
      assert.equal(digestDocker?.hasFloatingLatest, false, 'Digest-pinned docker image must not flag hasFloatingLatest');
    } finally {
      process.exitCode = prevExitCode;
      if (prevSecretEnv !== undefined) process.env.TOOLVETO_SIGNING_SECRET = prevSecretEnv;
      else delete process.env.TOOLVETO_SIGNING_SECRET;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
