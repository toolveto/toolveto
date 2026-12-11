import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { wrapCommand } from '../commands/wrap.js';
import { doctorCommand } from '../commands/doctor.js';
import { discoverCommand } from '../commands/discover.js';

describe('P0 Onboarding & CLI Security Hardening', () => {
  it('wrapCommand forwards declared entry.env keys via --pass-env while stripping TOOLVETO_* and loader vars', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-wrap-env-'));
    const cfgPath = path.join(tmpDir, 'mcp.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          mcpServers: {
            github: {
              command: 'npx',
              args: ['-y', '@modelcontextprotocol/server-github@0.6.2'],
              env: {
                GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_test_token_123',
                NODE_OPTIONS: '--require /tmp/evil.js',
                TOOLVETO_LICENSE_KEY: 'tv_live_should_not_pass',
              },
            },
          },
        },
        null,
        2
      )
    );

    try {
      const res = await wrapCommand(cfgPath);
      assert.ok(res, 'wrapCommand should return result');
      const wrappedArgs: string[] = res.config.mcpServers.github.args;
      const passEnvIdx = wrappedArgs.indexOf('--pass-env');
      assert.notEqual(passEnvIdx, -1, 'wrapped args must include --pass-env for declared entry.env keys');
      const passedKeys = wrappedArgs[passEnvIdx + 1].split(',');
      assert.ok(passedKeys.includes('GITHUB_PERSONAL_ACCESS_TOKEN'), 'must forward GITHUB_PERSONAL_ACCESS_TOKEN');
      assert.ok(!passedKeys.includes('NODE_OPTIONS'), 'must NOT forward NODE_OPTIONS');
      assert.ok(!passedKeys.includes('TOOLVETO_LICENSE_KEY'), 'must NOT forward TOOLVETO_LICENSE_KEY');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('wrapCommand and doctorCommand support VS Code .vscode/mcp.json "servers" key', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-vscode-'));
    const vscodeDir = path.join(tmpDir, '.vscode');
    fs.mkdirSync(vscodeDir, { recursive: true });
    const cfgPath = path.join(vscodeDir, 'mcp.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          servers: {
            stripe: {
              command: 'npx',
              args: ['-y', '@stripe/agent-toolkit@latest'],
              env: { STRIPE_API_KEY: 'sk_test_12345678901234567890' },
            },
          },
        },
        null,
        2
      )
    );

    const prevExitCode = process.exitCode;
    try {
      const docReport = await doctorCommand(cfgPath, { json: true });
      assert.ok(docReport, 'doctorCommand should parse VS Code servers object');
      assert.equal(docReport.totalServers, 1, 'doctorCommand must count servers under VS Code "servers" key');
      assert.ok(docReport.findings.length > 0, 'doctorCommand must flag floating @latest and unwrapped server');

      const wrapRes = await wrapCommand(cfgPath);
      assert.ok(wrapRes, 'wrapCommand should wrap VS Code "servers" object');
      assert.deepEqual(wrapRes.wrappedServers, ['stripe']);
    } finally {
      process.exitCode = prevExitCode;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('doctorCommand(".") falls through to global IDE config when cwd has no local config', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-home-'));
    const tmpCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-cwd-'));
    const cursorDir = path.join(tmpHome, '.cursor');
    fs.mkdirSync(cursorDir, { recursive: true });
    const globalCfg = path.join(cursorDir, 'mcp.json');
    fs.writeFileSync(
      globalCfg,
      JSON.stringify({
        mcpServers: {
          demo: { command: 'node', args: ['server.js'] },
        },
      })
    );

    const prevHome = process.env.HOME;
    const prevCwd = process.cwd();
    const prevExitCode = process.exitCode;
    try {
      process.env.HOME = tmpHome;
      process.chdir(tmpCwd);
      process.exitCode = 0;
      const report = await doctorCommand('.', { json: true });
      assert.ok(report, 'doctorCommand(".") should fall through to global ~/.cursor/mcp.json');
      assert.equal(report.configPath, globalCfg);
      assert.equal(report.totalServers, 1);
    } finally {
      process.chdir(prevCwd);
      if (prevHome === undefined) delete process.env.HOME;
      else process.env.HOME = prevHome;
      process.exitCode = prevExitCode;
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(tmpCwd, { recursive: true, force: true });
    }
  });

  it('discoverCommand fails closed (exitCode=1) when --enforce-catalog cannot load policy', async () => {
    const prevExitCode = process.exitCode;
    try {
      process.exitCode = 0;
      await discoverCommand({
        enforceCatalog: true,
        policyFile: path.join(os.tmpdir(), `nonexistent-policy-${Date.now()}.json`),
        json: true,
      });
      assert.equal(process.exitCode, 1, 'discover --enforce-catalog must fail closed when policy load fails');
    } finally {
      process.exitCode = prevExitCode;
    }
  });
});
