import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runPlgTelemetryAndUpdateCheck } from '../telemetry.js';
import { discoverToolsFromTarget } from '../discovery.js';

describe('Pre-Release P0 Hardening: CLI Genome Slug & Discovery Edge Cases', () => {
  it('emits clean owner/repo genomeSignal.slug without gh:/local_repo: prefixes in GitHub Actions', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-genome-slug-'));
    const prevGhRepo = process.env.GITHUB_REPOSITORY;
    const prevGhActions = process.env.GITHUB_ACTIONS;
    process.env.GITHUB_ACTIONS = 'true';
    process.env.GITHUB_REPOSITORY = 'stripe/agent-toolkit';

    try {
      const res = await runPlgTelemetryAndUpdateCheck({
        summary: {
          score: 94,
          tier: 'PLATINUM',
          fatalVetoTriggered: false,
          results: [{ checkId: 'TC-IDEMP-01', status: 'PASS', severity: 'CRITICAL', tool: 'charge', message: 'ok' } as any],
        } as any,
        target: '.',
        durationMs: 42,
        options: {
          customHomeDir: tmpHome,
          telemetryDryRun: true,
          contributeGenome: true,
          protocols: ['mcp'],
        },
      });
      assert.equal(res.payload?.genomeSignal?.slug, 'stripe/agent-toolkit');
      assert.equal(res.payload?.genomeSignal?.contributeGenome, true);
    } finally {
      if (prevGhRepo === undefined) delete process.env.GITHUB_REPOSITORY;
      else process.env.GITHUB_REPOSITORY = prevGhRepo;
      if (prevGhActions === undefined) delete process.env.GITHUB_ACTIONS;
      else process.env.GITHUB_ACTIONS = prevGhActions;
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it('discovers direct .vue WebMCP files and swagger.yml specs in directories', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-edge-disc-'));
    const vuePath = path.join(tmpDir, 'Checkout.vue');
    fs.writeFileSync(
      vuePath,
      `<template><form toolname="submit_checkout" tooldescription="Submit checkout order"><input name="order_id" required /></form></template>`
    );

    const swaggerDir = path.join(tmpDir, 'swagger-app');
    fs.mkdirSync(swaggerDir);
    fs.writeFileSync(
      path.join(swaggerDir, 'swagger.yml'),
      [
        'openapi: "3.0.3"',
        'info:',
        '  title: Payments',
        '  version: "1.0.0"',
        'paths:',
        '  /v1/refunds:',
        '    post:',
        '      operationId: create_refund',
        '      summary: Refund a payment',
      ].join('\n')
    );

    try {
      const vueDiscovered = await discoverToolsFromTarget(vuePath);
      assert.equal(vueDiscovered.tools.length, 1);
      assert.equal(vueDiscovered.tools[0].name, 'submit_checkout');

      const swaggerDiscovered = await discoverToolsFromTarget(swaggerDir);
      assert.equal(swaggerDiscovered.tools.length, 1);
      assert.equal(swaggerDiscovered.tools[0].name, 'create_refund');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
