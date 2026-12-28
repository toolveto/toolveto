import * as fs from 'node:fs';
import * as path from 'node:path';
import { CLI_VERSION, notifyOnboardingStep } from '../telemetry.js';

export interface InitOptions {
  ci?: string;
  output?: string;
  force?: boolean;
  apiUrl?: string;
  licenseKey?: string;
  withCbom?: boolean;
  cbomTarget?: string;
  preCommit?: boolean;
  withIgnore?: boolean;
}

const SAFE_CBOM_TARGET_RE = /^[A-Za-z0-9._/:@,-]{1,256}$/;

function sanitizeCbomTarget(raw?: string): string {
  const clean = String(raw || '.').trim();
  if (!clean) return '.';
  if (!SAFE_CBOM_TARGET_RE.test(clean) || clean.includes('..')) {
    throw new Error(`Invalid --cbom-target '${raw}': contains unsupported characters`);
  }
  return clean;
}

function buildGitHubActionsWorkflow(withCbom: boolean, cbomTarget: string): string {
  const cbomSteps = withCbom
    ? `
      - name: Generate CycloneDX 1.6 Post-Quantum CBOM
        run: |
          npx --yes toolveto@${CLI_VERSION} cbom "${cbomTarget}" --out toolveto-cbom.cdx.json

      - name: Upload CycloneDX 1.6 CBOM Artifact
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: toolveto-cbom
          path: toolveto-cbom.cdx.json
          if-no-files-found: ignore
`
    : '';

  return `name: ToolVeto MCP Reliability & Chaos Gate

on:
  pull_request:
    branches: [main, master]
  push:
    branches: [main, master]

concurrency:
  group: toolveto-\${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  toolveto-gate:
    name: ToolVeto Deterministic MCP Audit
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v6

      - name: Setup Node.js 22
        uses: actions/setup-node@v6
        with:
          node-version: 22

      - name: Run ToolVeto Deterministic Battery & Lockfile Gate
        env:
          TOOLVETO_LICENSE_KEY: \${{ secrets.TOOLVETO_LICENSE_KEY }}
          TOOLVETO_TOKEN: \${{ secrets.TOOLVETO_LICENSE_KEY }}
        run: |
          UPLOAD_FLAG=""
          if [ -n "\${TOOLVETO_LICENSE_KEY:-}" ]; then UPLOAD_FLAG="--upload"; fi
          npx --yes toolveto@${CLI_VERSION} check . --ephemeral-mock --threshold 80 \$UPLOAD_FLAG --repo "\${{ github.repository }}"
          if [ -f "toolveto.lock.json" ]; then
            npx --yes toolveto@${CLI_VERSION} lock . --verify --repo "\${{ github.repository }}"
          fi
${cbomSteps}`;
}

function buildGitLabCiWorkflow(withCbom: boolean, cbomTarget: string): string {
  const cbomScript = withCbom
    ? `    - npx --yes toolveto@${CLI_VERSION} cbom "${cbomTarget}" --out toolveto-cbom.cdx.json\n`
    : '';
  const cbomArtifacts = withCbom
    ? `  artifacts:
    when: always
    paths:
      - toolveto-cbom.cdx.json
`
    : '';

  return `# ToolVeto MCP Reliability & Chaos Gate (GitLab CI)
stages:
  - mcp-audit

toolveto_reliability_gate:
  stage: mcp-audit
  image: node:22-alpine
  timeout: 10 minutes
  interruptible: true
  variables:
    TOOLVETO_LICENSE_KEY: $TOOLVETO_LICENSE_KEY
  script:
    - npx --yes toolveto@${CLI_VERSION} check . --ephemeral-mock --threshold 80 --repo "$CI_PROJECT_PATH"
    - |
      if [ -f "toolveto.lock.json" ]; then
        npx --yes toolveto@${CLI_VERSION} lock . --verify --repo "$CI_PROJECT_PATH"
      fi
${cbomScript}${cbomArtifacts}  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`;
}

function buildPreCommitConfig(withCbom: boolean): string {
  const cbomHook = withCbom
    ? `      - id: toolveto-cbom\n`
    : '';
  return `# ToolVeto pre-commit hooks (https://pre-commit.com)
repos:
  - repo: https://github.com/toolveto/toolveto
    rev: v${CLI_VERSION}
    hooks:
      - id: toolveto-check
${cbomHook}`;
}

const STARTER_TOOLVETOIGNORE = `# ToolVeto suppression file (.toolvetoignore)
# Syntax (Trivy-style, with fail-closed expiration dates):
#   <CHECK_ID>                           # suppress check globally
#   <CHECK_ID>:<tool_name>               # suppress check for one tool
#   <CHECK_ID> exp:YYYY-MM-DD            # auto-expires after date (fails closed)
#
# Example:
# TC-SCHEMA-003:legacy_read_tool exp:2027-06-30  # tracked in SEC-104
`;

export async function initCommand(targetDir = '.', options: InitOptions = {}): Promise<void> {
  const ciProvider = (options.ci || 'github-actions').toLowerCase();
  const baseDir = path.resolve(process.cwd(), targetDir);
  const withCbom = Boolean(options.withCbom || options.cbomTarget);
  const cbomTarget = sanitizeCbomTarget(options.cbomTarget);
  const createdFiles: string[] = [];

  if (ciProvider === 'pre-commit') {
    const outPath = path.resolve(baseDir, options.output || '.pre-commit-config.yaml');
    if (fs.existsSync(outPath) && !options.force) {
      console.log(`\n✅ ToolVeto pre-commit config already exists at ${outPath} (use --force to overwrite).\n`);
    } else {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, buildPreCommitConfig(withCbom), 'utf-8');
      createdFiles.push(outPath);
      console.log(`\n✅ Initialized ToolVeto pre-commit hooks at ${outPath}`);
    }
  } else {
    const relPath =
      options.output ||
      (ciProvider === 'gitlab' ? '.gitlab-ci.toolveto.yml' : '.github/workflows/toolveto.yml');
    const outPath = path.resolve(baseDir, relPath);

    if (fs.existsSync(outPath) && !options.force) {
      console.log(`\n✅ ToolVeto CI gate already exists at ${outPath} (use --force to overwrite).\n`);
    } else {
      const template =
        ciProvider === 'gitlab'
          ? buildGitLabCiWorkflow(withCbom, cbomTarget)
          : buildGitHubActionsWorkflow(withCbom, cbomTarget);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, template, 'utf-8');
      createdFiles.push(outPath);
      console.log(`\n✅ Initialized ToolVeto ${ciProvider} gate at ${outPath}`);
    }

    if (options.preCommit) {
      const preCommitPath = path.resolve(baseDir, '.pre-commit-config.yaml');
      if (fs.existsSync(preCommitPath) && !options.force) {
        console.log(`ℹ️  Skipped .pre-commit-config.yaml (already exists; use --force to overwrite).`);
      } else {
        fs.writeFileSync(preCommitPath, buildPreCommitConfig(withCbom), 'utf-8');
        createdFiles.push(preCommitPath);
        console.log(`✅ Initialized ToolVeto pre-commit hooks at ${preCommitPath}`);
      }
    }
  }

  if (options.withIgnore) {
    const ignorePath = path.resolve(baseDir, '.toolvetoignore');
    if (fs.existsSync(ignorePath) && !options.force) {
      console.log(`ℹ️  Skipped .toolvetoignore (already exists; use --force to overwrite).`);
    } else {
      fs.writeFileSync(ignorePath, STARTER_TOOLVETOIGNORE, 'utf-8');
      createdFiles.push(ignorePath);
      console.log(`✅ Created starter suppression file at ${ignorePath}`);
    }
  }

  if (createdFiles.length > 0) {
    console.log(`   Next step: npx toolveto@${CLI_VERSION} lock . --output toolveto.lock.json\n`);
  }

  await notifyOnboardingStep('step_1_ci_gate', '.github/workflows/toolveto.yml', {
    apiUrl: options.apiUrl,
    licenseKey: options.licenseKey,
  });
}
