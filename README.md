<p align="center">
  <h1 align="center">🛡️ ToolVeto</h1>
  <p align="center">
    <strong>Test the server, not the model.</strong><br>
    <em>Open-source reliability gate, sub-2ms runtime shield, and CycloneDX 1.6 Post-Quantum CBOM scanner for MCP servers.</em>
  </p>
  <p align="center">
    <a href="#quickstart">Quickstart</a> •
    <a href="#post-quantum-cbom-toolveto-cbom">Post-Quantum CBOM</a> •
    <a href="#runtime-shield-toolvetoshield">Runtime Shield</a> •
    <a href="#ci--pre-commit">CI &amp; Pre-Commit</a> •
    <a href="#open-core-architecture--licensing">Licensing</a>
  </p>
</p>

---

## Why ToolVeto?

Traditional API tests assume predictable human callers. Autonomous AI agents retry timed-out mutations, loop endlessly on opaque 500 errors, and blow up context windows with unpaginated responses — while teams connect dozens of remote MCP servers whose TLS and OAuth cryptography has never been inventoried.

ToolVeto gives you **3 zero-signup open-source commands**:

1. **`toolveto check`** — Deterministic reliability & security gate in CI (**50 Free OSS checks across 22 invariant families**, `<90s`, `$0`, zero LLM API keys, native SARIF 2.1.0).
2. **`toolveto wrap` / `@toolveto/shield`** — Sub-2ms runtime airbag for atomic idempotency deduplication, sliding-window loop breaking, and cursor pagination.
3. **`toolveto cbom`** — Live TLS 1.3 (`X25519MLKEM768`) + OAuth JWKS probe and zero-secret IDE fleet sweep exporting a standard **CycloneDX 1.6 Post-Quantum CBOM**.

---

## Quickstart

### 1. Scan Any MCP Repo, npm, PyPI, or GitHub Target (Zero Setup, `$0`, 0 LLM Keys)

```bash
# Scan the current MCP repository (defaults to `.`)
npx toolveto@latest check

# Zero-clone static scan of any npm, PyPI, or GitHub MCP server (never executes code)
npx toolveto@latest check npm:@modelcontextprotocol/server-filesystem
npx toolveto@latest check pypi:mcp-server-git
npx toolveto@latest check github:modelcontextprotocol/servers/src/fetch

# Install locally via one-line installer or run via Docker (zero Node required)
curl -sSfL https://toolveto.ai/install.sh | sh
docker run --rm -v "$(pwd):/work" ghcr.io/toolveto/toolveto check

# Show full inline remediation code diffs
npx toolveto@latest check . --format detailed
```

Sample output:

```text
🛡️  ToolVeto Check: ./my-mcp-server

+-----------------------+---------------+----------+------------------------------------------------+------------------------------------+
| TOOL                  | CHECK         | SEVERITY | ISSUE                                          | FIX                                |
+-----------------------+---------------+----------+------------------------------------------------+------------------------------------+
| create_payment_intent | TC-IDEMP-001  | CRITICAL | Mutation lacks explicit idempotency_key param  | Add idempotency_key or Shield      |
| list_invoices         | TC-SCHEMA-001 | HIGH     | Unbounded list tool without limit/cursor       | Add limit (max 100) + cursor       |
+-----------------------+---------------+----------+------------------------------------------------+------------------------------------+

Dimensions: D1:50% · D2:100% · D3:75% · D4:100% · D5:100%
Checks: 18 passed · 2 failed · 0 warnings · 0 LLM calls · $0.00 · 0.14s
ToolVeto Score: 41/100 [Tier: Failed]

⛔ MERGE BLOCKED: FATAL VETO TRIGGERED [VETO_IDEMP]
```

### 2. Suppress Intentional Exceptions (`.toolvetoignore`)

Create a Trivy-style `.toolvetoignore` at your repo root (with optional `exp:YYYY-MM-DD` expiry dates):

```text
# .toolvetoignore
TC-IDEMP-001:put_user_setting exp:2027-06-01 # Natural upsert by primary key
TC-PAIR-001                                  # Read-only webhook helper
*:health_check                               # Utility endpoint
```

---

## Post-Quantum CBOM (`toolveto cbom`)

Probe any live remote MCP URL without cloning a repository, or sweep local Cursor, Claude Desktop, VS Code, and Windsurf configs with zero secret egress:

```bash
# Probe a live remote HTTPS MCP endpoint for TLS 1.3 X25519MLKEM768 & OAuth JWKS
npx toolveto@latest cbom https://mcp.stripe.com

# Pipe standard CycloneDX 1.6 JSON directly into Dependency-Track / CBOMkit / jq
npx toolveto@latest cbom https://mcp.stripe.com --format cyclonedx | jq .

# Sweep local IDE configs + workspace and write CycloneDX 1.6 CBOM to disk
npx toolveto@latest cbom . -o mcp-cbom.cdx.json --fail-on-plaintext --fail-on-hndl CRITICAL
```

See our reproducible live probe across 14 official hosted remote MCP servers (**13/14 hybrid `X25519MLKEM768`**, **0/9 PQ OAuth JWKS**): [`benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md`](./benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md) (reproduce anytime via `node scripts/scan-public-mcp-cbom.mjs`).

---

## Runtime Shield (`@toolveto/shield`)

Can't modify an upstream third-party MCP server? Wrap local IDE configs in one command, or add 5 lines to your Node MCP server for atomic deduplication, loop breaking, and virtualized pagination:

```bash
# Zero-code wrapper for Cursor, Claude Desktop, VS Code, or Windsurf
npx toolveto@latest wrap --client cursor
```

```typescript
import { shield } from '@toolveto/shield';

export default shield(myMcpServer, {
  idempotency: true,                           // SHA-256 payload deduplication
  loopLimit: { count: 5, windowMs: 30_000 },   // Breaks runaway execution loops
  tokenBudget: 4000,                           // Truncates & injects pagination cursors
});
```

---

## CI & Pre-Commit

### Zero-Config GitHub Action (`toolveto/toolveto@v1`)

Blocks critical MCP regressions on pull requests, uploads native alerts to **GitHub Security → Code Scanning** (SARIF 2.1.0), and optionally generates a **CycloneDX 1.6 Post-Quantum CBOM** with **zero API keys or secrets required**:

```yaml
name: ToolVeto MCP Gate
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  mcp-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: toolveto/toolveto@v1
        with:
          cbom: 'true'
          cbom-fail-on-plaintext: 'true'
```

Or scaffold GitHub Actions / GitLab CI, pre-commit hooks, and a starter `.toolvetoignore` in one command:

```bash
npx toolveto@latest init --with-cbom --pre-commit --with-ignore
```

### Pre-Commit Hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/toolveto/toolveto
    rev: v0.3.0
    hooks:
      - id: toolveto-check
      - id: toolveto-cbom
```

---

## Advanced & Compliance Commands

ToolVeto also includes optional enterprise workflows without cluttering the core CLI (`toolveto --help` separates Core vs. Advanced commands):

```bash
# Pin SHA-256 tool schema hashes against runtime rug-pulls
npx toolveto@latest lock .

# Export least-privilege policies (AWS Cedar, OPA Rego, NVIDIA OpenShell / NeMo Guardrails)
npx toolveto@latest export-policy . --format cedar

# Generate signed compliance evidence packets (SOC 2 AI, AIUC-1, OWASP, OSCAL 1.1.2)
npx toolveto@latest evidence . --format oscal --private-key ./signing-key.pem -o evidence.oscal.json

# Synthesize deterministic regression tests from production OTel/JSONL failure traces
npx toolveto@latest ingest ./traces.jsonl
```

---

## Open-Core Architecture & Licensing

ToolVeto runs **50 deterministic Free OSS checks across 22 invariant families** (46 `toolveto check` rules + 4 `toolveto doctor` IDE hygiene checks; **57 total checks** including 7 Cloud SAST rules `SAST-MCP-001..007` in ToolVeto Cloud):

| Component | Path | SPDX License | Purpose |
| :--- | :--- | :--- | :--- |
| **`@toolveto/core`** | [`packages/core`](./packages/core) | **MIT** | Deterministic check engine, `.toolvetoignore`, TLS 1.3 PQC / CycloneDX 1.6 CBOM prober |
| **`toolveto`** | [`packages/cli`](./packages/cli) | **MIT** | CLI (`check`, `cbom`, `wrap`, `discover`, `fix`, `lock`, `evidence`) & Docker image `ghcr.io/toolveto/toolveto` |
| **`@toolveto/shield`** | [`packages/shield`](./packages/shield) | **BUSL-1.1** | Runtime idempotency dedup, cursor virtualization & loop limiter (free for internal production; converts to Apache-2.0 after 4 years) |
| **`toolveto-gateway`** | [`packages/gateway`](./packages/gateway) | **BUSL-1.1** | Standalone reverse-proxy gateway for multi-server deployments (free for internal production; converts to Apache-2.0 after 4 years) |
| **`benchmarks/overhead`** | [`benchmarks/overhead`](./benchmarks/overhead) | **MIT** | Reproducible latency benchmark harness |
| **`corpus/published`** | [`corpus/published`](./corpus/published) | **CC-BY-4.0** | Published fuzzing and idempotency test fixtures |

See [LICENSING.md](./LICENSING.md) and [SECURITY.md](./SECURITY.md) for details.

---

## Contributing

Contributions to `@toolveto/core`, `toolveto` CLI, and `@toolveto/shield` are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for local development instructions.
