# ToolVeto — Launch Kit & Distribution Assets

> **Repository:** https://github.com/toolveto/toolveto
> **Website:** https://toolveto.ai
> **Live Reproducible CBOM Benchmark:** [`benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md`](./benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md)
> **Reproduce Live in 4 Seconds:** `node scripts/scan-public-mcp-cbom.mjs`

---

## 1. Hacker News — Show HN Submission

**Title Option A (Tool-First):**
`Show HN: ToolVeto – Open-source MCP reliability gate, runtime shield, and CycloneDX 1.6 PQC CBOM`

**Title Option B (Live Empirical Data Hook):**
`Show HN: We probed 14 official remote MCP servers for Post-Quantum TLS and OAuth JWKS (CycloneDX CBOM)`

**URL:**
`https://github.com/toolveto/toolveto`

**First Comment / Text Body:**
```text
Hi HN,

We built ToolVeto — an open-source CLI and runtime shield for Model Context Protocol (MCP) servers designed around Trivy/Grype ergonomics (zero signup, zero LLM API keys, compact table output, `.toolvetoignore`, SARIF 2.1.0, and CycloneDX 1.6 CBOM).

Why we built it:
Most MCP tooling focuses either on prompt/description security scanners or LLM-in-the-loop evals. In practice, teams shipping or consuming MCP servers hit three concrete engineering gaps:

1. Server reliability under chaotic agent callers (`toolveto check`):
   Agents retry timed-out mutations, spiral on opaque 500s, and flood context windows with unbounded list responses. `toolveto check` runs deterministic checks locally or in CI (50 Free checks across 22 invariant families including `doctor`, <90s, $0, zero LLM calls) — including live concurrent bursts, mid-response TCP socket-cut crash-commit replays, and zero-clone scanning of published npm, PyPI, or GitHub MCP servers (`npx toolveto@latest check npm:@modelcontextprotocol/server-filesystem`, `pypi:mcp-server-git`, `github:modelcontextprotocol/servers/src/fetch`).

2. Runtime protection for third-party servers you can't patch (`@toolveto/shield` / `toolveto wrap`):
   Drop-in middleware / proxy for atomic SHA-256 payload deduplication, sliding-window loop breaking, and cursor virtualization (auto-paginating oversized responses) in <2ms.

3. Live Post-Quantum CBOM for MCP endpoints (`toolveto cbom`):
   Probes live remote MCP endpoints for TLS 1.3 hybrid PQC key exchange (`X25519MLKEM768`) + OAuth `.well-known` JWKS signing algorithms (or sweeps local Cursor/Claude/VS Code/Windsurf configs zero-secret) and exports standard CycloneDX 1.6 JSON.

Live empirical snapshot across 14 official hosted remote MCP servers (Stripe, PayPal, GitHub, Cloudflare, Supabase, Neon, Vercel, Atlassian, Linear, Notion, Sentry, PostHog, Figma, Hugging Face — non-destructive TLS ClientHello + `.well-known` probe, zero credentials):
- 13/14 (93%) already negotiate hybrid post-quantum TLS 1.3 (`X25519MLKEM768`)
- 1/14 (`https://api.githubcopilot.com`) still negotiates classical-only `X25519` (`RSA-4096`)
- 0/9 (0%) of discovered OAuth JWKS endpoints advertise Post-Quantum JWT signing (`ML-DSA` / FIPS 204); all remain classical (`RS256` / `ES256` / `HS256`)

You can verify any row yourself in 2 seconds with zero signup:
  npx toolveto@latest cbom https://mcp.stripe.com
  npx toolveto@latest cbom https://api.githubcopilot.com
  npx toolveto@latest check npm:@modelcontextprotocol/server-filesystem
  npx toolveto@latest check pypi:mcp-server-git
  npx toolveto@latest check github:modelcontextprotocol/servers/src/fetch

Licensing transparency:
- `@toolveto/core` and `toolveto` CLI (including CBOM, SARIF, `.toolvetoignore`, and GitHub Action): MIT
- `@toolveto/shield` and `toolveto-gateway`: BUSL-1.1 (free for internal production use; converts to Apache-2.0 after 4 years)

Full live CBOM report & dataset: https://github.com/toolveto/toolveto/blob/main/benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md

Would love honest feedback on our CLI ergonomics, `.toolvetoignore` rules, and which MCP checks or CBOM fields are most useful (or too noisy) on your real servers.
```

---

## 2. X / Twitter Launch Thread (6 Posts)

**Post 1 (Hook + Reproducible Data):**
> We probed 14 official hosted MCP servers (Stripe, GitHub, Cloudflare, Supabase, Neon, Linear, Notion, Sentry, Vercel, Atlassian, PayPal, Figma, PostHog, Hugging Face) for Post-Quantum TLS & OAuth JWKS.
>
> • 13/14 (93%) already negotiate hybrid TLS 1.3 (`X25519MLKEM768`)
> • GitHub MCP (`api.githubcopilot.com`) is still classical-only `X25519`
> • 0/9 OAuth JWKS endpoints support Post-Quantum JWT signing (`ML-DSA`)
>
> Verify any row in 2 seconds 👇🧵

**Post 2 (1-Command Verification):**
> No signup. No LLM API keys. No cloning repos.
>
> Probe any live MCP server's cryptography and export a standard CycloneDX 1.6 CBOM:
> `npx toolveto@latest cbom https://mcp.stripe.com -o cbom.cdx.json`
>
> Or sweep local Cursor / Claude Desktop / VS Code configs zero-secret:
> `npx toolveto@latest cbom .`

**Post 3 (Zero-Clone Reliability Testing):**
> Beyond cryptography, agents break MCP servers in ways unit tests miss:
> • Retrying timed-out mutations without idempotency keys (duplicate charges/writes)
> • Looping on opaque 500 stack traces
> • Dumping unbounded lists into the context window
>
> Scan any local repo, npm, PyPI, or GitHub MCP server in seconds ($0, 0 LLM calls, zero execution):
> `npx toolveto@latest check npm:@modelcontextprotocol/server-filesystem`
> `npx toolveto@latest check pypi:mcp-server-git`
> `npx toolveto@latest check github:modelcontextprotocol/servers/src/fetch`

**Post 4 (Runtime Shield):**
> Can't patch a third-party MCP server?
>
> Wrap your local IDE servers in 1 command:
> `npx toolveto@latest wrap --client cursor`
>
> Or drop `@toolveto/shield` in front of your server for <2ms atomic deduplication, sliding-window loop breaking, and automatic response pagination (free for internal production under BUSL-1.1).

**Post 5 (Trivy/Grype Ergonomics):**
> Built to drop straight into pipelines you already use:
> • 3-line zero-secret GitHub Action (`- uses: toolveto/toolveto@v1`) → native GitHub Code Scanning SARIF 2.1.0 + optional CycloneDX 1.6 CBOM (`cbom: 'true'`)
> • Trivy-style `.toolvetoignore` with `exp:YYYY-MM-DD` expiry dates
> • Docker image (`ghcr.io/toolveto/toolveto`) + `.pre-commit-hooks.yaml` + `install.sh` + Homebrew

**Post 6 (Links):**
> Full reproducible CBOM benchmark (CycloneDX 1.6 + Markdown + runner script):
> 🔗 https://github.com/toolveto/toolveto/blob/main/benchmarks/public-mcp-cbom/STATE_OF_MCP_CRYPTO_CBOM_2026.md
>
> Open-source repo (MIT CLI & Core):
> ⭐️ https://github.com/toolveto/toolveto

---

## 3. LinkedIn Post (Platform Eng / AppSec / CISO Audience)

**Headline:**  
`Probing 14 Official Remote MCP Servers for Post-Quantum TLS & OAuth Readiness (Plus Open-Source MCP Reliability Testing)`

**Post:**
```text
As teams connect autonomous AI agents to Stripe, GitHub, Cloudflare, Supabase, Linear, Notion, and internal databases via the Model Context Protocol (MCP), two blind spots show up quickly:

1. Reliability: Agents retry timed-out mutations, spiral on opaque 500s, and flood context windows with unbounded queries.
2. Cryptographic visibility: Security teams rarely have an inventory of which MCP servers developers are running locally, or what TLS / OAuth cryptography those remote endpoints negotiate.

Today we're releasing ToolVeto — an open-source CLI, runtime shield, and CycloneDX 1.6 Post-Quantum CBOM scanner designed to feel as simple as Trivy and Grype:

• `toolveto check` — 50 Free deterministic checks across 22 invariant families in CI (<90s, $0, zero LLM API keys, SARIF 2.1.0, `.toolvetoignore`, and zero-clone `npm:`, `pypi:`, and `github:` scanning)
• `toolveto cbom` — Live TLS 1.3 (`X25519MLKEM768`) + OAuth JWKS probe and zero-secret IDE fleet sweep exporting standard CycloneDX 1.6 JSON (CLI + GitHub Action)
• `@toolveto/shield` / `toolveto wrap` — Sub-2ms runtime deduplication, loop breaking, and cursor pagination (free for internal production use under BUSL-1.1)

To demonstrate `toolveto cbom` on real endpoints, we ran a non-destructive, zero-credential live probe across 14 official remote MCP servers:
• 13/14 (93%) already negotiate hybrid post-quantum TLS 1.3 (`X25519MLKEM768`)
• 1/14 (`api.githubcopilot.com`) still negotiates classical-only `X25519`
• 0/9 discovered OAuth `.well-known` JWKS endpoints advertise Post-Quantum JWT signing (`ML-DSA` / FIPS 204)

Every row is reproducible locally in 2 seconds with `npx toolveto@latest cbom <url>` or `node scripts/scan-public-mcp-cbom.mjs`.

Repo & full CBOM dataset: https://github.com/toolveto/toolveto

#ModelContextProtocol #AppSec #CBOM #PostQuantum #DevSecOps #AIAgents
```
