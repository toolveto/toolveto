# State of Public MCP Cryptography & Post-Quantum Readiness (CBOM) — 2026

*An Open, Independently Reproducible TLS 1.3 (`X25519MLKEM768`) & OAuth JWKS Cryptographic Bill of Materials Benchmark*

- **Generated (UTC):** `2026-12-26T00:23:42.467Z`
- **Mode:** `LIVE_PROBE` (non-destructive TLS 1.3 ClientHello + `.well-known` JWKS discovery; zero credentials, zero tool mutations)
- **Standard:** CycloneDX 1.6 CBOM (`cbom.cdx.json`) · NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)
- **Reproduce Any Row:** `npx toolveto@latest cbom <endpoint-url>`

## Summary

| Metric | Result |
| :--- | :---: |
| **Public MCP Endpoints Cataloged** | **14** |
| **Successfully Probed Over TLS** | **14/14** |
| **Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768` / ML-KEM)** | **13/14 (93%)** |
| **Classical-Only TLS (Harvest-Now-Decrypt-Later Exposed)** | **1** |
| **OAuth JWKS Post-Quantum Signing (`ML-DSA`)** | **0/9** |
| **Plaintext HTTP Endpoints** | **0** |

## Endpoint CBOM Matrix

| MCP Server | Category | Origin | TLS / Key Exchange | X.509 Cert | OAuth JWKS | PQC Status | HNDL Priority |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Stripe MCP** | Payments | `https://mcp.stripe.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | — | 🟢 PQC Hybrid | **PQC_READY** |
| **PayPal MCP** | Payments | `https://mcp.paypal.com` | TLSv1.3 / `X25519MLKEM768` | RSA-2048 | `RS256, ES256` | 🟢 PQC Hybrid | **MEDIUM** |
| **GitHub Official MCP** | Source Code | `https://api.githubcopilot.com` | TLSv1.3 / `X25519` | RSA-4096 | — | 🟡 Classical Only | **HIGH** |
| **Cloudflare API MCP** | Infrastructure | `https://mcp.cloudflare.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | `RS256, ES256` | 🟢 PQC Hybrid | **MEDIUM** |
| **Supabase MCP** | Database | `https://mcp.supabase.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | — | 🟢 PQC Hybrid | **PQC_READY** |
| **Neon Postgres MCP** | Database | `https://mcp.neon.tech` | TLSv1.3 / `X25519MLKEM768` | RSA-2048 | `RS256, PS256, ES256` | 🟢 PQC Hybrid | **MEDIUM** |
| **Vercel MCP** | Infrastructure | `https://mcp.vercel.com` | TLSv1.3 / `X25519MLKEM768` | RSA-2048 | `RS256, HS256, HS384` | 🟢 PQC Hybrid | **MEDIUM** |
| **Atlassian MCP** | Collaboration | `https://mcp.atlassian.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (secp384r1)-384 | — | 🟢 PQC Hybrid | **PQC_READY** |
| **Linear MCP** | Issue Tracking | `https://mcp.linear.app` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | `RS256` | 🟢 PQC Hybrid | **MEDIUM** |
| **Notion MCP** | Knowledge Base | `https://mcp.notion.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | `RS256, ES256` | 🟢 PQC Hybrid | **MEDIUM** |
| **Sentry MCP** | Observability | `https://mcp.sentry.dev` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | `RS256, ES256` | 🟢 PQC Hybrid | **MEDIUM** |
| **PostHog MCP** | Analytics | `https://mcp.posthog.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (prime256v1)-256 | `RS256` | 🟢 PQC Hybrid | **MEDIUM** |
| **Figma MCP** | Design | `https://mcp.figma.com` | TLSv1.3 / `X25519MLKEM768` | ECDSA (secp384r1)-384 | — | 🟢 PQC Hybrid | **MEDIUM** |
| **Hugging Face MCP** | AI Hub | `https://huggingface.co` | TLSv1.3 / `X25519MLKEM768` | RSA-2048 | `RS256, RSA` | 🟢 PQC Hybrid | **MEDIUM** |

## Reproduce Locally

```bash
# Reproduce the entire public MCP CBOM benchmark + CycloneDX 1.6 bundle:
node scripts/scan-public-mcp-cbom.mjs

# Probe any single endpoint directly (zero clone, zero signup):
npx toolveto@latest cbom https://mcp.stripe.com -o stripe-cbom.cdx.json
```
