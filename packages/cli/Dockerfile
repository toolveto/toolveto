# Multi-stage build for ToolVeto CLI (ghcr.io/toolveto/toolveto)
# Usage:
#   docker run --rm -v "$(pwd):/work" ghcr.io/toolveto/toolveto check
#   docker run --rm ghcr.io/toolveto/toolveto cbom https://mcp.example.com
FROM node:22-alpine AS builder

WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10.5.2 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml turbo.json tsconfig.base.json tsconfig.json ./
COPY packages/core ./packages/core
COPY packages/shield ./packages/shield
COPY packages/gateway ./packages/gateway
COPY packages/cli ./packages/cli

RUN pnpm install --frozen-lockfile
RUN pnpm --filter @toolveto/core run build
RUN pnpm --filter @toolveto/shield run build
RUN pnpm --filter toolveto-gateway run build
RUN pnpm --filter toolveto run build
RUN pnpm --filter toolveto --legacy deploy --prod /app/deployed-cli || pnpm --filter toolveto deploy --prod /app/deployed-cli

FROM node:22-alpine AS runner
LABEL org.opencontainers.image.source="https://github.com/toolveto/toolveto"
LABEL org.opencontainers.image.description="ToolVeto CLI — Deterministic MCP Reliability Gate, Runtime Shield Wrapper & CycloneDX 1.6 Post-Quantum CBOM Scanner"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /opt/toolveto
ENV NODE_ENV=production
ENV TOOLVETO_NO_TELEMETRY=1

COPY --from=builder --chown=0:0 /app/deployed-cli ./
RUN chmod -R a-w /opt/toolveto && mkdir -p /work && chown node:node /work

USER node
WORKDIR /work

ENTRYPOINT ["node", "/opt/toolveto/dist/bin/toolveto.js"]
CMD ["--help"]
