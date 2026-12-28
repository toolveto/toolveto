#!/bin/sh
# ToolVeto CLI one-line installer (POSIX sh)
# Usage:
#   curl -sSfL https://toolveto.ai/install.sh | sh
#   curl -sSfL https://toolveto.ai/install.sh | sh -s -- --version 0.2.0 --dir "$HOME/.local/bin"
set -eu

VERSION="${TOOLVETO_VERSION:-latest}"
INSTALL_DIR="${TOOLVETO_INSTALL_DIR:-}"
HOME_PREFIX="${TOOLVETO_HOME:-$HOME/.toolveto/cli}"

usage() {
  cat <<'EOF'
ToolVeto CLI Installer

Usage:
  install.sh [--version <semver|latest>] [--dir <bin-dir>] [--help]

Environment variables:
  TOOLVETO_VERSION      Version tag to install (default: latest)
  TOOLVETO_INSTALL_DIR  Directory for the `toolveto` symlink (default: ~/.local/bin)
  TOOLVETO_HOME         Isolated install prefix (default: ~/.toolveto/cli)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version)
      [ $# -ge 2 ] || { echo "Error: --version requires a value" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    -d|--dir)
      [ $# -ge 2 ] || { echo "Error: --dir requires a value" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Validate VERSION token strictly (prevent argument or shell injection)
case "$VERSION" in
  latest|[0-9]*)
    if ! printf '%s' "$VERSION" | grep -Eq '^(latest|[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?)$'; then
      echo "Error: Invalid TOOLVETO_VERSION '$VERSION'." >&2
      exit 1
    fi
    ;;
  *)
    echo "Error: Invalid TOOLVETO_VERSION '$VERSION'." >&2
    exit 1
    ;;
esac

if [ -z "$INSTALL_DIR" ]; then
  if [ -w "/usr/local/bin" ] && [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="$HOME/.local/bin"
  fi
fi

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  cat >&2 <<'EOF'
Error: Node.js (>=20.19 or >=22.12) and npm are required for the local CLI install.

Zero-Node alternative (Docker):
  docker run --rm -v "$(pwd):/work" ghcr.io/toolveto/toolveto check
  docker run --rm ghcr.io/toolveto/toolveto cbom https://mcp.example.com

Or install via Homebrew:
  brew install toolveto/tap/toolveto
EOF
  exit 1
fi

NODE_VER="$(node -p "process.versions.node")"
NODE_OK="$(node -e "
  const [maj, min] = process.versions.node.split('.').map(Number);
  const ok = (maj === 20 && min >= 19) || (maj === 22 && min >= 12) || maj > 22 || maj === 21;
  process.stdout.write(ok ? '1' : '0');
")"
if [ "$NODE_OK" != "1" ]; then
  echo "Error: ToolVeto requires Node.js >=20.19.0 or >=22.12.0 (found v${NODE_VER})." >&2
  echo "Tip: Run with Docker instead: docker run --rm -v \"\$(pwd):/work\" ghcr.io/toolveto/toolveto check" >&2
  exit 1
fi

echo "Installing toolveto@${VERSION} into ${HOME_PREFIX}..."
mkdir -p "$HOME_PREFIX" "$INSTALL_DIR"

npm install --prefix "$HOME_PREFIX" --no-audit --no-fund --silent "toolveto@${VERSION}"

BIN_TARGET="$HOME_PREFIX/node_modules/.bin/toolveto"
if [ ! -x "$BIN_TARGET" ]; then
  echo "Error: Installed binary not found at ${BIN_TARGET}." >&2
  exit 1
fi

ln -sf "$BIN_TARGET" "$INSTALL_DIR/toolveto"

INSTALLED_VER="$("$INSTALL_DIR/toolveto" --version 2>/dev/null || true)"
echo ""
echo "Installed toolveto ${INSTALLED_VER} -> ${INSTALL_DIR}/toolveto"

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

cat <<'EOF'

Quickstart:
  toolveto check                                # Scan current MCP repo ($0, 0 LLM keys)
  toolveto check npm:@modelcontextprotocol/server-filesystem
  toolveto cbom https://mcp.example.com         # Live TLS 1.3 ML-KEM-768 + OAuth JWKS CBOM
  toolveto wrap --client cursor                 # Wrap local IDE MCP servers with @toolveto/shield
EOF
