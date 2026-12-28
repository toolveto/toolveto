#!/usr/bin/env node
/**
 * Generates a Homebrew formula (Formula/toolveto.rb) from a published npm tarball URL & SHA-256.
 *
 * Usage:
 *   node scripts/gen-homebrew-formula.mjs --version 0.2.0 --sha256 <64-hex> --out Formula/toolveto.rb
 *   node scripts/gen-homebrew-formula.mjs --version 0.2.0 --tarball path/to/toolveto-0.2.0.tgz --out toolveto.rb
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function renderHomebrewFormula({ version, sha256, tarballUrl }) {
  const cleanVersion = String(version || '').replace(/^v/, '').trim();
  if (!/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$/.test(cleanVersion)) {
    throw new Error(`Invalid semver version: '${version}'`);
  }
  const cleanSha = String(sha256 || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanSha)) {
    throw new Error(`Invalid SHA-256 digest: '${sha256}'`);
  }
  const url =
    tarballUrl || `https://registry.npmjs.org/toolveto/-/toolveto-${cleanVersion}.tgz`;

  return `class Toolveto < Formula
  desc "Open-source MCP reliability gate, runtime shield & CycloneDX 1.6 Post-Quantum CBOM scanner"
  homepage "https://toolveto.ai"
  url "${url}"
  sha256 "${cleanSha}"
  license "MIT"

  depends_on "node"

  def install
    system "npm", "install", *std_npm_args
    bin.install_symlink Dir["#{libexec}/bin/*"]
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/toolveto --version")
    assert_match "Core Commands:", shell_output("#{bin}/toolveto --help")
  end
end
`;
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--version' && argv[i + 1]) opts.version = argv[++i];
    else if (a === '--sha256' && argv[i + 1]) opts.sha256 = argv[++i];
    else if (a === '--tarball' && argv[i + 1]) opts.tarball = argv[++i];
    else if (a === '--url' && argv[i + 1]) opts.tarballUrl = argv[++i];
    else if ((a === '--out' || a === '-o') && argv[i + 1]) opts.out = argv[++i];
  }
  return opts;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const opts = parseArgs(process.argv.slice(2));
  let version = opts.version;
  if (!version) {
    const cliPkg = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'packages/cli/package.json'), 'utf8')
    );
    version = cliPkg.version;
  }

  let sha256 = opts.sha256;
  if (!sha256 && opts.tarball) {
    const buf = fs.readFileSync(path.resolve(process.cwd(), opts.tarball));
    sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  }

  const formula = renderHomebrewFormula({
    version,
    sha256,
    tarballUrl: opts.tarballUrl,
  });

  if (opts.out) {
    const outPath = path.resolve(process.cwd(), opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, formula, 'utf8');
    console.log(`Generated Homebrew formula -> ${outPath}`);
  } else {
    process.stdout.write(formula);
  }
}
