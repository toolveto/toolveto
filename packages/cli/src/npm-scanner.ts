import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { CLI_VERSION } from './telemetry.js';

export interface ParsedNpmSpec {
  name: string;
  versionOrTag: string;
  normalizedSpec: string;
}

export interface FetchedNpmPackage {
  name: string;
  version: string;
  tarballUrl: string;
  extractedDir: string;
  filesExtracted: number;
  cleanup: () => void;
}

export interface FetchNpmPackageOptions {
  registryUrl?: string;
  timeoutMs?: number;
}

const VALID_NPM_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const VALID_VERSION_OR_TAG_RE = /^[A-Za-z0-9._+-]{1,128}$/;

const MAX_TARBALL_BYTES = 25 * 1024 * 1024; // 25 MB compressed tarball cap
const MAX_EXTRACTED_BYTES = 30 * 1024 * 1024; // 30 MB zip-bomb cap
const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB per extracted file
const MAX_EXTRACTED_FILES = 500;

const ALLOWED_EXTRACT_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.json',
  '.yaml',
  '.yml',
  '.py',
  '.toml',
  '.go',
  '.html',
  '.md',
]);

export interface TarExtractOptions {
  /** Strip the first path segment (e.g. GitHub `<owner>-<repo>-<sha>/` or PyPI sdist `<pkg>-<ver>/`). */
  stripTopLevelDir?: boolean;
  /** Only extract entries under this relative POSIX subpath, rebasing extracted files to destDir. */
  subpathPrefix?: string;
}

export function isNpmTarget(raw?: string): boolean {
  return typeof raw === 'string' && /^npm:/i.test(raw.trim());
}

/**
 * Parses `npm:@scope/name@1.2.3` or `npm:pkg-name` into validated package name and version/tag.
 */
export function parseNpmTargetSpec(raw: string): ParsedNpmSpec {
  const trimmed = String(raw || '').trim();
  if (!/^npm:/i.test(trimmed)) {
    throw new Error(`Invalid npm target '${raw}': must start with 'npm:'`);
  }
  const rest = trimmed.slice(4).trim();
  if (!rest) {
    throw new Error(`Invalid npm target '${raw}': missing package name`);
  }

  let name = rest;
  let versionOrTag = 'latest';

  if (rest.startsWith('@')) {
    const slashIdx = rest.indexOf('/');
    if (slashIdx === -1) {
      throw new Error(`Invalid scoped npm package '${rest}'`);
    }
    const atVersionIdx = rest.indexOf('@', slashIdx + 1);
    if (atVersionIdx !== -1) {
      name = rest.slice(0, atVersionIdx);
      versionOrTag = rest.slice(atVersionIdx + 1) || 'latest';
    }
  } else {
    const atVersionIdx = rest.indexOf('@');
    if (atVersionIdx !== -1) {
      name = rest.slice(0, atVersionIdx);
      versionOrTag = rest.slice(atVersionIdx + 1) || 'latest';
    }
  }

  if (!VALID_NPM_NAME_RE.test(name) || name.includes('..')) {
    throw new Error(`Invalid npm package name '${name}'`);
  }
  if (!VALID_VERSION_OR_TAG_RE.test(versionOrTag) || versionOrTag.includes('..')) {
    throw new Error(`Invalid npm version or tag '${versionOrTag}'`);
  }

  return {
    name,
    versionOrTag,
    normalizedSpec: `npm:${name}@${versionOrTag}`,
  };
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function readTarString(buf: Buffer, offset: number, length: number): string {
  let end = offset;
  const max = Math.min(buf.length, offset + length);
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(offset, end).toString('utf8');
}

function parseTarOctal(buf: Buffer, offset: number, length: number): number {
  const raw = readTarString(buf, offset, length).trim();
  if (!raw) return 0;
  const parsed = parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxPath(paxData: Buffer): string | undefined {
  const text = paxData.toString('utf8');
  for (const line of text.split('\n')) {
    const match = /^\d+\s+path=(.+)$/.exec(line);
    if (match?.[1]) return match[1];
  }
  return undefined;
}

/**
 * Pure-Node, zero-shell POSIX ustar .tgz extractor with zip-slip, symlink, and tar-bomb protection.
 * Extracts only regular source/manifest files relevant to static MCP inspection.
 */
export function extractTarGzSafely(
  tgzBuffer: Buffer,
  destDir: string,
  options: TarExtractOptions = {}
): number {
  const tarBuf = zlib.gunzipSync(tgzBuffer, { maxOutputLength: MAX_EXTRACTED_BYTES * 2 });
  const realDest = fs.realpathSync(destDir);
  const normalizedSubpath = options.subpathPrefix
    ? options.subpathPrefix.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '')
    : '';
  let offset = 0;
  let filesExtracted = 0;
  let totalBytes = 0;
  let pendingLongName: string | undefined;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    // Two consecutive zero blocks mark end-of-archive
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const namePart = readTarString(header, 0, 100);
    const prefixPart = readTarString(header, 345, 155);
    const size = parseTarOctal(header, 124, 12);
    const typeFlag = header[156];
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const paddedBlocks = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedBlocks;

    if (dataEnd > tarBuf.length) break;

    // PAX extended header ('x') or GNU LongLink ('L')
    if (typeFlag === 0x78 /* 'x' */) {
      pendingLongName = parsePaxPath(tarBuf.subarray(dataStart, dataEnd));
      continue;
    }
    if (typeFlag === 0x4c /* 'L' */) {
      pendingLongName = readTarString(tarBuf, dataStart, size);
      continue;
    }

    const rawEntryName = pendingLongName || (prefixPart ? `${prefixPart}/${namePart}` : namePart);
    pendingLongName = undefined;

    // Regular files only (typeFlag '0' = 0x30 or NUL = 0x00). Never materialize symlinks/hardlinks/devices.
    if (typeFlag !== 0x30 && typeFlag !== 0x00) {
      continue;
    }
    if (!rawEntryName || rawEntryName.includes('\0')) continue;

    // Normalize slashes and strip leading archive directory prefix
    let relPath = rawEntryName.replace(/\\/g, '/').replace(/^\.\//, '');
    if (options.stripTopLevelDir) {
      const firstSlash = relPath.indexOf('/');
      if (firstSlash === -1) continue;
      relPath = relPath.slice(firstSlash + 1);
    } else if (relPath.startsWith('package/')) {
      relPath = relPath.slice('package/'.length);
    }
    if (!relPath || relPath.startsWith('/') || relPath.includes('..')) {
      continue;
    }

    if (normalizedSubpath) {
      if (relPath === normalizedSubpath) {
        relPath = path.posix.basename(relPath);
      } else if (relPath.startsWith(`${normalizedSubpath}/`)) {
        relPath = relPath.slice(normalizedSubpath.length + 1);
      } else {
        continue;
      }
      if (!relPath || relPath.startsWith('/') || relPath.includes('..')) {
        continue;
      }
    }

    const ext = path.extname(relPath).toLowerCase();
    if (!ALLOWED_EXTRACT_EXTENSIONS.has(ext)) {
      continue;
    }
    if (size > MAX_SINGLE_FILE_BYTES) {
      continue;
    }
    if (filesExtracted >= MAX_EXTRACTED_FILES || totalBytes + size > MAX_EXTRACTED_BYTES) {
      break;
    }

    const outPath = path.resolve(realDest, relPath);
    const relFromRoot = path.relative(realDest, outPath);
    if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
      continue;
    }

    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, tarBuf.subarray(dataStart, dataEnd));
    filesExtracted += 1;
    totalBytes += size;
  }

  return filesExtracted;
}

async function fetchBoundedBuffer(
  url: string,
  timeoutMs: number,
  maxBytes: number,
  allowHttpLoopback: boolean
): Promise<Buffer> {
  const res = await fetch(url, {
    headers: {
      'User-Agent': `toolveto-cli/${CLI_VERSION}`,
      Accept: 'application/octet-stream, application/json',
    },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  const finalUrl = res.url || url;
  const parsedFinal = new URL(finalUrl);
  const finalIsLoopback = parsedFinal.protocol === 'http:' && isLoopbackHost(parsedFinal.hostname);
  if (parsedFinal.protocol !== 'https:' && !(allowHttpLoopback && finalIsLoopback)) {
    throw new Error(`Refusing insecure redirect target '${finalUrl}'`);
  }
  const declaredLen = Number(res.headers.get('content-length') || 0);
  if (declaredLen > maxBytes) {
    throw new Error(`Tarball exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  const arr = new Uint8Array(await res.arrayBuffer());
  if (arr.byteLength > maxBytes) {
    throw new Error(`Tarball exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return Buffer.from(arr);
}

function verifyTarballIntegrity(
  buf: Buffer,
  dist: { integrity?: string } | undefined
): void {
  const rawIntegrity = typeof dist?.integrity === 'string' ? dist.integrity.trim() : '';
  if (!rawIntegrity) {
    throw new Error('npm package metadata missing modern Subresource Integrity digest (sha512/sha384/sha256)');
  }

  const tokens = rawIntegrity.split(/\s+/).filter(Boolean);
  const preferredAlgs = ['sha512', 'sha384', 'sha256'] as const;

  for (const alg of preferredAlgs) {
    const prefix = `${alg}-`;
    const token = tokens.find((t) => t.startsWith(prefix));
    if (!token) continue;

    const expectedBuf = Buffer.from(token.slice(prefix.length).trim(), 'base64');
    const actualBuf = crypto.createHash(alg).update(buf).digest();
    if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
      throw new Error(`npm tarball ${alg.toUpperCase()} integrity check failed`);
    }
    return;
  }

  throw new Error(
    `npm package dist.integrity does not include a supported strong digest (sha512/sha384/sha256): '${rawIntegrity}'`
  );
}

/**
 * Zero-clone, zero-execution npm MCP package fetcher & safe tarball extractor.
 * Never executes `npm install` or package lifecycle scripts.
 */
export async function fetchAndExtractNpmPackage(
  rawSpec: string,
  options: FetchNpmPackageOptions = {}
): Promise<FetchedNpmPackage> {
  const spec = parseNpmTargetSpec(rawSpec);
  const timeoutMs = options.timeoutMs ?? 20_000;
  const rawRegistry = (
    options.registryUrl ||
    process.env.TOOLVETO_NPM_REGISTRY ||
    process.env.NPM_CONFIG_REGISTRY ||
    'https://registry.npmjs.org'
  ).replace(/\/+$/, '');

  const parsedRegistry = new URL(rawRegistry);
  const allowHttpLoopback = parsedRegistry.protocol === 'http:' && isLoopbackHost(parsedRegistry.hostname);
  if (parsedRegistry.protocol !== 'https:' && !allowHttpLoopback) {
    throw new Error(`Refusing insecure non-HTTPS npm registry '${rawRegistry}'`);
  }

  const encodedPkg = encodeURIComponent(spec.name).replace(/%40/g, '@');
  const encodedVer = encodeURIComponent(spec.versionOrTag);
  const versionMetaUrl = `${rawRegistry}/${encodedPkg}/${encodedVer}`;

  let versionMeta: any = null;
  const directRes = await fetch(versionMetaUrl, {
    headers: { 'User-Agent': `toolveto-cli/${CLI_VERSION}`, Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (directRes.ok) {
    versionMeta = await directRes.json();
  } else {
    // Fallback to full packument (some private registries don't support /:pkg/:tag directly)
    const packRes = await fetch(`${rawRegistry}/${encodedPkg}`, {
      headers: { 'User-Agent': `toolveto-cli/${CLI_VERSION}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!packRes.ok) {
      throw new Error(`Failed to resolve npm package '${spec.name}@${spec.versionOrTag}' (HTTP ${packRes.status})`);
    }
    const packument: any = await packRes.json();
    const resolvedTag = packument?.['dist-tags']?.[spec.versionOrTag] || spec.versionOrTag;
    versionMeta = packument?.versions?.[resolvedTag];
  }

  if (!versionMeta || typeof versionMeta !== 'object' || !versionMeta.dist?.tarball) {
    throw new Error(`Package '${spec.name}@${spec.versionOrTag}' metadata missing dist.tarball`);
  }

  const tarballUrl = String(versionMeta.dist.tarball);
  const parsedTarball = new URL(tarballUrl);
  const tarballIsLoopback = parsedTarball.protocol === 'http:' && isLoopbackHost(parsedTarball.hostname);
  if (parsedTarball.protocol !== 'https:' && !(allowHttpLoopback && tarballIsLoopback)) {
    throw new Error(`Refusing insecure tarball URL '${tarballUrl}'`);
  }

  const tgzBuf = await fetchBoundedBuffer(tarballUrl, timeoutMs, MAX_TARBALL_BYTES, allowHttpLoopback);
  verifyTarballIntegrity(tgzBuf, versionMeta.dist);

  const extractedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'toolveto-npm-'));
  let filesExtracted = 0;
  try {
    filesExtracted = extractTarGzSafely(tgzBuf, extractedDir);
  } catch (err) {
    fs.rmSync(extractedDir, { recursive: true, force: true });
    throw err;
  }

  return {
    name: String(versionMeta.name || spec.name),
    version: String(versionMeta.version || spec.versionOrTag),
    tarballUrl,
    extractedDir,
    filesExtracted,
    cleanup: () => {
      try {
        fs.rmSync(extractedDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    },
  };
}
