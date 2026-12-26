import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { extractTarGzSafely, isLoopbackHost } from './npm-scanner.js';
import { CLI_VERSION } from './telemetry.js';

export interface ParsedPypiSpec {
  name: string;
  version?: string;
  normalizedSpec: string;
}

export interface FetchedPypiPackage {
  name: string;
  version: string;
  downloadUrl: string;
  archiveKind: 'wheel' | 'sdist-targz' | 'zip';
  extractedDir: string;
  filesExtracted: number;
  cleanup: () => void;
}

export interface FetchPypiOptions {
  pypiUrl?: string;
  timeoutMs?: number;
}

export interface ParsedGithubSpec {
  owner: string;
  repo: string;
  ref?: string;
  subpath?: string;
  normalizedSpec: string;
}

export interface FetchedGithubRepo {
  owner: string;
  repo: string;
  ref?: string;
  subpath?: string;
  tarballUrl: string;
  extractedDir: string;
  filesExtracted: number;
  cleanup: () => void;
}

export interface FetchGithubOptions {
  githubApiUrl?: string;
  githubToken?: string;
  timeoutMs?: number;
}

const VALID_PYPI_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const VALID_PYPI_VERSION_RE = /^[A-Za-z0-9._+!-]{1,128}$/;

const VALID_GH_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const VALID_GH_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const VALID_GH_REF_RE = /^[A-Za-z0-9._/-]{1,128}$/;

const MAX_ARCHIVE_BYTES = 35 * 1024 * 1024; // 35 MB compressed archive cap
const MAX_EXTRACTED_BYTES = 40 * 1024 * 1024; // 40 MB zip-bomb cap
const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB per extracted file
const MAX_EXTRACTED_FILES = 600;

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

export function isPypiTarget(raw?: string): boolean {
  return typeof raw === 'string' && /^pypi:/i.test(raw.trim());
}

export function isGithubTarget(raw?: string): boolean {
  return typeof raw === 'string' && /^(?:github|gh):/i.test(raw.trim());
}

/**
 * Parses `pypi:mcp-server-git`, `pypi:mcp-server-git@0.6.2`, or `pypi:mcp-server-git==0.6.2`.
 */
export function parsePypiTargetSpec(raw: string): ParsedPypiSpec {
  const trimmed = String(raw || '').trim();
  if (!/^pypi:/i.test(trimmed)) {
    throw new Error(`Invalid PyPI target '${raw}': must start with 'pypi:'`);
  }
  const rest = trimmed.slice(5).trim();
  if (!rest) {
    throw new Error(`Invalid PyPI target '${raw}': missing package name`);
  }

  let name = rest;
  let version: string | undefined;

  const eqIdx = rest.indexOf('==');
  const atIdx = rest.indexOf('@');
  if (eqIdx !== -1) {
    name = rest.slice(0, eqIdx).trim();
    version = rest.slice(eqIdx + 2).trim();
    if (!version) {
      throw new Error(`Invalid PyPI target '${raw}': empty version after '=='`);
    }
  } else if (atIdx !== -1) {
    name = rest.slice(0, atIdx).trim();
    version = rest.slice(atIdx + 1).trim();
    if (!version) {
      throw new Error(`Invalid PyPI target '${raw}': empty version after '@'`);
    }
  }

  if (!VALID_PYPI_NAME_RE.test(name) || name.includes('..')) {
    throw new Error(`Invalid PyPI package name '${name}'`);
  }
  if (version !== undefined && (!VALID_PYPI_VERSION_RE.test(version) || version.includes('..'))) {
    throw new Error(`Invalid PyPI version '${version}'`);
  }

  return {
    name,
    ...(version ? { version } : {}),
    normalizedSpec: version ? `pypi:${name}@${version}` : `pypi:${name}`,
  };
}

/**
 * Parses:
 *  - `github:owner/repo`
 *  - `github:owner/repo@ref`
 *  - `github:owner/repo/sub/path`
 *  - `github:owner/repo@ref/sub/path`
 *  - `gh:owner/repo/sub/path@ref`
 */
export function parseGithubTargetSpec(raw: string): ParsedGithubSpec {
  const trimmed = String(raw || '').trim();
  const prefixMatch = /^(?:github|gh):/i.exec(trimmed);
  if (!prefixMatch) {
    throw new Error(`Invalid GitHub target '${raw}': must start with 'github:' or 'gh:'`);
  }

  let rest = trimmed.slice(prefixMatch[0].length).trim().replace(/^\/+/, '');
  if (!rest) {
    throw new Error(`Invalid GitHub target '${raw}': missing owner/repo`);
  }

  // Support trailing `@ref` after subpath (e.g. github:owner/repo/src/server@v1.0.0)
  // or `@ref` directly on repo segment (e.g. github:owner/repo@main/src/server)
  const rawSegments = rest.split('/').filter((s) => s.length > 0);
  if (rawSegments.length < 2) {
    throw new Error(`Invalid GitHub target '${raw}': expected 'github:<owner>/<repo>[@ref][/<subpath>]'`);
  }

  const owner = rawSegments[0]!;
  let repoSegment = rawSegments[1]!;
  let ref: string | undefined;
  let subpathSegments = rawSegments.slice(2);

  const repoAtIdx = repoSegment.indexOf('@');
  if (repoAtIdx !== -1) {
    ref = repoSegment.slice(repoAtIdx + 1);
    repoSegment = repoSegment.slice(0, repoAtIdx);
  } else if (subpathSegments.length > 0) {
    const lastSeg = subpathSegments[subpathSegments.length - 1]!;
    const lastAtIdx = lastSeg.indexOf('@');
    if (lastAtIdx !== -1) {
      ref = lastSeg.slice(lastAtIdx + 1);
      subpathSegments[subpathSegments.length - 1] = lastSeg.slice(0, lastAtIdx);
    }
  }

  const repo = repoSegment.replace(/\.git$/i, '');
  if (!VALID_GH_OWNER_RE.test(owner)) {
    throw new Error(`Invalid GitHub owner '${owner}'`);
  }
  if (!VALID_GH_REPO_RE.test(repo) || repo === '.' || repo === '..' || repo.includes('..')) {
    throw new Error(`Invalid GitHub repository name '${repo}'`);
  }
  if (ref !== undefined) {
    if (!ref || !VALID_GH_REF_RE.test(ref) || ref.includes('..') || ref.startsWith('/') || ref.endsWith('/')) {
      throw new Error(`Invalid GitHub ref '${ref}'`);
    }
  }

  let subpath: string | undefined;
  if (subpathSegments.length > 0) {
    const cleanSegments = subpathSegments.filter(Boolean);
    for (const seg of cleanSegments) {
      if (seg === '.' || seg === '..' || seg.includes('..') || seg.includes('\0') || seg.includes('\\')) {
        throw new Error(`Invalid GitHub subpath segment '${seg}'`);
      }
    }
    if (cleanSegments.length > 0) {
      subpath = cleanSegments.join('/');
    }
  }

  const normalizedSpec =
    `github:${owner}/${repo}` +
    (ref ? `@${ref}` : '') +
    (subpath ? `/${subpath}` : '');

  return {
    owner,
    repo,
    ...(ref ? { ref } : {}),
    ...(subpath ? { subpath } : {}),
    normalizedSpec,
  };
}

/**
 * Pure-Node, zero-dependency ZIP/Wheel (.whl) extractor with zip-slip, symlink, and zip-bomb defense.
 * Parses the ZIP Central Directory (supporting streaming/data-descriptor wheels) and extracts only
 * safe regular source/manifest files.
 */
export function extractZipSafely(
  zipBuffer: Buffer,
  destDir: string,
  options: { stripTopLevelDir?: boolean; subpathPrefix?: string } = {}
): number {
  const realDest = fs.realpathSync(destDir);
  const normalizedSubpath = options.subpathPrefix
    ? options.subpathPrefix.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '')
    : '';

  // Locate End of Central Directory (EOCD) signature 0x06054b50
  const minEocdOffset = Math.max(0, zipBuffer.length - 65_557);
  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= minEocdOffset; i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Invalid ZIP/wheel archive: missing End of Central Directory record');
  }

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const centralDirSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const centralDirOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  if (centralDirOffset + centralDirSize > zipBuffer.length) {
    throw new Error('Invalid ZIP/wheel archive: Central Directory bounds exceed buffer');
  }

  let offset = centralDirOffset;
  let filesExtracted = 0;
  let totalBytes = 0;

  for (let idx = 0; idx < totalEntries && offset + 46 <= centralDirOffset + centralDirSize; idx++) {
    if (zipBuffer.readUInt32LE(offset) !== 0x02014b50) {
      break;
    }

    const compressionMethod = zipBuffer.readUInt16LE(offset + 10);
    const compressedSize = zipBuffer.readUInt32LE(offset + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(offset + 24);
    const fileNameLen = zipBuffer.readUInt16LE(offset + 28);
    const extraLen = zipBuffer.readUInt16LE(offset + 30);
    const commentLen = zipBuffer.readUInt16LE(offset + 32);
    const externalAttr = zipBuffer.readUInt32LE(offset + 38);
    const localHeaderOffset = zipBuffer.readUInt32LE(offset + 42);

    const rawName = zipBuffer.subarray(offset + 46, offset + 46 + fileNameLen).toString('utf8');
    offset += 46 + fileNameLen + extraLen + commentLen;

    // Skip directories, null-byte names, and Unix symlinks (mode 0o120000)
    if (!rawName || rawName.endsWith('/') || rawName.includes('\0')) continue;
    const unixFileType = (externalAttr >>> 16) & 0o170000;
    if (unixFileType === 0o120000) continue;

    let relPath = rawName.replace(/\\/g, '/').replace(/^\.\//, '');
    if (options.stripTopLevelDir) {
      const firstSlash = relPath.indexOf('/');
      if (firstSlash === -1) continue;
      relPath = relPath.slice(firstSlash + 1);
    }
    if (!relPath || relPath.startsWith('/') || relPath.includes('..')) continue;

    if (normalizedSubpath) {
      if (relPath === normalizedSubpath) {
        relPath = path.posix.basename(relPath);
      } else if (relPath.startsWith(`${normalizedSubpath}/`)) {
        relPath = relPath.slice(normalizedSubpath.length + 1);
      } else {
        continue;
      }
      if (!relPath || relPath.startsWith('/') || relPath.includes('..')) continue;
    }

    const ext = path.extname(relPath).toLowerCase();
    if (!ALLOWED_EXTRACT_EXTENSIONS.has(ext)) continue;
    if (uncompressedSize > MAX_SINGLE_FILE_BYTES) continue;
    if (filesExtracted >= MAX_EXTRACTED_FILES || totalBytes + uncompressedSize > MAX_EXTRACTED_BYTES) {
      break;
    }

    // Validate Local File Header (0x04034b50)
    if (localHeaderOffset + 30 > zipBuffer.length) continue;
    if (zipBuffer.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;
    const lfhNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBuffer.length) continue;

    const compressedData = zipBuffer.subarray(dataStart, dataEnd);
    let fileContent: Buffer;
    if (compressionMethod === 0) {
      fileContent = compressedData;
    } else if (compressionMethod === 8) {
      fileContent = zlib.inflateRawSync(compressedData, { maxOutputLength: MAX_SINGLE_FILE_BYTES });
    } else {
      continue;
    }

    if (fileContent.length > MAX_SINGLE_FILE_BYTES) continue;
    if (totalBytes + fileContent.length > MAX_EXTRACTED_BYTES) break;

    const outPath = path.resolve(realDest, relPath);
    const relFromRoot = path.relative(realDest, outPath);
    if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) continue;

    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, fileContent);
    filesExtracted += 1;
    totalBytes += fileContent.length;
  }

  return filesExtracted;
}

async function fetchBoundedArchive(
  url: string,
  timeoutMs: number,
  maxBytes: number,
  headers: Record<string, string>,
  allowHttpLoopback: boolean
): Promise<{ buffer: Buffer; finalUrl: string }> {
  const res = await fetch(url, {
    headers,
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
    throw new Error(`Archive exceeds maximum allowed size (${maxBytes} bytes)`);
  }

  const arr = new Uint8Array(await res.arrayBuffer());
  if (arr.byteLength > maxBytes) {
    throw new Error(`Archive exceeds maximum allowed size (${maxBytes} bytes)`);
  }

  return { buffer: Buffer.from(arr), finalUrl };
}

function verifySha256Hex(buf: Buffer, expectedHex?: string): void {
  const clean = typeof expectedHex === 'string' ? expectedHex.trim().toLowerCase() : '';
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('PyPI package metadata missing valid SHA-256 digest');
  }
  const expectedBuf = Buffer.from(clean, 'hex');
  const actualBuf = crypto.createHash('sha256').update(buf).digest();
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    throw new Error('PyPI package SHA-256 integrity check failed');
  }
}

/**
 * Zero-clone, zero-execution PyPI MCP package fetcher & safe wheel/sdist extractor.
 * Never invokes `pip`, `uv`, or `setup.py`.
 */
export async function fetchAndExtractPypiPackage(
  rawSpec: string,
  options: FetchPypiOptions = {}
): Promise<FetchedPypiPackage> {
  const spec = parsePypiTargetSpec(rawSpec);
  const timeoutMs = options.timeoutMs ?? 20_000;
  const rawBase = (options.pypiUrl || process.env.TOOLVETO_PYPI_URL || 'https://pypi.org').replace(/\/+$/, '');
  const parsedBase = new URL(rawBase);
  const allowHttpLoopback = parsedBase.protocol === 'http:' && isLoopbackHost(parsedBase.hostname);
  if (parsedBase.protocol !== 'https:' && !allowHttpLoopback) {
    throw new Error(`Refusing insecure non-HTTPS PyPI URL '${rawBase}'`);
  }

  const metaUrl = spec.version
    ? `${rawBase}/pypi/${encodeURIComponent(spec.name)}/${encodeURIComponent(spec.version)}/json`
    : `${rawBase}/pypi/${encodeURIComponent(spec.name)}/json`;

  const metaRes = await fetch(metaUrl, {
    headers: { 'User-Agent': `toolveto-cli/${CLI_VERSION}`, Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!metaRes.ok) {
    throw new Error(
      `Failed to resolve PyPI package '${spec.name}${spec.version ? `@${spec.version}` : ''}' (HTTP ${metaRes.status})`
    );
  }

  const meta: any = await metaRes.json();
  const resolvedName = String(meta?.info?.name || spec.name);
  const resolvedVersion = String(meta?.info?.version || spec.version || 'latest');
  const urls: any[] = Array.isArray(meta?.urls) ? meta.urls : [];

  // Prefer pure-Python wheel (.whl), then sdist (.tar.gz/.tgz), then .zip
  const wheelEntry =
    urls.find((u) => u?.packagetype === 'bdist_wheel' && String(u?.filename || '').endsWith('-none-any.whl')) ||
    urls.find((u) => u?.packagetype === 'bdist_wheel' && String(u?.filename || '').endsWith('.whl'));
  const sdistTarEntry = urls.find(
    (u) =>
      u?.packagetype === 'sdist' &&
      (String(u?.filename || '').endsWith('.tar.gz') || String(u?.filename || '').endsWith('.tgz'))
  );
  const zipEntry = urls.find((u) => String(u?.filename || '').endsWith('.zip'));

  const chosen = wheelEntry || sdistTarEntry || zipEntry;
  if (!chosen?.url) {
    throw new Error(`PyPI package '${resolvedName}@${resolvedVersion}' has no supported wheel or sdist archive`);
  }

  const downloadUrl = String(chosen.url);
  const parsedDownload = new URL(downloadUrl);
  const downloadIsLoopback = parsedDownload.protocol === 'http:' && isLoopbackHost(parsedDownload.hostname);
  if (parsedDownload.protocol !== 'https:' && !(allowHttpLoopback && downloadIsLoopback)) {
    throw new Error(`Refusing insecure PyPI artifact URL '${downloadUrl}'`);
  }

  const { buffer } = await fetchBoundedArchive(
    downloadUrl,
    timeoutMs,
    MAX_ARCHIVE_BYTES,
    { 'User-Agent': `toolveto-cli/${CLI_VERSION}`, Accept: 'application/octet-stream' },
    allowHttpLoopback
  );

  verifySha256Hex(buffer, chosen?.digests?.sha256);

  const extractedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'toolveto-pypi-'));
  let filesExtracted = 0;
  let archiveKind: 'wheel' | 'sdist-targz' | 'zip' = 'wheel';

  try {
    const lowerFile = String(chosen.filename || downloadUrl).toLowerCase();
    if (lowerFile.endsWith('.whl')) {
      archiveKind = 'wheel';
      filesExtracted = extractZipSafely(buffer, extractedDir);
    } else if (lowerFile.endsWith('.zip')) {
      archiveKind = 'zip';
      filesExtracted = extractZipSafely(buffer, extractedDir, { stripTopLevelDir: true });
    } else {
      archiveKind = 'sdist-targz';
      filesExtracted = extractTarGzSafely(buffer, extractedDir, { stripTopLevelDir: true });
    }
  } catch (err) {
    fs.rmSync(extractedDir, { recursive: true, force: true });
    throw err;
  }

  return {
    name: resolvedName,
    version: resolvedVersion,
    downloadUrl,
    archiveKind,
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

/**
 * Zero-clone, zero-execution GitHub repository tarball fetcher & safe extractor.
 * Never runs `git clone`, hooks, or repository code.
 */
export async function fetchAndExtractGithubRepo(
  rawSpec: string,
  options: FetchGithubOptions = {}
): Promise<FetchedGithubRepo> {
  const spec = parseGithubTargetSpec(rawSpec);
  const timeoutMs = options.timeoutMs ?? 25_000;
  const rawBase = (options.githubApiUrl || process.env.TOOLVETO_GITHUB_API_URL || 'https://api.github.com').replace(
    /\/+$/,
    ''
  );
  const parsedBase = new URL(rawBase);
  const allowHttpLoopback = parsedBase.protocol === 'http:' && isLoopbackHost(parsedBase.hostname);
  if (parsedBase.protocol !== 'https:' && !allowHttpLoopback) {
    throw new Error(`Refusing insecure non-HTTPS GitHub API URL '${rawBase}'`);
  }

  const encodedRef = spec.ref ? spec.ref.split('/').map(encodeURIComponent).join('/') : '';
  const refSuffix = encodedRef ? `/${encodedRef}` : '';
  const apiTarballUrl = `${rawBase}/repos/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/tarball${refSuffix}`;
  const isDefaultGithubApi = parsedBase.hostname.toLowerCase() === 'api.github.com';
  const publicArchiveUrl = `https://github.com/${encodeURIComponent(spec.owner)}/${encodeURIComponent(spec.repo)}/archive/${encodedRef || 'HEAD'}.tar.gz`;

  const token = options.githubToken || process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';
  const apiHeaders: Record<string, string> = {
    'User-Agent': `toolveto-cli/${CLI_VERSION}`,
    Accept: 'application/vnd.github+json',
  };
  if (token) {
    apiHeaders.Authorization = `Bearer ${token}`;
  }
  const publicArchiveHeaders: Record<string, string> = {
    'User-Agent': `toolveto-cli/${CLI_VERSION}`,
    Accept: 'application/gzip, application/octet-stream',
  };

  // For public repos without a GITHUB_TOKEN, prefer github.com/.../archive/HEAD.tar.gz (codeload)
  // to avoid the 60 req/hr unauthenticated GitHub REST API rate limit on shared IPs / CI runners.
  const attempts: Array<{ url: string; headers: Record<string, string> }> =
    isDefaultGithubApi && !token
      ? [
          { url: publicArchiveUrl, headers: publicArchiveHeaders },
          { url: apiTarballUrl, headers: apiHeaders },
        ]
      : isDefaultGithubApi
        ? [
            { url: apiTarballUrl, headers: apiHeaders },
            { url: publicArchiveUrl, headers: publicArchiveHeaders },
          ]
        : [{ url: apiTarballUrl, headers: apiHeaders }];

  let buffer: Buffer | undefined;
  let tarballUrl = apiTarballUrl;
  let lastErr: unknown;

  for (const attempt of attempts) {
    try {
      const res = await fetchBoundedArchive(
        attempt.url,
        timeoutMs,
        MAX_ARCHIVE_BYTES,
        attempt.headers,
        allowHttpLoopback
      );
      buffer = res.buffer;
      tarballUrl = attempt.url;
      break;
    } catch (err) {
      lastErr = err;
    }
  }

  if (!buffer) {
    const msg = lastErr instanceof Error ? lastErr.message : String(lastErr);
    if (/HTTP (401|403|404|429)\b/.test(msg)) {
      throw new Error(
        `Failed to fetch GitHub repository '${spec.owner}/${spec.repo}' (${msg}). For private repos or rate-limited networks, set GITHUB_TOKEN.`
      );
    }
    throw lastErr instanceof Error ? lastErr : new Error(msg);
  }

  const extractedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'toolveto-gh-'));
  let filesExtracted = 0;
  try {
    filesExtracted = extractTarGzSafely(buffer, extractedDir, {
      stripTopLevelDir: true,
      ...(spec.subpath ? { subpathPrefix: spec.subpath } : {}),
    });
  } catch (err) {
    fs.rmSync(extractedDir, { recursive: true, force: true });
    throw err;
  }

  if (spec.subpath && filesExtracted === 0) {
    fs.rmSync(extractedDir, { recursive: true, force: true });
    throw new Error(
      `No scannable source files found under subpath '${spec.subpath}' in ${spec.owner}/${spec.repo}`
    );
  }

  return {
    owner: spec.owner,
    repo: spec.repo,
    ...(spec.ref ? { ref: spec.ref } : {}),
    ...(spec.subpath ? { subpath: spec.subpath } : {}),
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
