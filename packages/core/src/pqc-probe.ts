import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as https from 'node:https';
import * as net from 'node:net';
import * as tls from 'node:tls';

// NIST FIPS 204 ML-DSA-65 loader (works synchronously on Node >=22.12 via require(esm))
interface MlDsa65Module {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean;
}

let cachedMlDsa65: MlDsa65Module | null = null;

export async function preloadMlDsa65(): Promise<MlDsa65Module> {
  if (!cachedMlDsa65) {
    const mod = (await import('@noble/post-quantum/ml-dsa.js')) as { ml_dsa65: MlDsa65Module };
    cachedMlDsa65 = mod.ml_dsa65;
  }
  return cachedMlDsa65;
}

export function loadMlDsa65(): MlDsa65Module {
  if (!cachedMlDsa65) {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const mod = require('@noble/post-quantum/ml-dsa.js') as { ml_dsa65: MlDsa65Module };
    cachedMlDsa65 = mod.ml_dsa65;
  }
  return cachedMlDsa65;
}

const MAX_MLDSA_JWS_LENGTH = 8192;
const MLDSA65_SIG_BYTES = 3309;

export function verifyMlDsa65DetachedJws(
  token: string,
  publicKeyBytes: Uint8Array,
  options?: { allowNoExp?: boolean; ignoreExpiry?: boolean; nowSec?: number }
): { valid: boolean; header?: Record<string, unknown>; payload?: Record<string, unknown>; error?: string } {
  const trimmed = String(token || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Empty ML-DSA-65 JWS token' };
  }
  if (trimmed.length > MAX_MLDSA_JWS_LENGTH) {
    return { valid: false, error: `ML-DSA-65 JWS token exceeds max allowed length (${MAX_MLDSA_JWS_LENGTH})` };
  }
  const parts = trimmed.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, error: 'Malformed ML-DSA-65 JWS token' };
  }
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as Record<string, unknown>;
    if (!header || typeof header !== 'object' || Array.isArray(header) || header.alg !== 'ML-DSA-65') {
      return { valid: false, error: `Expected ML-DSA-65 header alg, got '${String((header as any)?.alg || '')}'` };
    }
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { valid: false, error: 'Invalid ML-DSA-65 JWS payload' };
    }
    const sigBytes = new Uint8Array(Buffer.from(parts[2], 'base64url'));
    if (sigBytes.length !== MLDSA65_SIG_BYTES) {
      return { valid: false, header, payload, error: `Invalid ML-DSA-65 signature length (${sigBytes.length}, expected ${MLDSA65_SIG_BYTES})` };
    }
    const msgBytes = new Uint8Array(Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'));
    const ok = loadMlDsa65().verify(sigBytes, msgBytes, publicKeyBytes);
    if (!ok) {
      return { valid: false, header, payload, error: 'ML-DSA-65 post-quantum signature verification failed' };
    }
    const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
    if (!options?.ignoreExpiry) {
      if (payload.nbf !== undefined) {
        const nbf = typeof payload.nbf === 'number' && Number.isFinite(payload.nbf)
          ? (payload.nbf > 1e11 ? Math.floor(payload.nbf / 1000) : payload.nbf)
          : NaN;
        if (!Number.isFinite(nbf) || nbf > nowSec + 60) {
          return { valid: false, header, payload, error: 'ML-DSA-65 token not yet valid (nbf in future)' };
        }
      }
      if (payload.exp !== undefined) {
        const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp)
          ? (payload.exp > 1e11 ? Math.floor(payload.exp / 1000) : payload.exp)
          : NaN;
        if (!Number.isFinite(exp) || nowSec > exp) {
          return { valid: false, header, payload, error: 'ML-DSA-65 token expired' };
        }
      } else if (!options?.allowNoExp) {
        return { valid: false, header, payload, error: 'ML-DSA-65 token missing required exp claim' };
      }
    }
    return { valid: true, header, payload };
  } catch (err: any) {
    return { valid: false, error: err?.message || 'ML-DSA-65 verification error' };
  }
}

export const TLS_PQC_GROUPS: Record<number, { name: string; pqcHybrid: boolean; nistLevel: number }> = {
  0x11ec: { name: 'X25519MLKEM768', pqcHybrid: true, nistLevel: 3 },
  0x11eb: { name: 'SecP256r1MLKEM768', pqcHybrid: true, nistLevel: 3 },
  0x11ed: { name: 'SecP384r1MLKEM1024', pqcHybrid: true, nistLevel: 5 },
  0x6399: { name: 'X25519Kyber768Draft00', pqcHybrid: true, nistLevel: 3 },
  0x001d: { name: 'X25519', pqcHybrid: false, nistLevel: 0 },
  0x0017: { name: 'secp256r1', pqcHybrid: false, nistLevel: 0 },
  0x0018: { name: 'secp384r1', pqcHybrid: false, nistLevel: 0 },
  0x001e: { name: 'X448', pqcHybrid: false, nistLevel: 0 },
};

const TLS_CIPHER_NAMES: Record<number, { name: string; quantumSafeSymmetric: boolean; nistLevel: number }> = {
  0x1302: { name: 'TLS_AES_256_GCM_SHA384', quantumSafeSymmetric: true, nistLevel: 5 },
  0x1301: { name: 'TLS_AES_128_GCM_SHA256', quantumSafeSymmetric: false, nistLevel: 1 },
  0x1303: { name: 'TLS_CHACHA20_POLY1305_SHA256', quantumSafeSymmetric: true, nistLevel: 5 },
  0xc030: { name: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', quantumSafeSymmetric: true, nistLevel: 0 },
  0xc02f: { name: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', quantumSafeSymmetric: false, nistLevel: 0 },
  0xc02c: { name: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', quantumSafeSymmetric: true, nistLevel: 0 },
  0xc02b: { name: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', quantumSafeSymmetric: false, nistLevel: 0 },
};

const HRR_MAGIC_RANDOM_HEX = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

export type HndlPriority = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'PQC_READY' | 'LOCAL';

export interface TlsPqcProbeResult {
  host: string;
  port: number;
  probed: boolean;
  blockedBySsrf?: boolean;
  error?: string;
  tlsVersion?: string;
  cipherSuite?: string;
  kemGroup?: string;
  kemGroupCode?: string;
  pqcKemNegotiated: boolean;
  pqcSymmetricStrong: boolean;
  certKeyAlgorithm?: string;
  certKeyBits?: number;
  certSubject?: string;
  certIssuer?: string;
  certValidTo?: string;
  certIsPostQuantum?: boolean;
}

export interface OAuthJwksProbeResult {
  probed: boolean;
  issuer?: string;
  jwksUri?: string;
  signingAlgorithms: string[];
  pqcJwtSupported: boolean;
  error?: string;
}

export interface McpEndpointCryptoPosture {
  transport: 'stdio-local' | 'https-remote' | 'http-plaintext';
  remoteOrigin?: string;
  tls?: TlsPqcProbeResult;
  oauth?: OAuthJwksProbeResult;
  dataSensitivity: 'SENSITIVE' | 'STANDARD';
  hndlPriority: HndlPriority;
  reasons: string[];
}

export function isPrivateOrBlockedProbeHost(rawHost: string): boolean {
  const host = rawHost.toLowerCase().trim().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
  if (
    !host ||
    host === '0.0.0.0' ||
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '::' ||
    host === '169.254.169.254' ||
    host === 'metadata.google.internal' ||
    host === 'instance-data' ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    return true;
  }
  // Block non-canonical integer, hex, or octal IPv4 literals (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) {
    return true;
  }
  if (/^[0-9a-fx.]+$/i.test(host) && host.includes('.') && net.isIP(host) === 0) {
    return true;
  }
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const [a, b] = host.split('.').map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (ipVer === 6) {
    const lower = host.toLowerCase();
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('::ffff:')) {
      return true;
    }
    const segs = lower.split(':');
    const firstHextet = parseInt(segs[0] || '0', 16);
    const secondHextet = parseInt(segs[1] || '0', 16);
    if (!Number.isFinite(firstHextet) || (firstHextet & 0xe000) !== 0x2000) return true;
    // Block 6to4 (2002::/16), Teredo (2001::/32), benchmarking (2001:2::/48), docs (2001:db8::/32, 3fff::/20), 6bone (3ffe::/16)
    if (firstHextet === 0x2002 || firstHextet === 0x3ffe) return true;
    if (firstHextet === 0x2001 && (secondHextet === 0x0000 || secondHextet === 0x0002 || secondHextet === 0x0db8)) return true;
    if (firstHextet === 0x3fff && (secondHextet & 0xf000) === 0x0000) return true;
  }
  return false;
}

/**
 * Extracts normalized remote origins (scheme://host:port — stripping credentials, paths, and query params)
 * from an MCP server config entry, including stdio-to-HTTP bridges like `mcp-remote` or `supergateway`.
 */
export function extractRemoteOriginsFromMcpConfig(def: {
  url?: unknown;
  serverUrl?: unknown;
  command?: unknown;
  args?: unknown;
}): Array<{ protocol: 'https:' | 'http:'; origin: string; host: string; port: number }> {
  const rawCandidates: string[] = [];
  if (typeof def.url === 'string' && def.url.trim()) rawCandidates.push(def.url.trim());
  if (typeof def.serverUrl === 'string' && def.serverUrl.trim()) rawCandidates.push(def.serverUrl.trim());
  if (typeof def.command === 'string' && /^https?:\/\//i.test(def.command.trim())) {
    rawCandidates.push(def.command.trim());
  }
  if (Array.isArray(def.args)) {
    for (const arg of def.args) {
      const s = String(arg || '').trim();
      const direct = s.match(/^https?:\/\/[^\s'"]+/i);
      if (direct) {
        rawCandidates.push(direct[0]);
      } else {
        const eq = s.match(/^--?(?:url|sse|endpoint|upstream|target|server)=(https?:\/\/[^\s'"]+)/i);
        if (eq?.[1]) rawCandidates.push(eq[1]);
      }
    }
  }

  const seen = new Set<string>();
  const out: Array<{ protocol: 'https:' | 'http:'; origin: string; host: string; port: number }> = [];
  for (const raw of rawCandidates) {
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue;
      const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
      if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
      const defaultPort = parsed.protocol === 'https:' ? 443 : 80;
      const cleanOrigin = `${parsed.protocol}//${parsed.hostname}${port !== defaultPort ? `:${port}` : ''}`;
      if (seen.has(cleanOrigin)) continue;
      seen.add(cleanOrigin);
      out.push({ protocol: parsed.protocol, origin: cleanOrigin, host: parsed.hostname, port });
    } catch {
      // Ignore malformed URLs
    }
  }
  return out;
}

/**
 * Builds an RFC 8446 TLS 1.3 ClientHello offering NIST FIPS 203 hybrid PQC KEM groups
 * (X25519MLKEM768 0x11ec, SecP256r1MLKEM768 0x11eb, SecP384r1MLKEM1024 0x11ed) alongside
 * classical fallback groups (X25519 0x001d, secp256r1 0x0017) with an empty key_share list
 * so compliant TLS 1.3 servers respond with HelloRetryRequest naming their preferred group.
 */
export function buildTls13PqcClientHello(
  host: string,
  groups: number[] = [0x11ec, 0x11eb, 0x11ed, 0x6399, 0x001d, 0x0017, 0x0018]
): Buffer {
  const random = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);
  const suites = Buffer.from([
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
    0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  ]);

  const exts: Buffer[] = [];
  if (host && net.isIP(host) === 0) {
    const h = Buffer.from(host, 'ascii');
    const sniEntry = Buffer.concat([Buffer.from([0x00, (h.length >> 8) & 0xff, h.length & 0xff]), h]);
    const sniList = Buffer.concat([Buffer.from([(sniEntry.length >> 8) & 0xff, sniEntry.length & 0xff]), sniEntry]);
    exts.push(Buffer.concat([Buffer.from([0x00, 0x00, (sniList.length >> 8) & 0xff, sniList.length & 0xff]), sniList]));
  }

  // supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
  exts.push(Buffer.from([0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]));

  // supported_groups (0x000a)
  const gBuf = Buffer.alloc(groups.length * 2);
  groups.forEach((g, idx) => gBuf.writeUInt16BE(g, idx * 2));
  const gPayload = Buffer.concat([Buffer.from([(gBuf.length >> 8) & 0xff, gBuf.length & 0xff]), gBuf]);
  exts.push(Buffer.concat([Buffer.from([0x00, 0x0a, (gPayload.length >> 8) & 0xff, gPayload.length & 0xff]), gPayload]));

  // signature_algorithms (0x000d)
  const sigAlgs = Buffer.from([0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05, 0x04, 0x01, 0x05, 0x01]);
  const sPayload = Buffer.concat([Buffer.from([0x00, sigAlgs.length]), sigAlgs]);
  exts.push(Buffer.concat([Buffer.from([0x00, 0x0d, 0x00, sPayload.length]), sPayload]));

  // key_share (0x0033): empty list -> RFC 8446 §4.2.8 HelloRetryRequest with server's #1 preferred group
  exts.push(Buffer.from([0x00, 0x33, 0x00, 0x02, 0x00, 0x00]));

  const allExts = Buffer.concat(exts);
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    Buffer.from([(suites.length >> 8) & 0xff, suites.length & 0xff]),
    suites,
    Buffer.from([0x01, 0x00]),
    Buffer.from([(allExts.length >> 8) & 0xff, allExts.length & 0xff]),
    allExts,
  ]);
  const hs = Buffer.concat([
    Buffer.from([0x01, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff]),
    body,
  ]);
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x01, (hs.length >> 8) & 0xff, hs.length & 0xff]), hs]);
}

export function parseTlsServerHello(buf: Buffer): {
  isHelloRetryRequest: boolean;
  selectedVersionCode: number;
  selectedVersion: string;
  cipherCode: number;
  cipherName: string;
  selectedGroupCode: number | null;
  selectedGroupName: string | null;
  pqcHybrid: boolean;
} | null {
  if (buf.length < 44 || buf[0] !== 0x16) return null;
  const recordLen = buf.readUInt16BE(3);
  if (buf.length < 5 + recordLen) return null;
  if (buf[5] !== 0x02) return null; // ServerHello

  let off = 9;
  const legacyVer = buf.readUInt16BE(off);
  off += 2;
  const srvRandomHex = buf.subarray(off, off + 32).toString('hex');
  off += 32;
  const isHelloRetryRequest = srvRandomHex === HRR_MAGIC_RANDOM_HEX;
  const sidLen = buf[off++];
  off += sidLen;
  if (off + 3 > buf.length) return null;
  const cipherCode = buf.readUInt16BE(off);
  off += 2;
  off += 1; // compression method

  let selectedVersionCode = legacyVer;
  let selectedGroupCode: number | null = null;
  if (off + 2 <= buf.length) {
    const extTotal = buf.readUInt16BE(off);
    off += 2;
    const end = Math.min(buf.length, off + extTotal);
    while (off + 4 <= end) {
      const extType = buf.readUInt16BE(off);
      const extLen = buf.readUInt16BE(off + 2);
      off += 4;
      if (off + extLen > end) break;
      if (extType === 0x002b && extLen === 2) {
        selectedVersionCode = buf.readUInt16BE(off);
      } else if (extType === 0x0033 && extLen >= 2) {
        selectedGroupCode = buf.readUInt16BE(off);
      }
      off += extLen;
    }
  }

  const versionMap: Record<number, string> = {
    0x0304: 'TLSv1.3',
    0x0303: 'TLSv1.2',
    0x0302: 'TLSv1.1',
    0x0301: 'TLSv1.0',
  };
  const groupInfo = selectedGroupCode !== null ? TLS_PQC_GROUPS[selectedGroupCode] : undefined;
  const cipherInfo = TLS_CIPHER_NAMES[cipherCode];

  return {
    isHelloRetryRequest,
    selectedVersionCode,
    selectedVersion: versionMap[selectedVersionCode] || `0x${selectedVersionCode.toString(16)}`,
    cipherCode,
    cipherName: cipherInfo?.name || `0x${cipherCode.toString(16).padStart(4, '0')}`,
    selectedGroupCode,
    selectedGroupName: groupInfo?.name || (selectedGroupCode !== null ? `0x${selectedGroupCode.toString(16)}` : null),
    pqcHybrid: Boolean(groupInfo?.pqcHybrid),
  };
}

async function resolveSafeTargetIp(
  host: string,
  allowPrivate: boolean
): Promise<{ ip: string; family: 4 | 6 } | { blocked: true; error: string }> {
  const cleanHost = host.toLowerCase().trim().replace(/^\[|\]$/g, '');
  if (!allowPrivate && isPrivateOrBlockedProbeHost(cleanHost)) {
    return { blocked: true, error: `SSRF guard blocked private/loopback host '${host}' (pass --allow-private for internal corp hosts)` };
  }
  const literal = net.isIP(cleanHost);
  if (literal === 4 || literal === 6) {
    return { ip: cleanHost, family: literal };
  }
  const records = await dns.promises.lookup(cleanHost, { all: true });
  if (!records || records.length === 0) {
    return { blocked: true, error: `DNS resolution failed for '${host}'` };
  }
  for (const r of records) {
    if (!allowPrivate && isPrivateOrBlockedProbeHost(r.address)) {
      return { blocked: true, error: `SSRF DNS guard blocked private IP '${r.address}' for '${host}'` };
    }
  }
  const first = records[0];
  return { ip: first.address, family: first.family === 6 ? 6 : 4 };
}

export async function probeTlsPostQuantum(
  host: string,
  port = 443,
  options: { timeoutMs?: number; allowPrivate?: boolean } = {}
): Promise<TlsPqcProbeResult> {
  const timeoutMs = Math.max(500, Math.min(10_000, options.timeoutMs ?? 3_000));
  const allowPrivate = Boolean(options.allowPrivate);

  let resolved: { ip: string; family: 4 | 6 } | { blocked: true; error: string };
  try {
    resolved = await resolveSafeTargetIp(host, allowPrivate);
  } catch (err: any) {
    return { host, port, probed: false, pqcKemNegotiated: false, pqcSymmetricStrong: false, error: err?.message || 'DNS error' };
  }
  if ('blocked' in resolved) {
    return {
      host,
      port,
      probed: false,
      blockedBySsrf: true,
      pqcKemNegotiated: false,
      pqcSymmetricStrong: false,
      error: resolved.error,
    };
  }

  // 1. Raw RFC 8446 ClientHello KEM probe (works identically on Node 20/22/24/26 regardless of OpenSSL version)
  const rawHello = await new Promise<ReturnType<typeof parseTlsServerHello> | null>((resolve) => {
    const sock = net.connect({ host: resolved.ip, port, family: resolved.family }, () => {
      sock.write(buildTls13PqcClientHello(host));
    });
    const chunks: Buffer[] = [];
    let settled = false;
    const done = (val: ReturnType<typeof parseTlsServerHello> | null) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(val);
    };
    sock.on('data', (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const merged = Buffer.concat(chunks);
      if (merged.length > 16_384) {
        done(parseTlsServerHello(merged));
        return;
      }
      const parsed = parseTlsServerHello(merged);
      if (parsed) done(parsed);
    });
    sock.on('error', () => done(null));
    sock.on('end', () => done(parseTlsServerHello(Buffer.concat(chunks))));
    sock.setTimeout(timeoutMs, () => done(null));
  });

  // 2. Passive leaf certificate & negotiated TLS inspection (zero application bytes sent!)
  const certInfo = await new Promise<{
    tlsVersion?: string;
    cipherSuite?: string;
    certKeyAlgorithm?: string;
    certKeyBits?: number;
    certSubject?: string;
    certIssuer?: string;
    certValidTo?: string;
    certIsPostQuantum?: boolean;
    error?: string;
  }>((resolve) => {
    let settled = false;
    const done = (val: any) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const tlsSock = tls.connect(
      {
        host: resolved.ip,
        port,
        servername: net.isIP(host) === 0 ? host : undefined,
        rejectUnauthorized: !options.allowPrivate,
        timeout: timeoutMs,
      },
      () => {
        try {
          const proto = tlsSock.getProtocol() || undefined;
          const cipher = tlsSock.getCipher();
          const peer = tlsSock.getPeerCertificate(false);
          let keyAlg: string | undefined;
          let keyBits: number | undefined;
          let isPqCert = false;
          if (peer && Object.keys(peer).length > 0) {
            if (peer.asn1Curve) {
              keyAlg = `ECDSA (${peer.asn1Curve})`;
            } else if (peer.modulus) {
              keyAlg = 'RSA';
            } else if (peer.raw) {
              try {
                const x509 = new crypto.X509Certificate(peer.raw);
                keyAlg = x509.publicKey.asymmetricKeyType?.toUpperCase() || 'UNKNOWN';
              } catch {
                keyAlg = 'UNKNOWN';
              }
            }
            if (typeof peer.bits === 'number') keyBits = peer.bits;
            if (keyAlg && /ml-dsa|dilithium|slh-dsa|sphincs|falcon/i.test(keyAlg)) {
              isPqCert = true;
            }
          }
          tlsSock.end();
          done({
            tlsVersion: proto,
            cipherSuite: cipher?.standardName || cipher?.name,
            certKeyAlgorithm: keyAlg,
            certKeyBits: keyBits,
            certSubject: peer?.subject?.CN ? String(peer.subject.CN).slice(0, 120) : undefined,
            certIssuer: peer?.issuer?.O || peer?.issuer?.CN ? String(peer.issuer.O || peer.issuer.CN).slice(0, 120) : undefined,
            certValidTo: peer?.valid_to ? String(peer.valid_to) : undefined,
            certIsPostQuantum: isPqCert,
          });
        } catch (err: any) {
          tlsSock.destroy();
          done({ error: err?.message || 'TLS inspection failed' });
        }
      }
    );
    tlsSock.on('error', (err) => done({ error: err.message }));
    tlsSock.setTimeout(timeoutMs, () => {
      tlsSock.destroy();
      done({ error: 'TLS handshake timeout' });
    });
  });

  const tlsVersion = rawHello?.selectedVersion || certInfo.tlsVersion;
  const cipherSuite = rawHello?.cipherName || certInfo.cipherSuite;
  const pqcKemNegotiated = Boolean(rawHello?.pqcHybrid);
  const pqcSymmetricStrong = Boolean(
    cipherSuite && (/AES_256_GCM|CHACHA20_POLY1305/i.test(cipherSuite))
  );

  return {
    host,
    port,
    probed: Boolean(rawHello || certInfo.tlsVersion),
    error: !rawHello && !certInfo.tlsVersion ? certInfo.error || 'Unable to negotiate TLS' : undefined,
    tlsVersion,
    cipherSuite,
    kemGroup: rawHello?.selectedGroupName || undefined,
    kemGroupCode:
      rawHello?.selectedGroupCode !== null && rawHello?.selectedGroupCode !== undefined
        ? `0x${rawHello.selectedGroupCode.toString(16).padStart(4, '0')}`
        : undefined,
    pqcKemNegotiated,
    pqcSymmetricStrong,
    certKeyAlgorithm: certInfo.certKeyAlgorithm,
    certKeyBits: certInfo.certKeyBits,
    certSubject: certInfo.certSubject,
    certIssuer: certInfo.certIssuer,
    certValidTo: certInfo.certValidTo,
    certIsPostQuantum: certInfo.certIsPostQuantum,
  };
}

async function fetchJsonSafe(
  urlStr: string,
  allowPrivate: boolean,
  timeoutMs: number
): Promise<Record<string, any> | null> {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:') return null;
    const resolved = await resolveSafeTargetIp(parsed.hostname, allowPrivate);
    if ('blocked' in resolved) return null;
    return await new Promise<Record<string, any> | null>((resolve) => {
      const req = https.request(
        parsed,
        {
          method: 'GET',
          timeout: timeoutMs,
          headers: { Accept: 'application/json', 'User-Agent': 'toolveto-cbom-probe/0.3' },
          lookup: (_h: string, optsOrCb: any, maybeCb?: any) => {
            const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
            const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? optsOrCb : {};
            if (typeof cb !== 'function') return;
            if (opts.all) process.nextTick(() => cb(null, [{ address: resolved.ip, family: resolved.family }]));
            else process.nextTick(() => cb(null, resolved.ip, resolved.family));
          },
          servername: net.isIP(parsed.hostname) === 0 ? parsed.hostname : undefined,
        },
        (res) => {
          if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
            res.resume();
            resolve(null);
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (c) => {
            const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
            total += b.length;
            if (total <= 131_072) chunks.push(b);
          });
          res.on('end', () => {
            try {
              const obj = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              resolve(obj && typeof obj === 'object' ? obj : null);
            } catch {
              resolve(null);
            }
          });
        }
      );
      req.on('error', () => resolve(null));
      req.on('timeout', () => {
        req.destroy();
        resolve(null);
      });
      req.end();
    });
  } catch {
    return null;
  }
}

export async function probeOAuthJwksPostQuantum(
  remoteOrigin: string,
  options: { timeoutMs?: number; allowPrivate?: boolean } = {}
): Promise<OAuthJwksProbeResult> {
  const timeoutMs = Math.max(500, Math.min(8_000, options.timeoutMs ?? 2_500));
  const allowPrivate = Boolean(options.allowPrivate);
  const algs = new Set<string>();
  let issuer: string | undefined;
  let jwksUri: string | undefined;

  const base = remoteOrigin.replace(/\/+$/, '');
  const prm = await fetchJsonSafe(`${base}/.well-known/oauth-protected-resource`, allowPrivate, timeoutMs);
  let authServerBase = base;
  if (prm && Array.isArray(prm.authorization_servers) && typeof prm.authorization_servers[0] === 'string') {
    authServerBase = prm.authorization_servers[0].replace(/\/+$/, '');
  }

  const asMeta =
    (await fetchJsonSafe(`${authServerBase}/.well-known/oauth-authorization-server`, allowPrivate, timeoutMs)) ||
    (await fetchJsonSafe(`${authServerBase}/.well-known/openid-configuration`, allowPrivate, timeoutMs));

  if (asMeta) {
    if (typeof asMeta.issuer === 'string') issuer = asMeta.issuer;
    if (typeof asMeta.jwks_uri === 'string') jwksUri = asMeta.jwks_uri;
    for (const field of ['id_token_signing_alg_values_supported', 'token_endpoint_auth_signing_alg_values_supported']) {
      if (Array.isArray(asMeta[field])) {
        for (const a of asMeta[field]) {
          if (typeof a === 'string' && a.trim()) algs.add(a.trim());
        }
      }
    }
  }

  const jwksTarget = jwksUri || `${authServerBase}/.well-known/jwks.json`;
  const jwks = await fetchJsonSafe(jwksTarget, allowPrivate, timeoutMs);
  if (jwks && Array.isArray(jwks.keys)) {
    jwksUri = jwksTarget;
    for (const k of jwks.keys) {
      if (k && typeof k.alg === 'string' && k.alg.trim()) algs.add(k.alg.trim());
      else if (k && typeof k.kty === 'string') algs.add(k.kty);
    }
  }

  const signingAlgorithms = Array.from(algs);
  const pqcJwtSupported = signingAlgorithms.some((a) => /ml-dsa|slh-dsa|dilithium|falcon|akp/i.test(a));

  return {
    probed: Boolean(prm || asMeta || jwks),
    issuer,
    jwksUri,
    signingAlgorithms,
    pqcJwtSupported,
  };
}

export function classifyServerDataSensitivity(serverName: string, commandSignature: string): 'SENSITIVE' | 'STANDARD' {
  const haystack = `${serverName} ${commandSignature}`.toLowerCase();
  if (
    /(postgres|supabase|neon|sqlite|mysql|mongo|stripe|billing|payment|bank|payroll|crm|hubspot|salesforce|gdrive|gmail|slack|github|gitlab|jira|linear|aws|gcp|azure|vault|secret|auth|okta|entra|memory|filesystem)/i.test(
      haystack
    )
  ) {
    return 'SENSITIVE';
  }
  return 'STANDARD';
}

export function classifyHndlPriority(input: {
  transport: 'stdio-local' | 'https-remote' | 'http-plaintext';
  dataSensitivity: 'SENSITIVE' | 'STANDARD';
  isWrapped: boolean;
  tls?: TlsPqcProbeResult;
  oauth?: OAuthJwksProbeResult;
}): { hndlPriority: HndlPriority; reasons: string[] } {
  const reasons: string[] = [];

  if (input.transport === 'stdio-local') {
    reasons.push('Local stdio process (no remote network transit HNDL exposure)');
    return { hndlPriority: 'LOCAL', reasons };
  }

  if (input.transport === 'http-plaintext') {
    reasons.push('Plaintext HTTP transport (unencrypted remote MCP traffic; immediate MitM & HNDL exposure)');
    return { hndlPriority: 'CRITICAL', reasons };
  }

  const tlsRes = input.tls;
  if (tlsRes && tlsRes.probed) {
    if (tlsRes.tlsVersion && tlsRes.tlsVersion !== 'TLSv1.3') {
      reasons.push(`Legacy TLS version '${tlsRes.tlsVersion}' (cannot negotiate NIST FIPS 203 ML-KEM hybrid key exchange)`);
      return { hndlPriority: input.dataSensitivity === 'SENSITIVE' ? 'CRITICAL' : 'HIGH', reasons };
    }
    if (tlsRes.certKeyAlgorithm === 'RSA' && typeof tlsRes.certKeyBits === 'number' && tlsRes.certKeyBits < 2048) {
      reasons.push(`Weak RSA-${tlsRes.certKeyBits} server certificate`);
      return { hndlPriority: 'CRITICAL', reasons };
    }
    if (!tlsRes.pqcKemNegotiated) {
      reasons.push(
        `Classical-only TLS 1.3 key exchange (${tlsRes.kemGroup || 'unknown'}; lacks X25519MLKEM768 hybrid PQC KEM)`
      );
      if (input.dataSensitivity === 'SENSITIVE') {
        reasons.push('Touches sensitive enterprise data/credentials (high Harvest-Now-Decrypt-Later risk)');
        return { hndlPriority: 'HIGH', reasons };
      }
      return { hndlPriority: 'MEDIUM', reasons };
    }

    // PQC KEM negotiated!
    reasons.push(`Hybrid PQC TLS 1.3 negotiated (${tlsRes.kemGroup})`);
    if (input.oauth?.probed && input.oauth.signingAlgorithms.length > 0 && !input.oauth.pqcJwtSupported) {
      reasons.push(
        `OAuth JWKS is classical-only (${input.oauth.signingAlgorithms.join(', ')}) ahead of Q2 2027 PQ-JWT rollout`
      );
      return { hndlPriority: 'MEDIUM', reasons };
    }
    if (!tlsRes.pqcSymmetricStrong) {
      reasons.push(`Cipher '${tlsRes.cipherSuite || 'unknown'}' uses 128-bit symmetric encryption (CNSA 2.0 prefers AES-256-GCM)`);
      return { hndlPriority: 'MEDIUM', reasons };
    }
    return { hndlPriority: 'PQC_READY', reasons };
  }

  // Offline or unreachable HTTPS host
  reasons.push(
    tlsRes?.blockedBySsrf
      ? 'Private/internal HTTPS host skipped by default SSRF guard (use --allow-private to probe)'
      : 'Remote HTTPS MCP server not actively probed (--offline or unreachable); assuming classical-only pending TLS probe'
  );
  return { hndlPriority: input.dataSensitivity === 'SENSITIVE' ? 'HIGH' : 'MEDIUM', reasons };
}

export interface CycloneDxCbomComponent {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  cryptoProperties: {
    assetType: 'protocol' | 'algorithm' | 'certificate';
    protocolProperties?: {
      type: 'tls' | 'other';
      version?: string;
      cipherSuites?: Array<{ name: string }>;
    };
    algorithmProperties?: {
      primitive: 'kem' | 'signature' | 'hash' | 'ae';
      curve?: string;
      nistQuantumSecurityLevel: number;
    };
    certificateProperties?: {
      subjectName?: string;
      issuerName?: string;
      notValidAfter?: string;
      signatureAlgorithmRef?: string;
    };
  };
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxCbomDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{ type: 'application'; name: string; version: string; vendor: string }>;
    };
    properties: Array<{ name: string; value: string }>;
  };
  components: CycloneDxCbomComponent[];
}

export function buildCycloneDxCbom(input: {
  hostHmac: string;
  scannedAt: number;
  servers: Array<{
    serverName: string;
    ideClient: string;
    isWrapped: boolean;
    manifestSha256: string;
    pqc?: McpEndpointCryptoPosture;
  }>;
}): CycloneDxCbomDocument {
  const components: CycloneDxCbomComponent[] = [];

  for (let i = 0; i < input.servers.length; i += 1) {
    const s = input.servers[i];
    const pqc = s.pqc;
    const baseRef = `mcp-${i + 1}-${s.serverName.replace(/[^a-zA-Z0-9_-]/g, '_')}`;

    if (!pqc || pqc.transport === 'stdio-local') {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `${baseRef}-manifest-hash`,
        name: `${s.serverName} (local stdio manifest SHA-256)`,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'hash',
            nistQuantumSecurityLevel: 2,
          },
        },
        properties: [
          { name: 'toolveto:mcpServer', value: s.serverName },
          { name: 'toolveto:ideClient', value: s.ideClient },
          { name: 'toolveto:transport', value: 'stdio-local' },
          { name: 'toolveto:hndlPriority', value: 'LOCAL' },
          { name: 'toolveto:shieldWrapped', value: String(s.isWrapped) },
          { name: 'toolveto:manifestSha256', value: s.manifestSha256.slice(0, 16) },
        ],
      });
      continue;
    }

    const tlsRes = pqc.tls;
    const kemLevel = tlsRes?.pqcKemNegotiated
      ? TLS_PQC_GROUPS[Number(tlsRes.kemGroupCode || 0)]?.nistLevel ?? 3
      : 0;

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `${baseRef}-transport`,
      name: `${pqc.remoteOrigin || s.serverName} (${pqc.transport === 'http-plaintext' ? 'HTTP plaintext' : tlsRes?.tlsVersion || 'HTTPS'})`,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: pqc.transport === 'https-remote' ? 'tls' : 'other',
          version: pqc.transport === 'https-remote' ? tlsRes?.tlsVersion || 'unknown' : 'http-1.1',
          ...(tlsRes?.cipherSuite ? { cipherSuites: [{ name: tlsRes.cipherSuite }] } : {}),
        },
        algorithmProperties: {
          primitive: 'kem',
          curve: tlsRes?.kemGroup || (pqc.transport === 'http-plaintext' ? 'none' : 'unprobed'),
          nistQuantumSecurityLevel: kemLevel,
        },
      },
      properties: [
        { name: 'toolveto:mcpServer', value: s.serverName },
        { name: 'toolveto:ideClient', value: s.ideClient },
        { name: 'toolveto:transport', value: pqc.transport },
        ...(pqc.remoteOrigin ? [{ name: 'toolveto:remoteOrigin', value: pqc.remoteOrigin }] : []),
        { name: 'toolveto:dataSensitivity', value: pqc.dataSensitivity },
        { name: 'toolveto:hndlPriority', value: pqc.hndlPriority },
        { name: 'toolveto:pqcKemNegotiated', value: String(Boolean(tlsRes?.pqcKemNegotiated)) },
        { name: 'toolveto:shieldWrapped', value: String(s.isWrapped) },
        ...(pqc.oauth?.signingAlgorithms.length
          ? [{ name: 'toolveto:oauthJwksAlgs', value: pqc.oauth.signingAlgorithms.join(',') }]
          : []),
      ],
    });

    if (tlsRes?.certKeyAlgorithm) {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `${baseRef}-cert`,
        name: `${pqc.remoteOrigin || s.serverName} X.509 Certificate (${tlsRes.certKeyAlgorithm}${tlsRes.certKeyBits ? `-${tlsRes.certKeyBits}` : ''})`,
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            ...(tlsRes.certSubject ? { subjectName: tlsRes.certSubject } : {}),
            ...(tlsRes.certIssuer ? { issuerName: tlsRes.certIssuer } : {}),
            ...(tlsRes.certValidTo ? { notValidAfter: tlsRes.certValidTo } : {}),
          },
          algorithmProperties: {
            primitive: 'signature',
            nistQuantumSecurityLevel: tlsRes.certIsPostQuantum ? 3 : 0,
          },
        },
        properties: [
          { name: 'toolveto:mcpServer', value: s.serverName },
          { name: 'toolveto:certKeyAlgorithm', value: tlsRes.certKeyAlgorithm },
          ...(tlsRes.certKeyBits ? [{ name: 'toolveto:certKeyBits', value: String(tlsRes.certKeyBits) }] : []),
        ],
      });
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date(input.scannedAt).toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'toolveto-discover',
            version: '0.3.0',
            vendor: 'ToolVeto',
          },
        ],
      },
      properties: [
        { name: 'toolveto:hostHmac', value: input.hostHmac },
        { name: 'toolveto:zeroSecretVerified', value: 'true' },
        { name: 'toolveto:standardsAlignment', value: 'NIST-FIPS-203,NIST-FIPS-204,CISA-PQC-2026,CNSA-2.0' },
      ],
    },
    components,
  };
}
