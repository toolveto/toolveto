import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import { verifyMlDsa65DetachedJws } from './pqc-probe.js';

function expandCatalogIpv6Hextets(ip: string): number[] | null {
  let working = ip.toLowerCase().trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    const v4 = working.slice(lastColon + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    working = `${working.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const parts = working.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (head.length + tail.length);
  if (missing < 0) return null;
  const hextets = [...head, ...Array(missing).fill('0'), ...tail].map((seg) => parseInt(seg || '0', 16));
  if (hextets.length !== 8 || hextets.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return hextets;
}

function isBlockedCatalogIpOrHost(rawHost: string): boolean {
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
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    return true;
  }
  const v = net.isIP(host);
  if (v === 4) {
    const [a, b] = host.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) || (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19)) || a >= 224
    );
  }
  if (v === 6) {
    const h = expandCatalogIpv6Hextets(host);
    if (!h) return true;
    if ((h[0] & 0xe000) !== 0x2000) return true;
    if (h[0] === 0x2002) return true;
    if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0002 || h[1] === 0x0db8)) return true;
    if (h[0] === 0x3ffe || (h[0] === 0x3fff && (h[1] & 0xf000) === 0x0000)) return true;
    return false;
  }
  return false;
}

export type OrgCatalogStatus = 'APPROVED' | 'UNDER_REVIEW' | 'QUARANTINED' | 'BLOCKED';

export interface OrgCatalogPolicyEntry {
  serverPattern: string;
  status: OrgCatalogStatus;
  pinnedSha256?: string;
  minRequiredScore?: number;
  reason?: string;
}

export interface OrgCatalogPqcPolicy {
  blockPlaintextHttp?: boolean;
  requirePqcTransportForSensitive?: boolean;
}

export interface OrgCatalogPolicyDocument {
  schemaVersion: 'toolveto-org-catalog/v1';
  tenantId?: string;
  generatedAt: number;
  graceWindowHours: number;
  pqcPolicy?: OrgCatalogPqcPolicy;
  pqcSignatureJws?: string;
  entries: OrgCatalogPolicyEntry[];
}

export interface OrgCatalogAccessDecision {
  allowed: boolean;
  code?: number;
  status?: OrgCatalogStatus;
  reason?: string;
  matchedPattern?: string;
}

function matchesGlob(pattern: string, candidate: string): boolean {
  const parts = pattern.split('*');
  if (parts.every((seg) => seg.length === 0)) return true;
  const startsWild = pattern.startsWith('*');
  const endsWild = pattern.endsWith('*');
  const nonEmpty = parts.filter((seg) => seg.length > 0);
  if (nonEmpty.length === 0) return true;

  let cursor = 0;
  let startIdx = 0;
  const endLimit = endsWild ? nonEmpty.length : nonEmpty.length - 1;

  if (!startsWild) {
    const first = nonEmpty[0]!;
    if (!candidate.startsWith(first)) return false;
    if (nonEmpty.length === 1 && !endsWild) {
      return candidate === first;
    }
    cursor = first.length;
    startIdx = 1;
  }

  for (let i = startIdx; i < endLimit; i += 1) {
    const seg = nonEmpty[i]!;
    const idx = candidate.indexOf(seg, cursor);
    if (idx === -1) return false;
    cursor = idx + seg.length;
  }

  if (!endsWild) {
    const last = nonEmpty[nonEmpty.length - 1]!;
    const tailPos = candidate.length - last.length;
    if (tailPos < cursor || !candidate.endsWith(last)) return false;
  }

  return true;
}

function matchesPattern(pattern: string, candidates: string[]): boolean {
  const p = pattern.trim().toLowerCase();
  if (!p) return false;
  if (p === '*') return true;
  if (p.includes('*')) {
    return candidates.some((c) => matchesGlob(p, c));
  }
  return candidates.some((c) => c === p || c.includes(p));
}

export function evaluateOrgCatalogAccess(
  policy: OrgCatalogPolicyDocument | null | undefined,
  serverIdentifier: string,
  extraIdentifiers: string[] = [],
  cryptoContext?: {
    transport?: 'stdio-local' | 'https-remote' | 'http-plaintext';
    dataSensitivity?: 'SENSITIVE' | 'STANDARD';
    pqcKemNegotiated?: boolean;
    manifestSha256?: string;
    score?: number;
  }
): OrgCatalogAccessDecision {
  if (!policy) {
    return { allowed: true };
  }

  // Optional Enterprise PQC Transport Policy Enforcement (-32004 ORG_CATALOG_PQC_VIOLATION)
  if (policy.pqcPolicy && cryptoContext) {
    if (policy.pqcPolicy.blockPlaintextHttp && cryptoContext.transport === 'http-plaintext') {
      return {
        allowed: false,
        code: -32004,
        status: 'BLOCKED',
        reason: `ORG_CATALOG_PQC_VIOLATION: Server '${serverIdentifier}' uses plaintext HTTP (blocked by org PQC policy)`,
      };
    }
    if (
      policy.pqcPolicy.requirePqcTransportForSensitive &&
      cryptoContext.transport === 'https-remote' &&
      cryptoContext.dataSensitivity === 'SENSITIVE' &&
      cryptoContext.pqcKemNegotiated === false
    ) {
      return {
        allowed: false,
        code: -32004,
        status: 'QUARANTINED',
        reason: `ORG_CATALOG_PQC_VIOLATION: Sensitive server '${serverIdentifier}' lacks hybrid PQC TLS 1.3 (X25519MLKEM768)`,
      };
    }
  }

  if (!Array.isArray(policy.entries) || policy.entries.length === 0) {
    return { allowed: true };
  }

  const candidates = [serverIdentifier, ...extraIdentifiers]
    .map((s) => String(s || '').trim().toLowerCase())
    .filter(Boolean);

  // Strict fail-closed priority: QUARANTINED / BLOCKED always override APPROVED
  for (const status of ['QUARANTINED', 'BLOCKED'] as const) {
    const blocked = policy.entries.find(
      (e) => e.status === status && matchesPattern(e.serverPattern, candidates)
    );
    if (blocked) {
      return {
        allowed: false,
        code: -32004,
        status,
        matchedPattern: blocked.serverPattern,
        reason: `ORG_CATALOG_${status}: Server '${serverIdentifier}' is ${status.toLowerCase()} by organization policy${
          blocked.reason ? ` (${blocked.reason})` : ''
        }`,
      };
    }
  }

  const approved = policy.entries.find(
    (e) => e.status === 'APPROVED' && matchesPattern(e.serverPattern, candidates)
  );
  if (approved) {
    if (
      approved.pinnedSha256 &&
      cryptoContext?.manifestSha256 &&
      cryptoContext.manifestSha256.toLowerCase() !== approved.pinnedSha256.toLowerCase()
    ) {
      return {
        allowed: false,
        code: -32004,
        status: 'QUARANTINED',
        matchedPattern: approved.serverPattern,
        reason: `ORG_CATALOG_HASH_MISMATCH: Server '${serverIdentifier}' manifest SHA-256 does not match pinned catalog digest`,
      };
    }
    if (
      typeof approved.minRequiredScore === 'number' &&
      approved.minRequiredScore > 0 &&
      typeof cryptoContext?.score === 'number' &&
      cryptoContext.score < approved.minRequiredScore
    ) {
      return {
        allowed: false,
        code: -32004,
        status: 'QUARANTINED',
        matchedPattern: approved.serverPattern,
        reason: `ORG_CATALOG_SCORE_BELOW_MIN: Server '${serverIdentifier}' score (${cryptoContext.score}) is below required minimum (${approved.minRequiredScore})`,
      };
    }
    return { allowed: true, status: 'APPROVED', matchedPattern: approved.serverPattern };
  }

  return { allowed: true };
}

const MAX_CATALOG_RESPONSE_BYTES = 1_048_576; // 1 MiB response cap

function canonicalizeCatalogJson(val: unknown): string {
  if (val === null || typeof val !== 'object') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => (item === undefined ? 'null' : canonicalizeCatalogJson(item))).join(',')}]`;
  }
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeCatalogJson(obj[k])}`).join(',')}}`;
}

function decodeJwsHeaderKid(token?: string): string | undefined {
  if (!token) return undefined;
  const parts = String(token).trim().split('.');
  if (parts.length !== 3 || !parts[0]) return undefined;
  try {
    const hdr = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as Record<string, unknown>;
    return typeof hdr?.kid === 'string' && hdr.kid.trim() ? hdr.kid.trim() : undefined;
  } catch {
    return undefined;
  }
}

function verifyEs256CatalogJws(
  token: string,
  pubKey: crypto.KeyObject
): { valid: boolean; payload?: Record<string, unknown> } {
  const trimmed = String(token || '').trim();
  if (!trimmed || trimmed.length > 8192) return { valid: false };
  const parts = trimmed.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return { valid: false };
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as Record<string, unknown>;
    if (!header || header.alg !== 'ES256') return { valid: false };
    if (pubKey.asymmetricKeyType !== 'ec' || pubKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
      return { valid: false };
    }
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
    const sigBytes = Buffer.from(parts[2], 'base64url');
    const ok = crypto.verify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBytes);
    if (!ok) return { valid: false };
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
    const nowSec = Math.floor(Date.now() / 1000);
    // Require valid finite numeric exp on all catalog policy signatures (fail closed on non-expiring bundles)
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec > payload.exp) {
      return { valid: false };
    }
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 60) return { valid: false };
    return { valid: true, payload };
  } catch {
    return { valid: false };
  }
}

/**
 * Computes full 256-bit (64 hex chars) RFC 8785 canonical SHA-256 digest committing
 * to schemaVersion, tenantId, generatedAt, graceWindowHours, pqcPolicy, and entries.
 */
export function computeCatalogPolicyDigest(
  policy: Pick<
    OrgCatalogPolicyDocument,
    'schemaVersion' | 'tenantId' | 'generatedAt' | 'graceWindowHours' | 'pqcPolicy' | 'entries'
  >
): string {
  return crypto
    .createHash('sha256')
    .update(
      canonicalizeCatalogJson({
        schemaVersion: policy.schemaVersion || 'toolveto-org-catalog/v1',
        tenantId: policy.tenantId ?? null,
        generatedAt: policy.generatedAt,
        graceWindowHours: policy.graceWindowHours,
        pqcPolicy: policy.pqcPolicy ?? null,
        entries: policy.entries,
      })
    )
    .digest('hex');
}

function timingSafeHexEqual(a: unknown, b: string): boolean {
  if (typeof a !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function verifySignedCatalogPolicyBundle(params: {
  policy: OrgCatalogPolicyDocument;
  signatureJws?: string;
  pqcSignatureJws?: string;
  es256Key: crypto.KeyObject | null;
  mlDsa65Pub: Uint8Array | null;
  es256KeysByKid?: ReadonlyMap<string, crypto.KeyObject>;
  mlDsa65KeysByKid?: ReadonlyMap<string, Uint8Array>;
  requirePqc?: boolean;
}): { valid: boolean; error?: string; unknownKid?: string } {
  const { policy, signatureJws, pqcSignatureJws, es256Key, mlDsa65Pub, es256KeysByKid, mlDsa65KeysByKid, requirePqc } =
    params;
  if (!signatureJws && !pqcSignatureJws) {
    return { valid: false, error: 'Missing policy bundle signatures (signatureJws / pqcSignatureJws)' };
  }
  const expectedDigest = computeCatalogPolicyDigest(policy);

  const matchesDigest = (payload?: Record<string, unknown>): boolean => {
    if (!payload) return false;
    if (policy.tenantId && typeof payload.tenantId === 'string' && payload.tenantId !== policy.tenantId) {
      return false;
    }
    return timingSafeHexEqual(payload.policyDigest, expectedDigest);
  };

  let es256Ok = false;
  if (signatureJws) {
    const kid = decodeJwsHeaderKid(signatureJws);
    let resolvedEs256Key = es256Key;
    if (es256KeysByKid && es256KeysByKid.size > 0) {
      if (kid) {
        resolvedEs256Key = es256KeysByKid.get(kid) ?? null;
        if (!resolvedEs256Key) {
          return {
            valid: false,
            error: `Unknown ES256 JWKS kid '${kid}'`,
            unknownKid: kid,
          };
        }
      } else if (!resolvedEs256Key && es256KeysByKid.size === 1) {
        resolvedEs256Key = Array.from(es256KeysByKid.values())[0] ?? null;
      }
    }
    if (!resolvedEs256Key) {
      return { valid: false, error: 'ES256 public key is required to verify signatureJws' };
    }
    const res = verifyEs256CatalogJws(signatureJws, resolvedEs256Key);
    if (!res.valid || !matchesDigest(res.payload)) {
      return { valid: false, error: 'ES256 policy signature or policyDigest commitment mismatch' };
    }
    es256Ok = true;
  }

  let pqcOk = false;
  if (pqcSignatureJws) {
    const pqcKid = decodeJwsHeaderKid(pqcSignatureJws);
    let resolvedPqcKey = mlDsa65Pub;
    if (mlDsa65KeysByKid && mlDsa65KeysByKid.size > 0) {
      if (pqcKid) {
        resolvedPqcKey = mlDsa65KeysByKid.get(pqcKid) ?? null;
        if (!resolvedPqcKey) {
          return {
            valid: false,
            error: `Unknown ML-DSA-65 JWKS kid '${pqcKid}'`,
            unknownKid: pqcKid,
          };
        }
      } else if (!resolvedPqcKey && mlDsa65KeysByKid.size === 1) {
        resolvedPqcKey = Array.from(mlDsa65KeysByKid.values())[0] ?? null;
      }
    }
    if (resolvedPqcKey) {
      // Strictly enforce numeric exp claim (allowNoExp: false) on ML-DSA-65 catalog commitments
      const pqcRes = verifyMlDsa65DetachedJws(pqcSignatureJws, resolvedPqcKey, { allowNoExp: false });
      if (!pqcRes.valid || !matchesDigest(pqcRes.payload)) {
        return {
          valid: false,
          error: pqcRes.error || 'ML-DSA-65 post-quantum policy signature or policyDigest commitment mismatch',
        };
      }
      pqcOk = true;
    } else if (requirePqc) {
      return { valid: false, error: 'ML-DSA-65 public key is required to verify pqcSignatureJws' };
    }
  } else if (requirePqc) {
    return { valid: false, error: 'Missing required ML-DSA-65 pqcSignatureJws' };
  }

  if (!es256Ok && !pqcOk) {
    return { valid: false, error: 'No verifiable signature succeeded on catalog policy bundle' };
  }
  return { valid: true };
}

export class OrgCatalogPolicyClient {
  private policy: OrgCatalogPolicyDocument | null = null;
  private etag: string | null = null;
  private lastSyncedAt = 0;
  private lastSyncError: string | null = null;
  private readonly pollIntervalMs: number;
  private readonly apiUrl?: string;
  private readonly licenseKey?: string;
  private readonly allowPrivateControlPlane: boolean;
  private cachedEs256Key: crypto.KeyObject | null = null;
  private cachedMlDsa65Pub: Uint8Array | null = null;
  private cachedEs256KeysByKid = new Map<string, crypto.KeyObject>();
  private cachedMlDsa65KeysByKid = new Map<string, Uint8Array>();
  private lastJwksFetchedAt = 0;
  private readonly jwksRefreshCooldownMs = 15_000;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: {
    apiUrl?: string;
    licenseKey?: string;
    initialPolicy?: OrgCatalogPolicyDocument;
    policyFile?: string;
    pollIntervalMs?: number;
    es256PublicKeyPem?: string;
    mlDsa65PublicKeyB64Url?: string;
    allowPrivateControlPlane?: boolean;
    allowUnsignedPolicyFile?: boolean;
    requireSignedPolicyFile?: boolean;
  } = {}) {
    this.apiUrl = options.apiUrl?.replace(/\/+$/, '');
    this.licenseKey = options.licenseKey;
    this.pollIntervalMs = Math.max(5_000, options.pollIntervalMs ?? 60_000);
    this.allowPrivateControlPlane = Boolean(
      options.allowPrivateControlPlane ?? process.env.TOOLVETO_ALLOW_PRIVATE_CLOUD_URL === 'true'
    );
    if (options.es256PublicKeyPem) {
      try {
        this.cachedEs256Key = crypto.createPublicKey(options.es256PublicKeyPem);
      } catch {
        this.cachedEs256Key = null;
      }
    }
    if (options.mlDsa65PublicKeyB64Url) {
      const b = Uint8Array.from(Buffer.from(options.mlDsa65PublicKeyB64Url, 'base64url'));
      if (b.length === 1952) this.cachedMlDsa65Pub = b;
    }

    if (options.initialPolicy) {
      this.policy = options.initialPolicy;
      this.lastSyncedAt = Date.now();
    } else if (options.policyFile && fs.existsSync(options.policyFile)) {
      const parsed = JSON.parse(fs.readFileSync(options.policyFile, 'utf8'));
      const candidatePolicy: OrgCatalogPolicyDocument = parsed.policy || parsed;
      const sigJws = typeof parsed.signatureJws === 'string' ? parsed.signatureJws : undefined;
      const pqcJws =
        typeof parsed.pqcSignatureJws === 'string'
          ? parsed.pqcSignatureJws
          : typeof candidatePolicy.pqcSignatureJws === 'string'
            ? candidatePolicy.pqcSignatureJws
            : undefined;
      const hasEmbeddedSignatures = Boolean(sigJws || pqcJws);
      const hasPinnedKeys = Boolean(this.cachedEs256Key || this.cachedMlDsa65Pub);
      const allowUnsigned = Boolean(
        options.allowUnsignedPolicyFile ?? process.env.TOOLVETO_ALLOW_UNSIGNED_POLICY_FILE === 'true'
      );
      const mustVerify =
        hasEmbeddedSignatures ||
        hasPinnedKeys ||
        Boolean(options.requireSignedPolicyFile) ||
        (process.env.NODE_ENV === 'production' && !allowUnsigned);

      if (mustVerify) {
        const verification = verifySignedCatalogPolicyBundle({
          policy: candidatePolicy,
          signatureJws: sigJws,
          pqcSignatureJws: pqcJws,
          es256Key: this.cachedEs256Key,
          mlDsa65Pub: this.cachedMlDsa65Pub,
          requirePqc: Boolean(this.cachedMlDsa65Pub && pqcJws),
        });
        if (!verification.valid) {
          throw new Error(
            `[ToolVeto OrgCatalog] Policy file signature verification failed (${options.policyFile}): ${verification.error}`
          );
        }
      }
      this.policy = candidatePolicy;
      this.lastSyncedAt = Date.now();
    }
  }

  public getLastSyncError(): string | null {
    return this.lastSyncError;
  }

  public getPolicy(): OrgCatalogPolicyDocument | null {
    if (!this.policy) return null;
    const graceMs = Math.max(1, this.policy.graceWindowHours || 72) * 3_600_000;
    if (this.lastSyncedAt > 0 && Date.now() - this.lastSyncedAt > graceMs) {
      return this.policy; // Still enforce known quarantines even past grace window!
    }
    return this.policy;
  }

  public async syncNow(): Promise<OrgCatalogPolicyDocument | null> {
    if (!this.apiUrl || !this.licenseKey) return this.policy;
    try {
      const parsedApi = new URL(`${this.apiUrl}/api/v1/catalog/policy`);
      if (parsedApi.username || parsedApi.password || parsedApi.protocol !== 'https:') {
        this.lastSyncError = `Catalog sync requires credential-free https:// control plane URL (got '${parsedApi.protocol}')`;
        return this.policy;
      }
      const cleanHost = parsedApi.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
      if (!this.allowPrivateControlPlane && isBlockedCatalogIpOrHost(cleanHost)) {
        this.lastSyncError = `SSRF guard blocked private/internal control plane host '${cleanHost}' (set TOOLVETO_ALLOW_PRIVATE_CLOUD_URL=true for private VPC control planes)`;
        return this.policy;
      }
      let pinnedAddr: { address: string; family: number } | null = null;
      if (net.isIP(cleanHost) === 0) {
        const addrs = await dns.promises.lookup(cleanHost, { all: true });
        if (!addrs.length || (!this.allowPrivateControlPlane && addrs.some((a) => isBlockedCatalogIpOrHost(a.address)))) {
          this.lastSyncError = `SSRF DNS guard blocked private IP resolution for '${cleanHost}' (set TOOLVETO_ALLOW_PRIVATE_CLOUD_URL=true for private VPC control planes)`;
          return this.policy;
        }
        pinnedAddr = { address: addrs[0].address, family: addrs[0].family };
      }
      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.licenseKey}`,
        Accept: 'application/json',
      };
      if (this.etag) headers['If-None-Match'] = this.etag;
      const resData = await new Promise<{ status: number; etag?: string; body: string }>((resolve, reject) => {
        const req = https.request(
          parsedApi,
          {
            method: 'GET',
            headers,
            timeout: 5_000,
            ...(pinnedAddr
              ? {
                  lookup: (_host: string, optsOrCb: any, maybeCb?: any) => {
                    const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
                    const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? optsOrCb : {};
                    if (typeof cb !== 'function') return;
                    if (opts.all) {
                      process.nextTick(() => cb(null, [{ address: pinnedAddr!.address, family: pinnedAddr!.family }]));
                    } else {
                      process.nextTick(() => cb(null, pinnedAddr!.address, pinnedAddr!.family));
                    }
                  },
                  servername: cleanHost,
                }
              : {}),
          },
          (res) => {
            const status = res.statusCode || 0;
            if (status >= 300 && status < 400) {
              res.resume();
              reject(new Error(`HTTP redirect (${status}) blocked`));
              return;
            }
            const chunks: Buffer[] = [];
            let totalBytes = 0;
            res.on('data', (c) => {
              const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
              totalBytes += buf.length;
              if (totalBytes > MAX_CATALOG_RESPONSE_BYTES) {
                req.destroy(new Error('Catalog policy response exceeded 1 MiB limit'));
                return;
              }
              chunks.push(buf);
            });
            res.on('end', () =>
              resolve({
                status,
                etag: typeof res.headers.etag === 'string' ? res.headers.etag : undefined,
                body: Buffer.concat(chunks).toString('utf8'),
              })
            );
          }
        );
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.end();
      });
      if (resData.status === 304) {
        this.lastSyncedAt = Date.now();
        return this.policy;
      }
      if (resData.status >= 200 && resData.status < 300) {
        const data = JSON.parse(resData.body) as {
          policy?: OrgCatalogPolicyDocument;
          etag?: string;
          signatureJws?: string;
          pqcSignatureJws?: string;
        };
        if (data?.policy) {
          // Cryptographically verify policy signatures before trusting network policy updates
          const verified = await this.verifySyncedPolicyBundle(
            parsedApi.origin,
            cleanHost,
            pinnedAddr,
            data.policy,
            data.signatureJws,
            data.pqcSignatureJws
          );
          if (verified) {
            this.policy = data.policy;
            this.etag = resData.etag || data.etag || this.etag;
            this.lastSyncedAt = Date.now();
            this.lastSyncError = null;
          } else {
            this.lastSyncError = 'Catalog policy cryptographic signature verification failed';
          }
        }
      }
    } catch (err: any) {
      // Offline grace window (72h): retain last verified catalog policy
      this.lastSyncError = err?.message || 'Catalog policy sync unreachable';
    }
    return this.policy;
  }

  private async ensureJwksLoaded(
    origin: string,
    cleanHost: string,
    pinnedAddr: { address: string; family: number } | null,
    forceRefresh = false
  ): Promise<void> {
    const hasAnyKey =
      Boolean(this.cachedEs256Key) ||
      Boolean(this.cachedMlDsa65Pub) ||
      this.cachedEs256KeysByKid.size > 0 ||
      this.cachedMlDsa65KeysByKid.size > 0;
    if (hasAnyKey && !forceRefresh) return;
    if (forceRefresh && Date.now() - this.lastJwksFetchedAt < this.jwksRefreshCooldownMs) {
      return;
    }
    this.lastJwksFetchedAt = Date.now();
    const jwksUrl = new URL(`${origin}/.well-known/jwks.json`);
    const body = await new Promise<string>((resolve, reject) => {
      const req = https.request(
        jwksUrl,
        {
          method: 'GET',
          headers: { Accept: 'application/json' },
          timeout: 4_000,
          ...(pinnedAddr
            ? {
                lookup: (_host: string, optsOrCb: any, maybeCb?: any) => {
                  const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb;
                  const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? optsOrCb : {};
                  if (typeof cb !== 'function') return;
                  if (opts.all) process.nextTick(() => cb(null, [{ address: pinnedAddr.address, family: pinnedAddr.family }]));
                  else process.nextTick(() => cb(null, pinnedAddr.address, pinnedAddr.family));
                },
                servername: cleanHost,
              }
            : {}),
        },
        (res) => {
          if ((res.statusCode || 0) < 200 || (res.statusCode || 0) >= 300) {
            res.resume();
            reject(new Error(`JWKS HTTP ${res.statusCode}`));
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (c) => {
            const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
            total += b.length;
            if (total > 262_144) {
              req.destroy(new Error('JWKS too large'));
              return;
            }
            chunks.push(b);
          });
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        }
      );
      req.on('error', reject);
      req.on('timeout', () => req.destroy(new Error('JWKS timeout')));
      req.end();
    });
    const jwks = JSON.parse(body) as { keys?: Array<Record<string, any>> };
    if (Array.isArray(jwks.keys)) {
      const nextEs256 = new Map<string, crypto.KeyObject>();
      const nextMlDsa = new Map<string, Uint8Array>();
      for (const k of jwks.keys) {
        if (k?.kty === 'EC' && k?.alg === 'ES256' && k?.crv === 'P-256') {
          try {
            const keyObj = crypto.createPublicKey({ key: k as any, format: 'jwk' });
            if (keyObj.asymmetricKeyType !== 'ec' || keyObj.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
              continue;
            }
            const kid = typeof k.kid === 'string' && k.kid.trim() ? k.kid.trim() : `ec-${nextEs256.size}`;
            nextEs256.set(kid, keyObj);
            if (!this.cachedEs256Key) this.cachedEs256Key = keyObj;
          } catch {
            // Skip malformed JWK entry
          }
        } else if (k?.kty === 'AKP' && k?.alg === 'ML-DSA-65' && typeof k?.pub === 'string') {
          try {
            const pubBytes = Uint8Array.from(Buffer.from(k.pub, 'base64url'));
            if (pubBytes.length === 1952) {
              const kid = typeof k.kid === 'string' && k.kid.trim() ? k.kid.trim() : `pqc-${nextMlDsa.size}`;
              nextMlDsa.set(kid, pubBytes);
              if (!this.cachedMlDsa65Pub) this.cachedMlDsa65Pub = pubBytes;
            }
          } catch {
            // Skip malformed AKP entry
          }
        }
      }
      if (nextEs256.size > 0) {
        this.cachedEs256KeysByKid = nextEs256;
        this.cachedEs256Key = Array.from(nextEs256.values())[0] ?? this.cachedEs256Key;
      }
      if (nextMlDsa.size > 0) {
        this.cachedMlDsa65KeysByKid = nextMlDsa;
        this.cachedMlDsa65Pub = Array.from(nextMlDsa.values())[0] ?? this.cachedMlDsa65Pub;
      }
    }
  }

  private async verifySyncedPolicyBundle(
    origin: string,
    cleanHost: string,
    pinnedAddr: { address: string; family: number } | null,
    policy: OrgCatalogPolicyDocument,
    signatureJws?: string,
    pqcSignatureJws?: string
  ): Promise<boolean> {
    if (!signatureJws && !pqcSignatureJws) {
      return false;
    }
    try {
      await this.ensureJwksLoaded(origin, cleanHost, pinnedAddr, false);
    } catch {
      return false;
    }

    let verification = verifySignedCatalogPolicyBundle({
      policy,
      signatureJws,
      pqcSignatureJws,
      es256Key: this.cachedEs256Key,
      mlDsa65Pub: this.cachedMlDsa65Pub,
      es256KeysByKid: this.cachedEs256KeysByKid,
      mlDsa65KeysByKid: this.cachedMlDsa65KeysByKid,
    });
    if (!verification.valid && verification.unknownKid) {
      try {
        await this.ensureJwksLoaded(origin, cleanHost, pinnedAddr, true);
        verification = verifySignedCatalogPolicyBundle({
          policy,
          signatureJws,
          pqcSignatureJws,
          es256Key: this.cachedEs256Key,
          mlDsa65Pub: this.cachedMlDsa65Pub,
          es256KeysByKid: this.cachedEs256KeysByKid,
          mlDsa65KeysByKid: this.cachedMlDsa65KeysByKid,
        });
      } catch {
        return false;
      }
    }
    return verification.valid;
  }

  public startPolling(): void {
    if (!this.apiUrl || !this.licenseKey || this.pollTimer) return;
    void this.syncNow();
    this.pollTimer = setInterval(() => {
      void this.syncNow();
    }, this.pollIntervalMs);
    if (typeof this.pollTimer.unref === 'function') {
      this.pollTimer.unref();
    }
  }

  public stop(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  public evaluate(
    serverIdentifier: string,
    extraIdentifiers: string[] = [],
    cryptoContext?: {
      transport?: 'stdio-local' | 'https-remote' | 'http-plaintext';
      dataSensitivity?: 'SENSITIVE' | 'STANDARD';
      pqcKemNegotiated?: boolean;
      manifestSha256?: string;
      score?: number;
    }
  ): OrgCatalogAccessDecision {
    return evaluateOrgCatalogAccess(this.getPolicy(), serverIdentifier, extraIdentifiers, cryptoContext);
  }
}
