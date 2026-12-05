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
  const parts = pattern.split('*').filter((seg) => seg.length > 0);
  if (parts.length === 0) return true;
  let cursor = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const idx = candidate.indexOf(parts[i], cursor);
    if (idx === -1) return false;
    cursor = idx + parts[i].length;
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
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
    const sigBytes = Buffer.from(parts[2], 'base64url');
    const ok = crypto.verify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBytes);
    if (!ok) return { valid: false };
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && nowSec > payload.exp) return { valid: false };
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 60) return { valid: false };
    return { valid: true, payload };
  } catch {
    return { valid: false };
  }
}

export class OrgCatalogPolicyClient {
  private policy: OrgCatalogPolicyDocument | null = null;
  private etag: string | null = null;
  private lastSyncedAt = 0;
  private readonly pollIntervalMs: number;
  private readonly apiUrl?: string;
  private readonly licenseKey?: string;
  private cachedEs256Key: crypto.KeyObject | null = null;
  private cachedMlDsa65Pub: Uint8Array | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: {
    apiUrl?: string;
    licenseKey?: string;
    initialPolicy?: OrgCatalogPolicyDocument;
    policyFile?: string;
    pollIntervalMs?: number;
    es256PublicKeyPem?: string;
    mlDsa65PublicKeyB64Url?: string;
  } = {}) {
    this.apiUrl = options.apiUrl?.replace(/\/+$/, '');
    this.licenseKey = options.licenseKey;
    this.pollIntervalMs = Math.max(5_000, options.pollIntervalMs ?? 60_000);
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
      this.policy = parsed.policy || parsed;
      this.lastSyncedAt = Date.now();
    }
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
      if (parsedApi.username || parsedApi.password || parsedApi.protocol !== 'https:') return this.policy;
      const cleanHost = parsedApi.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
      if (isBlockedCatalogIpOrHost(cleanHost)) return this.policy;
      let pinnedAddr: { address: string; family: number } | null = null;
      if (net.isIP(cleanHost) === 0) {
        const addrs = await dns.promises.lookup(cleanHost, { all: true });
        if (!addrs.length || addrs.some((a) => isBlockedCatalogIpOrHost(a.address))) return this.policy;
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
          }
        }
      }
    } catch {
      // Offline grace window (72h): retain last verified catalog policy
    }
    return this.policy;
  }

  private async ensureJwksLoaded(
    origin: string,
    cleanHost: string,
    pinnedAddr: { address: string; family: number } | null
  ): Promise<void> {
    if (this.cachedEs256Key) return;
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
      const ec = jwks.keys.find((k) => k?.kty === 'EC' && k?.alg === 'ES256');
      if (ec) {
        this.cachedEs256Key = crypto.createPublicKey({ key: ec as any, format: 'jwk' });
      }
      const akp = jwks.keys.find((k) => k?.kty === 'AKP' && k?.alg === 'ML-DSA-65' && typeof k?.pub === 'string');
      if (akp) {
        const pubBytes = Uint8Array.from(Buffer.from(akp.pub, 'base64url'));
        if (pubBytes.length === 1952) this.cachedMlDsa65Pub = pubBytes;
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
      await this.ensureJwksLoaded(origin, cleanHost, pinnedAddr);
    } catch {
      return false;
    }

    const expectedDigestWithPqc = crypto
      .createHash('sha256')
      .update(JSON.stringify({ tenantId: policy.tenantId, pqcPolicy: policy.pqcPolicy, entries: policy.entries }))
      .digest('hex')
      .slice(0, 24);
    const expectedDigestLegacy = crypto
      .createHash('sha256')
      .update(JSON.stringify({ tenantId: policy.tenantId, entries: policy.entries }))
      .digest('hex')
      .slice(0, 24);

    let es256Ok = false;
    if (signatureJws && this.cachedEs256Key) {
      const res = verifyEs256CatalogJws(signatureJws, this.cachedEs256Key);
      if (
        res.valid &&
        res.payload &&
        (res.payload.policyDigest === expectedDigestWithPqc || res.payload.policyDigest === expectedDigestLegacy)
      ) {
        es256Ok = true;
      }
    }
    if (!es256Ok) return false;

    if (pqcSignatureJws && this.cachedMlDsa65Pub) {
      const pqcRes = verifyMlDsa65DetachedJws(pqcSignatureJws, this.cachedMlDsa65Pub);
      if (
        !pqcRes.valid ||
        !pqcRes.payload ||
        (pqcRes.payload.policyDigest !== expectedDigestWithPqc && pqcRes.payload.policyDigest !== expectedDigestLegacy)
      ) {
        return false;
      }
    }
    return true;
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
