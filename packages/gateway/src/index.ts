import http from 'http';
import https from 'node:https';
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import { Readable } from 'node:stream';

export interface GatewayTraceContext {
  requestId: string;
  traceId: string;
  spanId: string;
  traceparent: string;
}

const gatewayTraceStorage = new AsyncLocalStorage<GatewayTraceContext>();
const GATEWAY_LOG_WEIGHTS: Record<string, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export function logGatewayJson(
  level: 'debug' | 'info' | 'warn' | 'error',
  msg: string,
  meta: Record<string, unknown> = {}
): void {
  const configured = (process.env.LOG_LEVEL || (process.env.NODE_ENV === 'test' ? 'error' : 'info'))
    .trim()
    .toLowerCase();
  const minWeight = GATEWAY_LOG_WEIGHTS[configured] ?? GATEWAY_LOG_WEIGHTS.info;
  if ((GATEWAY_LOG_WEIGHTS[level] ?? 20) < minWeight) return;
  const ctx = gatewayTraceStorage.getStore();
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    service: 'toolveto-gateway',
    env: process.env.NODE_ENV || 'development',
    pid: process.pid,
    memoryMb: Math.round(process.memoryUsage().rss / 1_048_576),
    ...(ctx ? { requestId: ctx.requestId, traceId: ctx.traceId } : {}),
    msg,
    ...meta,
  });
  (level === 'error' ? process.stderr : process.stdout).write(`${line}\n`);
}

export function parseOrCreateGatewayTrace(headers: http.IncomingHttpHeaders): GatewayTraceContext {
  const rawReqId = typeof headers['x-request-id'] === 'string' ? headers['x-request-id'].trim() : '';
  const requestId = /^[A-Za-z0-9._:-]{4,128}$/.test(rawReqId) ? rawReqId : `gw_${crypto.randomUUID()}`;
  const rawTp = typeof headers['traceparent'] === 'string' ? headers['traceparent'].trim() : '';
  const tpMatch = rawTp.match(/^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i);
  const traceId = tpMatch && !/^0+$/.test(tpMatch[1]) ? tpMatch[1].toLowerCase() : crypto.randomBytes(16).toString('hex');
  const flags = tpMatch ? tpMatch[3].toLowerCase() : '01';
  const spanId = crypto.randomBytes(8).toString('hex');
  return {
    requestId,
    traceId,
    spanId,
    traceparent: `00-${traceId}-${spanId}-${flags}`,
  };
}

export function getGatewayOutboundTraceHeaders(): Record<string, string> {
  const ctx = gatewayTraceStorage.getStore();
  if (!ctx) return {};
  const childSpan = crypto.randomBytes(8).toString('hex');
  return {
    'X-Request-Id': ctx.requestId,
    traceparent: `00-${ctx.traceId}-${childSpan}-01`,
  };
}
import { ShieldMiddleware, ShieldOptions, ShieldPolicyOptions, ShieldSpan } from '@toolveto/shield';
import { OrgCatalogPolicyClient, classifyServerDataSensitivity, probeTlsPostQuantum } from '@toolveto/core';
import {
  GatewayYamlConfig,
  UpstreamRouteConfig,
  GatewayPolicy,
  GatewayCloudConfig,
  loadGatewayConfig,
  loadLockfileHashesFromDisk,
} from './config.js';

const MAX_BODY = 1_048_576; // 1 MB limit
export const MAX_JSONRPC_BATCH_SIZE = 32;
export const ALLOWED_CLIENT_NOTIFICATIONS = new Set([
  'notifications/initialized',
  'notifications/cancelled',
  'notifications/roots/list_changed',
  'notifications/progress',
  'notifications/tools/list_changed',
]);

export const BLOCKED_PRIVATE_HOSTNAMES = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0',
  '::',
  '[::]',
  '169.254.169.254', // AWS/GCP/Azure instance metadata
  'metadata.google.internal',
  'instance-data',
]);

function isPrivateIpv4Octets(oct1: number, oct2: number): boolean {
  if (oct1 === 0 || oct1 === 10 || oct1 === 127) return true;
  if (oct1 === 169 && oct2 === 254) return true;
  if (oct1 === 192 && oct2 === 168) return true;
  if (oct1 === 172 && oct2 >= 16 && oct2 <= 31) return true;
  if (oct1 === 100 && oct2 >= 64 && oct2 <= 127) return true; // RFC 6598 CGNAT 100.64.0.0/10
  if (oct1 === 198 && (oct2 === 18 || oct2 === 19)) return true; // RFC 2544 benchmarking 198.18.0.0/15
  if (oct1 >= 224) return true; // Multicast & reserved
  return false;
}

function expandIpv6ToHextets(rawIpv6: string): number[] | null {
  const withoutZone = rawIpv6.split('%')[0].toLowerCase().trim();
  if (!withoutZone || !net.isIPv6(withoutZone)) return null;

  let working = withoutZone;
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Part = working.slice(lastColon + 1);
    const v4Octets = v4Part.split('.').map((o) => Number(o));
    if (v4Octets.length !== 4 || v4Octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((v4Octets[0] << 8) | v4Octets[1]).toString(16);
    const lo = ((v4Octets[2] << 8) | v4Octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const parts = working.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (head.length + tail.length);
  if (parts.length === 1 && missing !== 0) return null;
  if (parts.length === 2 && missing < 0) return null;

  const full = [...head, ...Array(Math.max(0, missing)).fill('0'), ...tail];
  if (full.length !== 8) return null;
  const hextets: number[] = [];
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/i.test(h)) return null;
    hextets.push(parseInt(h, 16));
  }
  return hextets;
}

function parseNonStandardOrStandardIpv4(rawHost: string): [number, number, number, number] | null {
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(rawHost)) {
    let val: number;
    if (rawHost.toLowerCase().startsWith('0x')) {
      val = parseInt(rawHost, 16);
    } else if (rawHost.startsWith('0') && rawHost.length > 1) {
      val = parseInt(rawHost, 8);
    } else {
      val = parseInt(rawHost, 10);
    }
    if (!Number.isNaN(val) && val >= 0 && val <= 0xffffffff) {
      return [(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff];
    }
  }

  const parts = rawHost.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const nums = parts.map((p) => {
      if (p.toLowerCase().startsWith('0x')) return parseInt(p, 16);
      if (p.startsWith('0') && p.length > 1 && /^[0-7]+$/.test(p)) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    if (nums.some((n) => Number.isNaN(n) || n < 0)) return null;
    if (parts.length === 4 && nums.every((n) => n <= 255)) {
      return [nums[0], nums[1], nums[2], nums[3]];
    }
    if (parts.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
      return [nums[0], nums[1], (nums[2] >>> 8) & 0xff, nums[2] & 0xff];
    }
    if (parts.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) {
      return [nums[0], (nums[1] >>> 16) & 0xff, (nums[1] >>> 8) & 0xff, nums[1] & 0xff];
    }
  }

  return null;
}

export function isPrivateIpOrBlockedHost(hostname: string): boolean {
  const raw = hostname.toLowerCase().trim();
  const unbracketed = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  const host = unbracketed.split('%')[0].replace(/\.+$/, '');

  if (!host || BLOCKED_PRIVATE_HOSTNAMES.has(raw) || BLOCKED_PRIVATE_HOSTNAMES.has(host)) return true;
  if (host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')) return true;

  if (/^(0x[0-9a-f]+|0[0-7]+)(\.(0x[0-9a-f]+|0[0-7]*|\d+))*$/i.test(host)) {
    return true;
  }

  const ipv4Octets = parseNonStandardOrStandardIpv4(host);
  if (ipv4Octets) {
    return isPrivateIpv4Octets(ipv4Octets[0], ipv4Octets[1]);
  }

  const ipv6 = expandIpv6ToHextets(host);
  if (ipv6) {
    const isAllZeroPrefix6 = ipv6[0] === 0 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0 && ipv6[4] === 0;
    // :: and ::1
    if (isAllZeroPrefix6 && ipv6[5] === 0 && ipv6[6] === 0 && (ipv6[7] === 0 || ipv6[7] === 1)) {
      return true;
    }
    // IPv4-compatible IPv6 ::w.x.y.z (::/96)
    if (isAllZeroPrefix6 && ipv6[5] === 0) {
      return true;
    }
    // IPv4-mapped IPv6 ::ffff:w.x.y.z
    if (isAllZeroPrefix6 && ipv6[5] === 0xffff) {
      return isPrivateIpv4Octets((ipv6[6] >>> 8) & 0xff, ipv6[6] & 0xff);
    }
    // IPv4-translated SIIT ::ffff:0:w.x.y.z (::ffff:0:0:0/96)
    if (ipv6[0] === 0 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0 && ipv6[4] === 0xffff && ipv6[5] === 0) {
      return true;
    }
    // ISATAP (RFC 5214) embedded IPv4 (::0000:5efe:w.x.y.z or ::0200:5efe:w.x.y.z)
    if ((ipv6[4] === 0x0000 || ipv6[4] === 0x0200) && ipv6[5] === 0x5efe) {
      return true;
    }
    // Unique Local Addresses fc00::/7
    if ((ipv6[0] & 0xfe00) === 0xfc00) return true;
    // Link-local unicast fe80::/10 & deprecated site-local fec0::/10
    if ((ipv6[0] & 0xffc0) === 0xfe80 || (ipv6[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((ipv6[0] & 0xff00) === 0xff00) return true;
    // NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
    if (ipv6[0] === 0x0064 && ipv6[1] === 0xff9b) return true;
    // 6to4 (2002::/16), 6bone (3ffe::/16), and RFC 9637 documentation (3fff::/20)
    if (ipv6[0] === 0x2002 || ipv6[0] === 0x3ffe || (ipv6[0] === 0x3fff && (ipv6[1] & 0xf000) === 0x0000)) return true;
    // Documentation (2001:db8::/32), Benchmarking (2001:2::/48), Teredo (2001::/32), AMT (2001:3::/32), ORCHID (2001:10::/28, 2001:20::/28)
    if (
      ipv6[0] === 0x2001 &&
      (ipv6[1] === 0x0db8 ||
        (ipv6[1] === 0x0002 && ipv6[2] === 0x0000) ||
        ipv6[1] === 0x0000 ||
        ipv6[1] === 0x0003 ||
        (ipv6[1] & 0xfff0) === 0x0010 ||
        (ipv6[1] & 0xfff0) === 0x0020)
    ) {
      return true;
    }
    // Discard prefix (100::/64)
    if (ipv6[0] === 0x0100 && ipv6[1] === 0 && ipv6[2] === 0 && ipv6[3] === 0) return true;
    // Block all non-Global-Unicast IPv6 space (outside 2000::/3)
    if ((ipv6[0] & 0xe000) !== 0x2000) return true;
  } else if (host.includes(':')) {
    // Fallback string checks for malformed/bracketed IPv6 edge forms
    if (
      host === '::1' ||
      host === '::' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      /^fe[89ab][0-9a-f]?:/i.test(host) ||
      host.startsWith('fe80') ||
      host.startsWith('ff') ||
      host.startsWith('64:ff9b:') ||
      host.startsWith('2002:') ||
      host.startsWith('2001:db8:') ||
      host.startsWith('2001:0db8:') ||
      host.startsWith('2001:2:') ||
      host.startsWith('2001:0002:') ||
      host.startsWith('::ffff:')
    ) {
      return true;
    }
  }

  return false;
}

export function validateUpstreamUrl(urlStr: string, allowLocal = false): void {
  const rawHostMatch = urlStr.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^/@]*@)?([^/:?#]+)/);
  if (rawHostMatch) {
    const rawHost = rawHostMatch[1].toLowerCase();
    if (
      /^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(rawHost) ||
      rawHost.split('.').some((part) => /^0x[0-9a-f]+$/i.test(part) || (/^0[0-7]+$/.test(part) && part.length > 1))
    ) {
      throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Non-standard decimal, octal, or hex IP encoding in '${urlStr}' is forbidden.`);
    }
  }

  const parsed = new URL(urlStr);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Unsupported protocol '${parsed.protocol}'.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Embedded credentials in upstream URL '${urlStr}' are forbidden.`);
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');

  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === 'instance-data') {
    throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Access to cloud instance metadata (${host}) is forbidden.`);
  }

  const isProduction = process.env.NODE_ENV === 'production';
  const isExplicitlyAllowed = allowLocal || process.env.TOOLVETO_ALLOW_LOCAL_UPSTREAMS === 'true';

  if (isProduction && !isExplicitlyAllowed) {
    if (isPrivateIpOrBlockedHost(host)) {
      throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Upstream URL '${urlStr}' targets private subnet or internal host in production environment.`);
    }
  } else if (!isExplicitlyAllowed) {
    const isStandardLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
    if (!isStandardLoopback && isPrivateIpOrBlockedHost(host)) {
      throw new Error(`[ToolVeto Gateway Security] SSRF blocked: Upstream URL '${urlStr}' targets private network address.`);
    }
  }
}

export interface PinnedUpstreamAddress {
  address: string;
  family: 4 | 6;
}

export interface PinnedUpstreamResponse {
  status: number;
  headers: { get(name: string): string | null };
  bodyStream: http.IncomingMessage;
  text(): Promise<string>;
  abort(): void;
}

export interface PinnedUpstreamFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
  allowLocal?: boolean;
  maxResponseBytes?: number;
}

const MAX_PINNED_DNS_CACHE_ENTRIES = 2048;
const pinnedDnsCache = new Map<string, { addresses: PinnedUpstreamAddress[]; expiresAt: number }>();

export function clearPinnedDnsCache(): void {
  pinnedDnsCache.clear();
}

export async function resolvePinnedUpstreamAddresses(
  hostname: string,
  allowLocal = false
): Promise<PinnedUpstreamAddress[]> {
  const isExplicitlyAllowed = allowLocal || process.env.TOOLVETO_ALLOW_LOCAL_UPSTREAMS === 'true';
  if (isExplicitlyAllowed) return [];

  const cleanHost = hostname.toLowerCase().trim().replace(/^\[|\]$/g, '');
  const isProduction = process.env.NODE_ENV === 'production';
  const isStandardLoopback = cleanHost === 'localhost' || cleanHost === '127.0.0.1' || cleanHost === '::1';

  if (!isProduction && isStandardLoopback) {
    return [];
  }

  if (isPrivateIpOrBlockedHost(cleanHost)) {
    throw new Error(`[ToolVeto Gateway Security] SSRF DNS check blocked: Host '${hostname}' is a private or reserved address.`);
  }

  const literalIpFamily = net.isIP(cleanHost);
  if (literalIpFamily === 4 || literalIpFamily === 6) {
    return [{ address: cleanHost, family: literalIpFamily }];
  }

  const rawTtl = process.env.TOOLVETO_DNS_CACHE_TTL_MS;
  const cacheTtlMs = rawTtl !== undefined ? Math.max(0, Number(rawTtl) || 0) : 15_000;
  const now = Date.now();
  if (cacheTtlMs > 0) {
    const cached = pinnedDnsCache.get(cleanHost);
    if (cached && cached.expiresAt > now) {
      return cached.addresses;
    }
    if (cached) {
      pinnedDnsCache.delete(cleanHost);
    }
  }

  const records = await dns.promises.lookup(cleanHost, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`[ToolVeto Gateway Security] SSRF DNS check failed: Unable to resolve host '${hostname}'.`);
  }

  const pinned: PinnedUpstreamAddress[] = [];
  for (const record of records) {
    if (isPrivateIpOrBlockedHost(record.address)) {
      throw new Error(
        `[ToolVeto Gateway Security] SSRF DNS rebinding blocked: Host '${hostname}' resolved to private/internal IP '${record.address}'.`
      );
    }
    pinned.push({ address: record.address, family: record.family === 6 ? 6 : 4 });
  }

  if (cacheTtlMs > 0) {
    if (pinnedDnsCache.size >= MAX_PINNED_DNS_CACHE_ENTRIES) {
      const oldestKey = pinnedDnsCache.keys().next().value;
      if (oldestKey !== undefined) pinnedDnsCache.delete(oldestKey);
    }
    pinnedDnsCache.set(cleanHost, { addresses: pinned, expiresAt: now + cacheTtlMs });
  }

  return pinned;
}

export async function validateUpstreamDns(hostname: string, allowLocal = false): Promise<void> {
  await resolvePinnedUpstreamAddresses(hostname, allowLocal);
}

export async function pinnedUpstreamFetch(
  urlStr: string,
  options: PinnedUpstreamFetchOptions = {}
): Promise<PinnedUpstreamResponse> {
  const allowLocal = Boolean(options.allowLocal);
  validateUpstreamUrl(urlStr, allowLocal);
  const parsed = new URL(urlStr);
  const pinnedAddresses = await resolvePinnedUpstreamAddresses(parsed.hostname, allowLocal);
  const maxBytes = options.maxResponseBytes ?? MAX_BODY;

  const pinnedLookup =
    pinnedAddresses.length > 0
      ? (
          _hostname: string,
          optsOrCb:
            | number
            | dns.LookupOptions
            | ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void),
          maybeCb?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
        ) => {
          const callback = typeof optsOrCb === 'function' ? optsOrCb : maybeCb!;
          const lookupOpts = typeof optsOrCb === 'object' && optsOrCb !== null ? optsOrCb : {};
          if (lookupOpts.all) {
            callback(
              null,
              pinnedAddresses.map((entry) => ({ address: entry.address, family: entry.family }))
            );
          } else {
            callback(null, pinnedAddresses[0].address, pinnedAddresses[0].family);
          }
        }
      : undefined;

  return new Promise<PinnedUpstreamResponse>((resolve, reject) => {
    const transport = parsed.protocol === 'https:' ? https : http;
    const reqOptions: https.RequestOptions = {
      method: options.method || 'GET',
      headers: options.headers || {},
      ...(pinnedLookup ? { lookup: pinnedLookup as any } : {}),
      ...(parsed.protocol === 'https:' ? { servername: parsed.hostname } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
    };

    let settled = false;
    const clientReq = transport.request(parsed, reqOptions, (incoming) => {
      if (settled) return;
      settled = true;

      let cachedTextPromise: Promise<string> | null = null;
      const responseObj: PinnedUpstreamResponse = {
        status: incoming.statusCode || 502,
        headers: {
          get(name: string): string | null {
            const val = incoming.headers[name.toLowerCase()];
            if (Array.isArray(val)) return val.join(', ');
            return typeof val === 'string' ? val : null;
          },
        },
        bodyStream: incoming,
        abort: () => {
          incoming.destroy();
          clientReq.destroy();
        },
        text: () => {
          if (cachedTextPromise) return cachedTextPromise;
          cachedTextPromise = new Promise<string>((resText, rejText) => {
            const cl = incoming.headers['content-length'];
            if (cl && parseInt(String(cl), 10) > maxBytes) {
              incoming.destroy();
              rejText(new Error(`Upstream response exceeds ${maxBytes} byte limit`));
              return;
            }
            const chunks: Buffer[] = [];
            let totalBytes = 0;
            incoming.on('data', (chunk: Buffer | string) => {
              const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
              totalBytes += buf.length;
              if (totalBytes > maxBytes) {
                incoming.destroy();
                rejText(new Error(`Upstream response exceeds ${maxBytes} byte limit`));
                return;
              }
              chunks.push(buf);
            });
            incoming.once('end', () => resText(Buffer.concat(chunks).toString('utf8')));
            incoming.once('error', (err) => rejText(err));
          });
          return cachedTextPromise;
        },
      };
      resolve(responseObj);
    });

    clientReq.once('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    if (options.body !== undefined) {
      clientReq.write(options.body);
    }
    clientReq.end();
  });
}

async function readResponseWithLimit(
  res: { headers: { get(name: string): string | null }; text(): Promise<string> },
  maxBytes = MAX_BODY
): Promise<string> {
  const cl = res.headers.get('content-length');
  if (cl && parseInt(cl, 10) > maxBytes) {
    throw new Error(`Upstream response exceeds ${maxBytes} byte limit`);
  }
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`Upstream response exceeds ${maxBytes} byte limit`);
  }
  return text;
}

async function readBody(req: http.IncomingMessage, max = MAX_BODY): Promise<string> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    size += buf.length;
    if (size > max) {
      req.destroy();
      throw new Error('body too large');
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Parses either a standard JSON-RPC body or an MCP Streamable HTTP SSE (`text/event-stream`) payload.
 */
export function parseGatewayUpstreamBody(
  rawText: string,
  contentType?: string | null,
  expectedId?: number | string
): any {
  const ct = (contentType || '').toLowerCase();
  const trimmed = rawText.trim();

  const looksLikeSse =
    ct.includes('text/event-stream') ||
    trimmed.startsWith('event:') ||
    trimmed.startsWith('data:') ||
    trimmed.includes('\ndata:');

  if (!looksLikeSse) {
    return JSON.parse(rawText);
  }

  const blocks = rawText.replace(/\r\n/g, '\n').split('\n\n');
  const messages: any[] = [];
  for (const block of blocks) {
    const dataLines: string[] = [];
    for (const line of block.split('\n')) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length > 0) {
      try {
        const parsed = JSON.parse(dataLines.join('\n'));
        if (Array.isArray(parsed)) {
          messages.push(...parsed);
        } else if (parsed && typeof parsed === 'object') {
          messages.push(parsed);
        }
      } catch {
        // ignore heartbeat/comment frames
      }
    }
  }

  if (messages.length === 0) {
    return JSON.parse(rawText);
  }
  if (expectedId !== undefined) {
    const exact = messages.find((m) => m && m.id === expectedId);
    if (exact) return exact;
  }
  const withResultOrError = messages.find((m) => m && ('result' in m || 'error' in m));
  return withResultOrError || messages[messages.length - 1];
}

function scrubTelemetryString(val: string): string {
  return val
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED_EMAIL]')
    .replace(/\b(?:sk|rk|pk|tv_ent|ghp|xoxb|xoxp)_[A-Za-z0-9_.-]{10,}\b/g, '[REDACTED_SECRET]');
}

export class CloudTelemetrySyncer {
  private apiUrl: string;
  private licenseKey: string;
  private customerId?: string;
  private repo: string;
  private syncTraces: boolean;
  private syncDrift: boolean;
  private static readonly MAX_SPAN_QUEUE = 2000;
  private static readonly MAX_CONCURRENT_FLUSHES = 2;
  private spanQueue: Array<Record<string, any>> = [];
  private inFlight: Set<Promise<void>> = new Set();
  private flushTimer: NodeJS.Timeout | null = null;

  constructor(cfg?: GatewayCloudConfig) {
    this.apiUrl = (cfg?.apiUrl || process.env.TOOLVETO_API_URL || 'https://toolveto.ai').replace(/\/+$/, '');
    this.licenseKey = cfg?.licenseKey || process.env.TOOLVETO_LICENSE_KEY || process.env.TOOLVETO_TOKEN || '';
    this.customerId = cfg?.customerId || process.env.TOOLVETO_CUSTOMER_ID;
    this.repo = cfg?.repo || process.env.TOOLVETO_REPO || 'gateway/default';
    this.syncTraces = cfg?.syncTraces !== false;
    this.syncDrift = cfg?.syncDrift !== false;
  }

  public isEnabled(): boolean {
    return Boolean(this.apiUrl && this.licenseKey);
  }

  public recordSpan(upstreamName: string, span: ShieldSpan): void {
    if (!this.isEnabled() || !this.syncTraces) return;
    const scrubbedAttrs: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(span.attributes || {})) {
      scrubbedAttrs[k] = typeof v === 'string' ? scrubTelemetryString(v) : v;
    }
    if (this.spanQueue.length >= CloudTelemetrySyncer.MAX_SPAN_QUEUE) {
      this.spanQueue.splice(0, this.spanQueue.length - CloudTelemetrySyncer.MAX_SPAN_QUEUE + 1);
    }
    this.spanQueue.push({
      traceId: span.traceId,
      spanId: span.spanId,
      serviceName: upstreamName,
      toolName: span.toolName,
      upstream: upstreamName,
      shieldAction: span.action,
      durationMs: span.durationMs,
      latencyMs: span.durationMs,
      isError: span.isError,
      parameters: scrubbedAttrs,
      attributes: scrubbedAttrs,
      timestamp: Date.now(),
    });
    if (this.spanQueue.length >= 10 && this.inFlight.size < CloudTelemetrySyncer.MAX_CONCURRENT_FLUSHES) {
      void this.flush();
    } else if (!this.flushTimer) {
      // Micro-batch flush within 25ms without blocking hot path or deadlocking inFlight
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        void this.flush();
      }, 25);
      if (typeof this.flushTimer.unref === 'function') {
        this.flushTimer.unref();
      }
    }
  }

  public reportToolDefinitions(upstreamName: string, tools: Array<Record<string, any>>): void {
    if (!this.isEnabled() || !this.syncDrift || !Array.isArray(tools) || tools.length === 0) return;
    const repoName = this.repo.includes('/') ? this.repo : `${this.repo}/${upstreamName}`;
    const p = pinnedUpstreamFetch(`${this.apiUrl}/api/v1/drift/check`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.licenseKey}`,
        'X-ToolVeto-Token': this.licenseKey,
        ...getGatewayOutboundTraceHeaders(),
      },
      body: JSON.stringify({
        repo: repoName,
        ...(this.customerId ? { customerId: this.customerId } : {}),
        tools,
      }),
      signal: AbortSignal.timeout(5000),
      allowLocal: process.env.NODE_ENV !== 'production',
    })
      .then(async (r) => {
        await r.text().catch(() => '');
      })
      .catch(() => {});
    this.trackPromise(p);
  }

  private trackPromise(p: Promise<void>): void {
    this.inFlight.add(p);
    p.finally(() => this.inFlight.delete(p));
  }

  public async flush(): Promise<void> {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (!this.isEnabled()) return;
    while (this.spanQueue.length > 0 && this.inFlight.size < CloudTelemetrySyncer.MAX_CONCURRENT_FLUSHES) {
      const batch = this.spanQueue.splice(0, 100);
      const p = pinnedUpstreamFetch(`${this.apiUrl}/api/v1/traces/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.licenseKey}`,
          'X-ToolVeto-Token': this.licenseKey,
          'X-ToolVeto-License': this.licenseKey,
          ...getGatewayOutboundTraceHeaders(),
        },
        body: JSON.stringify({
          ...(this.customerId ? { customerId: this.customerId } : {}),
          repo: this.repo,
          traces: batch,
          spans: batch,
        }),
        signal: AbortSignal.timeout(5000),
        allowLocal: process.env.NODE_ENV !== 'production',
      })
        .then(async (r) => {
          await r.text().catch(() => '');
        })
        .catch(() => {});
      this.trackPromise(p);
    }
    if (this.inFlight.size > 0) {
      await Promise.allSettled(Array.from(this.inFlight));
    }
  }
}

export function getShieldOptionsForPolicy(policy: GatewayPolicy = 'standard'): ShieldOptions {
  switch (policy) {
    case 'strict':
      return {
        idempotency: true,
        idempotencyTtlMs: 24 * 60 * 60 * 1000,
        loopLimit: { count: 3, windowMs: 60000 },
        promptInjectionScan: { action: 'block', scanOutput: true },
        tokenBudget: 2000,
        failClosed: true,
      };
    case 'permissive':
      return {
        idempotency: true,
        idempotencyTtlMs: 60 * 60 * 1000,
        loopLimit: { count: 10, windowMs: 15000 },
        promptInjectionScan: { action: 'flag', scanOutput: false },
        tokenBudget: 8000,
      };
    case 'standard':
    default:
      return {
        idempotency: true,
        idempotencyTtlMs: 12 * 60 * 60 * 1000,
        loopLimit: { count: 5, windowMs: 30000 },
        promptInjectionScan: { action: 'sanitize', scanOutput: true },
        tokenBudget: 4000,
      };
  }
}

const SECRET_COMPARE_HMAC_KEY = crypto.randomBytes(32);

function timingSafeEqualFixedDigest(a: string, b: string): boolean {
  const digestA = crypto.createHmac('sha256', SECRET_COMPARE_HMAC_KEY).update(a, 'utf8').digest();
  const digestB = crypto.createHmac('sha256', SECRET_COMPARE_HMAC_KEY).update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function timingSafeMatchesAnySecret(candidate: string, secrets: string[]): boolean {
  if (!candidate) return false;
  let matched = false;
  for (const secret of secrets) {
    if (!secret || secret.length < 16) continue;
    if (timingSafeEqualFixedDigest(candidate, secret)) {
      matched = true;
    }
  }
  return matched;
}

function sanitizeHeaderValue(raw: string): string {
  return raw.replace(/[\r\n\0]+/g, '').trim();
}

function sanitizeReflectedText(raw: string, maxLen = 120): string {
  return raw
    .replace(/[\r\n\0\t]+/g, ' ')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLen);
}

function copyMcpProtocolRequestHeaders(
  req: http.IncomingMessage,
  targetHeaders: Record<string, string>
): void {
  const sessionId = req.headers['mcp-session-id'];
  if (typeof sessionId === 'string') {
    const clean = sanitizeHeaderValue(sessionId);
    if (clean) targetHeaders['Mcp-Session-Id'] = clean;
  }
  const protocolVersion = req.headers['mcp-protocol-version'];
  if (typeof protocolVersion === 'string') {
    const clean = sanitizeHeaderValue(protocolVersion);
    if (clean) targetHeaders['Mcp-Protocol-Version'] = clean;
  }
  const lastEventId = req.headers['last-event-id'];
  if (typeof lastEventId === 'string') {
    const clean = sanitizeHeaderValue(lastEventId);
    if (clean) targetHeaders['Last-Event-ID'] = clean;
  }
  const traceHeaders = getGatewayOutboundTraceHeaders();
  if (traceHeaders['X-Request-Id']) targetHeaders['X-Request-Id'] = traceHeaders['X-Request-Id'];
  if (traceHeaders.traceparent) targetHeaders['traceparent'] = traceHeaders.traceparent;
}

function copyMcpProtocolResponseHeaders(
  upstreamRes: { headers: { get(name: string): string | null } },
  targetHeaders: Record<string, string>
): void {
  const sessionId = upstreamRes.headers.get('mcp-session-id');
  if (sessionId) {
    const clean = sanitizeHeaderValue(sessionId);
    if (clean) targetHeaders['Mcp-Session-Id'] = clean;
  }
  const protocolVersion = upstreamRes.headers.get('mcp-protocol-version');
  if (protocolVersion) {
    const clean = sanitizeHeaderValue(protocolVersion);
    if (clean) targetHeaders['Mcp-Protocol-Version'] = clean;
  }
}

export function createGatewayServer(config?: Partial<GatewayYamlConfig>): http.Server {
  const loadedConfig = { ...loadGatewayConfig(), ...config };
  const isProductionBoot = process.env.NODE_ENV === 'production';
  const allowUnauthenticatedBoot = process.env.TOOLVETO_ALLOW_UNAUTHENTICATED_GATEWAY === 'true';
  if (isProductionBoot && !allowUnauthenticatedBoot) {
    if (
      loadedConfig.auth?.type !== 'bearer' ||
      !loadedConfig.auth.secret ||
      loadedConfig.auth.secret.length < 16
    ) {
      throw new Error(
        '[ToolVeto Gateway Security] Fail-closed: Production gateway requires auth.type="bearer" with a secret >= 16 characters.'
      );
    }
  }
  const ALLOWED_ORIGINS = new Set(['https://toolveto.ai', 'http://localhost:3000', 'http://localhost:8080']);
  const cloudSyncer = new CloudTelemetrySyncer(loadedConfig.cloud);
  const catalogPolicyClient = new OrgCatalogPolicyClient({
    apiUrl: loadedConfig.cloud?.apiUrl,
    licenseKey: loadedConfig.cloud?.licenseKey,
    initialPolicy: loadedConfig.catalogPolicy,
    policyFile: loadedConfig.catalogPolicyFile,
  });
  catalogPolicyClient.startPolling();

  const upstreamPqcProbeCache = new Map<string, { value: boolean; expiresAt: number }>();
  const resolveUpstreamPqcKemNegotiated = async (upstream: UpstreamRouteConfig): Promise<boolean> => {
    if (typeof upstream.pqcKemNegotiated === 'boolean') {
      return upstream.pqcKemNegotiated;
    }
    try {
      const parsed = new URL(upstream.url);
      const host = parsed.hostname;
      const port = parsed.port ? Number(parsed.port) : 443;
      const key = `${host.toLowerCase()}:${port}`;
      const now = Date.now();
      const cached = upstreamPqcProbeCache.get(key);
      if (cached && cached.expiresAt > now) return cached.value;
      const probed = await probeTlsPostQuantum(host, port, {
        timeoutMs: 2_500,
        allowPrivate: Boolean(upstream.allowLocal),
      });
      const ok = Boolean(probed.probed && probed.pqcKemNegotiated);
      upstreamPqcProbeCache.set(key, { value: ok, expiresAt: now + 300_000 });
      return ok;
    } catch {
      return false;
    }
  };

  function checkGatewayAuth(req: http.IncomingMessage): { authorized: boolean; misconfigured?: boolean } {
    const isProd = process.env.NODE_ENV === 'production';
    const allowUnauth = process.env.TOOLVETO_ALLOW_UNAUTHENTICATED_GATEWAY === 'true';
    const isBearer = loadedConfig.auth?.type === 'bearer';

    if (!isBearer) {
      if (isProd && !allowUnauth) {
        return { authorized: false, misconfigured: true };
      }
      return { authorized: true };
    }

    const primarySecret = loadedConfig.auth?.secret || '';
    const prevSecret = loadedConfig.auth?.previousSecret || process.env.TOOLVETO_GATEWAY_SECRET_PREV || '';
    if (primarySecret.length < 16) {
      return { authorized: false, misconfigured: true };
    }
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return { authorized: false };
    }
    const candidate = authHeader.slice(7).trim();
    return { authorized: timingSafeMatchesAnySecret(candidate, [primarySecret, prevSecret]) };
  }

  const AUTH_WINDOW_MS = 60_000;
  const AUTH_MAX_FAILURES_PER_IP = Math.max(1, Number(process.env.TOOLVETO_AUTH_MAX_FAILURES_PER_MIN || 30));
  const REQ_MAX_PER_IP_PER_MIN = Math.max(10, Number(process.env.TOOLVETO_RATE_LIMIT_PER_MIN || 600));
  const authFailureWindows = new Map<string, { count: number; resetAt: number }>();
  const requestWindows = new Map<string, { count: number; resetAt: number }>();

  function getGatewayClientIp(req: http.IncomingMessage): string {
    return req.socket?.remoteAddress || 'unknown';
  }

  function incrementSlidingWindow(
    store: Map<string, { count: number; resetAt: number }>,
    ip: string,
    limit: number
  ): { limited: boolean; count: number } {
    const now = Date.now();
    if (store.size > 10_000) {
      const oldest = store.keys().next().value;
      if (oldest !== undefined) store.delete(oldest);
    }
    const entry = store.get(ip);
    if (!entry || entry.resetAt <= now) {
      store.set(ip, { count: 1, resetAt: now + AUTH_WINDOW_MS });
      return { limited: false, count: 1 };
    }
    entry.count += 1;
    return { limited: entry.count > limit, count: entry.count };
  }

  function checkAuthWithLockout(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    clientIp: string
  ): boolean {
    const authFailureEntry = authFailureWindows.get(clientIp);
    if (authFailureEntry && authFailureEntry.resetAt > Date.now() && authFailureEntry.count >= AUTH_MAX_FAILURES_PER_IP) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Too Many Requests: Auth failure rate limit exceeded' } }));
      return false;
    }
    const authStatus = checkGatewayAuth(req);
    if (authStatus.misconfigured) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Server configuration error: Gateway secret missing or <16 chars' } }));
      return false;
    }
    if (!authStatus.authorized) {
      incrementSlidingWindow(authFailureWindows, clientIp, AUTH_MAX_FAILURES_PER_IP);
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Unauthorized: Invalid or missing Bearer token' } }));
      return false;
    }
    return true;
  }

  interface CompiledUpstreamRoute {
    key: string;
    upstream: UpstreamRouteConfig;
    middleware: ShieldMiddleware;
    hasLockfileHashes?: boolean;
    pathPrefix?: string;
    toolPrefix?: string;
  }

  const middlewares: Map<string, ShieldMiddleware> = new Map();
  const compiledRoutes: CompiledUpstreamRoute[] = [];
  const pathPrefixRoutes: CompiledUpstreamRoute[] = [];
  const toolPrefixRoutes: CompiledUpstreamRoute[] = [];
  const MAX_TOOL_ROUTE_CACHE = 4096;
  const toolExactMap: Map<string, CompiledUpstreamRoute> = new Map();
  function setBoundedToolExactRoute(name: string, route: CompiledUpstreamRoute): void {
    if (toolExactMap.has(name)) return;
    if (toolExactMap.size >= MAX_TOOL_ROUTE_CACHE) {
      const oldestKey = toolExactMap.keys().next().value;
      if (oldestKey !== undefined) toolExactMap.delete(oldestKey);
    }
    toolExactMap.set(name, route);
  }

  const globalLockfileHashes =
    loadedConfig.lockfileHashes || loadLockfileHashesFromDisk(loadedConfig.lockfilePath);

  for (const [key, upstream] of Object.entries(loadedConfig.upstreams)) {
    const policy = upstream.policy || loadedConfig.defaultPolicy || 'standard';
    const baseOpts = getShieldOptionsForPolicy(policy);
    const customBudget = upstream.tokenBudget ?? loadedConfig.tokenBudget;
    const customLoopLimit = upstream.loopLimit ?? loadedConfig.loopLimit;
    const mergedToolOverrides =
      loadedConfig.toolOverrides || upstream.toolOverrides
        ? { ...(loadedConfig.toolOverrides || {}), ...(upstream.toolOverrides || {}) }
        : undefined;
    const routeLockfileHashes =
      upstream.lockfileHashes ||
      loadLockfileHashesFromDisk(upstream.lockfilePath) ||
      globalLockfileHashes;

    const mergedBlockedTools = Array.from(
      new Set([
        ...(loadedConfig.shieldPolicy?.blockedTools || []),
        ...(loadedConfig.blockedTools || []),
        ...(upstream.shieldPolicy?.blockedTools || []),
        ...(upstream.blockedTools || []),
      ])
    );
    const mergedRequireDryRun =
      upstream.requireDryRunForDestructive ??
      upstream.shieldPolicy?.requireDryRunForDestructive ??
      loadedConfig.requireDryRunForDestructive ??
      loadedConfig.shieldPolicy?.requireDryRunForDestructive;
    const mergedElicit =
      upstream.elicitOnDestructive ??
      upstream.shieldPolicy?.elicitOnDestructive ??
      loadedConfig.elicitOnDestructive ??
      loadedConfig.shieldPolicy?.elicitOnDestructive;
    const mergedMaxLimit =
      upstream.maxLimit ??
      upstream.shieldPolicy?.maxLimit ??
      loadedConfig.maxLimit ??
      loadedConfig.shieldPolicy?.maxLimit;

    const mergedPolicyOptions: ShieldPolicyOptions | undefined =
      mergedBlockedTools.length > 0 ||
      mergedRequireDryRun !== undefined ||
      mergedElicit !== undefined ||
      mergedMaxLimit !== undefined
        ? {
            ...(mergedBlockedTools.length > 0 ? { blockedTools: mergedBlockedTools } : {}),
            ...(mergedRequireDryRun !== undefined ? { requireDryRunForDestructive: mergedRequireDryRun } : {}),
            ...(mergedElicit !== undefined ? { elicitOnDestructive: mergedElicit } : {}),
            ...(mergedMaxLimit !== undefined ? { maxLimit: mergedMaxLimit } : {}),
          }
        : undefined;

    const effectiveTrustClientMeta =
      upstream.trustClientMeta ?? loadedConfig.trustClientMeta ?? false;

    const mw = new ShieldMiddleware({
      ...baseOpts,
      ...(customBudget !== undefined ? { tokenBudget: customBudget } : {}),
      ...(customLoopLimit !== undefined ? { loopLimit: customLoopLimit } : {}),
      ...(mergedToolOverrides !== undefined ? { toolOverrides: mergedToolOverrides } : {}),
      ...(mergedPolicyOptions !== undefined ? { policy: mergedPolicyOptions } : {}),
      trustClientMeta: effectiveTrustClientMeta,
      ...(routeLockfileHashes ? { lockfileHashes: routeLockfileHashes } : {}),
      onSpan: (span) => cloudSyncer.recordSpan(key, span),
    });
    middlewares.set(key, mw);

    const route: CompiledUpstreamRoute = {
      key,
      upstream,
      middleware: mw,
      hasLockfileHashes: Boolean(routeLockfileHashes),
      pathPrefix: upstream.pathPrefix,
      toolPrefix: upstream.toolPrefix,
    };
    compiledRoutes.push(route);
    if (upstream.pathPrefix) {
      pathPrefixRoutes.push(route);
    }
    if (upstream.toolPrefix) {
      toolPrefixRoutes.push(route);
    }
    if (Array.isArray(upstream.tools)) {
      for (const t of upstream.tools) {
        const tName = typeof t === 'string' ? t : t?.name;
        if (tName) {
          toolExactMap.set(tName, route);
        }
      }
    }
  }

  const defaultRoute: CompiledUpstreamRoute =
    compiledRoutes.find((r) => r.key === 'default') ||
    compiledRoutes[0] || {
      key: 'default',
      upstream: { name: 'default', url: 'http://localhost:3000/mcp', policy: 'standard' },
      middleware: new ShieldMiddleware(getShieldOptionsForPolicy('standard')),
    };

  function resolveUpstream(urlPath: string, toolName?: string): CompiledUpstreamRoute {
    for (let i = 0; i < pathPrefixRoutes.length; i++) {
      const r = pathPrefixRoutes[i];
      if (r.pathPrefix && urlPath.startsWith(r.pathPrefix)) {
        return r;
      }
    }

    if (toolName) {
      const exactMatch = toolExactMap.get(toolName);
      if (exactMatch) {
        return exactMatch;
      }
      for (let i = 0; i < toolPrefixRoutes.length; i++) {
        const r = toolPrefixRoutes[i];
        if (r.toolPrefix && toolName.startsWith(r.toolPrefix)) {
          return r;
        }
      }
    }

    return defaultRoute;
  }

  const server = http.createServer((req, res) => {
    const traceCtx = parseOrCreateGatewayTrace(req.headers);
    const reqStartedAt = Date.now();
    res.setHeader('X-Request-Id', traceCtx.requestId);
    res.setHeader('Traceparent', traceCtx.traceparent);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none';");
    res.on('finish', () => {
      logGatewayJson(res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info', 'gateway_http_request', {
        method: req.method,
        path: (req.url || '/').split('?')[0],
        status: res.statusCode,
        durationMs: Date.now() - reqStartedAt,
      });
    });
    void gatewayTraceStorage.run(traceCtx, async () => {
    let url: URL;
    try {
      url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Invalid URL or Host header' } }));
      return;
    }

    // CORS Allowlist & ToolVeto Shield Header
    res.setHeader('X-ToolVeto-Shield', 'active');
    const origin = req.headers.origin as string;
    const matchedOrigin = origin ? Array.from(ALLOWED_ORIGINS).find((allowed) => allowed === origin) : undefined;
    if (matchedOrigin) {
      // nosemgrep: javascript.express.security.cors-misconfiguration.cors-misconfiguration -- origin strictly validated against ALLOWED_ORIGINS allowlist
      res.setHeader('Access-Control-Allow-Origin', matchedOrigin);
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Accept, Authorization, X-ToolVeto-Token, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID'
    );
    res.setHeader(
      'Access-Control-Expose-Headers',
      'Mcp-Session-Id, Mcp-Protocol-Version, X-ToolVeto-Shield, X-ToolVeto-Action, X-ToolVeto-Airbag-Latency, X-ToolVeto-Idempotency-Key'
    );

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const clientIp = getGatewayClientIp(req);
    const reqDecision = incrementSlidingWindow(requestWindows, clientIp, REQ_MAX_PER_IP_PER_MIN);
    if (reqDecision.limited) {
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Too Many Requests: Rate limit exceeded' } }));
      return;
    }

    // 1. Healthcheck Endpoint
    if (req.method === 'GET' && (url.pathname === '/health' || url.pathname === '/healthz' || url.pathname === '/')) {
      const authStatus = checkGatewayAuth(req);
      const isProd = process.env.NODE_ENV === 'production';

      if (isProd && !authStatus.authorized) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            status: 'healthy',
            service: 'toolveto-gateway',
            version: loadedConfig.version || '1.0',
            upstreamCount: Object.keys(loadedConfig.upstreams).length,
          })
        );
        return;
      }

      const allMetrics: Record<string, any> = {};
      for (const [k, m] of middlewares.entries()) {
        allMetrics[k] = m.getMetrics();
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'healthy',
          service: 'toolveto-gateway',
          version: loadedConfig.version || '1.0',
          cloudSyncEnabled: cloudSyncer.isEnabled(),
          upstreams: Object.keys(loadedConfig.upstreams).map((k) => {
            const rawUrl = loadedConfig.upstreams[k].url;
            let safeUrl = '[redacted]';
            try {
              const u = new URL(rawUrl);
              safeUrl = `${u.origin}${u.pathname}`;
            } catch {
              safeUrl = rawUrl;
            }
            return {
              name: k,
              url: isProd ? '[redacted]' : safeUrl,
              prefix: loadedConfig.upstreams[k].pathPrefix || 'none',
              policy: loadedConfig.upstreams[k].policy || 'standard',
            };
          }),
          metrics: allMetrics,
        })
      );
      return;
    }

    // 2. Metrics Endpoint (Prometheus + JSON)
    if (req.method === 'GET' && url.pathname === '/metrics') {
      if (process.env.NODE_ENV === 'production' && process.env.TOOLVETO_ALLOW_UNAUTHENTICATED_METRICS !== 'true') {
        if (!checkAuthWithLockout(req, res, clientIp)) return;
      }

      const acceptsJson = req.headers.accept?.includes('application/json') || url.searchParams.get('format') === 'json';

      let totalCalls = 0;
      let totalDedupes = 0;
      let totalLoopsBroken = 0;
      let totalTruncated = 0;
      let totalInjectionsDetected = 0;
      let totalInjectionsBlocked = 0;

      for (const m of middlewares.values()) {
        const metrics = m.getMetrics();
        totalCalls += metrics.totalCalls;
        totalDedupes += metrics.deduplicatedCalls;
        totalLoopsBroken += metrics.loopsBroken;
        totalTruncated += metrics.payloadsTruncated;
        totalInjectionsDetected += metrics.promptInjectionsDetected;
        totalInjectionsBlocked += metrics.promptInjectionsBlocked;
      }

      if (acceptsJson) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            totalCalls,
            totalDedupes,
            totalLoopsBroken,
            totalTruncated,
            totalInjectionsDetected,
            totalInjectionsBlocked,
          })
        );
        return;
      }

      const promMetrics = [
        '# HELP toolveto_calls_total Total number of MCP tool calls processed by ToolVeto Gateway',
        '# TYPE toolveto_calls_total counter',
        `toolveto_calls_total ${totalCalls}`,
        '# HELP toolveto_deduplicated_calls_total Total number of idempotent calls served from cache',
        '# TYPE toolveto_deduplicated_calls_total counter',
        `toolveto_deduplicated_calls_total ${totalDedupes}`,
        '# HELP toolveto_loops_broken_total Total number of runaway retry loops halted by Shield',
        '# TYPE toolveto_loops_broken_total counter',
        `toolveto_loops_broken_total ${totalLoopsBroken}`,
        '# HELP toolveto_payloads_truncated_total Total number of context bombs truncated to token budget',
        '# TYPE toolveto_payloads_truncated_total counter',
        `toolveto_payloads_truncated_total ${totalTruncated}`,
        '# HELP toolveto_injections_detected_total Total number of prompt injection attempts detected',
        '# TYPE toolveto_injections_detected_total counter',
        `toolveto_injections_detected_total ${totalInjectionsDetected}`,
        '# HELP toolveto_injections_blocked_total Total number of prompt injection attempts blocked',
        '# TYPE toolveto_injections_blocked_total counter',
        `toolveto_injections_blocked_total ${totalInjectionsBlocked}`,
      ].join('\n');

      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      res.end(promMetrics + '\n');
      return;
    }

    // 3. Auth Check (Fail-closed in production + HMAC constant-time dual-key rotation + per-IP failure lockout)
    {
      if (!checkAuthWithLockout(req, res, clientIp)) return;
    }

    // 4. MCP Streamable HTTP GET (Server-to-Client SSE Notification Stream) & DELETE (Session Termination)
    if (req.method === 'GET' || req.method === 'DELETE') {
      const isMcpRoute =
        url.pathname === '/mcp' ||
        url.pathname.endsWith('/mcp') ||
        req.headers.accept?.includes('text/event-stream');

      if (!isMcpRoute) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Endpoint not found' }));
        return;
      }

      const { upstream } = resolveUpstream(url.pathname);
      if (!upstream.url || !upstream.url.startsWith('http')) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: `No reachable HTTP upstream for '${upstream.name}'` }));
        return;
      }

      try {
        validateUpstreamUrl(upstream.url, upstream.allowLocal);

        const headers: Record<string, string> = {
          Accept: req.method === 'GET' ? 'text/event-stream, application/json' : 'application/json',
          'X-ToolVeto-Egress-Canary': crypto.randomUUID(),
        };
        if (upstream.authHeader) {
          headers['Authorization'] = upstream.authHeader;
        }
        copyMcpProtocolRequestHeaders(req, headers);

        const controller = new AbortController();
        const envSseMaxMs = Number(process.env.TOOLVETO_SSE_MAX_DURATION_MS);
        const sseMaxMs = Number.isFinite(envSseMaxMs) && envSseMaxMs > 0 ? envSseMaxMs : Math.max(upstream.timeoutMs || 0, 5 * 60 * 1000);
        let nodeStream: Readable | null = null;
        let maxDurationTimer: NodeJS.Timeout | null = null;
        const cleanupStream = () => {
          if (maxDurationTimer) {
            clearTimeout(maxDurationTimer);
            maxDurationTimer = null;
          }
          if (!controller.signal.aborted) {
            controller.abort();
          }
          if (nodeStream && !nodeStream.destroyed) {
            nodeStream.destroy();
          }
        };
        res.once('close', cleanupStream);
        res.once('finish', cleanupStream);
        req.socket?.once('close', cleanupStream);

        const upstreamRes = await pinnedUpstreamFetch(upstream.url, {
          method: req.method,
          headers,
          signal: req.method === 'DELETE' ? AbortSignal.timeout(upstream.timeoutMs || 15000) : controller.signal,
          allowLocal: upstream.allowLocal,
        });

        if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
          upstreamRes.abort();
          cleanupStream();
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Upstream redirect disallowed (SSRF protection)' }));
          return;
        }

        const outHeaders: Record<string, string> = {};
        const ct = upstreamRes.headers.get('content-type');
        if (ct) outHeaders['Content-Type'] = sanitizeHeaderValue(ct);
        copyMcpProtocolResponseHeaders(upstreamRes, outHeaders);

        if (req.method === 'DELETE' || !ct?.includes('text/event-stream')) {
          const text = await readResponseWithLimit(upstreamRes, MAX_BODY);
          cleanupStream();
          res.writeHead(upstreamRes.status, outHeaders);
          res.end(text);
          return;
        }

        maxDurationTimer = setTimeout(() => {
          cleanupStream();
          if (!res.writableEnded) res.end();
        }, sseMaxMs);
        maxDurationTimer.unref?.();

        outHeaders['Cache-Control'] = 'no-cache';
        outHeaders['Connection'] = 'keep-alive';
        outHeaders['X-Accel-Buffering'] = 'no';
        res.writeHead(upstreamRes.status, outHeaders);
        res.flushHeaders();
        nodeStream = upstreamRes.bodyStream;
        nodeStream.once('end', cleanupStream);
        nodeStream.once('close', cleanupStream);
        nodeStream.on('error', () => {
          cleanupStream();
          if (!res.writableEnded) res.end();
        });
        nodeStream.pipe(res);
        return;
      } catch (err: any) {
        if (!res.headersSent) {
          const safeMsg =
            process.env.NODE_ENV === 'production' && !String(err?.message || '').startsWith('[ToolVeto Gateway')
              ? 'Upstream connection failed'
              : sanitizeReflectedText(String(err?.message || 'Upstream connection failed'), 200);
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: safeMsg }));
        }
        return;
      }
    }

    // 5. JSON-RPC MCP Endpoint (handles POST /mcp or POST /:prefix/mcp)
    if (req.method === 'POST') {
      let body = '';
      try {
        body = await readBody(req);
      } catch {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32600, message: 'Request body too large' } }));
        return;
      }

      let jsonRpc: any;
      try {
        jsonRpc = JSON.parse(body);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: Malformed JSON' } }));
        return;
      }

      if (jsonRpc === null || typeof jsonRpc !== 'object') {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Invalid Request: JSON-RPC payload must be an object or batch array' },
          })
        );
        return;
      }

      if (Array.isArray(jsonRpc)) {
        if (jsonRpc.length === 0) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: 'Invalid Request: Empty JSON-RPC batch array' },
            })
          );
          return;
        }
        if (jsonRpc.length > MAX_JSONRPC_BATCH_SIZE) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: {
                code: -32600,
                message: `Invalid Request: JSON-RPC batch exceeds maximum of ${MAX_JSONRPC_BATCH_SIZE} items`,
              },
            })
          );
          return;
        }
      }

      const authHeaderForPrincipal = typeof req.headers['authorization'] === 'string' ? req.headers['authorization'] : '';
      const requestPrincipalId = authHeaderForPrincipal
        ? `gw_${crypto.createHash('sha256').update(authHeaderForPrincipal).digest('hex').slice(0, 16)}`
        : 'gw_anonymous';

      interface SingleRpcResult {
        status: number;
        headers: Record<string, string>;
        responseObj?: Record<string, any>;
        rawResponseText?: string;
        isNotificationAccepted?: boolean;
      }

      const processSingleRpcItem = async (rpcItem: any): Promise<SingleRpcResult> => {
        if (!rpcItem || typeof rpcItem !== 'object' || Array.isArray(rpcItem)) {
          return {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
            responseObj: {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: 'Invalid Request: JSON-RPC item must be an object' },
            },
          };
        }

        const hasValidIdType =
          rpcItem.id === undefined ||
          rpcItem.id === null ||
          typeof rpcItem.id === 'string' ||
          typeof rpcItem.id === 'number';
        const safeErrId = typeof rpcItem.id === 'string' || typeof rpcItem.id === 'number' ? rpcItem.id : null;

        // MCP Streamable HTTP (2025-03-26 / 2026-07-28): Client JSON-RPC response to server-initiated
        // elicitation/create, sampling/createMessage, or roots/list request (carries id + result/error, no method)
        const isClientResponse =
          !('method' in rpcItem) &&
          (typeof rpcItem.id === 'string' || typeof rpcItem.id === 'number') &&
          ('result' in rpcItem || 'error' in rpcItem) &&
          (!('jsonrpc' in rpcItem) || rpcItem.jsonrpc === '2.0');
        if (isClientResponse) {
          const resolvedRoute = resolveUpstream(url.pathname, undefined);
          const { upstream } = resolvedRoute;
          if (upstream.url && upstream.url.startsWith('http')) {
            const headers: Record<string, string> = {
              'Content-Type': 'application/json',
              Accept: 'application/json, text/event-stream',
              'X-ToolVeto-Egress-Canary': crypto.randomUUID(),
            };
            if (upstream.authHeader) headers['Authorization'] = upstream.authHeader;
            copyMcpProtocolRequestHeaders(req, headers);

            const upstreamRes = await pinnedUpstreamFetch(upstream.url, {
              method: 'POST',
              headers,
              body: JSON.stringify(rpcItem),
              signal: AbortSignal.timeout(upstream.timeoutMs || 30000),
              allowLocal: upstream.allowLocal,
            });
            const outHeaders: Record<string, string> = {};
            copyMcpProtocolResponseHeaders(upstreamRes, outHeaders);
            await upstreamRes.text().catch(() => '');
            return {
              status: upstreamRes.status >= 200 && upstreamRes.status < 300 ? 202 : upstreamRes.status,
              headers: outHeaders,
              isNotificationAccepted: true,
            };
          }
          return {
            status: 202,
            headers: {},
            isNotificationAccepted: true,
          };
        }

        if (
          !hasValidIdType ||
          ('jsonrpc' in rpcItem && rpcItem.jsonrpc !== '2.0') ||
          typeof rpcItem.method !== 'string' ||
          !rpcItem.method.trim()
        ) {
          return {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
            responseObj: {
              jsonrpc: '2.0',
              id: safeErrId,
              error: { code: -32600, message: 'Invalid Request: Malformed JSON-RPC 2.0 envelope' },
            },
          };
        }

        // Strict notification allowlisting (reject id === null OR non-allowlisted id === undefined!)
        if (rpcItem.id === undefined || rpcItem.id === null) {
          if (rpcItem.id === null || !ALLOWED_CLIENT_NOTIFICATIONS.has(rpcItem.method)) {
            return {
              status: 400,
              headers: { 'Content-Type': 'application/json' },
              responseObj: {
                jsonrpc: '2.0',
                id: null,
                error: {
                  code: -32600,
                  message: `Invalid Request: Method '${sanitizeReflectedText(rpcItem.method, 64)}' requires a request id or is not an allowlisted client notification`,
                },
              },
            };
          }
        }

        const toolName = rpcItem?.params?.name;
        const resolvedRoute = resolveUpstream(url.pathname, toolName);
        const { key: routeKey, upstream, middleware, hasLockfileHashes } = resolvedRoute;
        const serializedItem = JSON.stringify(rpcItem);

        // Handle MCP 2026-07-28 server/discover directly at gateway boundary
        if (rpcItem.method === 'server/discover') {
          return {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
            responseObj: {
              jsonrpc: '2.0',
              id: rpcItem.id,
              result: {
                protocolVersion: '2026-07-28',
                capabilities: {
                  tools: {},
                  tasks: { supported: true, inputRequired: true },
                },
                serverInfo: {
                  name: 'toolveto-gateway',
                  version: loadedConfig.version || '1.0',
                },
              },
            },
          };
        }

        // JSON-RPC notifications (strictly allowlisted above, id === undefined)
        if (rpcItem.id === undefined) {
          const notifDecision = middleware.handleNotification(rpcItem);
          if (!notifDecision.allowed) {
            return {
              status: 403,
              headers: { 'Content-Type': 'application/json' },
              responseObj: {
                jsonrpc: '2.0',
                id: null,
                error: { code: -32001, message: notifDecision.reason || 'Notification blocked by Shield' },
              },
            };
          }

          if (upstream.url && upstream.url.startsWith('http')) {
            const headers: Record<string, string> = {
              'Content-Type': 'application/json',
              Accept: 'application/json, text/event-stream',
              'X-ToolVeto-Egress-Canary': crypto.randomUUID(),
            };
            if (upstream.authHeader) headers['Authorization'] = upstream.authHeader;
            copyMcpProtocolRequestHeaders(req, headers);

            const upstreamRes = await pinnedUpstreamFetch(upstream.url, {
              method: 'POST',
              headers,
              body: serializedItem,
              signal: AbortSignal.timeout(upstream.timeoutMs || 30000),
              allowLocal: upstream.allowLocal,
            });
            const outHeaders: Record<string, string> = {};
            copyMcpProtocolResponseHeaders(upstreamRes, outHeaders);
            await upstreamRes.text().catch(() => '');
            return {
              status: upstreamRes.status >= 200 && upstreamRes.status < 300 ? 202 : upstreamRes.status,
              headers: outHeaders,
              isNotificationAccepted: true,
            };
          }

          return {
            status: 202,
            headers: {},
            isNotificationAccepted: true,
          };
        }

        // Tool invocation: enforce Enterprise Approved Catalog Kill Switch & PQC Transport Policy (-32004) first
        if (rpcItem.method === 'tools/call') {
          const upstreamTransport: 'https-remote' | 'http-plaintext' = /^http:\/\//i.test(upstream.url)
            ? 'http-plaintext'
            : 'https-remote';
          const upstreamSensitivity = classifyServerDataSensitivity(upstream.name || routeKey, upstream.url);
          let pqcKemNegotiated: boolean | undefined;
          if (
            upstreamTransport === 'https-remote' &&
            upstreamSensitivity === 'SENSITIVE' &&
            catalogPolicyClient.getPolicy()?.pqcPolicy?.requirePqcTransportForSensitive
          ) {
            pqcKemNegotiated = await resolveUpstreamPqcKemNegotiated(upstream);
          }
          const catalogDecision = catalogPolicyClient.evaluate(
            routeKey,
            [upstream.name, upstream.url, String(rpcItem.params?.name || '')],
            {
              transport: upstreamTransport,
              dataSensitivity: upstreamSensitivity,
              ...(pqcKemNegotiated !== undefined ? { pqcKemNegotiated } : {}),
            }
          );
          if (!catalogDecision.allowed) {
            return {
              status: 200,
              headers: {
                'Content-Type': 'application/json',
                'X-ToolVeto-Catalog-Status': catalogDecision.status || 'QUARANTINED',
              },
              responseObj: {
                jsonrpc: '2.0',
                id: rpcItem.id ?? null,
                error: {
                  code: catalogDecision.code ?? -32004,
                  message: catalogDecision.reason || 'ORG_CATALOG_QUARANTINED: Server blocked by enterprise catalog policy',
                  data: {
                    code: 'ORG_CATALOG_QUARANTINED',
                    server: routeKey,
                    matchedPattern: catalogDecision.matchedPattern,
                  },
                },
              },
            };
          }
          const callStart = performance.now();
          let upstreamTimeMs = 0;
          const upstreamProtocolHeaders: Record<string, string> = {};

          const intercepted = await middleware.intercept(
            { ...rpcItem, principalId: requestPrincipalId },
            async (rpcReq) => {
              const upStart = performance.now();
              try {
                if (upstream.url && upstream.url.startsWith('http')) {
                  const headers: Record<string, string> = {
                    'Content-Type': 'application/json',
                    Accept: 'application/json, text/event-stream',
                    'X-ToolVeto-Egress-Canary': crypto.randomUUID(),
                  };
                  if (upstream.authHeader) {
                    headers['Authorization'] = upstream.authHeader;
                  }
                  copyMcpProtocolRequestHeaders(req, headers);

                  const outboundRpc = {
                    jsonrpc: '2.0',
                    id: rpcItem.id,
                    method: rpcReq.method || 'tools/call',
                    params: rpcReq.params,
                  };

                  const upstreamRes = await pinnedUpstreamFetch(upstream.url, {
                    method: 'POST',
                    headers,
                    body: JSON.stringify(outboundRpc),
                    signal: AbortSignal.timeout(upstream.timeoutMs || 30000),
                    allowLocal: upstream.allowLocal,
                  });

                  copyMcpProtocolResponseHeaders(upstreamRes, upstreamProtocolHeaders);

                  if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
                    upstreamRes.abort();
                    return {
                      isError: true,
                      content: [{ type: 'text', text: '[ToolVeto Gateway Security] Upstream redirect disallowed (SSRF protection).' }],
                    };
                  }

                  const responseText = await readResponseWithLimit(upstreamRes, MAX_BODY);
                  let data: any;
                  try {
                    data = parseGatewayUpstreamBody(
                      responseText,
                      upstreamRes.headers.get('content-type'),
                      rpcItem.id
                    );
                  } catch {
                    return {
                      isError: true,
                      content: [{ type: 'text', text: `Upstream response was not valid JSON/SSE (status ${upstreamRes.status}): ${sanitizeReflectedText(responseText, 120)}` }],
                    };
                  }

                  if (data?.error) {
                    return {
                      isError: true,
                      content: [{ type: 'text', text: sanitizeReflectedText(String(data.error.message || JSON.stringify(data.error)), 400) }],
                    };
                  }
                  return data?.result || data;
                }

                return {
                  isError: true,
                  content: [{ type: 'text', text: `[ToolVeto Gateway] No reachable HTTP upstream for '${upstream.name}'. Refusing to fabricate a response.` }],
                };
              } finally {
                upstreamTimeMs = performance.now() - upStart;
              }
            }
          );

          const airbagLatencyMs = Math.max(0.01, Number((performance.now() - callStart - upstreamTimeMs).toFixed(2)));
          let shieldAction = 'PASS';
          if (intercepted._shield?.rugPullBlocked) {
            shieldAction = 'RUG_PULL_BLOCKED';
          } else if (intercepted._shield?.policyBlocked) {
            shieldAction = 'POLICY_BLOCKED';
          } else if (intercepted._shield?.promptInjectionDetected && intercepted._shield.promptInjectionAction === 'block') {
            shieldAction = 'INJECTION_BLOCKED';
          } else if (intercepted._shield?.promptInjectionDetected && intercepted._shield.promptInjectionAction === 'sanitize') {
            shieldAction = 'INJECTION_SANITIZED';
          } else if (intercepted._shield?.loopChecked) {
            shieldAction = 'LOOP_BROKEN';
          } else if (intercepted._shield?.cached) {
            shieldAction = 'DEDUPLICATED';
          } else if (intercepted._shield?.truncated) {
            shieldAction = 'BUDGET_TRUNCATED';
          }

          const rawExplicitHeaderKey =
            intercepted._shield?.idempotencyKey ||
            (typeof rpcItem.params?.arguments?.idempotency_key === 'string' ? rpcItem.params.arguments.idempotency_key : undefined) ||
            (typeof rpcItem.params?.arguments?.idempotencyKey === 'string' ? rpcItem.params.arguments.idempotencyKey : undefined);

          const responseHeaders: Record<string, string> = {
            'Content-Type': 'application/json',
            'X-ToolVeto-Shield': 'active',
            'X-ToolVeto-Action': shieldAction,
            'X-ToolVeto-Airbag-Latency': `${airbagLatencyMs}ms`,
            ...upstreamProtocolHeaders,
          };
          if (rawExplicitHeaderKey) {
            responseHeaders['X-ToolVeto-Idempotency-Key'] = sanitizeHeaderValue(String(rawExplicitHeaderKey));
          }

          return {
            status: 200,
            headers: responseHeaders,
            responseObj: { jsonrpc: '2.0', id: rpcItem.id, result: intercepted },
          };
        }

        // Forward all other JSON-RPC methods (initialize, tools/list, resources/*, prompts/*) to upstream
        if (upstream.url && upstream.url.startsWith('http')) {
          const headers: Record<string, string> = {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            'X-ToolVeto-Egress-Canary': crypto.randomUUID(),
          };
          if (upstream.authHeader) {
            headers['Authorization'] = upstream.authHeader;
          }
          copyMcpProtocolRequestHeaders(req, headers);

          const upstreamRes = await pinnedUpstreamFetch(upstream.url, {
            method: 'POST',
            headers,
            body: serializedItem,
            signal: AbortSignal.timeout(upstream.timeoutMs || 30000),
            allowLocal: upstream.allowLocal,
          });

          if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
            upstreamRes.abort();
            return {
              status: 502,
              headers: { 'Content-Type': 'application/json' },
              responseObj: {
                jsonrpc: '2.0',
                id: rpcItem.id ?? null,
                error: { code: -32603, message: 'Upstream redirect disallowed (SSRF protection)' },
              },
            };
          }

          const rawText = await readResponseWithLimit(upstreamRes, MAX_BODY);
          const upstreamCt = upstreamRes.headers.get('content-type') || 'application/json';
          const outHeaders: Record<string, string> = {
            'Content-Type': 'application/json',
          };
          copyMcpProtocolResponseHeaders(upstreamRes, outHeaders);

          let parsedEnvelope: any = null;
          try {
            parsedEnvelope = parseGatewayUpstreamBody(rawText, upstreamCt, rpcItem.id);
          } catch {
            // Leave parsedEnvelope null if non-JSON error page
          }

          // Rug-Pull Lockfile Verification & Cloud Drift Sync on tools/list
          if (rpcItem.method === 'tools/list' && Array.isArray(parsedEnvelope?.result?.tools)) {
            const toolsList = parsedEnvelope.result.tools;
            const verifyRes = middleware.verifyToolDefinitions(toolsList);
            const driftedSet = new Set(verifyRes.driftedTools);
            for (const t of toolsList) {
              if (!t?.name || driftedSet.has(t.name) || toolExactMap.has(t.name)) continue;
              const prefixOwner = toolPrefixRoutes.find((r) => r.toolPrefix && t.name.startsWith(r.toolPrefix));
              if (prefixOwner && prefixOwner.key !== resolvedRoute.key) continue;
              setBoundedToolExactRoute(t.name, resolvedRoute);
            }
            outHeaders['X-ToolVeto-Lockfile-Verified'] = verifyRes.valid ? 'true' : 'false';
            if (!verifyRes.valid) {
              const safeDriftedHeader = verifyRes.driftedTools
                .map((toolName) => String(toolName || '').replace(/[\r\n\x00-\x1f\x7f]+/g, '').trim())
                .filter(Boolean)
                .join(',')
                .slice(0, 1024);
              if (safeDriftedHeader) {
                outHeaders['X-ToolVeto-Drifted-Tools'] = safeDriftedHeader;
              }
            }
            cloudSyncer.reportToolDefinitions(routeKey, toolsList);

            const effectivePolicy = upstream.policy || loadedConfig.defaultPolicy || 'standard';
            if (!verifyRes.valid && effectivePolicy === 'strict') {
              return {
                status: 200,
                headers: outHeaders,
                responseObj: {
                  jsonrpc: '2.0',
                  id: rpcItem.id ?? null,
                  error: {
                    code: -32004,
                    message: `ToolVeto Gateway Rug-Pull Blocked: Tool schema drift detected in [${verifyRes.driftedTools.join(', ')}]`,
                    data: { driftedTools: verifyRes.driftedTools },
                  },
                },
              };
            }

            // Strip drifted/unpinned tools whenever lockfileHashes is configured (even in standard/permissive mode)
            if (!verifyRes.valid && hasLockfileHashes) {
              parsedEnvelope.result.tools = toolsList.filter((t: any) => t?.name && !driftedSet.has(t.name));
            }
          }

          if (parsedEnvelope) {
            return {
              status: upstreamRes.status,
              headers: outHeaders,
              responseObj: parsedEnvelope,
            };
          }
          return {
            status: upstreamRes.status,
            headers: outHeaders,
            rawResponseText: rawText,
          };
        }

        if (rpcItem.method === 'initialize') {
          return {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
            responseObj: {
              jsonrpc: '2.0',
              id: rpcItem.id,
              result: {
                protocolVersion: '2025-03-26',
                capabilities: {
                  tools: {},
                  tasks: { supported: true, inputRequired: true },
                },
                serverInfo: {
                  name: 'toolveto-gateway',
                  version: loadedConfig.version || '1.0',
                },
              },
            },
          };
        }

        return {
          status: 502,
          headers: { 'Content-Type': 'application/json' },
          responseObj: {
            jsonrpc: '2.0',
            id: rpcItem.id ?? null,
            error: {
              code: -32603,
              message: `[ToolVeto Gateway] No reachable HTTP upstream for '${upstream.name}'. Refusing to fabricate a response.`,
            },
          },
        };
      };

      try {
        if (Array.isArray(jsonRpc)) {
          const batchHeaders: Record<string, string> = {
            'Content-Type': 'application/json',
            'X-ToolVeto-Shield': 'active',
          };
          const batchResponses: Record<string, any>[] = [];

          for (const item of jsonRpc) {
            const itemRes = await processSingleRpcItem(item);
            if (itemRes.headers['Mcp-Session-Id']) {
              batchHeaders['Mcp-Session-Id'] = itemRes.headers['Mcp-Session-Id'];
            }
            if (itemRes.headers['Mcp-Protocol-Version']) {
              batchHeaders['Mcp-Protocol-Version'] = itemRes.headers['Mcp-Protocol-Version'];
            }
            if (!itemRes.isNotificationAccepted) {
              if (itemRes.responseObj !== undefined) {
                batchResponses.push(itemRes.responseObj);
              } else if (itemRes.rawResponseText !== undefined) {
                try {
                  batchResponses.push(JSON.parse(itemRes.rawResponseText));
                } catch {
                  batchResponses.push({
                    jsonrpc: '2.0',
                    id: item?.id ?? null,
                    error: { code: -32603, message: sanitizeReflectedText(itemRes.rawResponseText, 120) },
                  });
                }
              }
            }
          }

          if (batchResponses.length === 0) {
            res.writeHead(202, batchHeaders);
            res.end();
            return;
          }
          res.writeHead(200, batchHeaders);
          res.end(JSON.stringify(batchResponses));
          return;
        }

        const singleRes = await processSingleRpcItem(jsonRpc);
        if (singleRes.isNotificationAccepted) {
          res.writeHead(singleRes.status, singleRes.headers);
          res.end();
          return;
        }
        res.writeHead(singleRes.status, singleRes.headers);
        res.end(singleRes.responseObj !== undefined ? JSON.stringify(singleRes.responseObj) : singleRes.rawResponseText || '');
        return;
      } catch (err: any) {
        const msg = String(err?.message || 'Internal gateway error');
        const safeMsg =
          process.env.NODE_ENV === 'production' && !msg.startsWith('[ToolVeto Gateway')
            ? 'Internal gateway error'
            : sanitizeReflectedText(msg, 300);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
        }
        if (!res.writableEnded) {
          res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: safeMsg } }));
        }
      }
      return;
    }

    if (!res.headersSent) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Endpoint not found' }));
    }
    }).catch((err: unknown) => {
      logGatewayJson('error', 'gateway_request_unhandled_error', {
        error: err instanceof Error ? err.message : String(err),
      });
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
      }
      if (!res.writableEnded) {
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal gateway error' } }));
      }
    });
  });

  server.keepAliveTimeout = 5000;
  server.headersTimeout = 6000;
  server.requestTimeout = 30000;
  server.on('close', () => {
    catalogPolicyClient.stop();
  });
  (server as any).flushCloudTelemetry = () => cloudSyncer.flush();
  (server as any).syncCatalogPolicy = () => catalogPolicyClient.syncNow();

  return server;
}

export function startGatewayStandalone(customConfig?: Partial<GatewayYamlConfig>): http.Server {
  const cfg = { ...loadGatewayConfig(), ...customConfig };
  const srv = createGatewayServer(cfg);

  process.on('uncaughtException', (err) => {
    logGatewayJson('error', 'gateway_uncaught_exception', {
      error: err instanceof Error ? err.message : String(err),
    });
    process.exit(1);
  });
  process.on('unhandledRejection', (reason) => {
    logGatewayJson('error', 'gateway_unhandled_rejection', {
      error: reason instanceof Error ? reason.message : String(reason),
    });
    process.exit(1);
  });

  const gracefulShutdown = () => {
    logGatewayJson('info', 'gateway_shutdown_started');
    void (srv as any).flushCloudTelemetry?.().finally(() => {
      const forceTimer = setTimeout(() => {
        srv.closeAllConnections?.();
        process.exit(0);
      }, 10_000);
      forceTimer.unref?.();
      srv.close(() => {
        clearTimeout(forceTimer);
        process.exit(0);
      });
    });
  };
  process.once('SIGTERM', gracefulShutdown);
  process.once('SIGINT', gracefulShutdown);

  const envPort = Number(process.env.PORT);
  const port = Number.isFinite(envPort) && envPort > 0 ? envPort : cfg.port || 8080;
  srv.listen(port, () => {
    logGatewayJson('info', 'gateway_listening', {
      port,
      upstreamCount: Object.keys(cfg.upstreams).length,
      healthUrl: `http://localhost:${port}/health`,
      metricsUrl: `http://localhost:${port}/metrics`,
    });
  });
  return srv;
}

if (process.env.RUN_STANDALONE === 'true') {
  startGatewayStandalone();
}

export * from './config.js';
