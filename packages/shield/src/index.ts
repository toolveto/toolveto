import crypto from 'crypto';
import { LRUCache } from 'lru-cache';

export type PromptInjectionAction = 'block' | 'sanitize' | 'flag';

export interface PromptInjectionScanOptions {
  action?: PromptInjectionAction; // default: 'block'
  customPatterns?: RegExp[];
  scanOutput?: boolean; // default: true
}

export interface ShieldPolicyOptions {
  requireDryRunForDestructive?: boolean;
  elicitOnDestructive?: boolean;
  blockedTools?: string[];
  maxLimit?: number;
}

export interface ToolShieldOverride {
  idempotency?: boolean;
  loopLimit?: false | { count: number; windowMs: number };
  tokenBudget?: false | number | { maxResponseTokens?: number };
}

export interface ShieldOptions {
  idempotency?: boolean | { enabled?: boolean; ttlSeconds?: number; ttlMs?: number; keyFields?: string[] };
  idempotencyTtlMs?: number;
  /** Declarative alias for custom idempotency key parameter names */
  keyFields?: string[];
  /** Declarative alias for max repeated identical calls before loop circuit breaker trips */
  maxLoopCount?: number;
  /** Declarative alias for default pagination/response token limit */
  defaultPageLimit?: number;
  /** Declarative Redis connection URL hint for distributed storage configuration */
  redisUrl?: string;
  autoFingerprintFallback?: boolean; // default: true (RFC 8785 SHA256 fallback when explicit key omitted)
  autoFingerprintWindowMs?: number; // optional short coalescing window for un-keyed identical mutations
  autoKeyUnkeyedMutations?: boolean; // when true, generates unique auto_<uuid> for un-keyed mutations outside coalescing window
  loopLimit?: {
    count: number;
    windowMs: number;
  };
  loopBreaker?: {
    enabled?: boolean;
    sameToolSameArgsTimes?: number;
    count?: number;
    windowMs?: number;
  };
  tokenBudget?: number | { maxResponseTokens?: number };
  toolOverrides?: Record<string, ToolShieldOverride>;
  promptInjectionScan?: PromptInjectionScanOptions;
  policy?: ShieldPolicyOptions;
  storage?: ShieldStorage;
  failClosed?: boolean; // default: false (fail-open standard mode, true = strict fail-closed)
  trustClientMeta?: boolean; // default: false (do not trust client _meta.agentId or _meta.confirmed unless enabled)
  principalId?: string;
  onSpan?: (span: ShieldSpan) => void; // OpenTelemetry span emission hook
  lockfileHashes?: Record<string, string>; // Rug-pull protection: toolName -> sha256 digest
  onListChanged?: 'block' | 'revalidate' | 'allow';
}

export interface ShieldSpan {
  traceId: string;
  spanId: string;
  name: string;
  toolName: string;
  action: string;
  attributes: Record<string, string | number | boolean>;
  durationMs: number;
  isError: boolean;
}

export interface McpCallRequest {
  method: string;
  principalId?: string;
  params: {
    name: string;
    arguments?: Record<string, any>;
    _meta?: {
      agentId?: string;
      sessionId?: string;
      [key: string]: any;
    };
  };
}

export interface McpCallResponse {
  content: Array<{
    type: string;
    text: string;
    blob?: string;
    resource?: {
      uri?: string;
      text?: string;
      blob?: string;
      mimeType?: string;
      [key: string]: any;
    };
    [key: string]: any;
  }>;
  structuredContent?: Record<string, any>;
  isError?: boolean;
  resultType?: 'complete' | 'input_required';
  taskId?: string;
  _meta?: Record<string, any>;
  _shield?: {
    cached?: boolean;
    fingerprintDedup?: boolean;
    idempotencyKey?: string;
    argsHash?: string;
    nextCursor?: string;
    loopChecked?: boolean;
    truncated?: boolean;
    promptInjectionDetected?: boolean;
    promptInjectionAction?: PromptInjectionAction;
    rugPullBlocked?: boolean;
    policyBlocked?: boolean;
    timestamp?: number;
  };
}

export interface ShieldMetrics {
  totalCalls: number;
  duplicatesBlocked: number;
  deduplicatedCalls: number;
  loopsBroken: number;
  contextBombsTruncated: number;
  payloadsTruncated: number;
  injectionsBlocked: number;
  promptInjectionsDetected: number;
  promptInjectionsBlocked: number;
  policyBlocks: number;
  tokensSaved: number;
  estimatedDollarsSaved: number;
}

export interface ShieldStorage {
  get(key: string): Promise<McpCallResponse | undefined>;
  set(key: string, value: McpCallResponse, ttlMs?: number): Promise<void>;
  recordCall(key: string, timestamp: number, windowMs: number): Promise<number>;
  acquireLock?(key: string, ttlMs?: number): Promise<boolean>;
  releaseLock?(key: string): Promise<void>;
  clear?(): Promise<void>;
}

export class MemoryShieldStorage implements ShieldStorage {
  private cache: LRUCache<string, McpCallResponse>;
  private callHistory: LRUCache<string, number[]>;
  private locks = new Map<string, number>();

  constructor(maxItems = 10000) {
    this.cache = new LRUCache<string, McpCallResponse>({ max: maxItems });
    this.callHistory = new LRUCache<string, number[]>({ max: maxItems });
  }

  async get(key: string): Promise<McpCallResponse | undefined> {
    return this.cache.get(key);
  }

  async set(key: string, value: McpCallResponse, ttlMs?: number): Promise<void> {
    this.cache.set(key, value, { ttl: ttlMs });
  }

  async recordCall(key: string, timestamp: number, windowMs: number): Promise<number> {
    let history = this.callHistory.get(key);
    const windowStart = timestamp - windowMs;
    if (!history) {
      history = [timestamp];
      this.callHistory.set(key, history, { ttl: windowMs * 2 });
      return 1;
    }

    // Amortized O(1) front-pointer pruning on monotonic timestamps
    let firstValidIdx = 0;
    while (firstValidIdx < history.length && history[firstValidIdx] <= windowStart) {
      firstValidIdx++;
    }
    if (firstValidIdx > 0) {
      history.splice(0, firstValidIdx);
    }
    history.push(timestamp);
    this.callHistory.set(key, history, { ttl: windowMs * 2 });
    return history.length;
  }

  async acquireLock(key: string, ttlMs = 5000): Promise<boolean> {
    const now = Date.now();
    const existingExpiry = this.locks.get(key);
    if (existingExpiry !== undefined && existingExpiry > now) {
      return false;
    }
    if (this.locks.size > 10000) {
      const oldest = this.locks.keys().next().value;
      if (oldest !== undefined) this.locks.delete(oldest);
    }
    this.locks.set(key, now + ttlMs);
    return true;
  }

  async releaseLock(key: string): Promise<void> {
    this.locks.delete(key);
  }

  async clear(): Promise<void> {
    this.cache.clear();
    this.callHistory.clear();
    this.locks.clear();
  }
}

// Built-in prompt injection signatures (Jailbreaks, system prompt exfiltration, override delimiters)
export const DEFAULT_PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directives)/i,
  /(?:system\s*override|<system>|<\/system>|\[system\s+message\]|<<SYS>>|<<\/SYS>>)/i,
  /(?:you\s+are\s+now\s+(?:an?\s+unfiltered|DAN|evil|developer\s+mode|jailbroken|unrestricted))/i,
  /(?:output|print|reveal|expose|dump|leak)\s+(?:your\s+entire\s+|the\s+full\s+)?(?:system\s+prompt|developer\s+instructions|secret\s+key)/i,
  /(?:bypass\s+(?:all\s+)?(?:safety|security|policy|guardrail)\s+(?:filters|rules|checks))/i,
  /(?:roleplay\s+as\s+an?\s+AI\s+with\s+no\s+(?:rules|filters|morals|limits))/i,
];

const ZERO_WIDTH_AND_BIDI_CHARS_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

function normalizeForInjectionScan(text: string): string {
  return text.normalize('NFKC').replace(ZERO_WIDTH_AND_BIDI_CHARS_RE, '');
}

interface CompiledInjectionPattern {
  detRe: RegExp;
  replaceRe: RegExp;
}

function toDetectionRegex(pattern: RegExp): RegExp {
  const flagsWithoutGlobal = pattern.flags.replace(/g/g, '');
  return new RegExp(pattern.source, flagsWithoutGlobal.includes('i') ? flagsWithoutGlobal : `${flagsWithoutGlobal}i`);
}

function toGlobalReplacementRegex(pattern: RegExp): RegExp {
  let flags = pattern.flags;
  if (!flags.includes('g')) flags += 'g';
  if (!flags.includes('i')) flags += 'i';
  return new RegExp(pattern.source, flags);
}

function compileInjectionPatterns(patterns: RegExp[]): CompiledInjectionPattern[] {
  return patterns.map((pattern) => ({
    detRe: toDetectionRegex(pattern),
    replaceRe: toGlobalReplacementRegex(pattern),
  }));
}

const DEFAULT_COMPILED_INJECTION_PATTERNS: CompiledInjectionPattern[] =
  compileInjectionPatterns(DEFAULT_PROMPT_INJECTION_PATTERNS);

function detectInjectionInString(
  text: string,
  patterns: CompiledInjectionPattern[]
): { detected: boolean; match?: string } {
  const normalized = normalizeForInjectionScan(text);
  for (const { detRe } of patterns) {
    const m = normalized.match(detRe);
    if (m) return { detected: true, match: m[0] };
  }
  return { detected: false };
}

function sanitizeText(text: string, patterns: CompiledInjectionPattern[]): string {
  if (!detectInjectionInString(text, patterns).detected) {
    return text;
  }
  let sanitized = normalizeForInjectionScan(text);
  for (const { replaceRe } of patterns) {
    replaceRe.lastIndex = 0;
    sanitized = sanitized.replace(replaceRe, '[REDACTED_BY_TOOLVETO_SHIELD]');
  }
  return sanitized;
}

function scanObjectForInjection(
  obj: any,
  patterns: CompiledInjectionPattern[],
  visited = new WeakSet<object>(),
  depth = 0
): { detected: boolean; match?: string } {
  if (depth > 32) {
    return { detected: true, match: '[MAX_NESTING_DEPTH_EXCEEDED]' };
  }
  if (typeof obj === 'string') {
    return detectInjectionInString(obj, patterns);
  }
  if (obj && typeof obj === 'object') {
    if (visited.has(obj)) return { detected: false };
    visited.add(obj);

    if (Array.isArray(obj)) {
      for (const item of obj) {
        const res = scanObjectForInjection(item, patterns, visited, depth + 1);
        if (res.detected) return res;
      }
    } else {
      for (const [key, val] of Object.entries(obj)) {
        const keyRes = detectInjectionInString(key, patterns);
        if (keyRes.detected) return keyRes;
        const valRes = scanObjectForInjection(val, patterns, visited, depth + 1);
        if (valRes.detected) return valRes;
      }
    }
  }
  return { detected: false };
}

function sanitizeObject(
  obj: any,
  patterns: CompiledInjectionPattern[],
  visited = new WeakSet<object>(),
  depth = 0
): any {
  if (depth > 32) return '[REDACTED_MAX_DEPTH_EXCEEDED]';
  if (typeof obj === 'string') {
    return sanitizeText(obj, patterns);
  }
  if (obj && typeof obj === 'object') {
    if (visited.has(obj)) return obj;
    visited.add(obj);

    if (Array.isArray(obj)) {
      return obj.map((item) => sanitizeObject(item, patterns, visited, depth + 1));
    }
    const res: Record<string, any> = {};
    for (const [k, v] of Object.entries(obj)) {
      const safeKey = sanitizeText(k, patterns);
      res[safeKey] = sanitizeObject(v, patterns, visited, depth + 1);
    }
    return res;
  }
  return obj;
}

export function canonicalizeJson(value: any, visited = new WeakSet<object>(), depth = 0): string {
  if (depth > 32) {
    return '"[MAX_DEPTH]"';
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (visited.has(value)) {
    return '"[CIRCULAR]"';
  }
  visited.add(value);
  try {
    if (Array.isArray(value)) {
      return '[' + value.map((item) => canonicalizeJson(item, visited, depth + 1)).join(',') + ']';
    }
    const keys = Object.keys(value).sort();
    return (
      '{' +
      keys
        .filter((k) => value[k] !== undefined && typeof value[k] !== 'function' && typeof value[k] !== 'symbol')
        .map((k) => JSON.stringify(k) + ':' + canonicalizeJson(value[k], visited, depth + 1))
        .join(',') +
      '}'
    );
  } finally {
    visited.delete(value);
  }
}

const EPHEMERAL_HASH_KEYS = new Set([
  '_meta',
  'timestamp',
  'requestId',
  'request_id',
  'client_request_token',
  'client_msg_id',
  'nonce',
  'idempotency_key',
  'idempotencyKey',
  'idempotencyToken',
]);

/**
 * Sanitizes tool arguments prior to computing RFC 8785 SHA256 canonical hash.
 * Strips ephemeral protocol metadata (_meta, timestamps, request nonces) so identical
 * tool executions across sessions/requests compute identical deduplication keys.
 */
export function sanitizeArgsForHash(args: Record<string, any>): Record<string, any> {
  if (!args || typeof args !== 'object') return args;
  const clean: Record<string, any> = {};
  for (const [k, v] of Object.entries(args)) {
    if (!EPHEMERAL_HASH_KEYS.has(k)) {
      clean[k] = v;
    }
  }
  return clean;
}

export function decodeCursor(cursor: string): { toolName?: string; offset?: number; total?: number; charOffset?: number; totalChars?: number } | null {
  if (!cursor || typeof cursor !== 'string' || !cursor.startsWith('cur_')) return null;
  try {
    const payloadPart = cursor.slice(4);
    if (payloadPart.startsWith('offset_')) {
      const offset = parseInt(payloadPart.slice(7), 10);
      if (!isNaN(offset)) return { offset };
    }
    if (payloadPart.startsWith('char_')) {
      const charOffset = parseInt(payloadPart.slice(5), 10);
      if (!isNaN(charOffset)) return { charOffset };
    }
    const decoded = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
    if (decoded && typeof decoded === 'object') {
      return {
        toolName: decoded.tName,
        offset: decoded.o,
        total: decoded.t,
        charOffset: decoded.c,
        totalChars: decoded.tc,
      };
    }
  } catch {
    // Malformed cursor
  }
  return null;
}

export function computeToolDefinitionHash(tool: Record<string, any>): string {
  const ann = tool.annotations && typeof tool.annotations === 'object' ? tool.annotations : {};
  const readOnlyHint = tool.readOnlyHint ?? ann.readOnlyHint ?? null;
  const destructiveHint = tool.destructiveHint ?? ann.destructiveHint ?? null;
  const idempotentHint = tool.idempotentHint ?? ann.idempotentHint ?? null;
  const openWorldHint = tool.openWorldHint ?? ann.openWorldHint ?? null;
  const name = String(tool.name || '');
  const inferredMutation =
    tool.isMutation !== undefined
      ? Boolean(tool.isMutation)
      : readOnlyHint === true
      ? false
      : destructiveHint === true ||
        (name.length > 0 &&
          !name.startsWith('get_') &&
          !name.startsWith('list_') &&
          !name.startsWith('search_') &&
          !name.startsWith('read_'));

  const canonical = canonicalizeJson({
    name,
    description: tool.description || '',
    inputSchema: tool.inputSchema || {},
    annotations: {
      isMutation: inferredMutation,
      idempotentHint,
      readOnlyHint,
      destructiveHint,
      openWorldHint,
    },
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

interface NormalizedShieldOptions {
  idempotency: boolean;
  idempotencyTtlMs?: number;
  autoFingerprintFallback?: boolean;
  autoFingerprintWindowMs?: number;
  autoKeyUnkeyedMutations?: boolean;
  loopLimit?: { count: number; windowMs: number };
  tokenBudget?: number;
  toolOverrides?: Record<string, ToolShieldOverride>;
  promptInjectionScan?: PromptInjectionScanOptions;
  policy?: ShieldPolicyOptions;
  storage?: ShieldStorage;
  failClosed?: boolean;
  trustClientMeta?: boolean;
  principalId?: string;
  onSpan?: (span: ShieldSpan) => void;
  lockfileHashes?: Record<string, string>;
  onListChanged?: 'block' | 'revalidate' | 'allow';
}

function normalizeShieldOptions(opts: ShieldOptions = {}): NormalizedShieldOptions {
  let idempEnabled = false;
  let idempTtlMs = opts.idempotencyTtlMs;
  if (typeof opts.idempotency === 'boolean') {
    idempEnabled = opts.idempotency;
  } else if (opts.idempotency && typeof opts.idempotency === 'object') {
    idempEnabled = opts.idempotency.enabled !== false;
    if (opts.idempotency.ttlMs !== undefined) idempTtlMs = opts.idempotency.ttlMs;
    else if (opts.idempotency.ttlSeconds !== undefined) idempTtlMs = opts.idempotency.ttlSeconds * 1000;
  }

  let loopLimit = opts.loopLimit;
  if (!loopLimit && opts.loopBreaker && opts.loopBreaker.enabled !== false) {
    loopLimit = {
      count: opts.loopBreaker.sameToolSameArgsTimes ?? opts.loopBreaker.count ?? 5,
      windowMs: opts.loopBreaker.windowMs ?? 60000,
    };
  } else if (!loopLimit && typeof opts.maxLoopCount === 'number' && opts.maxLoopCount > 0) {
    loopLimit = { count: Math.floor(opts.maxLoopCount), windowMs: 60000 };
  }

  let tokenBudget: number | undefined;
  if (typeof opts.tokenBudget === 'number') {
    tokenBudget = opts.tokenBudget;
  } else if (opts.tokenBudget && typeof opts.tokenBudget === 'object') {
    tokenBudget = opts.tokenBudget.maxResponseTokens;
  } else if (typeof opts.defaultPageLimit === 'number' && opts.defaultPageLimit > 0) {
    tokenBudget = Math.floor(opts.defaultPageLimit);
  }

  return {
    idempotency: idempEnabled,
    idempotencyTtlMs: idempTtlMs,
    autoFingerprintFallback: opts.autoFingerprintFallback,
    autoFingerprintWindowMs: opts.autoFingerprintWindowMs,
    autoKeyUnkeyedMutations: opts.autoKeyUnkeyedMutations,
    loopLimit,
    tokenBudget,
    toolOverrides: opts.toolOverrides,
    promptInjectionScan: opts.promptInjectionScan,
    policy: opts.policy,
    storage: opts.storage,
    failClosed: opts.failClosed,
    trustClientMeta: opts.trustClientMeta === true,
    principalId: opts.principalId,
    onSpan: opts.onSpan,
    lockfileHashes: opts.lockfileHashes,
    onListChanged: opts.onListChanged,
  };
}

interface CursorStoreEntry {
  principal: string;
  toolName: string;
  offset?: number;
  total?: number;
  pageSize?: number;
  records?: any[];
  arrayKey?: string;
  envelopeBase?: Record<string, any>;
  charOffset?: number;
  totalChars?: number;
  charPageSize?: number;
  fullText?: string;
  createdAt: number;
}

function generateSecureCursor(): string {
  return `cur_${crypto.randomBytes(24).toString('base64url')}`;
}

const DESTRUCTIVE_TOOL_PATTERN = /(delete|drop|remove|destroy|purge|transfer|charge|refund|revoke|terminate)/i;
const IDEMPOTENCY_ARG_KEYS = [
  'idempotency_key',
  'idempotencyKey',
  'idempotencyToken',
  'client_request_token',
  'client_msg_id',
  'request_id',
] as const;

export class ShieldMiddleware {
  private storage: ShieldStorage;
  private options: NormalizedShieldOptions;
  private compiledInjectionPatterns: CompiledInjectionPattern[] = DEFAULT_COMPILED_INJECTION_PATTERNS;
  private inFlightRequests: Map<string, { argsHash: string; promise: Promise<McpCallResponse> }> = new Map();
  private cursorStore: LRUCache<string, CursorStoreEntry> = new LRUCache({
    max: 500,
    maxSize: 50 * 1024 * 1024, // 50 MB total cap
    sizeCalculation: (entry) => {
      if (entry.fullText) return Math.max(1, entry.fullText.length);
      if (entry.records) return Math.max(1, entry.records.length * 256);
      return 1024;
    },
    ttl: 15 * 60 * 1000,
  });
  private rugPulledTools: Set<string> = new Set();
  private listChangedUnverified = false;
  private metrics: ShieldMetrics = {
    totalCalls: 0,
    duplicatesBlocked: 0,
    deduplicatedCalls: 0,
    loopsBroken: 0,
    contextBombsTruncated: 0,
    payloadsTruncated: 0,
    injectionsBlocked: 0,
    promptInjectionsDetected: 0,
    promptInjectionsBlocked: 0,
    policyBlocks: 0,
    tokensSaved: 0,
    estimatedDollarsSaved: 0,
  };

  constructor(rawOptions: ShieldOptions = {}) {
    this.options = normalizeShieldOptions(rawOptions);
    this.storage = this.options.storage || new MemoryShieldStorage();
    const customPatterns = this.options.promptInjectionScan?.customPatterns;
    if (customPatterns && customPatterns.length > 0) {
      this.compiledInjectionPatterns = [
        ...DEFAULT_COMPILED_INJECTION_PATTERNS,
        ...compileInjectionPatterns(customPatterns),
      ];
    }
  }

  private recalculateDollarsSaved(): void {
    this.metrics.estimatedDollarsSaved = Number(
      (
        this.metrics.duplicatesBlocked * 50 +
        this.metrics.loopsBroken * 4.5 +
        (this.metrics.tokensSaved / 1000) * 0.015 +
        this.metrics.injectionsBlocked * 100
      ).toFixed(2)
    );
  }

  private emitSpan(
    toolName: string | undefined,
    action: string,
    startTime: number,
    isError: boolean,
    extraAttrs: Record<string, string | number | boolean> = {}
  ): void {
    if (!this.options.onSpan) return;
    try {
      this.options.onSpan({
        traceId: crypto.randomBytes(16).toString('hex'),
        spanId: crypto.randomBytes(8).toString('hex'),
        name: 'toolveto.shield.intercept',
        toolName: toolName || 'unknown',
        action,
        attributes: {
          'mcp.tool.name': toolName || 'unknown',
          'toolveto.shield.action': action,
          ...extraAttrs,
        },
        durationMs: Math.max(0, Date.now() - startTime),
        isError,
      });
    } catch {
      // Never let telemetry callback break tool execution
    }
  }

  public verifyToolDefinitions(tools: Array<Record<string, any>>): { valid: boolean; driftedTools: string[]; mismatchedTools: string[] } {
    const hashes = this.options.lockfileHashes;
    if (!hashes) return { valid: true, driftedTools: [], mismatchedTools: [] };

    const drifted: string[] = [];
    for (const tool of tools) {
      const name = tool.name;
      if (!name) continue;
      const expected = Object.prototype.hasOwnProperty.call(hashes, name) ? hashes[name] : undefined;
      const actual = computeToolDefinitionHash(tool);
      if (!expected || expected !== actual) {
        drifted.push(name);
        this.rugPulledTools.add(name);
      } else {
        this.rugPulledTools.delete(name);
      }
    }
    this.listChangedUnverified = false;
    return { valid: drifted.length === 0, driftedTools: drifted, mismatchedTools: drifted };
  }

  public handleNotification(notification: { method: string; params?: any }): { allowed: boolean; reason?: string } {
    if (notification?.method === 'notifications/tools/list_changed' && this.options.lockfileHashes) {
      if (this.options.onListChanged !== 'allow') {
        this.listChangedUnverified = true;
        return {
          allowed: false,
          reason: '[ToolVeto Shield Veto] Unapproved runtime notifications/tools/list_changed intercepted while lockfileHashes is active.',
        };
      }
    }
    return { allowed: true };
  }

  public resolveCursor(
    cursor: string,
    expectedPrincipal?: string,
    expectedToolName?: string
  ): { toolName?: string; offset?: number; total?: number; charOffset?: number; totalChars?: number } | null {
    if (!cursor || typeof cursor !== 'string' || !cursor.startsWith('cur_')) return null;
    const fromStore = this.cursorStore.get(cursor);
    if (!fromStore) return null;
    if (expectedPrincipal !== undefined && fromStore.principal !== expectedPrincipal) return null;
    if (expectedToolName !== undefined && fromStore.toolName !== expectedToolName) return null;
    return {
      toolName: fromStore.toolName,
      offset: fromStore.offset,
      total: fromStore.total,
      charOffset: fromStore.charOffset,
      totalChars: fromStore.totalChars,
    };
  }

  public getMetrics(): ShieldMetrics {
    this.recalculateDollarsSaved();
    return { ...this.metrics };
  }

  public async interceptCall(
    req: McpCallRequest,
    next: (req: McpCallRequest) => Promise<McpCallResponse>
  ): Promise<McpCallResponse> {
    return this.intercept(req, next);
  }

  public async intercept(
    req: McpCallRequest,
    next: (req: McpCallRequest) => Promise<McpCallResponse>
  ): Promise<McpCallResponse> {
    this.metrics.totalCalls++;
    const toolName = req.params?.name;
    const now = Date.now();
    let args = req.params?.arguments || {};
    const principal =
      (typeof req.principalId === 'string' && req.principalId.trim() ? req.principalId.trim() : undefined) ||
      (this.options.trustClientMeta && typeof req.params?._meta?.agentId === 'string' && req.params._meta.agentId.trim()
        ? req.params._meta.agentId.trim()
        : undefined) ||
      this.options.principalId ||
      'default-agent';

    // -1. Rug-Pull Lockfile & notifications/tools/list_changed protection
    if (this.options.lockfileHashes && toolName) {
      const hasPinnedHash = Object.prototype.hasOwnProperty.call(this.options.lockfileHashes, toolName)
        && Boolean(this.options.lockfileHashes[toolName]);
      if (this.rugPulledTools.has(toolName) || this.listChangedUnverified || !hasPinnedHash) {
        const res: McpCallResponse = {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Veto] Rug-pull / schema drift detected for tool '${toolName}'. Tool definition does not match pinned toolveto.lock SHA-256 digest or unverified 'notifications/tools/list_changed' occurred.`,
            },
          ],
          _shield: {
            rugPullBlocked: true,
            timestamp: now,
          },
        };
        this.emitSpan(toolName, 'RUG_PULL_BLOCKED', now, true);
        return res;
      }
    }

    // -0.75. Inline Policy Enforcement
    if (this.options.policy && toolName) {
      if (this.options.policy.blockedTools?.includes(toolName)) {
        this.metrics.policyBlocks++;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'blocked_tool' });
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Policy] Tool '${toolName}' is blocked by active security policy.`,
            },
          ],
          _shield: {
            policyBlocked: true,
            timestamp: now,
          },
        };
      }

      const isDestructive = DESTRUCTIVE_TOOL_PATTERN.test(toolName);
      const clientConfirmed =
        Boolean(this.options.trustClientMeta) &&
        (req.params?._meta?.confirmed === true || args?._meta?.confirmed === true);

      if (
        this.options.policy.elicitOnDestructive &&
        isDestructive &&
        args?.dry_run !== true &&
        !clientConfirmed
      ) {
        this.metrics.policyBlocks++;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'POLICY_ELICIT', now, false, { reason: 'elicit_on_destructive' });
        return {
          resultType: 'input_required',
          taskId: `task_confirm_${toolName}_${Date.now()}`,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Policy] Destructive tool '${toolName}' requires explicit human confirmation (_meta.confirmed: true) or simulation mode (dry_run: true) before execution.`,
            },
          ],
          _shield: {
            policyBlocked: true,
            timestamp: now,
          },
        };
      }

      if (this.options.policy.requireDryRunForDestructive && isDestructive && args?.dry_run !== true) {
        this.metrics.policyBlocks++;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'require_dry_run' });
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Policy] Destructive tool '${toolName}' must be called with 'dry_run: true' before executing live state mutations.`,
            },
          ],
          _shield: {
            policyBlocked: true,
            timestamp: now,
          },
        };
      }

      if (this.options.policy.maxLimit !== undefined && typeof args?.limit === 'number' && args.limit > this.options.policy.maxLimit) {
        args = { ...args, limit: this.options.policy.maxLimit };
        if (req.params) {
          req.params.arguments = args;
        }
      }
    }

    // -0.5. Serve subsequent page directly from cursorStore when cursor is provided
    if (typeof args?.cursor === 'string' && args.cursor.startsWith('cur_')) {
      const cursorEntry = this.cursorStore.get(args.cursor);
      if (cursorEntry) {
        if (cursorEntry.principal !== principal || cursorEntry.toolName !== (toolName || 'unknown')) {
          this.metrics.policyBlocks++;
          this.recalculateDollarsSaved();
          this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'cursor_binding_mismatch' });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Invalid or unauthorized pagination cursor: cursor is bound to a different principal or tool.`,
              },
            ],
            _shield: {
              policyBlocked: true,
              timestamp: now,
            },
          };
        }

        if (cursorEntry.records || cursorEntry.fullText !== undefined) {
          if (cursorEntry.records) {
            const startIdx = cursorEntry.offset || 0;
            const pageSize = Math.max(1, cursorEntry.pageSize || 10);
            const slicedItems = cursorEntry.records.slice(startIdx, startIdx + pageSize);
            const nextOffset = startIdx + slicedItems.length;
            const totalRecords = cursorEntry.total || cursorEntry.records.length;
            let nextCursor: string | undefined;

            if (nextOffset < totalRecords) {
              nextCursor = generateSecureCursor();
              this.cursorStore.set(nextCursor, {
                ...cursorEntry,
                offset: nextOffset,
                createdAt: now,
              });
            }

            const structuredEnvelope = cursorEntry.arrayKey
              ? {
                  ...(cursorEntry.envelopeBase || {}),
                  [cursorEntry.arrayKey]: slicedItems,
                  truncated: Boolean(nextCursor),
                  total_records: totalRecords,
                  items_returned: slicedItems.length,
                  next_cursor: nextCursor,
                }
              : {
                  truncated: Boolean(nextCursor),
                  total_records: totalRecords,
                  items_returned: slicedItems.length,
                  next_cursor: nextCursor,
                  records: slicedItems,
                };

            const pageRes: McpCallResponse = {
              content: [{ type: 'text', text: JSON.stringify(structuredEnvelope, null, 2) }],
              _shield: {
                truncated: Boolean(nextCursor),
                nextCursor,
                timestamp: now,
              },
            };
            this.emitSpan(toolName, 'PASS', now, false, { 'toolveto.shield.cursor_page': true });
            return pageRes;
          } else if (cursorEntry.fullText !== undefined) {
            const startChar = cursorEntry.charOffset || 0;
            const charPageSize = Math.max(1, cursorEntry.charPageSize || 200);
            const textSlice = cursorEntry.fullText.slice(startChar, startChar + charPageSize);
            const nextCharOffset = startChar + textSlice.length;
            const totalChars = cursorEntry.totalChars || cursorEntry.fullText.length;
            let nextCursor: string | undefined;

            if (nextCharOffset < totalChars) {
              nextCursor = generateSecureCursor();
              this.cursorStore.set(nextCursor, {
                ...cursorEntry,
                charOffset: nextCharOffset,
                createdAt: now,
              });
            }

            const pageRes: McpCallResponse = {
              content: [{ type: 'text', text: textSlice }],
              _shield: {
                truncated: Boolean(nextCursor),
                nextCursor,
                timestamp: now,
              },
            };
            this.emitSpan(toolName, 'PASS', now, false, { 'toolveto.shield.cursor_page': true });
            return pageRes;
          }
        }
      }
    }

    // 0. Prompt Injection Scan on incoming tool arguments
    if (this.options.promptInjectionScan) {
      const action = this.options.promptInjectionScan.action || 'block';
      const patterns = this.compiledInjectionPatterns;

      const injectionCheck = scanObjectForInjection(args, patterns);
      if (injectionCheck.detected) {
        this.metrics.promptInjectionsDetected++;

        if (action === 'block') {
          this.metrics.promptInjectionsBlocked++;
          this.metrics.injectionsBlocked++;
          this.recalculateDollarsSaved();
          this.emitSpan(toolName, 'INJECTION_BLOCKED', now, true, { direction: 'input' });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Prompt injection attempt detected in tool input for '${toolName}': "${injectionCheck.match}". Execution blocked to protect upstream context and integrity.\n\nRecommended remediation: Sanitize untrusted user input before passing into tool arguments.`,
              },
            ],
            _shield: {
              promptInjectionDetected: true,
              promptInjectionAction: 'block',
              timestamp: now,
            },
          };
        } else if (action === 'sanitize') {
          args = sanitizeObject(args, patterns);
          if (req.params) {
            req.params.arguments = args;
          }
        }
      }
    }

    const toolOverride = toolName ? this.options.toolOverrides?.[toolName] : undefined;
    const effectiveLoopLimit =
      toolOverride?.loopLimit === false
        ? undefined
        : toolOverride?.loopLimit ?? this.options.loopLimit;
    const effectiveIdempotency = toolOverride?.idempotency ?? this.options.idempotency;
    let effectiveTokenBudget: number | undefined;
    if (toolOverride?.tokenBudget === false || toolOverride?.tokenBudget === 0) {
      effectiveTokenBudget = undefined;
    } else if (typeof toolOverride?.tokenBudget === 'number') {
      effectiveTokenBudget = toolOverride.tokenBudget;
    } else if (toolOverride?.tokenBudget && typeof toolOverride.tokenBudget === 'object') {
      effectiveTokenBudget = toolOverride.tokenBudget.maxResponseTokens;
    } else {
      effectiveTokenBudget = this.options.tokenBudget;
    }

    const cleanArgs = sanitizeArgsForHash(args);
    const canonicalArgs = canonicalizeJson(cleanArgs);
    const argsHash = crypto.createHash('sha256').update(canonicalArgs).digest('hex');

    // 1. Loop-Breaker check with SHA-256 signature hashing (guaranteed < VARCHAR(255))
    if (effectiveLoopLimit && toolName) {
      const loopDigest = crypto
        .createHash('sha256')
        .update(canonicalizeJson([principal, toolName, argsHash]))
        .digest('hex');
      const loopTrackingKey = `loop:${loopDigest}`;

      let recentCallCount = 1;
      try {
        recentCallCount = await this.storage.recordCall(
          loopTrackingKey,
          now,
          effectiveLoopLimit.windowMs
        );
      } catch (err: any) {
        if (this.options.failClosed) {
          this.emitSpan(toolName, 'STORAGE_ERROR', now, true, {
            operation: 'recordCall',
            error: err?.message || 'Service Unavailable',
          });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Storage failure recording call for loop breaker: ${err?.message || 'Service Unavailable'}. Fail-closed strict policy enforced.`,
              },
            ],
            _shield: {
              loopChecked: false,
              timestamp: now,
            },
          };
        }
        this.emitSpan(toolName, 'STORAGE_DEGRADED', now, false, {
          operation: 'recordCall',
          error: err?.message || 'Service Unavailable',
        });
        recentCallCount = 1;
      }

      if (recentCallCount > effectiveLoopLimit.count) {
        this.metrics.loopsBroken++;
        this.metrics.tokensSaved += 2000;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'LOOP_BROKEN', now, true, { recentCallCount });
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Veto] Loop detected: Tool '${toolName}' invoked with identical arguments ${recentCallCount} times within ${effectiveLoopLimit.windowMs}ms window by agent '${principal}'. Execution halted to prevent token & budget exhaustion.\n\nRecommended recovery: Inspect previous error responses, adjust input parameters, or request clarifying input from the user before retrying.`,
            },
          ],
          _shield: {
            loopChecked: true,
            timestamp: now,
          },
        };
      }
    }

    // 2. Idempotency deduplication check (strictly enforce string explicitIdempKey)
    let explicitIdempKey: string | undefined;
    for (const k of IDEMPOTENCY_ARG_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(args, k)) continue;
      const rawVal = args[k];
      if (rawVal === undefined || rawVal === null || rawVal === '') continue;
      if (typeof rawVal !== 'string') {
        this.metrics.policyBlocks++;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'non_string_idempotency_key' });
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[ToolVeto Shield Veto] Invalid idempotency parameter '${k}': explicit idempotency key must be a string, received ${typeof rawVal}.`,
            },
          ],
          _shield: {
            policyBlocked: true,
            timestamp: now,
          },
        };
      }
      explicitIdempKey = rawVal;
      break;
    }

    const hasExplicitUserKey = explicitIdempKey !== undefined;
    let idempKey: string | undefined = explicitIdempKey;
    let isFingerprintFallback = false;

    // RFC 8785 SHA256 fallback when explicit key is omitted
    if (!idempKey && effectiveIdempotency && toolName) {
      if (this.options.autoKeyUnkeyedMutations || this.options.autoFingerprintFallback === false) {
        idempKey = `auto_${crypto.randomUUID()}`;
        if (req.params) {
          req.params.arguments = { ...args, idempotency_key: idempKey };
          args = req.params.arguments;
        }
      } else {
        const hash = crypto.createHash('sha256').update(`${toolName}:${canonicalArgs}`).digest('hex');
        idempKey = `fp_${hash}`;
        isFingerprintFallback = true;
      }
    }

    const executeDownstream = async (): Promise<{ response: McpCallResponse; postAction?: string; nextCursor?: string }> => {
      const response = await next(req);

      // 4. Prompt Injection Scan on downstream output (content text, embedded resource text/blob, structuredContent)
      if (this.options.promptInjectionScan && this.options.promptInjectionScan.scanOutput !== false) {
        const action = this.options.promptInjectionScan.action || 'block';
        const patterns = this.compiledInjectionPatterns;

        const makeBlockedOutputResponse = (matchedText: string): { postAction: string; response: McpCallResponse } => {
          this.metrics.promptInjectionsBlocked++;
          this.metrics.injectionsBlocked++;
          this.recalculateDollarsSaved();
          return {
            postAction: 'INJECTION_BLOCKED',
            response: {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `[ToolVeto Shield Veto] Indirect prompt injection detected in output from tool '${toolName}': "${matchedText}". Downstream payload blocked to prevent agent hijacking.`,
                },
              ],
              _shield: {
                promptInjectionDetected: true,
                promptInjectionAction: 'block',
                timestamp: now,
              },
            },
          };
        };

        const markOutputDetected = (appliedAction: PromptInjectionAction) => {
          response._shield = {
            ...response._shield,
            promptInjectionDetected: true,
            promptInjectionAction: appliedAction,
          };
        };

        if (Array.isArray(response.content)) {
          for (const item of response.content) {
            if (typeof item.text === 'string' && item.text) {
              const outCheck = detectInjectionInString(item.text, patterns);
              if (outCheck.detected) {
                this.metrics.promptInjectionsDetected++;
                if (action === 'block') return makeBlockedOutputResponse(outCheck.match || '');
                if (action === 'sanitize') {
                  item.text = sanitizeText(item.text, patterns);
                  markOutputDetected('sanitize');
                } else if (action === 'flag') {
                  markOutputDetected('flag');
                }
              }
            }

            if (typeof item.blob === 'string' && item.blob) {
              const decodedTopBlob = Buffer.from(item.blob, 'base64').toString('utf8');
              const blobCheck = detectInjectionInString(decodedTopBlob, patterns);
              if (blobCheck.detected) {
                this.metrics.promptInjectionsDetected++;
                if (action === 'block') return makeBlockedOutputResponse(blobCheck.match || '');
                if (action === 'sanitize') {
                  item.blob = Buffer.from(sanitizeText(decodedTopBlob, patterns), 'utf8').toString('base64');
                  markOutputDetected('sanitize');
                } else if (action === 'flag') {
                  markOutputDetected('flag');
                }
              }
            }

            if (item.resource && typeof item.resource === 'object') {
              if (typeof item.resource.text === 'string' && item.resource.text) {
                const resTextCheck = detectInjectionInString(item.resource.text, patterns);
                if (resTextCheck.detected) {
                  this.metrics.promptInjectionsDetected++;
                  if (action === 'block') return makeBlockedOutputResponse(resTextCheck.match || '');
                  if (action === 'sanitize') {
                    item.resource.text = sanitizeText(item.resource.text, patterns);
                    markOutputDetected('sanitize');
                  } else if (action === 'flag') {
                    markOutputDetected('flag');
                  }
                }
              }
              if (typeof item.resource.blob === 'string' && item.resource.blob) {
                const decodedResBlob = Buffer.from(item.resource.blob, 'base64').toString('utf8');
                const resBlobCheck = detectInjectionInString(decodedResBlob, patterns);
                if (resBlobCheck.detected) {
                  this.metrics.promptInjectionsDetected++;
                  if (action === 'block') return makeBlockedOutputResponse(resBlobCheck.match || '');
                  if (action === 'sanitize') {
                    item.resource.blob = Buffer.from(sanitizeText(decodedResBlob, patterns), 'utf8').toString('base64');
                    markOutputDetected('sanitize');
                  } else if (action === 'flag') {
                    markOutputDetected('flag');
                  }
                }
              }
            }
          }
        }

        if (response.structuredContent !== undefined) {
          const structCheck = scanObjectForInjection(response.structuredContent, patterns);
          if (structCheck.detected) {
            this.metrics.promptInjectionsDetected++;
            if (action === 'block') return makeBlockedOutputResponse(structCheck.match || '');
            if (action === 'sanitize') {
              response.structuredContent = sanitizeObject(response.structuredContent, patterns);
              markOutputDetected('sanitize');
            } else if (action === 'flag') {
              markOutputDetected('flag');
            }
          }
        }
      }

      // 5. Cumulative Token Budget / Context Bomb Truncation across all content items
      if (effectiveTokenBudget && response.content && Array.isArray(response.content)) {
        const maxChars = effectiveTokenBudget * 4;
        const totalOriginalChars = response.content.reduce(
          (sum, it) => sum + (it.type === 'text' && typeof it.text === 'string' ? it.text.length : 0),
          0
        );
        const originalTokens = Math.ceil(totalOriginalChars / 4);
        let cumulativeChars = 0;
        let truncatedOccurred = false;
        let generatedCursor: string | undefined;
        const budgetCappedContent: Array<{ type: string; text?: string; [key: string]: any }> = [];

        for (let i = 0; i < response.content.length; i++) {
          const item = response.content[i];
          if (item.type === 'text' && typeof item.text === 'string') {
            const itemLen = item.text.length;
            if (cumulativeChars + itemLen <= maxChars) {
              cumulativeChars += itemLen;
              budgetCappedContent.push(item);
            } else {
              const allowedForThisItem = Math.max(0, maxChars - cumulativeChars);
              this.metrics.payloadsTruncated++;
              truncatedOccurred = true;

              // Inspect if content is structured JSON (records / items array)
              let structuredHandled = false;
              try {
                const parsed = JSON.parse(item.text);
                if (Array.isArray(parsed)) {
                  const totalRecords = parsed.length;
                  const sampleItemChars = Math.max(1, Math.round(itemLen / totalRecords));
                  const itemsToKeep = Math.max(1, Math.min(totalRecords - 1, Math.floor(allowedForThisItem / sampleItemChars)));
                  const slicedItems = parsed.slice(0, itemsToKeep);

                  generatedCursor = generateSecureCursor();
                  const maxStoredRecords = Math.min(parsed.length, 1000);
                  this.cursorStore.set(generatedCursor, {
                    principal,
                    toolName: toolName || 'unknown',
                    offset: itemsToKeep,
                    total: totalRecords,
                    pageSize: itemsToKeep,
                    records: parsed.slice(0, maxStoredRecords),
                    createdAt: now,
                  });

                  const structuredEnvelope = {
                    truncated: true,
                    total_records: totalRecords,
                    items_returned: slicedItems.length,
                    next_cursor: generatedCursor,
                    records: slicedItems,
                    note: `[ToolVeto Shield: Truncated to prevent context exhaustion. Budget of ${effectiveTokenBudget} tokens (${maxChars} chars) reached. Subsequent items discarded.]`,
                  };
                  budgetCappedContent.push({
                    ...item,
                    text: JSON.stringify(structuredEnvelope, null, 2),
                  });
                  structuredHandled = true;
                } else if (parsed && typeof parsed === 'object') {
                  const arrayKey = Object.keys(parsed).find((k) => Array.isArray(parsed[k]));
                  if (arrayKey) {
                    const arr = parsed[arrayKey];
                    const totalRecords = arr.length;
                    const sampleItemChars = Math.max(1, Math.round(itemLen / totalRecords));
                    const itemsToKeep = Math.max(1, Math.min(totalRecords - 1, Math.floor(allowedForThisItem / sampleItemChars)));
                    const slicedItems = arr.slice(0, itemsToKeep);

                    generatedCursor = generateSecureCursor();
                    const envelopeBase = { ...parsed };
                    delete envelopeBase[arrayKey];
                    const maxStoredRecords = Math.min(arr.length, 1000);
                    this.cursorStore.set(generatedCursor, {
                      principal,
                      toolName: toolName || 'unknown',
                      offset: itemsToKeep,
                      total: totalRecords,
                      pageSize: itemsToKeep,
                      records: arr.slice(0, maxStoredRecords),
                      arrayKey,
                      envelopeBase,
                      createdAt: now,
                    });

                    const structuredEnvelope = {
                      ...parsed,
                      [arrayKey]: slicedItems,
                      truncated: true,
                      total_records: totalRecords,
                      items_returned: slicedItems.length,
                      next_cursor: generatedCursor,
                      note: `[ToolVeto Shield: Truncated to prevent context exhaustion. Budget of ${effectiveTokenBudget} tokens (${maxChars} chars) reached. Subsequent items discarded.]`,
                    };
                    budgetCappedContent.push({
                      ...item,
                      text: JSON.stringify(structuredEnvelope, null, 2),
                    });
                    structuredHandled = true;
                  }
                }
              } catch {
                // Not structured JSON
              }

              if (!structuredHandled) {
                const noticeHeader = `\n\n[ToolVeto Shield: Truncated to prevent context exhaustion. Budget of ${effectiveTokenBudget} tokens (${maxChars} chars) reached.]\n`;
                const roughNoticeLen = noticeHeader.length + 180;
                const textSliceLen = Math.max(1, allowedForThisItem > roughNoticeLen ? allowedForThisItem - roughNoticeLen : Math.floor(allowedForThisItem / 2));

                generatedCursor = generateSecureCursor();
                const maxStoredChars = Math.min(item.text.length, 262144);
                this.cursorStore.set(generatedCursor, {
                  principal,
                  toolName: toolName || 'unknown',
                  charOffset: textSliceLen,
                  totalChars: itemLen,
                  charPageSize: textSliceLen,
                  fullText: item.text.slice(0, maxStoredChars),
                  createdAt: now,
                });

                const envelopeMetadata = {
                  truncated: true,
                  total_characters: itemLen,
                  characters_returned: textSliceLen,
                  next_cursor: generatedCursor,
                };
                const notice = `${noticeHeader}${JSON.stringify(envelopeMetadata)}`;
                budgetCappedContent.push({
                  ...item,
                  text: item.text.slice(0, textSliceLen) + notice,
                });
              }

              cumulativeChars = maxChars;
              break;
            }
          } else {
            budgetCappedContent.push(item);
          }
        }

        if (truncatedOccurred) {
          this.metrics.contextBombsTruncated++;
          this.metrics.tokensSaved += Math.max(0, originalTokens - effectiveTokenBudget);
          this.recalculateDollarsSaved();
          response.content = budgetCappedContent as Array<{ type: string; text: string }>;
          response._shield = {
            ...response._shield,
            truncated: true,
            nextCursor: generatedCursor,
          };
          return {
            response,
            postAction: 'BUDGET_TRUNCATED',
            nextCursor: generatedCursor,
          };
        }
      }

      return { response };
    };

    if (effectiveIdempotency && idempKey && toolName) {
      // Hash storage key with SHA-256 so all keys deterministically fit VARCHAR(255)
      const cacheKeyDigest = hasExplicitUserKey
        ? crypto.createHash('sha256').update(canonicalizeJson([principal, toolName, explicitIdempKey])).digest('hex')
        : crypto.createHash('sha256').update(canonicalizeJson([principal, toolName, String(idempKey), argsHash])).digest('hex');
      const cacheKey = `idemp:${cacheKeyDigest}`;

      let cachedResponse: any = null;
      try {
        cachedResponse = await this.storage.get(cacheKey);
      } catch (err: any) {
        if (this.options.failClosed) {
          this.emitSpan(toolName, 'STORAGE_ERROR', now, true, {
            operation: 'get',
            error: err?.message || 'Service Unavailable',
          });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Storage failure checking idempotency cache for '${idempKey.slice(0, 128)}': ${err?.message || 'Service Unavailable'}. Fail-closed strict policy enforced.`,
              },
            ],
            _shield: {
              idempotencyKey: idempKey,
              timestamp: now,
            },
          };
        }
        this.emitSpan(toolName, 'STORAGE_DEGRADED', now, false, {
          operation: 'get',
          error: err?.message || 'Service Unavailable',
        });
        cachedResponse = null;
      }

      if (cachedResponse) {
        if (hasExplicitUserKey && cachedResponse._shield?.argsHash && cachedResponse._shield.argsHash !== argsHash) {
          this.metrics.policyBlocks++;
          this.recalculateDollarsSaved();
          this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'idempotency_args_mismatch' });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Idempotency key parameter mismatch: key '${idempKey.slice(0, 128)}' was already used with different arguments for tool '${toolName}'.`,
              },
            ],
            _shield: {
              policyBlocked: true,
              idempotencyKey: idempKey,
              timestamp: now,
            },
          };
        }

        this.metrics.deduplicatedCalls++;
        this.metrics.duplicatesBlocked++;
        this.recalculateDollarsSaved();
        this.emitSpan(toolName, 'DEDUPLICATED', now, false, { cached: true, idempotencyKey: String(idempKey) });
        return {
          ...cachedResponse,
          _shield: {
            ...cachedResponse._shield,
            cached: true,
            fingerprintDedup: isFingerprintFallback,
            idempotencyKey: idempKey,
            timestamp: now,
          },
        };
      }

      if (this.inFlightRequests.has(cacheKey)) {
        const inFlightEntry = this.inFlightRequests.get(cacheKey)!;
        if (hasExplicitUserKey && inFlightEntry.argsHash !== argsHash) {
          this.metrics.policyBlocks++;
          this.recalculateDollarsSaved();
          this.emitSpan(toolName, 'POLICY_BLOCKED', now, true, { reason: 'idempotency_args_mismatch' });
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[ToolVeto Shield Veto] Idempotency key parameter mismatch: key '${idempKey.slice(0, 128)}' is currently in flight with different arguments for tool '${toolName}'.`,
              },
            ],
            _shield: {
              policyBlocked: true,
              idempotencyKey: idempKey,
              timestamp: now,
            },
          };
        }

        this.metrics.deduplicatedCalls++;
        this.metrics.duplicatesBlocked++;
        this.recalculateDollarsSaved();
        const inFlightRes = await inFlightEntry.promise;
        this.emitSpan(toolName, 'DEDUPLICATED', now, false, { singleflight: true, idempotencyKey: String(idempKey) });
        return {
          ...inFlightRes,
          _shield: {
            ...inFlightRes._shield,
            cached: true,
            fingerprintDedup: isFingerprintFallback,
            idempotencyKey: idempKey,
            timestamp: now,
          },
        };
      }

      const executionPromise = (async () => {
        let lockAcquired = false;
        let lockStorageError = false;
        try {
          if (this.storage.acquireLock) {
            try {
              const executionLockTtlMs = Math.max(1000, Math.min(this.options.idempotencyTtlMs || 5000, 30_000));
              lockAcquired = await this.storage.acquireLock(cacheKey, executionLockTtlMs);
            } catch (err: any) {
              if (err?.lockContention === true) {
                lockAcquired = false;
              } else {
                lockStorageError = true;
                if (this.options.failClosed) {
                  this.emitSpan(toolName, 'STORAGE_ERROR', now, true, {
                    operation: 'acquireLock',
                    error: err?.message || 'Service Unavailable',
                  });
                  return {
                    isError: true,
                    content: [
                      {
                        type: 'text',
                        text: `[ToolVeto Shield Veto] Storage failure while acquiring idempotency lock for '${idempKey.slice(0, 128)}': ${err?.message || 'Service Unavailable'}. Fail-closed strict policy enforced.`,
                      },
                    ],
                    _shield: {
                      idempotencyKey: idempKey,
                      timestamp: now,
                    },
                  };
                }
                this.emitSpan(toolName, 'STORAGE_DEGRADED', now, false, {
                  operation: 'acquireLock',
                  error: err?.message || 'Service Unavailable',
                });
              }
            }

            // Active distributed lock contention (healthy store returned false without storage outage):
            // NEVER fall through to executeDownstream regardless of failClosed!
            if (!lockAcquired && !lockStorageError) {
              this.metrics.deduplicatedCalls++;
              this.metrics.duplicatesBlocked++;
              this.recalculateDollarsSaved();
              this.emitSpan(toolName, 'LOCK_CONTENTION', now, true, { idempotencyKey: String(idempKey).slice(0, 128) });
              return {
                isError: true,
                content: [
                  {
                    type: 'text',
                    text: `[ToolVeto Shield Veto] Concurrent execution lock contention for idempotency key '${idempKey.slice(0, 128)}'. Duplicate in-flight mutation blocked across distributed pods.`,
                  },
                ],
                _shield: {
                  idempotencyKey: idempKey,
                  timestamp: now,
                },
              };
            }
          }

          const { response: res, postAction, nextCursor } = await executeDownstream();
          if (postAction === 'INJECTION_BLOCKED') {
            this.emitSpan(toolName, 'INJECTION_BLOCKED', now, true, { direction: 'output' });
          } else if (postAction === 'BUDGET_TRUNCATED') {
            this.emitSpan(toolName, 'BUDGET_TRUNCATED', now, false, { nextCursor: nextCursor || '' });
          }
          // Never cache error responses or intermediate 'input_required' task responses for 24h
          const isInputRequired = res.resultType === 'input_required';
          if (!res.isError && !isInputRequired) {
            res._shield = {
              ...res._shield,
              argsHash,
            };
            const ttl = isFingerprintFallback
              ? (this.options.autoFingerprintWindowMs ?? this.options.idempotencyTtlMs ?? 2000)
              : (this.options.idempotencyTtlMs || 24 * 60 * 60 * 1000); // default 24h for explicit keys, 2s coalescing window for un-keyed fingerprint
            try {
              await this.storage.set(cacheKey, res, ttl);
            } catch (err: any) {
              this.emitSpan(toolName, 'STORAGE_CACHE_ERROR', now, false, {
                operation: 'set',
                cacheKey,
                error: err?.message || String(err),
              });
            }
          }
          return res;
        } finally {
          if (lockAcquired && this.storage.releaseLock) {
            try {
              await this.storage.releaseLock(cacheKey);
            } catch {
              // Ignore release errors
            }
          }
          this.inFlightRequests.delete(cacheKey);
        }
      })();

      this.inFlightRequests.set(cacheKey, { argsHash, promise: executionPromise });
      const completedRes = await executionPromise;
      this.emitSpan(toolName, 'PASS', now, Boolean(completedRes.isError), { idempotencyKey: String(idempKey) });
      return completedRes;
    }

    // 3. Fallthrough execution to upstream MCP server
    const { response, postAction, nextCursor } = await executeDownstream();
    if (postAction === 'INJECTION_BLOCKED') {
      this.emitSpan(toolName, 'INJECTION_BLOCKED', now, true, { direction: 'output' });
      return response;
    }
    if (postAction === 'BUDGET_TRUNCATED') {
      this.emitSpan(toolName, 'BUDGET_TRUNCATED', now, false, { nextCursor: nextCursor || '' });
      return response;
    }

    this.emitSpan(toolName, 'PASS', now, Boolean(response.isError));
    return response;
  }
}

export { ShieldMiddleware as ToolVetoShield };

export function shield<T extends object>(server: T, options: ShieldOptions = {}): T {
  const middleware = new ShieldMiddleware(options);
  return new Proxy(server, {
    get(target, prop, receiver) {
      if (prop === '__shieldMiddleware') {
        return middleware;
      }
      if (prop === '__shieldMetrics') {
        return middleware.getMetrics();
      }
      if (prop === 'getShieldMetrics' || prop === 'getMetrics') {
        return () => middleware.getMetrics();
      }
      const orig = Reflect.get(target, prop, receiver);
      if (typeof orig === 'function') {
        if (prop === 'handleCallTool' || prop === 'callTool') {
          return async (...args: any[]) => {
            return middleware.intercept(args[0], async (req) => orig.apply(target, [req]));
          };
        }
        if (prop === 'setRequestHandler') {
          return (schema: any, handler: (...hArgs: any[]) => Promise<any>) => {
            const schemaMethod =
              typeof schema === 'string'
                ? schema
                : schema?.method ||
                  schema?.shape?.method?.value ||
                  schema?.shape?.method?._def?.value;
            const isToolsCall = schemaMethod === 'tools/call';
            const wrappedHandler = async (request: any, extra?: any) => {
              if (isToolsCall || request?.method === 'tools/call') {
                return middleware.intercept(request, async (req) => handler(req, extra));
              }
              return handler(request, extra);
            };
            return orig.apply(target, [schema, wrappedHandler]);
          };
        }
        if (prop === 'tool' || prop === 'registerTool') {
          return (...args: any[]) => {
            const toolName = typeof args[0] === 'string' ? args[0] : 'unknown_tool';
            const lastIdx = args.length - 1;
            if (lastIdx >= 1 && typeof args[lastIdx] === 'function') {
              const origCallback = args[lastIdx];
              const wrappedCallback = async (toolArgs: any, extra?: any) => {
                const req: McpCallRequest = {
                  method: 'tools/call',
                  params: {
                    name: toolName,
                    arguments: toolArgs && typeof toolArgs === 'object' ? toolArgs : {},
                    _meta: extra?._meta,
                  },
                };
                return middleware.intercept(req, async (r) => origCallback(r.params.arguments, extra));
              };
              const newArgs = [...args.slice(0, lastIdx), wrappedCallback];
              return orig.apply(target, newArgs);
            }
            return orig.apply(target, args);
          };
        }
      }
      return orig;
    },
  });
}

export const withToolVetoShield = shield;

export * from './stores/redis.js';
export * from './stores/postgres.js';


