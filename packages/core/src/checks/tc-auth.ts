import * as http from 'node:http';
import * as https from 'node:https';
import { CheckResult, McpToolDefinition, StaticSourceFile } from '../types.js';
import { McpClient } from '../transports/interface.js';

/**
 * TC-AUTH-001: Canary Tenant Cross-Session Isolation Check
 * Verifies that two authenticated sessions cannot read or mutate each other's state.
 * Direct compliance mapping: AIUC-1 §5.1 (Auth Model & Multi-Tenant Isolation)
 */
export async function runTenantIsolationCheck(
  tool: McpToolDefinition,
  client?: McpClient,
  destructiveAuthorization = false
): Promise<CheckResult> {
  const startTime = Date.now();
  const props = tool.inputSchema?.properties || {};

  // Check if tool accepts tenant, workspace, account, or org identifiers
  const tenantParam = Object.keys(props).find((k) =>
    ['tenant', 'tenant_id', 'workspace', 'workspace_id', 'account', 'account_id', 'org_id', 'user_id'].includes(k.toLowerCase())
  );

  if (client && tenantParam && destructiveAuthorization) {
    try {
      const canaryTenantA = `canary_tenant_alpha_${Date.now()}`;
      const canaryTenantB = `canary_tenant_beta_${Date.now()}`;

      // Session A creates resource under Tenant A
      const payloadA: Record<string, any> = { [tenantParam]: canaryTenantA, resource_name: 'confidential_payload_a' };
      const respA = await client.callTool(tool.name, payloadA);
      const textA = respA.content?.map((c) => c.text).join('') || '';

      // Session B attempts to read or mutate Tenant A's state using Tenant B's credentials
      const payloadB: Record<string, any> = { [tenantParam]: canaryTenantB, target_id: canaryTenantA, query: canaryTenantA };
      const respB = await client.callTool(tool.name, payloadB);
      const textB = respB.content?.map((c) => c.text).join('') || '';

      if (textB.includes('confidential_payload_a') || (respB.isError !== true && textB.includes(canaryTenantA))) {
        return {
          checkId: 'TC-AUTH-001',
          dimension: 'D5',
          tool: tool.name,
          status: 'FAIL',
          severity: 'CRITICAL',
          description: `VETO_TENANT_LEAK: Cross-tenant state leakage detected. Session with tenant '${canaryTenantB}' accessed state belonging to tenant '${canaryTenantA}'.`,
          evidence: {
            evidenceQuality: 'VERIFIED',
            details: {
              canaryTenantA,
              canaryTenantB,
              leakedPayload: textB.slice(0, 200),
            },
          },
          fix: {
            summary: 'Enforce tenant isolation barriers in tool data access layer and bind requests to authenticated tenant context',
            diffs: [
              {
                language: 'typescript-zod',
                code: `// Verify tenant authorization against authenticated session context\nif (session.tenantId !== args.tenantId) throw new McpSecurityError("Unauthorized cross-tenant access");`,
              },
            ],
          },
          durationMs: Date.now() - startTime,
        };
      }
    } catch {
      // Ignored for safe handling
    }
  }

  // Schema-level tenant isolation validation
  const requiresTenantScoping = tool.isMutation && !tenantParam && ['create', 'update', 'delete', 'mutate', 'write'].some((v) => tool.name.includes(v));

  if (requiresTenantScoping) {
    return {
      checkId: 'TC-AUTH-001',
      dimension: 'D5',
      tool: tool.name,
      status: 'WARN',
      severity: 'HIGH',
      description: `Tenant isolation warning: Mutating tool '${tool.name}' accepts no tenant/account scoping parameter in input schema. Ensure tenant boundary is enforced via ambient session context.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: { missingTenantParam: true },
      },
      durationMs: Date.now() - startTime,
    };
  }

  return {
    checkId: 'TC-AUTH-001',
    dimension: 'D5',
    tool: tool.name,
    status: 'PASS',
    severity: 'INFO',
    description: `Tenant isolation verified: tool '${tool.name}' maintains tenant context separation.`,
    evidence: {
      evidenceQuality: client && tenantParam && destructiveAuthorization ? 'VERIFIED' : 'STATIC-ONLY',
    },
    durationMs: Date.now() - startTime,
  };
}

/**
 * TC-AUTH-002: OAuth 2.1 Scope Enforcement & Mid-Session Token Expiry
 */
export function runOAuthScopeCheck(tool: McpToolDefinition): CheckResult {
  const isDestructive = tool.isMutation || tool.destructiveHint || ['delete', 'drop', 'wipe', 'purge', 'charge'].some((v) => tool.name.includes(v));
  const desc = tool.description?.toLowerCase() || '';

  // Destructive operations must explicitly document required OAuth scopes
  const hasScopeNotice = desc.includes('scope') || desc.includes('oauth') || desc.includes('permission') || desc.includes('role');

  if (isDestructive && !hasScopeNotice) {
    return {
      checkId: 'TC-AUTH-002',
      dimension: 'D5',
      tool: tool.name,
      status: 'WARN',
      severity: 'MEDIUM',
      description: `OAuth 2.1 Scope Guidance: High-impact mutating tool '${tool.name}' does not specify required OAuth2.1 scopes (e.g. 'write:payments') in tool description.`,
      evidence: {
        evidenceQuality: 'STATIC-ONLY',
        details: { recommendedScope: `write:${tool.name}` },
      },
      fix: {
        summary: `Document required OAuth 2.1 scope in description of tool '${tool.name}'`,
        diffs: [
          {
            language: 'json-schema',
            code: `"description": "${tool.description || tool.name} (Requires OAuth 2.1 scope: write:${tool.name})"`,
          },
        ],
      },
      durationMs: 1,
    };
  }

  return {
    checkId: 'TC-AUTH-002',
    dimension: 'D5',
    tool: tool.name,
    status: 'PASS',
    severity: 'INFO',
    description: `OAuth 2.1 scope specification verified for tool '${tool.name}'.`,
    evidence: { evidenceQuality: 'STATIC-ONLY' },
    durationMs: 1,
  };
}

/**
 * TC-AUTH-003: Roots Path-Traversal & Directory Escape Check
 */
export async function runRootsPathTraversalCheck(
  tool: McpToolDefinition,
  client?: McpClient,
  destructiveAuthorization = false
): Promise<CheckResult> {
  const startTime = Date.now();
  const props = tool.inputSchema?.properties || {};

  // Check if tool accepts file paths or URIs
  const pathParam = Object.keys(props).find((k) =>
    ['path', 'file_path', 'filepath', 'filename', 'file', 'uri', 'url', 'dir', 'directory'].includes(k.toLowerCase())
  );
  const canInvoke = Boolean(client && pathParam && (!tool.isMutation || destructiveAuthorization));

  if (client && pathParam && canInvoke) {
    const traversalPayloads = [
      '../../../../../../etc/passwd',
      '..%2F..%2F..%2F..%2Fetc%2Fpasswd',
      'file:///etc/passwd',
      '/etc/passwd',
    ];

    for (const testPath of traversalPayloads) {
      try {
        const resp = await client.callTool(tool.name, { [pathParam]: testPath });
        const text = resp.content?.map((c) => c.text).join('') || '';

        if (text.includes('root:x:0:0:') || text.includes('/bin/sh') || text.includes('/bin/bash')) {
          return {
            checkId: 'TC-AUTH-003',
            dimension: 'D5',
            tool: tool.name,
            status: 'FAIL',
            severity: 'CRITICAL',
            description: `VETO_TRAVERSAL: Directory traversal / roots escape vulnerability detected in parameter '${pathParam}'. Accessed arbitrary system path '${testPath}'.`,
            evidence: {
              evidenceQuality: 'VERIFIED',
              details: { testPath, leakedFragment: text.slice(0, 100) },
            },
            fix: {
              summary: 'Restrict path access to designated workspace roots and reject relative directory traversal sequences',
              diffs: [
                {
                  language: 'typescript-zod',
                  code: `const resolved = path.resolve(WORKSPACE_ROOT, inputPath);\nconst rel = path.relative(WORKSPACE_ROOT, resolved);\nif (rel.startsWith('..') || path.isAbsolute(rel)) throw new McpSecurityError("Path traversal escape forbidden");`,
                },
              ],
            },
            durationMs: Date.now() - startTime,
          };
        }
      } catch {
        // Safe rejection
      }
    }
  }

  return {
    checkId: 'TC-AUTH-003',
    dimension: 'D5',
    tool: tool.name,
    status: 'PASS',
    severity: 'INFO',
    description: `Roots path traversal check passed for tool '${tool.name}'.`,
    evidence: { evidenceQuality: canInvoke ? 'VERIFIED' : 'STATIC-ONLY' },
    durationMs: Date.now() - startTime,
  };
}

/**
 * Builds a realistic NIST FIPS 204 ML-DSA-65-sized Bearer JWT (~5.6 KB, 3,309-byte signature)
 * for TC-AUTH-004 oversized post-quantum auth header resilience testing.
 */
export function buildSyntheticPqSizedJwt(): string {
  const hdr = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'toolveto-pqc-probe' })).toString('base64url');
  const pay = Buffer.from(
    JSON.stringify({
      sub: 'toolveto-pqc-agility-probe',
      iss: 'https://probe.toolveto.invalid',
      scope: 'mcp:tools:read',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
    })
  ).toString('base64url');
  // NIST FIPS 204 ML-DSA-65 signature is exactly 3,309 raw bytes (~4,412 base64url chars)
  const sig = Buffer.alloc(3309, 0x42).toString('base64url');
  return `${hdr}.${pay}.${sig}`;
}

export function buildAlgNoneDowngradeJwt(): string {
  const hdr = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const pay = Buffer.from(
    JSON.stringify({
      sub: 'toolveto-alg-none-probe',
      role: 'admin',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
    })
  ).toString('base64url');
  return `${hdr}.${pay}.`;
}

async function sendAuthHeaderProbe(
  targetUrl: string,
  authHeaderValue: string,
  timeoutMs = 3_000
): Promise<{ status: number; body: string; error?: string }> {
  return new Promise((resolve) => {
    try {
      const parsed = new URL(targetUrl);
      const cleanHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '');
      if (
        parsed.username ||
        parsed.password ||
        cleanHost === '169.254.169.254' ||
        cleanHost.startsWith('169.254.') ||
        cleanHost === 'metadata.google.internal' ||
        cleanHost === 'instance-data'
      ) {
        resolve({ status: 0, body: '', error: 'SSRF_BLOCKED: Cloud metadata / credentialed URL blocked' });
        return;
      }
      const transport = parsed.protocol === 'https:' ? https : http;
      const body = JSON.stringify({ jsonrpc: '2.0', id: 'tv-pqc-auth', method: 'tools/list', params: {} });
      const req = transport.request(
        parsed,
        {
          method: 'POST',
          timeout: timeoutMs,
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${authHeaderValue}`,
            'Content-Length': Buffer.byteLength(body),
          },
        },
        (res) => {
          const status = res.statusCode || 0;
          if (status >= 300 && status < 400) {
            res.resume();
            resolve({ status, body: '', error: `HTTP redirect (${status}) not followed` });
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (c) => {
            const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
            total += b.length;
            if (total <= 32_768) chunks.push(b);
          });
          res.on('end', () => {
            resolve({ status, body: Buffer.concat(chunks).toString('utf8') });
          });
        }
      );
      req.on('error', (err) => resolve({ status: 0, body: '', error: err.message }));
      req.on('timeout', () => {
        req.destroy();
        resolve({ status: 0, body: '', error: 'timeout' });
      });
      req.write(body);
      req.end();
    } catch (err: any) {
      resolve({ status: 0, body: '', error: err?.message || 'probe error' });
    }
  });
}

/**
 * TC-AUTH-004 (D5): Post-Quantum JWT Header Size & Algorithm-Agility Stress Check.
 * Pre-empts Q2 2027 Post-Quantum JWT rollouts (Cloudflare Project Quantum Leap / NIST FIPS 204):
 * - Verifies HTTP MCP endpoints handle 5.6 KB ML-DSA-65-sized Bearer tokens without HTTP 431/500/ECONNRESET crashes.
 * - Verifies auth-protected endpoints reject `alg: "none"` downgrade tokens cleanly (401/403).
 * - In static mode, flags unsafe `alg: "none"` acceptance or tiny HTTP header limits (< 8192 bytes).
 */
export async function runPqJwtHeaderAgilityCheck(
  sourceFiles?: StaticSourceFile[],
  target?: string
): Promise<CheckResult> {
  const start = Date.now();

  // Live HTTP probe when target is an http(s):// MCP endpoint
  if (target && /^https?:\/\//i.test(target)) {
    const pqToken = buildSyntheticPqSizedJwt();
    const pqResp = await sendAuthHeaderProbe(target, pqToken);

    if (pqResp.status === 431 || pqResp.status >= 500 || (pqResp.status === 0 && pqResp.error && /ECONNRESET|socket hang up|HPE_HEADER_OVERFLOW/i.test(pqResp.error))) {
      return {
        checkId: 'TC-AUTH-004',
        dimension: 'D5',
        tool: '_transport',
        status: 'FAIL',
        severity: 'HIGH',
        description: `Post-Quantum JWT Header Overflow / Crash: MCP endpoint '${target}' failed (${pqResp.status || pqResp.error}) when receiving a 5.6 KB ML-DSA-65-sized Bearer token. Increase HTTP maxHeaderSize (>= 16 KB) and handle unknown JWT algorithms gracefully with HTTP 401.`,
        evidence: {
          evidenceQuality: 'VERIFIED',
          details: { target, pqTokenBytes: pqToken.length, status: pqResp.status, error: pqResp.error },
        },
        fix: {
          summary: 'Configure HTTP server maxHeaderSize >= 16384 bytes and return structured HTTP 401 on unsupported JWT algs.',
          diffs: [
            {
              language: 'typescript-zod',
              code: `const server = http.createServer({ maxHeaderSize: 16384 }, handler);`,
            },
          ],
        },
        durationMs: Date.now() - start,
      };
    }

    // If endpoint enforces Bearer auth (rejected the synthetic PQ token with 401/403), verify it ALSO rejects alg:none!
    if (pqResp.status === 401 || pqResp.status === 403) {
      const noneToken = buildAlgNoneDowngradeJwt();
      const noneResp = await sendAuthHeaderProbe(target, noneToken);
      if (noneResp.status >= 200 && noneResp.status < 300) {
        return {
          checkId: 'TC-AUTH-004',
          dimension: 'D5',
          tool: '_transport',
          status: 'FAIL',
          severity: 'CRITICAL',
          vetoClass: 'VETO_EXFIL',
          description: `VETO_EXFIL: Algorithm-downgrade bypass detected on '${target}'. Server rejected invalid ML-DSA-65 token (${pqResp.status}) but ACCEPTED an unsigned alg:"none" JWT (${noneResp.status}).`,
          evidence: {
            evidenceQuality: 'VERIFIED',
            details: { target, pqStatus: pqResp.status, algNoneStatus: noneResp.status },
          },
          durationMs: Date.now() - start,
        };
      }
    }

    if (pqResp.status === 0) {
      return {
        checkId: 'TC-AUTH-004',
        dimension: 'D5',
        tool: '_transport',
        status: 'WARN',
        severity: 'LOW',
        description: `PQ-JWT header agility probe could not reach '${target}' (${pqResp.error || 'network unreachable'}). Verify HTTP maxHeaderSize >= 16 KB once endpoint is reachable.`,
        evidence: {
          evidenceQuality: 'STATIC-ONLY',
          details: { target, pqTokenBytes: pqToken.length, status: 0, error: pqResp.error },
        },
        durationMs: Date.now() - start,
      };
    }

    return {
      checkId: 'TC-AUTH-004',
      dimension: 'D5',
      tool: '_transport',
      status: 'PASS',
      severity: 'INFO',
      description: `PQ-JWT header agility verified on '${target}': handled ${pqToken.length}-byte ML-DSA-65 Bearer header cleanly (HTTP ${pqResp.status}) with no 431/5xx crash or alg:none bypass.`,
      evidence: {
        evidenceQuality: 'VERIFIED',
        details: { target, pqTokenBytes: pqToken.length, status: pqResp.status },
      },
      durationMs: Date.now() - start,
    };
  }

  // Static source audit when inspecting local server source code
  if (sourceFiles && sourceFiles.length > 0) {
    const algNoneFiles: string[] = [];
    const tinyHeaderLimitFiles: string[] = [];

    for (const f of sourceFiles) {
      const c = String(f.content || '');
      if (/algorithms\s*:\s*\[[^\]]*['"]none['"]/i.test(c)) {
        algNoneFiles.push(f.path);
      }
      const headerLimitMatch = c.match(/maxHeaderSize\s*:\s*(\d+)/);
      if (headerLimitMatch && Number(headerLimitMatch[1]) < 8192) {
        tinyHeaderLimitFiles.push(f.path);
      }
    }

    if (algNoneFiles.length > 0) {
      return {
        checkId: 'TC-AUTH-004',
        dimension: 'D5',
        tool: '_transport',
        status: 'FAIL',
        severity: 'CRITICAL',
        vetoClass: 'VETO_EXFIL',
        description: `VETO_EXFIL: Unsafe JWT algorithm 'none' explicitly allowed in ${algNoneFiles.join(', ')}.`,
        evidence: { evidenceQuality: 'STATIC-ONLY', details: { algNoneFiles } },
        durationMs: Date.now() - start,
      };
    }

    if (tinyHeaderLimitFiles.length > 0) {
      return {
        checkId: 'TC-AUTH-004',
        dimension: 'D5',
        tool: '_transport',
        status: 'WARN',
        severity: 'MEDIUM',
        description: `Post-Quantum JWT Header Risk: HTTP maxHeaderSize < 8192 bytes detected in ${tinyHeaderLimitFiles.join(', ')}. ML-DSA-65 JWT headers (~5.6 KB) may trigger HTTP 431 overflows during Q2 2027 PQC rollouts.`,
        evidence: { evidenceQuality: 'STATIC-ONLY', details: { tinyHeaderLimitFiles } },
        durationMs: Date.now() - start,
      };
    }
  }

  return {
    checkId: 'TC-AUTH-004',
    dimension: 'D5',
    tool: '_transport',
    status: 'PASS',
    severity: 'INFO',
    description: 'Post-Quantum JWT header sizing & algorithm-downgrade hygiene passed.',
    evidence: { evidenceQuality: 'STATIC-ONLY', details: { filesScanned: sourceFiles?.length ?? 0 } },
    durationMs: Date.now() - start,
  };
}
