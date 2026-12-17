import * as crypto from 'node:crypto';

/**
 * Deterministic canonical JSON serializer with circular-reference and depth guards.
 * Licensed under MIT as part of @toolveto/core so CLI lockfile/evidence/export workflows
 * remain 100% MIT without depending on BUSL-1.1 runtime packages.
 */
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

/**
 * Computes the canonical SHA-256 fingerprint of an MCP tool definition for
 * rug-pull / schema-drift pinning (toolveto.lock.json and weaveproof-genome/v1).
 */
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
