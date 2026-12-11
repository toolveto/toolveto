import type { McpToolDefinition } from '@toolveto/core';

const MUTATION_RE = /\b(create|update|delete|remove|send|post|pay|charge|transfer|refund|write|exec|execute|deploy|approve|mutate|cancel|book|insert|drop|modify|set)\b/i;
const DESTRUCTIVE_RE = /\b(delete|remove|destroy|drop|purge|wipe|revoke|terminate|refund)\b/i;

function pyTypeToJsonType(pyType: string): string {
  const t = pyType.trim().toLowerCase();
  if (t.includes('int')) return 'integer';
  if (t.includes('float') || t.includes('decimal')) return 'number';
  if (t.includes('bool')) return 'boolean';
  if (t.includes('list') || t.includes('sequence') || t.includes('tuple')) return 'array';
  if (t.includes('dict') || t.includes('mapping')) return 'object';
  return 'string';
}

/**
 * Zero-exec static extractor for non-MCP Python agent SDK tool decorators:
 * - OpenAI Agents SDK (`@function_tool`)
 * - LangChain / LangGraph / CrewAI (`@tool`)
 * - PydanticAI (`@agent.tool`, `@agent.tool_plain`)
 */
export function extractPythonAgentSdkTools(source: string, filePath?: string): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  const seen = new Set<string>();

  // Match @function_tool, @tool, @agent.tool, @agent.tool_plain (with optional parentheses args)
  // Exclude @mcp.tool / @server.tool which are handled as MCP tools.
  const decoratorFnRe =
    /@(?!mcp\.|server\.|fastmcp\.)(?:function_tool|tool|[a-zA-Z_][a-zA-Z0-9_]*\.tool(?:_plain)?)(?:\([^)]*\))?\s*\n(?:\s*@[a-zA-Z0-9_.]+\(?[^\n]*\n)*\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)/g;

  let match: RegExpExecArray | null;
  while ((match = decoratorFnRe.exec(source)) !== null) {
    const fnName = match[1].trim();
    if (!fnName || seen.has(fnName)) continue;
    seen.add(fnName);

    const rawParams = match[2] || '';
    const properties: Record<string, any> = {};
    const required: string[] = [];

    for (const part of rawParams.split(',')) {
      const cleaned = part.trim();
      if (!cleaned || cleaned === 'self' || cleaned === 'cls' || cleaned.startsWith('*')) continue;
      // Skip PydanticAI RunContext / ctx injection parameters
      if (/^(?:ctx|context)\s*(?::|$)/i.test(cleaned)) continue;

      const eqIdx = cleaned.indexOf('=');
      const hasDefault = eqIdx !== -1;
      const lhs = (hasDefault ? cleaned.slice(0, eqIdx) : cleaned).trim();
      const colonIdx = lhs.indexOf(':');
      const paramName = (colonIdx !== -1 ? lhs.slice(0, colonIdx) : lhs).trim();
      const paramType = colonIdx !== -1 ? lhs.slice(colonIdx + 1).trim() : 'str';

      if (!paramName || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(paramName)) continue;
      properties[paramName] = { type: pyTypeToJsonType(paramType) };
      if (!hasDefault && !/optional\[/i.test(paramType) && !/\|\s*none/i.test(paramType)) {
        required.push(paramName);
      }
    }

    // Attempt to read immediate Python docstring
    const afterDef = source.slice(match.index + match[0].length, match.index + match[0].length + 500);
    const docMatch = afterDef.match(/:\s*\n\s*(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')/);
    const description = (docMatch?.[1] || docMatch?.[2] || '').trim();

    const isMutation = MUTATION_RE.test(`${fnName} ${description}`);
    const destructiveHint = DESTRUCTIVE_RE.test(`${fnName} ${description}`);
    const lineNum = source.slice(0, match.index).split('\n').length;

    tools.push({
      name: fnName,
      description: description || `[Python Agent SDK Tool] ${fnName}`,
      protocol: 'agent-sdk',
      isMutation,
      readOnlyHint: !isMutation,
      destructiveHint,
      inputSchema: {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required } : {}),
      },
      ...(filePath ? { sourceLocation: { file: filePath, line: lineNum, language: 'python' as const } } : {}),
    });
  }

  return tools;
}

function extractBalancedObject(source: string, openBraceIdx: number): string | null {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  for (let i = openBraceIdx; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : '';
    if (ch === "'" && !inDouble && !inBacktick && prev !== '\\') inSingle = !inSingle;
    else if (ch === '"' && !inSingle && !inBacktick && prev !== '\\') inDouble = !inDouble;
    else if (ch === '`' && !inSingle && !inDouble && prev !== '\\') inBacktick = !inBacktick;
    if (inSingle || inDouble || inBacktick) continue;
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return source.slice(openBraceIdx, i + 1);
    }
  }
  return null;
}

function extractZodFieldsFromBlock(block: string): { properties: Record<string, any>; required: string[] } {
  const properties: Record<string, any> = {};
  const required: string[] = [];
  const zObjMatch = block.match(/z\.object\s*\(\s*\{/);
  if (!zObjMatch || zObjMatch.index === undefined) return { properties, required };

  const braceStart = zObjMatch.index + zObjMatch[0].length - 1;
  const zodBody = extractBalancedObject(block, braceStart);
  if (!zodBody) return { properties, required };

  const fieldRe = /([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*z\.([a-zA-Z]+)\s*\([^)]*\)([^,\n}]*)/g;
  let fm: RegExpExecArray | null;
  while ((fm = fieldRe.exec(zodBody)) !== null) {
    const fieldName = fm[1];
    const zodType = fm[2];
    const chain = fm[3] || '';
    const jsonType =
      zodType === 'number'
        ? chain.includes('.int(')
          ? 'integer'
          : 'number'
        : zodType === 'boolean'
          ? 'boolean'
          : zodType === 'array'
            ? 'array'
            : zodType === 'object'
              ? 'object'
              : 'string';
    properties[fieldName] = { type: jsonType };
    if (!chain.includes('.optional(') && !chain.includes('.default(')) {
      required.push(fieldName);
    }
  }

  return { properties, required };
}

/**
 * Zero-exec static extractor for non-MCP TypeScript / JavaScript agent SDK tools:
 * - Vercel AI SDK (`const myTool = tool({ description, parameters/inputSchema, execute })`)
 * - OpenAI Agents SDK JS/TS (`tool({ name, description, parameters })`)
 * - LangChain JS (`new DynamicStructuredTool({ name, description, schema })`)
 */
export function extractTsAgentSdkTools(source: string, filePath?: string): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  const seen = new Set<string>();
  const lang = filePath && /\.(?:js|mjs|cjs)$/i.test(filePath) ? 'javascript' : 'typescript';

  // Pattern 1: const/export const <varName> = tool({ ... }) or <key>: tool({ ... }) or new DynamicStructuredTool({ ... })
  const callRe = /(?:(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*|([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*)?(?:new\s+DynamicStructuredTool|\btool)\s*\(\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = callRe.exec(source)) !== null) {
    const openBraceIdx = match.index + match[0].length - 1;
    const body = extractBalancedObject(source, openBraceIdx);
    if (!body) continue;

    // Require at least one agent-tool hallmark (`parameters`, `inputSchema`, `schema`, or `execute`/`func`)
    if (!/\b(?:parameters|inputSchema|schema|execute|func)\b/.test(body)) continue;

    const explicitNameMatch = body.match(/\bname\s*:\s*['"`]([^'"`]+)['"`]/);
    const inferredName = (explicitNameMatch?.[1] || match[1] || match[2] || '').trim();
    if (!inferredName || seen.has(inferredName)) continue;
    seen.add(inferredName);

    const descMatch = body.match(/\bdescription\s*:\s*['"`]([^'"`]+)['"`]/);
    const description = descMatch ? descMatch[1].trim() : `[TS Agent SDK Tool] ${inferredName}`;

    const { properties, required } = extractZodFieldsFromBlock(body);
    const isMutation = MUTATION_RE.test(`${inferredName} ${description}`);
    const destructiveHint = DESTRUCTIVE_RE.test(`${inferredName} ${description}`);
    const lineNum = source.slice(0, match.index).split('\n').length;

    tools.push({
      name: inferredName,
      description,
      protocol: 'agent-sdk',
      isMutation,
      readOnlyHint: !isMutation,
      destructiveHint,
      inputSchema: {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required } : {}),
      },
      ...(filePath ? { sourceLocation: { file: filePath, line: lineNum, language: lang } } : {}),
    });
  }

  return tools;
}
