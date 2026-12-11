import type { McpToolDefinition, ToolParameterSchema } from '@toolveto/core';

const MUTATION_RE = /\b(create|update|delete|remove|send|post|pay|charge|transfer|refund|write|exec|execute|deploy|approve|mutate|cancel|book|submit|checkout|purchase|order|wire|reset|revoke)\b/i;
const DESTRUCTIVE_RE = /\b(delete|remove|destroy|drop|purge|wipe|revoke|terminate|refund|transfer|wire)\b/i;

function extractBalancedDelim(source: string, openIdx: number, openCh: '{' | '[', closeCh: '}' | ']'): string | null {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  for (let i = openIdx; i < source.length; i++) {
    const ch = source[i];
    const prev = i > 0 ? source[i - 1] : '';
    if (ch === "'" && !inDouble && !inBacktick && prev !== '\\') inSingle = !inSingle;
    else if (ch === '"' && !inSingle && !inBacktick && prev !== '\\') inDouble = !inDouble;
    else if (ch === '`' && !inSingle && !inDouble && prev !== '\\') inBacktick = !inBacktick;
    if (inSingle || inDouble || inBacktick) continue;
    if (ch === openCh) depth++;
    else if (ch === closeCh) {
      depth--;
      if (depth === 0) return source.slice(openIdx, i + 1);
    }
  }
  return null;
}

function parseInputSchemaFromJsBlock(body: string): ToolParameterSchema {
  const properties: Record<string, any> = {};
  const required: string[] = [];

  const schemaIdxMatch = body.match(/\binputSchema\s*:\s*\{/);
  if (schemaIdxMatch && schemaIdxMatch.index !== undefined) {
    const openBrace = schemaIdxMatch.index + schemaIdxMatch[0].length - 1;
    const schemaBlock = extractBalancedDelim(body, openBrace, '{', '}');
    if (schemaBlock) {
      // Extract properties: { fieldName: { type: 'string', description: '...' } }
      const propsMatch = schemaBlock.match(/\bproperties\s*:\s*\{/);
      if (propsMatch && propsMatch.index !== undefined) {
        const propsBrace = propsMatch.index + propsMatch[0].length - 1;
        const propsBlock = extractBalancedDelim(schemaBlock, propsBrace, '{', '}');
        if (propsBlock) {
          const propKeyRe = /['"]?([a-zA-Z_][a-zA-Z0-9_-]*)['"]?\s*:\s*\{/g;
          let pm: RegExpExecArray | null;
          while ((pm = propKeyRe.exec(propsBlock)) !== null) {
            const propName = pm[1];
            const innerOpen = pm.index + pm[0].length - 1;
            const innerObj = extractBalancedDelim(propsBlock, innerOpen, '{', '}');
            if (!innerObj) continue;
            const typeMatch = innerObj.match(/\btype\s*:\s*['"`]([^'"`]+)['"`]/);
            const descMatch = innerObj.match(/\bdescription\s*:\s*['"`]([^'"`]+)['"`]/);
            properties[propName] = {
              type: typeMatch ? typeMatch[1] : 'string',
              ...(descMatch ? { description: descMatch[1] } : {}),
            };
            propKeyRe.lastIndex = innerOpen + innerObj.length;
          }
        }
      }
      // Extract required: ['a', 'b']
      const reqMatch = schemaBlock.match(/\brequired\s*:\s*\[([^\]]*)\]/);
      if (reqMatch && reqMatch[1]) {
        for (const m of reqMatch[1].matchAll(/['"`]([^'"`]+)['"`]/g)) {
          if (m[1]) required.push(m[1]);
        }
      }
    }
  }

  return {
    type: 'object',
    properties,
    ...(required.length > 0 ? { required } : {}),
  };
}

function parseImperativeToolObject(
  toolObjBlock: string,
  lineNum: number,
  filePath?: string
): McpToolDefinition | null {
  const nameMatch = toolObjBlock.match(/\bname\s*:\s*['"`]([^'"`]+)['"`]/);
  if (!nameMatch || !nameMatch[1].trim()) return null;
  const name = nameMatch[1].trim();

  const descMatch = toolObjBlock.match(/\bdescription\s*:\s*['"`]([^'"`]+)['"`]/);
  const rawDesc = descMatch ? descMatch[1].trim() : `[WebMCP Browser Tool] ${name}`;

  const readOnlyHint = /\breadOnlyHint\s*:\s*true\b/.test(toolObjBlock)
    ? true
    : /\breadOnlyHint\s*:\s*false\b/.test(toolObjBlock)
      ? false
      : undefined;
  const destructiveHint = /\bdestructiveHint\s*:\s*true\b/.test(toolObjBlock)
    ? true
    : /\bdestructiveHint\s*:\s*false\b/.test(toolObjBlock)
      ? false
      : undefined;
  const idempotentHint = /\bidempotentHint\s*:\s*true\b/.test(toolObjBlock) ? true : undefined;

  const hasUserInteraction = /\brequestUserInteraction\s*\(/.test(toolObjBlock);
  const isMutation =
    readOnlyHint === true ? false : destructiveHint === true || MUTATION_RE.test(`${name} ${rawDesc}`);
  const isDestructive = destructiveHint ?? DESTRUCTIVE_RE.test(`${name} ${rawDesc}`);

  const securityNotes: string[] = [];
  if (isMutation && !hasUserInteraction) {
    securityNotes.push('WEBMCP_AMBIENT_AUTH_NO_USER_INTERACTION');
  }

  const inputSchema = parseInputSchemaFromJsBlock(toolObjBlock);
  const lang: 'typescript' | 'javascript' | 'html' = filePath
    ? /\.html?$/i.test(filePath)
      ? 'html'
      : /\.(?:js|mjs|cjs|jsx)$/i.test(filePath)
        ? 'javascript'
        : 'typescript'
    : 'typescript';

  return {
    name,
    description: securityNotes.length > 0 ? `${rawDesc} [${securityNotes.join(', ')}]` : rawDesc,
    protocol: 'webmcp',
    isMutation,
    readOnlyHint: readOnlyHint ?? !isMutation,
    destructiveHint: isDestructive,
    ...(idempotentHint !== undefined ? { idempotentHint } : {}),
    requiresApproval: hasUserInteraction,
    annotations: {
      readOnlyHint: readOnlyHint ?? !isMutation,
      destructiveHint: isDestructive,
      ...(idempotentHint !== undefined ? { idempotentHint } : {}),
    },
    inputSchema,
    ...(filePath ? { sourceLocation: { file: filePath, line: lineNum, language: lang } } : {}),
  };
}

function getHtmlAttr(tag: string, attrName: string): string | undefined {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tag.match(re);
  if (!m) return undefined;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

function htmlInputTypeToJsonType(inputType?: string): string {
  const t = (inputType || 'text').toLowerCase();
  if (t === 'number' || t === 'range') return 'number';
  if (t === 'checkbox') return 'boolean';
  return 'string';
}

/**
 * Zero-exec static extractor for W3C / Chrome WebMCP browser tools:
 * 1. Imperative JS/TS API:
 *    - `navigator.modelContext.registerTool({ name, description, inputSchema, annotations, execute })`
 *    - `navigator.modelContext.provideContext({ tools: [...] })`
 * 2. Declarative HTML WebMCP forms:
 *    - `<form toolname="..." tooldescription="..." method="POST" toolautosubmit>...</form>`
 */
export function extractWebMcpToolsFromSource(source: string, filePath?: string): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  const seen = new Set<string>();

  // 1a. Imperative: navigator.modelContext.registerTool({ ... })
  const regRe = /\bmodelContext(?:\?)?\.registerTool\s*\(\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = regRe.exec(source)) !== null) {
    const openBrace = match.index + match[0].length - 1;
    const block = extractBalancedDelim(source, openBrace, '{', '}');
    if (!block) continue;
    const lineNum = source.slice(0, match.index).split('\n').length;
    const tool = parseImperativeToolObject(block, lineNum, filePath);
    if (tool && !seen.has(tool.name)) {
      seen.add(tool.name);
      tools.push(tool);
    }
  }

  // 1b. Imperative: navigator.modelContext.provideContext({ tools: [ { ... }, ... ] })
  const provideRe = /\bmodelContext(?:\?)?\.provideContext\s*\(\s*\{/g;
  while ((match = provideRe.exec(source)) !== null) {
    const openBrace = match.index + match[0].length - 1;
    const ctxBlock = extractBalancedDelim(source, openBrace, '{', '}');
    if (!ctxBlock) continue;
    const toolsArrMatch = ctxBlock.match(/\btools\s*:\s*\[/);
    if (!toolsArrMatch || toolsArrMatch.index === undefined) continue;
    const arrOpen = toolsArrMatch.index + toolsArrMatch[0].length - 1;
    const arrBlock = extractBalancedDelim(ctxBlock, arrOpen, '[', ']');
    if (!arrBlock) continue;

    // Scan top-level `{ ... }` items inside `tools: [...]`
    let idx = 1;
    while (idx < arrBlock.length) {
      const braceIdx = arrBlock.indexOf('{', idx);
      if (braceIdx === -1) break;
      const itemBlock = extractBalancedDelim(arrBlock, braceIdx, '{', '}');
      if (!itemBlock) break;
      const lineNum = source.slice(0, match.index + arrOpen + braceIdx).split('\n').length;
      const tool = parseImperativeToolObject(itemBlock, lineNum, filePath);
      if (tool && !seen.has(tool.name)) {
        seen.add(tool.name);
        tools.push(tool);
      }
      idx = braceIdx + itemBlock.length;
    }
  }

  // 2. Declarative HTML: <form ... toolname="..." ...>...</form>
  const formRe = /<form\b([^>]*\btoolname\s*=[^>]*)>([\s\S]*?)<\/form>/gi;
  while ((match = formRe.exec(source)) !== null) {
    const openAttrs = match[1] || '';
    const innerHtml = match[2] || '';
    const toolName = getHtmlAttr(openAttrs, 'toolname');
    if (!toolName || seen.has(toolName)) continue;
    seen.add(toolName);

    const rawDesc = getHtmlAttr(openAttrs, 'tooldescription') || `[WebMCP Declarative Form] ${toolName}`;
    const method = (getHtmlAttr(openAttrs, 'method') || 'get').toLowerCase();
    const autoSubmit = /\btoolautosubmit\b/i.test(openAttrs);
    const isMutation = method !== 'get' || MUTATION_RE.test(`${toolName} ${rawDesc}`);
    const destructiveHint = DESTRUCTIVE_RE.test(`${toolName} ${rawDesc}`);

    const properties: Record<string, any> = {};
    const required: string[] = [];

    const controlRe = /<(?:input|select|textarea)\b([^>]*)>/gi;
    let cm: RegExpExecArray | null;
    while ((cm = controlRe.exec(innerHtml)) !== null) {
      const attrs = cm[1] || '';
      const fieldName = getHtmlAttr(attrs, 'name');
      if (!fieldName) continue;
      const inputType = getHtmlAttr(attrs, 'type');
      if (inputType && ['submit', 'button', 'reset', 'image'].includes(inputType.toLowerCase())) {
        continue;
      }
      const paramDesc = getHtmlAttr(attrs, 'toolparamdescription') || getHtmlAttr(attrs, 'aria-label');
      properties[fieldName] = {
        type: htmlInputTypeToJsonType(inputType),
        ...(paramDesc ? { description: paramDesc } : {}),
      };
      if (/\brequired\b/i.test(attrs)) {
        required.push(fieldName);
      }
    }

    const notes: string[] = [];
    if (isMutation && autoSubmit) {
      notes.push('WEBMCP_AUTOSUBMIT_MUTATION');
    }

    const lineNum = source.slice(0, match.index).split('\n').length;
    tools.push({
      name: toolName,
      description: notes.length > 0 ? `${rawDesc} [${notes.join(', ')}]` : rawDesc,
      protocol: 'webmcp',
      isMutation,
      readOnlyHint: !isMutation,
      destructiveHint,
      requiresApproval: !autoSubmit,
      annotations: {
        readOnlyHint: !isMutation,
        destructiveHint,
      },
      inputSchema: {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required } : {}),
      },
      ...(filePath ? { sourceLocation: { file: filePath, line: lineNum, language: 'html' as const } } : {}),
    });
  }

  return tools;
}
