import type { McpToolDefinition, ToolParameterSchema } from '@toolveto/core';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const;
const MUTATION_METHODS = new Set(['post', 'put', 'patch', 'delete']);
const DESTRUCTIVE_RE = /\b(delete|remove|destroy|drop|purge|wipe|revoke|terminate|cancel|refund)\b/i;

export function isOpenApiDocument(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  const doc = parsed as Record<string, any>;
  const hasSpecVersion = typeof doc.openapi === 'string' || typeof doc.swagger === 'string';
  const hasPaths = doc.paths && typeof doc.paths === 'object' && !Array.isArray(doc.paths);
  return Boolean(hasSpecVersion && hasPaths);
}

function parseYamlScalar(raw: string): any {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((item) => parseYamlScalar(item));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const obj: Record<string, any> = Object.create(null);
    const inner = s.slice(1, -1).trim();
    if (!inner) return obj;
    for (const part of inner.split(',')) {
      const idx = part.indexOf(':');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim().replace(/^["']|["']$/g, '');
      if (!k || FORBIDDEN_KEYS.has(k)) continue;
      obj[k] = parseYamlScalar(part.slice(idx + 1));
    }
    return obj;
  }
  return s;
}

/**
 * Lightweight, zero-dependency, prototype-pollution-safe YAML parser supporting
 * nested maps and sequences commonly found in OpenAPI 3.0/3.1 specifications.
 */
export function parseOpenApiYaml(yamlText: string): Record<string, any> | null {
  const trimmedAll = yamlText.trim();
  if (!trimmedAll) return null;
  if (trimmedAll.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmedAll);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }

  const rawLines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const lines: Array<{ indent: number; text: string }> = [];
  for (const raw of rawLines) {
    // Strip unquoted trailing comments
    let cleaned = raw;
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(raw[i - 1]))) {
        cleaned = raw.slice(0, i);
        break;
      }
    }
    const text = cleaned.trim();
    if (!text || text === '---' || text === '...') continue;
    const indent = cleaned.length - cleaned.trimStart().length;
    lines.push({ indent, text });
  }

  if (lines.length === 0) return null;

  let cursor = 0;

  function parseBlock(minIndent: number): any {
    if (cursor >= lines.length || lines[cursor].indent < minIndent) return null;
    const baseIndent = lines[cursor].indent;
    const isSeq = lines[cursor].text.startsWith('- ') || lines[cursor].text === '-';

    if (isSeq) {
      const arr: any[] = [];
      while (cursor < lines.length && lines[cursor].indent === baseIndent) {
        const line = lines[cursor].text;
        if (!(line.startsWith('- ') || line === '-')) break;
        const rest = line === '-' ? '' : line.slice(2).trim();
        cursor++;

        if (!rest) {
          if (cursor < lines.length && lines[cursor].indent > baseIndent) {
            arr.push(parseBlock(baseIndent + 1));
          } else {
            arr.push(null);
          }
          continue;
        }

        const colonIdx = findMappingColon(rest);
        if (colonIdx !== -1) {
          const itemObj: Record<string, any> = Object.create(null);
          const k = rest.slice(0, colonIdx).trim().replace(/^["']|["']$/g, '');
          const vRaw = rest.slice(colonIdx + 1).trim();
          if (k && !FORBIDDEN_KEYS.has(k)) {
            if (vRaw) {
              itemObj[k] = parseYamlScalar(vRaw);
            } else if (cursor < lines.length && lines[cursor].indent > baseIndent + 2) {
              itemObj[k] = parseBlock(baseIndent + 3);
            } else {
              itemObj[k] = null;
            }
          }
          // Subsequent indented map keys belonging to the same sequence object item
          if (cursor < lines.length && lines[cursor].indent > baseIndent) {
            const extra = parseBlock(baseIndent + 1);
            if (extra && typeof extra === 'object' && !Array.isArray(extra)) {
              for (const [ek, ev] of Object.entries(extra)) {
                if (!FORBIDDEN_KEYS.has(ek)) itemObj[ek] = ev;
              }
            }
          }
          arr.push(itemObj);
        } else {
          arr.push(parseYamlScalar(rest));
        }
      }
      return arr;
    }

    const obj: Record<string, any> = Object.create(null);
    while (cursor < lines.length && lines[cursor].indent === baseIndent) {
      const line = lines[cursor].text;
      if (line.startsWith('- ') || line === '-') break;
      const colonIdx = findMappingColon(line);
      if (colonIdx === -1) {
        cursor++;
        continue;
      }
      const key = line.slice(0, colonIdx).trim().replace(/^["']|["']$/g, '');
      const valRaw = line.slice(colonIdx + 1).trim();
      cursor++;

      if (!key || FORBIDDEN_KEYS.has(key)) {
        if (!valRaw && cursor < lines.length && lines[cursor].indent > baseIndent) {
          parseBlock(baseIndent + 1);
        }
        continue;
      }

      if (valRaw === '|' || valRaw === '>') {
        const blockLines: string[] = [];
        while (cursor < lines.length && lines[cursor].indent > baseIndent) {
          blockLines.push(lines[cursor].text);
          cursor++;
        }
        obj[key] = blockLines.join(valRaw === '|' ? '\n' : ' ');
      } else if (valRaw) {
        obj[key] = parseYamlScalar(valRaw);
      } else if (cursor < lines.length && lines[cursor].indent > baseIndent) {
        obj[key] = parseBlock(baseIndent + 1);
      } else {
        obj[key] = null;
      }
    }
    return obj;
  }

  const parsed = parseBlock(0);
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
}

function findMappingColon(line: string): number {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      const next = line[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        return i;
      }
    }
  }
  return -1;
}

function resolveLocalRef(doc: Record<string, any>, ref: string, visited = new Set<string>()): any {
  if (typeof ref !== 'string' || !ref.startsWith('#/') || visited.has(ref)) return null;
  visited.add(ref);
  const parts = ref
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur: any = doc;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || FORBIDDEN_KEYS.has(part)) return null;
    cur = cur[part];
  }
  if (cur && typeof cur === 'object' && typeof cur.$ref === 'string') {
    return resolveLocalRef(doc, cur.$ref, visited);
  }
  return cur;
}

function derefSchema(doc: Record<string, any>, schema: any, depth = 0): any {
  if (!schema || typeof schema !== 'object' || depth > 6) return schema;
  if (typeof schema.$ref === 'string') {
    const resolved = resolveLocalRef(doc, schema.$ref);
    return resolved ? derefSchema(doc, resolved, depth + 1) : { type: 'object' };
  }
  if (Array.isArray(schema.allOf)) {
    const mergedProps: Record<string, any> = {};
    const mergedReq = new Set<string>();
    for (const sub of schema.allOf) {
      const d = derefSchema(doc, sub, depth + 1);
      if (d?.properties && typeof d.properties === 'object') {
        Object.assign(mergedProps, d.properties);
      }
      if (Array.isArray(d?.required)) {
        for (const r of d.required) mergedReq.add(String(r));
      }
    }
    return {
      type: 'object',
      properties: mergedProps,
      ...(mergedReq.size > 0 ? { required: Array.from(mergedReq) } : {}),
    };
  }
  return schema;
}

function sanitizeOperationName(method: string, routePath: string, operationId?: string): string {
  if (typeof operationId === 'string' && operationId.trim()) {
    return operationId
      .trim()
      .replace(/[^a-zA-Z0-9_.-]+/g, '_')
      .replace(/^_+|_+$/g, '');
  }
  const cleanPath = routePath
    .replace(/\{([^}]+)\}/g, 'by_$1')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return `${method.toLowerCase()}_${cleanPath || 'root'}`;
}

/**
 * Extracts ToolVeto canonical `McpToolDefinition[]` from an OpenAPI 3.0 / 3.1
 * or Swagger 2.0 specification object so all deterministic checks, `toolveto.lock.json`,
 * and policy exporters work identically for REST/OpenAPI agent tools.
 */
export function extractToolsFromOpenApi(doc: Record<string, any>): McpToolDefinition[] {
  if (!isOpenApiDocument(doc)) return [];
  const tools: McpToolDefinition[] = [];
  const seenNames = new Set<string>();

  for (const [routePath, pathItemRaw] of Object.entries<any>(doc.paths || {})) {
    if (!pathItemRaw || typeof pathItemRaw !== 'object') continue;
    const pathLevelParams = Array.isArray(pathItemRaw.parameters) ? pathItemRaw.parameters : [];

    for (const method of HTTP_METHODS) {
      const op = pathItemRaw[method];
      if (!op || typeof op !== 'object') continue;

      let name = sanitizeOperationName(method, routePath, op.operationId);
      if (seenNames.has(name)) {
        name = `${name}_${method}`;
      }
      seenNames.add(name);

      const properties: Record<string, any> = {};
      const required = new Set<string>();

      // 1. Merge path-level and operation-level parameters (query, path, header, cookie)
      const allParams = [...pathLevelParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      for (const rawParam of allParams) {
        const param = rawParam?.$ref ? resolveLocalRef(doc, rawParam.$ref) : rawParam;
        if (!param || typeof param !== 'object' || typeof param.name !== 'string') continue;

        // Swagger 2.0 body parameter
        if (param.in === 'body' && param.schema) {
          const bodySchema = derefSchema(doc, param.schema);
          if (bodySchema?.properties && typeof bodySchema.properties === 'object') {
            for (const [k, v] of Object.entries(bodySchema.properties)) {
              if (!FORBIDDEN_KEYS.has(k)) properties[k] = derefSchema(doc, v);
            }
            if (Array.isArray(bodySchema.required)) {
              for (const r of bodySchema.required) required.add(String(r));
            }
          }
          continue;
        }

        const paramName = param.name.trim();
        if (!paramName || FORBIDDEN_KEYS.has(paramName)) continue;
        const pSchema = derefSchema(doc, param.schema || { type: param.type || 'string' });
        properties[paramName] = {
          ...(pSchema && typeof pSchema === 'object' ? pSchema : { type: 'string' }),
          ...(param.description ? { description: String(param.description) } : {}),
        };
        if (param.required === true || param.in === 'path') {
          required.add(paramName);
        }
      }

      // 2. Merge OpenAPI 3.x requestBody JSON schema properties
      const reqBody = op.requestBody?.$ref ? resolveLocalRef(doc, op.requestBody.$ref) : op.requestBody;
      const jsonContent =
        reqBody?.content?.['application/json'] ||
        reqBody?.content?.['application/merge-patch+json'] ||
        reqBody?.content?.['*/*'];
      if (jsonContent?.schema) {
        const bodySchema = derefSchema(doc, jsonContent.schema);
        if (bodySchema?.properties && typeof bodySchema.properties === 'object') {
          for (const [k, v] of Object.entries(bodySchema.properties)) {
            if (!FORBIDDEN_KEYS.has(k)) {
              properties[k] = derefSchema(doc, v);
            }
          }
          if (Array.isArray(bodySchema.required)) {
            for (const r of bodySchema.required) required.add(String(r));
          }
        }
      }

      const isMutation = MUTATION_METHODS.has(method);
      const readOnlyHint = !isMutation;
      const summaryText = [op.summary, op.description].filter(Boolean).join(' — ').trim();
      const destructiveHint = method === 'delete' || DESTRUCTIVE_RE.test(`${name} ${routePath} ${summaryText}`);

      const inputSchema: ToolParameterSchema = {
        type: 'object',
        properties,
        ...(required.size > 0 ? { required: Array.from(required) } : {}),
      };

      const description = `[OpenAPI ${method.toUpperCase()} ${routePath}] ${summaryText || `Invokes ${method.toUpperCase()} ${routePath}`}`;

      tools.push({
        name,
        description,
        protocol: 'openapi',
        isMutation,
        readOnlyHint,
        destructiveHint,
        annotations: {
          title: op.summary ? String(op.summary) : `${method.toUpperCase()} ${routePath}`,
          readOnlyHint,
          destructiveHint,
        },
        inputSchema,
      });
    }
  }

  return tools;
}
