import type { McpToolDefinition } from '@toolveto/core';

const MUTATION_RE = /\b(create|update|delete|remove|send|post|pay|charge|transfer|refund|write|execute|deploy|approve|mutate|cancel|book)\b/i;
const DESTRUCTIVE_RE = /\b(delete|remove|destroy|drop|purge|wipe|revoke|terminate|refund|transfer)\b/i;

export function isA2aAgentCard(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  const card = parsed as Record<string, any>;
  const hasSkills = Array.isArray(card.skills) && card.skills.length > 0;
  const hasAgentMeta =
    typeof card.url === 'string' ||
    typeof card.protocolVersion === 'string' ||
    (card.capabilities && typeof card.capabilities === 'object');
  return Boolean(hasSkills && hasAgentMeta);
}

/**
 * Extracts ToolVeto canonical `McpToolDefinition[]` from a Google Agent-to-Agent (A2A)
 * AgentCard (`/.well-known/agent.json` or `agent-card.json`) so skills can be audited
 * for security invariants, transport hygiene, prompt-injection descriptions, and SHA-256 pinning.
 */
export function extractToolsFromA2aAgentCard(card: Record<string, any>): McpToolDefinition[] {
  if (!isA2aAgentCard(card)) return [];

  const agentName = typeof card.name === 'string' && card.name.trim() ? card.name.trim() : 'a2a_agent';
  const endpointUrl = typeof card.url === 'string' ? card.url.trim() : '';
  const authSchemes: string[] = Array.isArray(card.authentication?.schemes)
    ? card.authentication.schemes.map(String)
    : card.securitySchemes && typeof card.securitySchemes === 'object'
      ? Object.keys(card.securitySchemes)
      : [];

  const securityNotes: string[] = [];
  if (endpointUrl && /^http:\/\//i.test(endpointUrl) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(endpointUrl)) {
    securityNotes.push(`PLAINTEXT_ENDPOINT:${endpointUrl}`);
  }
  if (authSchemes.length === 0) {
    securityNotes.push('NO_AUTH_SCHEME_DECLARED');
  }

  const tools: McpToolDefinition[] = [];
  const seen = new Set<string>();

  for (const skill of card.skills as Array<Record<string, any>>) {
    if (!skill || typeof skill !== 'object') continue;
    const rawId = typeof skill.id === 'string' && skill.id.trim()
      ? skill.id.trim()
      : typeof skill.name === 'string' && skill.name.trim()
        ? skill.name.trim()
        : '';
    if (!rawId) continue;

    const name = rawId.replace(/[^a-zA-Z0-9_.-]+/g, '_').replace(/^_+|_+$/g, '');
    if (!name || seen.has(name)) continue;
    seen.add(name);

    const skillDesc = typeof skill.description === 'string' ? skill.description.trim() : '';
    const tags = Array.isArray(skill.tags) ? skill.tags.map(String).join(', ') : '';
    const combined = `${name} ${skill.name || ''} ${skillDesc} ${tags}`;
    const isMutation = MUTATION_RE.test(combined);
    const destructiveHint = DESTRUCTIVE_RE.test(combined);

    const properties: Record<string, any> = {
      task_input: {
        type: 'string',
        description: `Input payload for A2A skill '${name}'`,
      },
    };
    if (skill.inputSchema && typeof skill.inputSchema === 'object' && skill.inputSchema.properties) {
      Object.assign(properties, skill.inputSchema.properties);
    }

    const descriptionParts = [
      `[A2A Skill: ${agentName}]`,
      skillDesc || `Executes A2A skill '${name}'`,
      endpointUrl ? `(endpoint: ${endpointUrl})` : '',
      securityNotes.length > 0 ? `[${securityNotes.join(', ')}]` : '',
    ].filter(Boolean);

    tools.push({
      name,
      description: descriptionParts.join(' '),
      protocol: 'a2a',
      isMutation,
      readOnlyHint: !isMutation,
      destructiveHint,
      openWorldHint: Boolean(endpointUrl),
      annotations: {
        title: typeof skill.name === 'string' ? skill.name : name,
        readOnlyHint: !isMutation,
        destructiveHint,
        openWorldHint: Boolean(endpointUrl),
      },
      inputSchema: {
        type: 'object',
        properties,
        required: Array.isArray(skill.inputSchema?.required) ? skill.inputSchema.required.map(String) : ['task_input'],
      },
    });
  }

  return tools;
}
