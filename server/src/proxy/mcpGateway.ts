import type { IncomingMessage, ServerResponse } from 'node:http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema, McpError, type CallToolResult, type Tool } from '@modelcontextprotocol/sdk/types.js';
import type { AppContext } from '../context.js';
import { HTTP_METHODS, type Connection, type HttpConnection, type McpConnection } from '../services/connections.js';
import type { AgentContext } from './agentAuth.js';
import { describeError, forwardHttp, ProxyError } from './httpForward.js';
import { isToolAllowed, tokenAllowsConnection } from './policy.js';

const SEPARATOR = '__';
const BUILTIN = 'keynest';
const MAX_TEXT_RESPONSE = 200 * 1024;

function scopedConnections(ctx: AppContext, agent: AgentContext): Connection[] {
  return ctx.connections
    .list(agent.project.id)
    .filter((c) => c.enabled && tokenAllowsConnection(agent.token.config.connections, c.slug));
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: message }], isError: true };
}

function builtinTools(httpConns: HttpConnection[]): Tool[] {
  if (httpConns.length === 0) return [];
  const slugs = httpConns.map((c) => c.slug);
  return [
    {
      name: `${BUILTIN}${SEPARATOR}list_apis`,
      title: 'List HTTP APIs available through Keynest',
      description:
        'Lists the HTTP APIs this token can call through keynest__http_request, with the methods and path patterns each one allows and denies (deny wins). Credentials are added by Keynest automatically.',
      inputSchema: { type: 'object', properties: {} },
      annotations: { readOnlyHint: true },
    },
    {
      name: `${BUILTIN}${SEPARATOR}http_request`,
      title: 'Call an HTTP API through Keynest',
      description:
        'Sends an HTTP request to one of the configured APIs. Do not add authentication headers: Keynest injects credentials. Only methods/paths allowed by the API policy succeed (see keynest__list_apis).',
      inputSchema: {
        type: 'object',
        properties: {
          api: { type: 'string', enum: slugs, description: 'API (connection slug) to call' },
          method: { type: 'string', enum: [...HTTP_METHODS] },
          path: { type: 'string', description: 'Path relative to the API base URL, starting with "/". May include a query string.' },
          query: { type: 'object', additionalProperties: { type: 'string' }, description: 'Extra query parameters' },
          headers: { type: 'object', additionalProperties: { type: 'string' }, description: 'Extra request headers (no auth headers)' },
          body: { description: 'Request body: a JSON value (sent as application/json) or a raw string' },
        },
        required: ['api', 'method', 'path'],
      },
    },
  ];
}

async function listTools(ctx: AppContext, agent: AgentContext): Promise<Tool[]> {
  const conns = scopedConnections(ctx, agent);
  const mcpConns = conns.filter((c): c is McpConnection => c.kind === 'mcp');
  const httpConns = conns.filter((c): c is HttpConnection => c.kind === 'http');
  const results = await Promise.allSettled(mcpConns.map((c) => ctx.mcpPool.listTools(c)));
  const tools: Tool[] = [];
  results.forEach((result, i) => {
    const conn = mcpConns[i]!;
    if (result.status === 'rejected') {
      ctx.audit.record({
        actorType: 'agent',
        actorId: agent.token.id,
        actorName: agent.token.name,
        projectId: agent.project.id,
        action: 'mcp.list_tools',
        target: conn.slug,
        outcome: 'error',
        detail: { error: describeError(result.reason).slice(0, 300) },
        ip: agent.ip,
      });
      return;
    }
    const blocked = ctx.blocklist.blockedTools(agent.project.id, conn.slug);
    for (const tool of result.value) {
      if (!isToolAllowed(conn.config.policy, tool.name) || blocked.has(tool.name)) continue;
      tools.push({
        ...tool,
        name: `${conn.slug}${SEPARATOR}${tool.name}`,
        description: `[${conn.name}] ${tool.description ?? ''}`.trim(),
      });
    }
  });
  tools.push(...builtinTools(httpConns));
  return tools;
}

async function callTool(ctx: AppContext, agent: AgentContext, name: string, args: Record<string, unknown> | undefined, signal: AbortSignal): Promise<CallToolResult> {
  const idx = name.indexOf(SEPARATOR);
  if (idx <= 0) return errorResult(`Unknown tool "${name}"`);
  const slug = name.slice(0, idx);
  const toolName = name.slice(idx + SEPARATOR.length);
  const started = Date.now();
  const audit = (outcome: 'success' | 'denied' | 'error', detail: Record<string, unknown>, target = `${slug}/${toolName}`) =>
    ctx.audit.record({
      actorType: 'agent',
      actorId: agent.token.id,
      actorName: agent.token.name,
      projectId: agent.project.id,
      action: 'mcp.tool_call',
      target,
      outcome,
      detail: { durationMs: Date.now() - started, ...detail },
      ip: agent.ip,
    });

  if (slug === BUILTIN) return callBuiltin(ctx, agent, toolName, args ?? {}, audit);

  const conn = scopedConnections(ctx, agent).find((c) => c.slug === slug);
  if (!conn || conn.kind !== 'mcp') {
    audit('denied', { reason: 'unknown connection or not in token scope' });
    return errorResult(`Unknown tool "${name}"`);
  }
  if (!isToolAllowed(conn.config.policy, toolName)) {
    audit('denied', { reason: 'tool not allowed by connection policy' });
    return errorResult(`Tool "${name}" is not allowed by the Keynest policy`);
  }
  if (ctx.blocklist.checkTool(agent.project.id, conn.slug, toolName)) {
    audit('denied', { reason: 'blocked by an administrator' });
    return errorResult(`Tool "${name}" is blocked by a Keynest administrator`);
  }
  const redactor = await ctx.mcpPool.redactorFor(conn).catch(() => null);
  try {
    const result = await ctx.mcpPool.callTool(conn, toolName, args, signal);
    audit(result.isError ? 'error' : 'success', { upstreamError: Boolean(result.isError) });
    return redactor ? redactor.json(result) : result;
  } catch (err) {
    const message = describeError(err);
    audit('error', { error: (redactor ? redactor.string(message) : '[upstream error]').slice(0, 300) });
    return errorResult(`Upstream MCP error: ${redactor ? redactor.string(message) : 'request failed'}`);
  }
}

async function callBuiltin(
  ctx: AppContext,
  agent: AgentContext,
  tool: string,
  args: Record<string, unknown>,
  audit: (outcome: 'success' | 'denied' | 'error', detail: Record<string, unknown>, target?: string) => void,
): Promise<CallToolResult> {
  const httpConns = scopedConnections(ctx, agent).filter((c): c is HttpConnection => c.kind === 'http');
  if (tool === 'list_apis') {
    const apis = httpConns.map((c) => ({
      api: c.slug,
      name: c.name,
      description: c.description,
      allowed: c.config.policy.rules.filter((r) => !r.deny).map((r) => `${r.methods.join('|')} ${r.path}`),
      denied: c.config.policy.rules.filter((r) => r.deny).map((r) => `${r.methods.join('|')} ${r.path}`),
    }));
    return { content: [{ type: 'text', text: JSON.stringify(apis, null, 2) }], structuredContent: { apis } };
  }
  if (tool !== 'http_request') return errorResult(`Unknown tool "${BUILTIN}${SEPARATOR}${tool}"`);

  const api = typeof args.api === 'string' ? args.api : '';
  const method = typeof args.method === 'string' ? args.method.toUpperCase() : '';
  let path = typeof args.path === 'string' ? args.path : '';
  const conn = httpConns.find((c) => c.slug === api);
  if (!conn) {
    audit('denied', { reason: 'unknown api or not in token scope' }, `${api}`);
    return errorResult(`Unknown API "${api}". Use keynest__list_apis to see available APIs.`);
  }
  if (!(HTTP_METHODS as readonly string[]).includes(method)) return errorResult(`Unsupported method "${method}"`);
  if (args.query && typeof args.query === 'object') {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(args.query as Record<string, unknown>)) qs.append(k, String(v));
    const s = qs.toString();
    if (s) path += (path.includes('?') ? '&' : '?') + s;
  }
  const headers: Record<string, string> = {};
  if (args.headers && typeof args.headers === 'object') {
    for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) headers[k.toLowerCase()] = String(v);
  }
  let body: Buffer | undefined;
  if (args.body !== undefined && args.body !== null) {
    if (typeof args.body === 'string') {
      body = Buffer.from(args.body, 'utf8');
    } else {
      body = Buffer.from(JSON.stringify(args.body), 'utf8');
      headers['content-type'] ??= 'application/json';
    }
  }
  const target = `${conn.slug} ${method} ${path.split('?')[0]}`;
  try {
    const res = await forwardHttp(ctx, conn, { method, rawPath: path, headers, body });
    ctx.audit.record({
      actorType: 'agent',
      actorId: agent.token.id,
      actorName: agent.token.name,
      projectId: agent.project.id,
      action: 'proxy.http',
      target,
      outcome: 'success',
      detail: { via: 'mcp', status: res.status, bytes: res.body.length },
      ip: agent.ip,
    });
    const contentType = res.headers['content-type'] ?? '';
    const textual = /json|text|xml|javascript|x-www-form-urlencoded|graphql/i.test(contentType) || contentType === '';
    let text: string;
    if (!textual) {
      text = `[binary response body omitted: ${res.body.length} bytes, content-type ${contentType}]`;
    } else {
      text = res.body.subarray(0, MAX_TEXT_RESPONSE).toString('utf8');
      if (res.body.length > MAX_TEXT_RESPONSE) text += `\n…[truncated, ${res.body.length} bytes total]`;
    }
    return {
      content: [{ type: 'text', text: `HTTP ${res.status}\ncontent-type: ${contentType || 'n/a'}\n\n${text}` }],
      isError: res.status >= 400,
    };
  } catch (err) {
    const outcome = err instanceof ProxyError ? err.outcome : 'error';
    ctx.audit.record({
      actorType: 'agent',
      actorId: agent.token.id,
      actorName: agent.token.name,
      projectId: agent.project.id,
      action: 'proxy.http',
      target,
      outcome,
      detail: { via: 'mcp', error: describeError(err).slice(0, 300) },
      ip: agent.ip,
    });
    return errorResult(describeError(err));
  }
}

/** Handles one MCP Streamable HTTP request in stateless mode (a fresh server per request). */
export async function handleMcpRequest(ctx: AppContext, agent: AgentContext, req: IncomingMessage, res: ServerResponse, body: unknown): Promise<void> {
  const server = new Server(
    { name: 'keynest', version: ctx.version, title: `Keynest · ${agent.project.name}` },
    {
      capabilities: { tools: { listChanged: false } },
      instructions:
        `Tools served by the Keynest gateway for project "${agent.project.name}". ` +
        'Tool names are "<connection>__<tool>". Credentials are injected by Keynest; never ask the user for API keys. ' +
        'Use keynest__list_apis and keynest__http_request for plain HTTP APIs when available.',
    },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await listTools(ctx, agent) }));
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    try {
      return await callTool(ctx, agent, request.params.name, request.params.arguments, extra.signal);
    } catch (err) {
      if (err instanceof McpError) throw err;
      return errorResult(`Keynest error: ${describeError(err)}`);
    }
  });

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
}
