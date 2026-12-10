import type { IncomingHttpHeaders } from 'node:http';
import type { AppContext } from '../context.js';
import type { ResolvedToken } from '../services/agentTokens.js';
import { ipAllowed } from '../services/agentTokens.js';
import type { ProjectRow } from '../services/vault.js';
import { HttpError } from '../util/errors.js';

export interface AgentContext {
  token: ResolvedToken;
  project: ProjectRow;
  ip: string;
}

/**
 * Reads the Keynest token from `X-Keynest-Token`, `Authorization: Bearer kn_…` or HTTP Basic
 * with the token as password (what git sends from a credential helper; the username is ignored).
 */
export function extractAgentToken(headers: IncomingHttpHeaders): string | null {
  const explicit = headers['x-keynest-token'];
  if (typeof explicit === 'string' && explicit) return explicit.trim();
  const auth = headers.authorization;
  if (typeof auth === 'string') {
    const bearer = /^Bearer\s+(\S+)$/i.exec(auth.trim());
    if (bearer) return bearer[1]!;
    const basic = /^Basic\s+([A-Za-z0-9+/=]{1,1024})$/i.exec(auth.trim());
    if (basic) {
      const decoded = Buffer.from(basic[1]!, 'base64').toString('utf8');
      const colon = decoded.indexOf(':');
      const password = colon === -1 ? '' : decoded.slice(colon + 1);
      const user = colon === -1 ? decoded : decoded.slice(0, colon);
      // `https://kn_…@host/…` puts the token in the username with an empty password.
      const token = (password || user).trim();
      if (token) return token;
    }
  }
  return null;
}

/**
 * Authenticates an agent for a project. Every failure returns the same generic
 * message so callers cannot probe which projects or tokens exist.
 */
export function authenticateAgent(ctx: AppContext, headers: IncomingHttpHeaders, projectSlug: string, ip: string): AgentContext {
  if (ctx.keyring.sealed) throw new HttpError(503, 'Keynest is sealed', 'sealed');
  const presented = extractAgentToken(headers);
  const fail = (reason: string, tokenId?: string, projectId?: string): never => {
    if (!ctx.limits.agentFailures.take(ip)) {
      throw new HttpError(429, 'Too many failed authentication attempts', 'rate_limited');
    }
    ctx.audit.record({
      actorType: 'agent',
      actorId: tokenId ?? null,
      projectId: projectId ?? null,
      action: 'agent.auth',
      target: projectSlug.slice(0, 64),
      outcome: 'denied',
      detail: { reason },
      ip,
    });
    throw new HttpError(401, 'Invalid or missing Keynest token', 'unauthorized');
  };

  if (!presented) return fail('missing token');
  const token = ctx.tokens.resolve(presented);
  if (!token) return fail('unknown, revoked or expired token');
  const project = ctx.vault.findProjectBySlug(projectSlug);
  if (!project || project.id !== token.projectId) return fail('token not valid for this project', token.id, token.projectId);
  if (!ipAllowed(token.allowList, ip)) return fail(`source IP ${ip} not in allowlist`, token.id, token.projectId);

  const perMinute = token.config.rateLimitPerMinute;
  if (!ctx.limits.agentRequests.take(`token:${token.id}`, perMinute, perMinute / 60_000)) {
    throw new HttpError(429, 'Rate limit exceeded for this token', 'rate_limited');
  }
  ctx.tokens.touch(token.id, ip);
  return { token, project, ip };
}
