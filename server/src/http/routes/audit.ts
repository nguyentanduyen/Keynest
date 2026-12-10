import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppContext } from '../../context.js';
import { TEMPLATES } from '../../templates.js';
import type { Guards } from '../adminApp.js';
import { parseBody } from '../common.js';
import { projectScope } from '../authz.js';
import { notFound } from '../../util/errors.js';

const querySchema = z.object({
  projectId: z.string().max(64).optional(),
  before: z.coerce.number().int().positive().optional(),
  limit: z.coerce.number().int().min(1).max(500).optional(),
  action: z.string().max(64).optional(),
  actorType: z.enum(['user', 'agent', 'system']).optional(),
});

export function registerAuditRoutes(api: FastifyInstance, ctx: AppContext, guards: Guards): void {
  api.get('/audit', { preHandler: guards.user }, async (request) => {
    const query = parseBody(querySchema, request.query);
    const scope = projectScope(guards.session(request).user);
    if (query.projectId && scope && !scope.includes(query.projectId)) return { entries: [] };
    const rows = ctx.audit.list({ ...query, projectIds: scope });
    return {
      entries: rows.map((r) => ({
        id: r.id,
        ts: r.ts,
        actorType: r.actor_type,
        actorId: r.actor_id,
        actorName: r.actor_name,
        projectId: r.project_id,
        action: r.action,
        target: r.target,
        outcome: r.outcome,
        detail: r.detail ? (JSON.parse(r.detail) as unknown) : null,
        ip: r.ip,
      })),
    };
  });

  api.get('/audit/verify', { preHandler: guards.user }, async () => ctx.audit.verify());

  /** Aggregated agent traffic for the dashboard (from the audit rollups; metadata only). */
  api.get('/stats', { preHandler: guards.user }, async (request) => {
    const query = parseBody(
      z.object({ days: z.coerce.number().int().min(1).max(365).default(30), projectId: z.string().max(64).optional() }),
      request.query,
    );
    const scope = projectScope(guards.session(request).user);
    if (query.projectId && scope && !scope.includes(query.projectId)) throw notFound('Project not found');
    const summary = ctx.audit.stats({ days: query.days, now: Date.now(), scope, projectId: query.projectId });

    const projects = ctx.vault.listProjects().filter((p) => !scope || scope.includes(p.id));
    const projectName = new Map(projects.map((p) => [p.id, p.slug]));

    return {
      range: summary.range,
      inventory: query.projectId
        ? projects.filter((p) => p.id === query.projectId).map((p) => ({ projects: 1, ...p.counts }))[0] ?? null
        : projects.reduce(
            (acc, p) => ({
              projects: acc.projects + 1,
              secrets: acc.secrets + (p.counts?.secrets ?? 0),
              connections: acc.connections + (p.counts?.connections ?? 0),
              tokens: acc.tokens + (p.counts?.tokens ?? 0),
            }),
            { projects: 0, secrets: 0, connections: 0, tokens: 0 },
          ),
      totals: summary.totals,
      last24h: summary.last24h,
      perDay: summary.perDay,
      byConnection: summary.byConnection.map((c) => ({ ...c, project: projectName.get(c.projectId) ?? null })),
      byAgent: summary.byAgent,
      byProject: summary.byProject.map((p) => ({ ...p, slug: projectName.get(p.id) ?? p.id })),
    };
  });

  api.get('/templates', { preHandler: guards.user }, async () => ({ templates: TEMPLATES }));
}
