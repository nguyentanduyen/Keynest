import type { UserAccess } from '../services/users.js';
import { forbidden, notFound } from '../util/errors.js';

/**
 * Role-based access control for the admin API, applied centrally by the `user`
 * guard so a route cannot forget it. Rules are matched against the route
 * pattern (e.g. "/api/projects/:pid/secrets"); anything not listed is
 * owner-only for writes and allowed for reads.
 */

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function canAccessProject(user: UserAccess, projectId: string): boolean {
  return user.role === 'owner' || user.projects === null || user.projects.includes(projectId);
}

/** Project ids a user is limited to, or null when they can see every project. */
export function projectScope(user: UserAccess): string[] | null {
  return user.role === 'owner' ? null : user.projects;
}

export function authorize(user: UserAccess, method: string, route: string, params: unknown): void {
  if (user.role === 'owner') return;
  const write = !SAFE.has(method.toUpperCase());

  // Everyone manages their own account and session.
  if (route.startsWith('/api/account/') || route.startsWith('/api/auth/')) return;

  // Users, sealing and the master key are owner business.
  if (route.startsWith('/api/users') || route === '/api/seal' || route.startsWith('/api/vault/')) {
    throw forbidden('Only owners can do this');
  }

  if (route.startsWith('/api/projects/:pid')) {
    const pid = (params as { pid?: string } | undefined)?.pid ?? '';
    // 404, not 403, so scoped users cannot probe which project ids exist.
    if (!canAccessProject(user, pid)) throw notFound('Project not found');
    if (write && user.role !== 'admin') throw forbidden('Your role is read-only');
    return;
  }

  if (route === '/api/projects' && write) {
    if (user.role !== 'admin' || user.projects !== null) throw forbidden('Only owners and admins with access to all projects can create projects');
    return;
  }

  if (write) throw forbidden('Your role is read-only');
}
