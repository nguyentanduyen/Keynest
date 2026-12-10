import { useApp } from './app';
import type { Project } from './types';

/**
 * What the signed-in user may do, mirroring server/src/http/authz.ts. The UI
 * only hides controls; the server enforces every rule.
 */
export function useAccess() {
  const { session } = useApp();
  const role = session?.user.role ?? 'viewer';
  const scoped = role !== 'owner' && session?.user.projects != null;
  return {
    role,
    isOwner: role === 'owner',
    /** Create, edit, rotate, test and delete inside accessible projects. */
    canWrite: role === 'owner' || role === 'admin',
    canCreateProject: role === 'owner' || (role === 'admin' && !scoped),
    /** Owners, and the admin who created the project. */
    canDeleteProject: (project: Project) =>
      role === 'owner' || (role === 'admin' && !!session && project.createdBy === session.user.id),
  };
}
