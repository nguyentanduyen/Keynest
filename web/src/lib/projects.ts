import type { Project } from './types';

export interface ProjectGroup {
  /** Group label; '' holds the ungrouped projects. */
  name: string;
  projects: Project[];
}

/** Ungrouped projects first, then groups in alphabetical order; project order is kept. */
export function groupProjects(projects: Project[]): ProjectGroup[] {
  const byName = new Map<string, Project[]>();
  for (const p of projects) {
    const name = p.group?.trim() ?? '';
    const list = byName.get(name);
    if (list) list.push(p);
    else byName.set(name, [p]);
  }
  return [...byName.entries()]
    .sort(([a], [b]) => (a === '' ? -1 : b === '' ? 1 : a.localeCompare(b, undefined, { sensitivity: 'base' })))
    .map(([name, list]) => ({ name, projects: list }));
}

/** Distinct non-empty group names, sorted, for suggestions. */
export function groupNames(projects: Project[]): string[] {
  return groupProjects(projects)
    .map((g) => g.name)
    .filter(Boolean);
}
