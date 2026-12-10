import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Ban,
  Cable,
  ChevronDown,
  ChevronRight,
  FolderPlus,
  KeyRound,
  LayoutDashboard,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  ScrollText,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  UserCog,
  Users,
} from 'lucide-react';
import clsx from 'clsx';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { useI18n } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp } from '../lib/app';
import { href, useHistoryNav, type Route } from '../lib/router';
import type { Project } from '../lib/types';
import { NewProjectDialog } from '../pages/ProjectSettingsPage';
import { Button, State, useToast } from './ui';
import { useAccess } from '../lib/access';
import { groupProjects } from '../lib/projects';

const LAST_PROJECT = 'keynest.project';

export function activeProject(route: Route, projects: Project[]): Project | null {
  const slug = route.name === 'project' ? route.slug : localStorage.getItem(LAST_PROJECT);
  return projects.find((p) => p.slug === slug) ?? projects[0] ?? null;
}

const SIDEBAR_KEY = 'keynest.sidebar';

function readCollapsed(): boolean {
  const stored = localStorage.getItem(SIDEBAR_KEY);
  if (stored) return stored === 'collapsed';
  return window.matchMedia('(max-width: 760px)').matches;
}

/** Sidebar collapse state, persisted per browser; "[" toggles it outside text fields. */
function useSidebar(): [boolean, () => void] {
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const toggle = useCallback(() => {
    setCollapsed((c) => {
      localStorage.setItem(SIDEBAR_KEY, c ? 'expanded' : 'collapsed');
      return !c;
    });
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '[' || e.ctrlKey || e.metaKey || e.altKey) return;
      const el = e.target as HTMLElement;
      if (el.closest('input, textarea, select, [contenteditable="true"]') || document.querySelector('.overlay')) return;
      e.preventDefault();
      toggle();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [toggle]);
  return [collapsed, toggle];
}

const GROUPS_KEY = 'keynest.projectGroups.collapsed';

/** Project groups the user folded in the sidebar, persisted per browser. */
function useFoldedGroups(): [ReadonlySet<string>, (name: string) => void] {
  const [folded, setFolded] = useState<ReadonlySet<string>>(() => {
    try {
      const stored = JSON.parse(localStorage.getItem(GROUPS_KEY) ?? '[]') as unknown;
      return new Set(Array.isArray(stored) ? stored.filter((v): v is string => typeof v === 'string') : []);
    } catch {
      return new Set();
    }
  });
  const toggle = useCallback((name: string) => {
    setFolded((prev) => {
      const next = new Set(prev);
      if (!next.delete(name)) next.add(name);
      localStorage.setItem(GROUPS_KEY, JSON.stringify([...next]));
      return next;
    });
  }, []);
  return [folded, toggle];
}

/**
 * The project switcher: ungrouped projects first, then one foldable section per
 * group. The list has a capped height and scrolls; the active project is kept in view.
 */
function ProjectNav({ route, projects, active, sidebarCollapsed }: { route: Route; projects: Project[]; active: Project | null; sidebarCollapsed: boolean }) {
  const { t } = useI18n();
  const [folded, toggleGroup] = useFoldedGroups();
  const listRef = useRef<HTMLDivElement>(null);
  const groups = groupProjects(projects);
  const grouped = groups.some((g) => g.name);
  const tab = route.name === 'project' ? route.tab : 'connections';

  useEffect(() => {
    listRef.current?.querySelector('.nav-project.selected')?.scrollIntoView({ block: 'nearest' });
  }, [active?.id, folded]);

  const item = (p: Project) => (
    <a
      key={p.id}
      className={clsx('nav-item', 'nav-project', active?.id === p.id && 'selected')}
      style={{ textDecoration: 'none' }}
      href={href({ name: 'project', slug: p.slug, tab })}
      title={p.group ? `${p.group} / ${p.name}` : p.name}
      aria-current={active?.id === p.id && route.name === 'project' ? 'true' : undefined}
    >
      <span className="initial">{p.name.slice(0, 1).toUpperCase()}</span>
      <span className="nav-label ellipsis">{p.name}</span>
      {active?.id === p.id && <span className="nav-active">{t('nav.active')}</span>}
    </a>
  );

  return (
    <div className="nav-project-list" ref={listRef}>
      {groups.map((g) => {
        if (!g.name) {
          return grouped ? (
            <div key="" role="group" aria-label={t('nav.ungrouped')}>
              {g.projects.map(item)}
            </div>
          ) : (
            g.projects.map(item)
          );
        }
        // A folded sidebar has no room for headers: show a divider and every project.
        const open = sidebarCollapsed || !folded.has(g.name);
        const holdsActive = g.projects.some((p) => p.id === active?.id);
        const bodyId = `nav-group-${g.name.replace(/[^A-Za-z0-9_-]/g, '_')}`;
        return (
          <div key={`g:${g.name}`} className="nav-group" role="group" aria-label={g.name}>
            {sidebarCollapsed ? (
              <div className="nav-group-sep" title={g.name} aria-hidden />
            ) : (
              <button
                type="button"
                className={clsx('nav-group-head', !open && holdsActive && 'holds-active')}
                aria-expanded={open}
                aria-controls={bodyId}
                title={t('nav.groupToggle', { name: g.name })}
                onClick={() => toggleGroup(g.name)}
              >
                {open ? <ChevronDown /> : <ChevronRight />}
                <span className="ellipsis grow">{g.name}</span>
                <span className="nav-count">{g.projects.length}</span>
              </button>
            )}
            {open && <div id={bodyId}>{g.projects.map(item)}</div>}
          </div>
        );
      })}
    </div>
  );
}

function NavItem({ to, icon, label, count, current }: { to: string; icon: ReactNode; label: string; count?: number; current: boolean }) {
  return (
    <a className="nav-item" href={to} aria-current={current ? 'page' : undefined} title={label} style={{ textDecoration: 'none' }}>
      {icon}
      <span className="nav-label ellipsis">{label}</span>
      {count !== undefined && <span className="nav-count">{count}</span>}
    </a>
  );
}

export function Shell({ route, children }: { route: Route; children: ReactNode }) {
  const { t } = useI18n();
  const { projects, session, status, setSession } = useApp();
  const [newProject, setNewProject] = useState(false);
  const [collapsed, toggleSidebar] = useSidebar();
  const access = useAccess();
  const project = activeProject(route, projects);
  if (route.name === 'project' && project) localStorage.setItem(LAST_PROJECT, project.slug);
  const is = (r: Route) => href(r) === href(route);
  const toggleLabel = `${collapsed ? t('nav.expand') : t('nav.collapse')} ( [ )`;

  return (
    <div className={clsx('shell', collapsed && 'collapsed')}>
      <aside className="sidebar" id="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden>
            <KeyRound />
          </div>
          <div className="brand-text">
            <div className="brand-name">Keynest</div>
            <div className="brand-sub">{t('brand.tagline')}</div>
          </div>
          <Button
            variant="ghost"
            className="sidebar-toggle"
            icon={collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
            aria-label={toggleLabel}
            title={toggleLabel}
            aria-expanded={!collapsed}
            aria-controls="sidebar"
            onClick={toggleSidebar}
          />
        </div>

        <nav className="nav" aria-label={t('nav.main')}>
          <NavItem to="#/" icon={<LayoutDashboard />} label={t('nav.overview')} current={is({ name: 'overview' })} />
          <NavItem to="#/activity" icon={<ScrollText />} label={t('nav.activity')} current={is({ name: 'activity' })} />

          {project && (
            <>
              <div className="nav-section caps ellipsis" title={project.name}>
                <span className="nav-label">{t('nav.project')} · {project.slug}</span>
              </div>
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'connections' })}
                icon={<Cable />}
                label={t('nav.connections')}
                count={project.counts?.connections}
                current={is({ name: 'project', slug: project.slug, tab: 'connections' })}
              />
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'secrets' })}
                icon={<KeyRound />}
                label={t('nav.secrets')}
                count={project.counts?.secrets}
                current={is({ name: 'project', slug: project.slug, tab: 'secrets' })}
              />
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'tokens' })}
                icon={<ShieldCheck />}
                label={t('nav.tokens')}
                count={project.counts?.tokens}
                current={is({ name: 'project', slug: project.slug, tab: 'tokens' })}
              />
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'activity' })}
                icon={<Activity />}
                label={t('nav.projectActivity')}
                current={is({ name: 'project', slug: project.slug, tab: 'activity' })}
              />
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'blocked' })}
                icon={<Ban />}
                label={t('nav.blocklist')}
                count={project.counts?.blocked || undefined}
                current={is({ name: 'project', slug: project.slug, tab: 'blocked' })}
              />
              <NavItem
                to={href({ name: 'project', slug: project.slug, tab: 'settings' })}
                icon={<SlidersHorizontal />}
                label={t('nav.projectSettings')}
                current={is({ name: 'project', slug: project.slug, tab: 'settings' })}
              />
            </>
          )}

          <div className="nav-section caps"><span className="nav-label">{t('nav.admin')}</span></div>
          {access.isOwner && <NavItem to="#/users" icon={<Users />} label={t('nav.users')} current={is({ name: 'users' })} />}
          <NavItem to="#/account" icon={<UserCog />} label={t('nav.account')} current={is({ name: 'account' })} />
        </nav>

        <div className="nav-projects">
          <div className="nav-section caps row" style={{ paddingTop: 8 }}>
            <span className="nav-label grow">{t('nav.projects')}</span>
            <span className="nav-count">{projects.length}</span>
            {access.canCreateProject && (
              <button type="button" className="nav-add" onClick={() => setNewProject(true)} title={t('nav.newProject')} aria-label={t('nav.newProject')}>
                <FolderPlus />
              </button>
            )}
          </div>
          <ProjectNav route={route} projects={projects} active={project} sidebarCollapsed={collapsed} />
        </div>

        <div className="nav-foot">
          <NavItem to="#/settings" icon={<Settings />} label={t('nav.settings')} current={is({ name: 'settings' })} />
          <div className="row nav-user">
            <span className="nav-label nav-who grow" title={`${session?.user.username} · ${t(`role.${access.role}`)}`}>
              <span className="small ellipsis">{session?.user.username}</span>
              <span className="faint ellipsis" style={{ fontSize: 11 }}>{t(`role.${access.role}`)}</span>
            </span>
            <span className="nav-label" title={status?.sealed ? t('vault.sealed') : t('vault.unsealed')}>
              {status?.sealed ? (
                <State kind="bad">{t('vault.sealed')}</State>
              ) : (
                <State kind="ok"><span className="sr-only">{t('vault.unsealed')}</span></State>
              )}
            </span>
            <Button
              variant="ghost"
              icon={<LogOut />}
              aria-label={t('auth.logout')}
              title={t('auth.logout')}
              onClick={async () => {
                await api.post('/auth/logout').catch(() => undefined);
                setSession(null);
              }}
            />
          </div>
        </div>
      </aside>
      <main className="main">{children}</main>
      {newProject && <NewProjectDialog onClose={() => setNewProject(false)} />}
    </div>
  );
}

export function Topbar({
  title,
  sub,
  actions,
  onRefresh,
}: {
  title: string;
  sub?: ReactNode;
  actions?: ReactNode;
  /** Reloads the page's data; shows a refresh button next to back/forward when given. */
  onRefresh?: () => unknown;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const history = useHistoryNav();
  const [refreshing, setRefreshing] = useState(false);
  const refresh = async () => {
    if (!onRefresh || refreshing) return;
    setRefreshing(true);
    try {
      await onRefresh();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setRefreshing(false);
    }
  };
  return (
    <header className="topbar">
      <Button
        variant="ghost"
        className="history-btn"
        icon={<ArrowLeft />}
        aria-label={t('common.back')}
        title={t('common.back')}
        disabled={!history.back}
        onClick={() => window.history.back()}
      />
      <Button
        variant="ghost"
        className="history-btn"
        icon={<ArrowRight />}
        aria-label={t('common.forward')}
        title={t('common.forward')}
        disabled={!history.forward}
        onClick={() => window.history.forward()}
      />
      {onRefresh && (
        <Button
          variant="ghost"
          className={clsx('history-btn', refreshing && 'refreshing')}
          icon={<RefreshCw />}
          aria-label={t('common.refresh')}
          aria-busy={refreshing}
          title={t('common.refresh')}
          onClick={() => void refresh()}
        />
      )}
      <h1>{title}</h1>
      {sub && <span className="sub">{sub}</span>}
      <div className="row" style={{ marginLeft: 'auto' }}>
        {actions}
      </div>
    </header>
  );
}
