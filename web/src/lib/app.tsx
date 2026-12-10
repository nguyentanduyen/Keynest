import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, onSessionProblem, setCsrfToken } from './api';
import type { Project, Session, Status } from './types';

/** Global app state: server status, the signed-in session and the project list. */
interface AppState {
  status: Status | null;
  session: Session | null;
  projects: Project[];
  refreshStatus: () => Promise<Status>;
  refreshProjects: () => Promise<void>;
  setSession: (session: Session | null) => void;
  proxyBase: string;
}

const Ctx = createContext<AppState | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [session, setSessionState] = useState<Session | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);

  const setSession = useCallback((s: Session | null) => {
    setCsrfToken(s?.csrfToken ?? '');
    setSessionState(s);
  }, []);

  const refreshStatus = useCallback(async () => {
    const s = await api.get<Status>('/status');
    setStatus(s);
    return s;
  }, []);

  const refreshProjects = useCallback(async () => {
    const res = await api.get<{ projects: Project[] }>('/projects');
    setProjects(res.projects);
  }, []);

  useEffect(() => {
    void (async () => {
      const s = await refreshStatus();
      if (!s.sealed && !s.needsSetup) {
        try {
          setSession(await api.get<Session>('/auth/session'));
        } catch {
          setSession(null);
        }
      }
    })();
  }, [refreshStatus, setSession]);

  useEffect(() => {
    if (session) void refreshProjects();
  }, [session, refreshProjects]);

  useEffect(
    () =>
      onSessionProblem((err) => {
        if (err.code === 'sealed') void refreshStatus();
        setSession(null);
      }),
    [refreshStatus, setSession],
  );

  const proxyBase = useMemo(() => {
    if (status?.proxy.publicUrl) return status.proxy.publicUrl;
    const protocol = status?.proxy.tls ? 'https:' : 'http:';
    return `${protocol}//${window.location.hostname}:${status?.proxy.port ?? 9443}`;
  }, [status]);

  const value = useMemo<AppState>(
    () => ({ status, session, projects, refreshStatus, refreshProjects, setSession, proxyBase }),
    [status, session, projects, refreshStatus, refreshProjects, setSession, proxyBase],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp(): AppState {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}

/** Loads data with a refresh function; keeps the last value while reloading. */
export function useLoad<T>(loader: () => Promise<T>, deps: unknown[]): { data: T | null; error: unknown; loading: boolean; reload: () => Promise<void> } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const load = useCallback(loader, deps);
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setData(await load());
      setError(null);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [load]);
  useEffect(() => {
    void reload();
  }, [reload]);
  return { data, error, loading, reload };
}
