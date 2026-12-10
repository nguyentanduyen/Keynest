import { useEffect, useState } from 'react';

/**
 * Minimal hash router. Routes:
 *   #/                         overview
 *   #/activity                 global activity log
 *   #/users  #/account  #/settings
 *   #/p/:slug/:tab             project pages (connections | secrets | tokens | activity | blocked | settings)
 */
export type Route =
  | { name: 'overview' }
  | { name: 'activity' }
  | { name: 'users' }
  | { name: 'account' }
  | { name: 'settings' }
  | { name: 'project'; slug: string; tab: ProjectTab };

export type ProjectTab = 'connections' | 'secrets' | 'tokens' | 'activity' | 'blocked' | 'settings';
const TABS: ProjectTab[] = ['connections', 'secrets', 'tokens', 'activity', 'blocked', 'settings'];

export function parseHash(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('?')[0]!.split('/').filter(Boolean);
  const [first, second, third] = parts;
  if (first === 'p' && second) {
    const tab = (TABS as string[]).includes(third ?? '') ? (third as ProjectTab) : 'connections';
    return { name: 'project', slug: decodeURIComponent(second), tab };
  }
  if (first === 'activity' || first === 'users' || first === 'account' || first === 'settings') return { name: first };
  return { name: 'overview' };
}

export function href(route: Route): string {
  switch (route.name) {
    case 'overview':
      return '#/';
    case 'project':
      return `#/p/${encodeURIComponent(route.slug)}/${route.tab}`;
    default:
      return `#/${route.name}`;
  }
}

export function navigate(route: Route): void {
  window.location.hash = href(route);
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return route;
}

/** The slice of the Navigation API used here (not in every lib.dom yet). */
interface NavigationLike extends EventTarget {
  canGoBack: boolean;
  canGoForward: boolean;
}

const HIST_MAX = 'keynest.histMax';

/**
 * Fallback for browsers without the Navigation API: stamp each history entry with
 * its position so back/forward availability can be known. A new entry (state
 * without an index) sits one past the current one and cuts off the forward stack.
 */
let histIdx = -1;
function stampHistory(): { back: boolean; forward: boolean } {
  const state = (window.history.state ?? {}) as { keynestIdx?: number };
  if (typeof state.keynestIdx === 'number') {
    histIdx = state.keynestIdx;
  } else {
    histIdx += 1;
    window.history.replaceState({ ...state, keynestIdx: histIdx }, '');
    sessionStorage.setItem(HIST_MAX, String(histIdx));
  }
  const max = Number(sessionStorage.getItem(HIST_MAX) ?? histIdx);
  return { back: histIdx > 0, forward: histIdx < max };
}

/** Whether the browser's back / forward buttons would stay inside the app. */
export function useHistoryNav(): { back: boolean; forward: boolean } {
  const nav = (window as unknown as { navigation?: NavigationLike }).navigation;
  const read = () => (nav ? { back: nav.canGoBack, forward: nav.canGoForward } : stampHistory());
  const [state, setState] = useState(read);
  useEffect(() => {
    const update = () => setState(read());
    if (nav) {
      nav.addEventListener('currententrychange', update);
      return () => nav.removeEventListener('currententrychange', update);
    }
    window.addEventListener('popstate', update);
    window.addEventListener('hashchange', update);
    return () => {
      window.removeEventListener('popstate', update);
      window.removeEventListener('hashchange', update);
    };
  }, []);
  return state;
}
