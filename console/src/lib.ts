import { useCallback, useEffect, useRef, useState } from "preact/hooks";

type Listener = () => void;
const routeListeners = new Set<Listener>();

export function navigate(to: string, replace = false) {
  if (to === location.pathname + location.search) return;
  if (replace) history.replaceState(null, "", to);
  else {
    history.pushState(null, "", to);
    window.scrollTo(0, 0);
  }
  routeListeners.forEach((l) => l());
}

window.addEventListener("popstate", () => routeListeners.forEach((l) => l()));

export function useRoute() {
  const [, setTick] = useState(0);
  useEffect(() => {
    const l = () => setTick((t) => t + 1);
    routeListeners.add(l);
    return () => {
      routeListeners.delete(l);
    };
  }, []);
  return { path: location.pathname, query: new URLSearchParams(location.search) };
}

export function linkClick(e: MouseEvent, href: string) {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  navigate(href);
}

const cache = new Map<string, { data: unknown; at: number }>();

export function clearCache() {
  cache.clear();
}

export interface Resource<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  updatedAt: number | undefined;
  reload: () => Promise<void>;
  mutate: (fn: (d: T) => T) => void;
}

/** Loads `fetcher` under `key`, showing the last cached value at once while it refreshes. */
export function useResource<T>(key: string | null, fetcher: () => Promise<T>, pollMs = 0): Resource<T> {
  const cached = key ? (cache.get(key) as { data: T; at: number } | undefined) : undefined;
  const [state, setState] = useState<{ key: string | null; data: T | undefined; error: unknown; at: number | undefined }>({
    key,
    data: cached?.data,
    error: undefined,
    at: cached?.at,
  });
  const [loading, setLoading] = useState(false);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;
  const keyRef = useRef(key);
  keyRef.current = key;

  if (state.key !== key) {
    const c = key ? (cache.get(key) as { data: T; at: number } | undefined) : undefined;
    setState({ key, data: c?.data, error: undefined, at: c?.at });
  }

  const reload = useCallback(async () => {
    const k = keyRef.current;
    if (!k) return;
    setLoading(true);
    try {
      const data = await fetcherRef.current();
      const at = Date.now();
      cache.set(k, { data, at });
      if (keyRef.current === k) setState({ key: k, data, error: undefined, at });
    } catch (error) {
      if (keyRef.current === k) setState((s) => ({ ...s, error }));
    } finally {
      if (keyRef.current === k) setLoading(false);
    }
  }, []);

  useEffect(() => {
    reload();
    if (!pollMs || !key) return;
    const id = setInterval(() => {
      if (document.visibilityState === "visible") reload();
    }, pollMs);
    return () => clearInterval(id);
  }, [key, pollMs, reload]);

  const mutate = useCallback((fn: (d: T) => T) => {
    setState((s) => {
      if (s.data === undefined) return s;
      const data = fn(s.data);
      if (s.key) cache.set(s.key, { data, at: s.at ?? Date.now() });
      return { ...s, data };
    });
  }, []);

  return { data: state.data, error: state.error, loading, updatedAt: state.at, reload, mutate };
}

export function useNow(ms = 30000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

export function setQuery(params: Record<string, string | undefined>) {
  const q = new URLSearchParams(location.search);
  for (const [k, v] of Object.entries(params)) {
    if (v) q.set(k, v);
    else q.delete(k);
  }
  const s = q.toString();
  navigate(location.pathname + (s ? `?${s}` : ""), true);
}

export function readPref(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function writePref(key: string, value: string | null) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    /* preferences are a convenience only */
  }
}
