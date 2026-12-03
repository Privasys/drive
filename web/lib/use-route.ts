'use client';

import { useCallback, useEffect, useState } from 'react';
import { formatRoute, parseRoute, type Route } from './route';

/** Set on every entry this page adds to the browser's history: there is an
 * entry of ours before it, so "close" can be the browser's own back. */
const ADDED = 'drvAdded';

/**
 * The page's place in Drive, kept in its address. `go` adds an entry to the
 * browser's history (or replaces the current one); `leave` closes what is
 * open: the browser's back when this page opened it, so back and close end
 * in the same place, else `fallback` (the address was opened directly).
 */
export function useRoute(): {
    route: Route | null;
    go: (r: Route, opts?: { replace?: boolean }) => void;
    leave: (fallback: Route) => void;
} {
    const [route, setRoute] = useState<Route | null>(() =>
        typeof window === 'undefined' ? null : parseRoute(window.location.hash)
    );

    useEffect(() => {
        const read = () => setRoute(parseRoute(window.location.hash));
        window.addEventListener('popstate', read);
        window.addEventListener('hashchange', read);
        return () => {
            window.removeEventListener('popstate', read);
            window.removeEventListener('hashchange', read);
        };
    }, []);

    const go = useCallback((r: Route, opts?: { replace?: boolean }) => {
        const hash = formatRoute(r);
        const url = window.location.pathname + window.location.search + hash;
        if (opts?.replace) window.history.replaceState(window.history.state, '', url);
        else if (hash !== window.location.hash) window.history.pushState({ [ADDED]: true }, '', url);
        setRoute(parseRoute(hash));
    }, []);

    const leave = useCallback(
        (fallback: Route) => {
            const state = window.history.state as Record<string, unknown> | null;
            if (state?.[ADDED]) window.history.back();
            else go(fallback, { replace: true });
        },
        [go]
    );

    return { route, go, leave };
}
