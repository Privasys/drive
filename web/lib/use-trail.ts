'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import type { AppChannel } from '@privasys/auth';
import { DriveError, getNodePath, type DriveNode } from './drive-api';

const ROOT: DriveNode[] = [];
const GONE = 'This item is no longer here, or you can no longer open it.';

/**
 * The items from the top of a drive (or of a shared folder, `rootID`) down to
 * `nodeID`, itself included: empty at the top, null while it is looked up. An
 * item opened from a listing is known at once (`remember`); one named only by
 * the address, after a reload or from a bookmark, is asked of Drive.
 */
export function useTrail(
    session: AppChannel,
    tenantID: string,
    nodeID: string | undefined,
    rootID?: string
): {
    trail: DriveNode[] | null;
    /** Why the item the address names could not be opened, to show. */
    problem: string | null;
    remember: (trail: DriveNode[]) => void;
    /** Drop what is known, after a move or a deletion. */
    forget: () => void;
} {
    const known = useRef(new Map<string, DriveNode[]>());
    const [state, setState] = useState<{ trail: DriveNode[] | null; problem: string | null }>({
        trail: nodeID && nodeID !== rootID ? null : ROOT,
        problem: null
    });

    const remember = useCallback((trail: DriveNode[]) => {
        trail.forEach((n, i) => known.current.set(n.id, trail.slice(0, i + 1)));
    }, []);
    const forget = useCallback(() => known.current.clear(), []);

    useEffect(() => {
        if (!nodeID || nodeID === rootID) {
            setState({ trail: ROOT, problem: null });
            return;
        }
        const have = known.current.get(nodeID);
        if (have) {
            setState({ trail: have, problem: null });
            return;
        }
        let live = true;
        setState({ trail: null, problem: null });
        getNodePath(session, tenantID, nodeID)
            .then((full) => {
                if (!live) return;
                const at = rootID ? full.findIndex((n) => n.id === rootID) : -1;
                if (full.length === 0 || (rootID && at < 0)) throw new DriveError(404, GONE);
                const trail = full.slice(at + 1);
                remember(trail);
                setState({ trail, problem: null });
            })
            .catch((e: unknown) => {
                if (!live) return;
                const gone = e instanceof DriveError && (e.status === 403 || e.status === 404);
                setState({ trail: ROOT, problem: gone ? GONE : 'Could not open this address. Reload the page to retry.' });
            });
        return () => {
            live = false;
        };
    }, [session, tenantID, nodeID, rootID, remember]);

    return { ...state, remember, forget };
}
