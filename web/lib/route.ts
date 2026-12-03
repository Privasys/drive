// Where in Drive the page is, as its address says it. It is what the browser's
// back and forward move through, what a reload restores, and how a
// notification or the wallet opens Drive at one place:
//   #files[/<drive>[/<item>]]                a folder, a previewed file, or a
//                                            workspace snapshot
//   #shared[/<drive>/<shared item>[/<item>]] an item shared with me (it lives
//                                            in the sharer's drive), and the
//                                            folder or file open inside it
//   #requests[/<drive>], and likewise graph, apps, app-folders, insights,
//   members and security
// Ids only, never a name: an address is kept in the browser's history. And a
// fragment, which the browser sends to no server.
// Anything malformed is ignored rather than half applied.

export const VIEWS = [
    'files',
    'shared',
    'requests',
    'graph',
    'apps',
    'app-folders',
    'insights',
    'members',
    'security'
] as const;
export type View = (typeof VIEWS)[number];

export interface Route {
    view: View;
    /** The drive shown; for `shared`, the sharer's drive. */
    driveID?: string;
    /** files: the open item. shared: the item that was shared. */
    nodeID?: string;
    /** shared: the item open inside the shared folder. */
    insideID?: string;
}

const ID = /^[A-Za-z0-9-]{1,64}$/;

export function parseRoute(hash: string): Route | null {
    const [v, ...ids] = hash.replace(/^#\/?/, '').split('/');
    const view = VIEWS.find((x) => x === v);
    if (!view || ids.some((x) => !ID.test(x))) return null;
    const [driveID, nodeID, insideID] = ids;
    const most = view === 'files' ? 2 : view === 'shared' ? 3 : 1;
    if (ids.length > most || (view === 'shared' && ids.length === 1)) return null;
    return {
        view,
        ...(driveID ? { driveID } : {}),
        ...(nodeID ? { nodeID } : {}),
        ...(insideID ? { insideID } : {})
    };
}

export function formatRoute(r: Route): string {
    const ids = [r.driveID, r.nodeID, r.insideID];
    const end = ids.findIndex((x) => !x);
    return '#' + [r.view, ...(end < 0 ? ids : ids.slice(0, end))].join('/');
}
