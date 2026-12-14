'use client';

// DriveProvider - owns the channel to the Drive enclave and the caller's
// personal drive (tenant). Wraps the Privasys ID auth context.
//
// A wallet sign-in approves the Drive enclave in the same tap, so its
// channel is sealed and opens silently, across reloads too; a later change
// of the enclave needs one more tap, asked for only once the person clicks
// Continue (the page never puts a request on their phone by itself). Any other sign-in reaches
// Drive directly with a token for Drive's audience, as a guest who opens
// what was shared with them and owns no drive.

import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useRef,
    useState,
    type ReactNode
} from 'react';
import { ApprovalRequiredError, type AppChannel } from '@privasys/auth';
import { useAuth } from './privasys-auth';
import { withRequest } from './channel';
import { ApprovalError, approveKey, checkKey, keyAware, type KeyState, type PendingApproval } from './drive-key';
import { isLinkPage } from './link-page';
import { IDP_ORIGIN, PLATFORM_AUDIENCE_DEFAULT } from './runtime-config';
import {
    createWorkspace,
    driveHost,
    ensurePersonalTenant,
    getMe,
    type Me,
    type Tenant
} from './drive-api';
import { fetchUserProfile, type UserProfile } from './me-api';
import { RUNTIME } from './runtime-config';

/** Best display name for the signed-in user, falling back gracefully. */
export function displayName(profile: UserProfile | null, me: Me | null): string {
    return (
        profile?.display_name ||
        profile?.name ||
        profile?.display_email ||
        profile?.email ||
        me?.email ||
        me?.sub ||
        ''
    );
}

export type DriveStatus =
    | 'signed-out'
    | 'connecting'
    | 'ready'
    | 'error'
    | 'misconfigured';

/** Shown when the runtime refuses a direct sign-in; the gate offers a new one. */
export const DIRECT_SIGN_IN_REFUSED = 'Your sign-in is not valid for Drive. Sign in again to continue.';

// The audience of a direct channel's token: this app.
const DRIVE_AUDIENCE = RUNTIME.appId ? `app:${RUNTIME.appId.replace(/-/g, '')}` : undefined;


// The enclave opens a limited number of channels a minute for one sign-in, and
// every page load takes one: a few tabs and reloads use them up. The SDK waits
// once and gives up; the page waits the minute out.
const BUSY_RETRY_MS = 10_000;
const BUSY_TRIES = 6;
export const BUSY = 'Drive was opened several times in the last minute. It opens here by itself in a moment.';

/** What the wallet is asked to approve again, in words, or null for a first approval. */
export function approvalMessage(reason: string | null): string {
    if (reason === 'workload-changed') return 'Privasys Drive was updated since you last approved it. Approve it in your Privasys Wallet to continue.';
    if (reason === 'enc-changed') return 'The platform Privasys Drive runs on was updated. Approve it in your Privasys Wallet to continue.';
    return 'Approve Privasys Drive in your Privasys Wallet to continue.';
}

/** The approval the wallet will be asked for once the person continues. */
export function approvalPrompt(reason: string | null): string {
    if (reason === 'workload-changed') return 'Privasys Drive was updated since you last approved it. Continue to approve it in your Privasys Wallet.';
    if (reason === 'enc-changed') return 'The platform Privasys Drive runs on was updated. Continue to approve it in your Privasys Wallet.';
    if (reason === 'voucher-expired') return 'Your approval of Privasys Drive has expired. Continue to approve it again in your Privasys Wallet.';
    return 'Continue to approve Privasys Drive in your Privasys Wallet.';
}

// refusalAware names the runtime's refusal of a direct sign-in: it refused the
// sign-in itself, not Drive a request, and retrying sends the same token, so
// only a new sign-in helps.
function refusalAware(ch: AppChannel): AppChannel {
    return withRequest(ch, async (method, path, body, init) => {
        const r = await ch.request(method, path, body, init);
        if (r.status === 401 && new TextDecoder().decode(r.body).includes('not valid for this app')) {
            throw new Error(DIRECT_SIGN_IN_REFUSED);
        }
        return r;
    });
}

/** The person's Drive key, and their approval of an updated Drive for it. */
export interface DriveKey {
    state: KeyState;
    /** An approval is being asked for or waited for. */
    asking: boolean;
    /** Set once the request is with the person. */
    pending: PendingApproval | null;
    error: string | null;
    /** Ask for the approval: sends one notification to the person's phone. */
    approve: () => void;
    /** Stop waiting for it. */
    cancel: () => void;
    /** Counts the times a locked key opened: what failed on it can be read again. */
    opened: number;
}

interface DriveContextValue {
    status: DriveStatus;
    error: string | null;
    /** The channel to Drive, once open. */
    session: AppChannel | null;
    /** Set while the wallet is asked to approve Drive, or while the enclave
     *  makes this page wait: the message to show. */
    approval: string | null;
    /** Drive needs the wallet's approval before it opens, and waits for the
     *  person to continue (`reconnect`): the page never asks by itself. */
    needsApproval: boolean;
    me: Me | null;
    profile: UserProfile | null;
    name: string; // best display name for the signed-in user
    tenant: Tenant | null; // the ACTIVE tenant (personal drive or a workspace)
    /** All the caller's tenants (personal + enterprise workspaces). */
    tenants: Tenant[];
    /** Switch the active tenant (workspace switcher). */
    switchTenant: (t: Tenant) => void;
    /** Create an enterprise workspace, refresh memberships, switch to it. */
    newWorkspace: (name: string) => Promise<Tenant>;
    /**
     * A share link's sign-in, inline in `el`: the link page's frame asks for
     * the minimal scope, plus the attributes the link needs, paid by its grant,
     * offered only to the wallet when only the wallet can share them.
     * Rejects when it did not complete, so the page can offer a retry.
     */
    signInInto: (
        el: HTMLElement,
        attributes?: readonly string[],
        link?: { billingGrant?: string; methods?: readonly ('wallet' | 'passkey' | 'social')[] }
    ) => Promise<void>;
    /**
     * The gate: restores the session or runs the sign-in inside `el`; the
     * drive opens once signed in. 'cancelled' when the person closed it,
     * 'error' (with `error` set) when it failed.
     */
    connectInto: (el: HTMLElement) => Promise<'ready' | 'cancelled' | 'error'>;
    /** Sign out. The page then waits to be asked, unless `again`: the person
     *  asked for a new sign-in, which starts at once. */
    signOut: (opts?: { again?: boolean }) => void;
    /**
     * True once this page has lost its session, here or in another tab. A
     * sign-in sends a push to the person's phone, so the page does not start
     * one by itself: it waits for `signInAgain`.
     */
    signedOut: boolean;
    signInAgain: () => void;
    /** Open the channel to Drive again and re-bootstrap. */
    reconnect: () => Promise<void>;
    driveKey: DriveKey;
    /**
     * The holder's own token for Drive's audience (app:<drive id>), sent in
     * X-Holder-Token where Drive needs more than the sub the sealed session
     * asserts (app folders). Never the page's platform session token: an app
     * is never given one.
     */
    holderToken: string | undefined;
}

const DriveContext = createContext<DriveContextValue>({
    status: 'signed-out',
    error: null,
    session: null,
    approval: null,
    needsApproval: false,
    me: null,
    profile: null,
    name: '',
    tenant: null,
    tenants: [],
    switchTenant: () => {},
    newWorkspace: async () => {
        throw new Error('Not connected.');
    },
    signInInto: async () => {},
    connectInto: async () => 'error' as const,
    signOut: () => {},
    signedOut: false,
    signInAgain: () => {},
    reconnect: async () => {},
    driveKey: { state: 'unknown', asking: false, pending: null, error: null, approve: () => {}, cancel: () => {}, opened: 0 },
    holderToken: undefined
});

export function useDrive(): DriveContextValue {
    return useContext(DriveContext);
}

export function DriveProvider({ children }: { children: ReactNode }) {
    const auth = useAuth();
    const host = driveHost();
    const [status, setStatus] = useState<DriveStatus>('connecting');
    const [error, setError] = useState<string | null>(null);
    const [session, setSession] = useState<AppChannel | null>(null);
    const [approval, setApproval] = useState<string | null>(null);
    const [me, setMe] = useState<Me | null>(null);
    const [profile, setProfile] = useState<UserProfile | null>(null);
    const [tenant, setTenant] = useState<Tenant | null>(null);
    // Bumped to open the channel again: a channel that signed out, or a retry.
    const [attempt, setAttempt] = useState(0);
    const connecting = useRef(false);
    const busyTries = useRef(0);
    // The next opening may ask the wallet: the person just clicked, or just
    // signed in. Every other opening is silent, so nothing reaches their phone
    // while nobody is watching.
    const asked = useRef(false);
    const [needsApproval, setNeedsApproval] = useState(false);
    const [signedOut, setSignedOut] = useState(false);
    // Whether this page has held a session that nobody here has replaced yet.
    const held = useRef(false);
    const signedIn = !!auth.session;
    const token = auth.session?.token;
    const tokenRef = useRef(token);
    useEffect(() => {
        tokenRef.current = token;
    }, [token]);
    // The session token is for the platform; Drive gets one minted for its
    // own audience, refreshed whenever the session's token changes.
    const [driveToken, setDriveToken] = useState<string | undefined>(undefined);
    useEffect(() => {
        if (!token || !DRIVE_AUDIENCE) {
            setDriveToken(undefined);
            return;
        }
        let live = true;
        auth.token(DRIVE_AUDIENCE)
            .then((t) => live && setDriveToken(t))
            .catch(() => live && setDriveToken(undefined));
        return () => {
            live = false;
        };
    }, [token, auth.token]);

    // The person's Drive key: whether it opens, and the approval that opens it.
    const [keyState, setKeyState] = useState<KeyState>('unknown');
    const [pending, setPending] = useState<PendingApproval | null>(null);
    const [keyError, setKeyError] = useState<string | null>(null);
    const [opened, setOpened] = useState(0);
    const [asking, setAsking] = useState(false);
    const approving = useRef<AbortController | null>(null);
    const ownDrive = useRef<string | undefined>(undefined);

    const stopAsking = useCallback(() => {
        approving.current?.abort();
        approving.current = null;
        setAsking(false);
        setPending(null);
    }, []);
    const keyOpened = useCallback(() => {
        stopAsking();
        setKeyError(null);
        setKeyState('open');
        setOpened((n) => n + 1);
    }, [stopAsking]);

    const bootstrap = useCallback(async (raw: AppChannel) => {
        const ch = keyAware(
            raw,
            (id) => id === ownDrive.current,
            () => setKeyState((s) => (s === 'operator' ? s : 'locked'))
        );
        // Right after a fresh wallet ceremony the sealed channel can need a
        // beat before the first request lands (the enclave-side session is
        // still settling); retry briefly instead of surfacing a scary banner
        // on first sign-in.
        let meRes!: Me, tenantRes!: Tenant | null;
        for (let n = 0; ; n++) {
            try {
                meRes = await getMe(ch);
                // A guest (no wallet) owns no drive: only what was shared
                // with them, and any workspace they were made a member of.
                tenantRes = meRes.guest ? (meRes.tenants[0] ?? null) : await ensurePersonalTenant(ch);
                break;
            } catch (e) {
                if (n >= 2) throw e;
                await new Promise((r) => setTimeout(r, 1200 * (n + 1)));
            }
        }
        setMe(meRes);
        // A key that stopped opening is said before a file is clicked. Not on
        // a link's page, which shows somebody else's drive.
        const own = [...meRes.tenants, ...(tenantRes ? [tenantRes] : [])].find((t) => t.kind === 'user');
        ownDrive.current = meRes.guest ? undefined : own?.id;
        if (ownDrive.current && !isLinkPage()) {
            checkKey(ch)
                .then((s) => setKeyState((was) => (s === 'unknown' ? was : s)))
                .catch(() => undefined);
        }
        // Default the active tenant to the personal drive, keeping a
        // previously selected workspace across reconnects.
        setTenant((cur) => {
            if (cur) {
                const still = meRes.tenants.find((t) => t.id === cur.id);
                if (still) return still;
            }
            return tenantRes;
        });
        setSession(ch);
        setStatus('ready');
        // Profile (real name) lives behind the management-service /me, not
        // the sealed identity (the relay asserts only the sub).
        if (tokenRef.current) {
            fetchUserProfile(tokenRef.current)
                .then(setProfile)
                .catch(() => {
                    /* name is a nicety; fall back to email/sub */
                });
        }
    }, []);

    // Open the channel to Drive whenever the person signs in or out, the
    // page's frame is replaced (auth.app changes), or a retry asks for it.
    // A renewal changes none of these.
    useEffect(() => {
        if (!host) {
            setStatus('misconfigured');
            setError('NEXT_PUBLIC_DRIVE_APP_HOST is not set.');
            return;
        }
        if (auth.loading) {
            setStatus('connecting');
            return;
        }
        if (!signedIn) {
            // A session that went away while no sign-in runs here.
            if (held.current && !connecting.current) setSignedOut(true);
            held.current = false;
            setStatus('signed-out');
            setSession(null);
            setApproval(null);
            setNeedsApproval(false);
            setMe(null);
            setTenant(null);
            ownDrive.current = undefined;
            stopAsking();
            setKeyError(null);
            setKeyState('unknown');
            return;
        }
        held.current = true;
        setSignedOut(false);
        let cancelled = false;
        let offState: (() => void) | undefined;
        let again: ReturnType<typeof setTimeout> | undefined;
        setStatus('connecting');
        setError(null);
        setNeedsApproval(false);
        const silent = !asked.current;
        asked.current = false;
        // The channel stopped, or never opened, because Drive needs the
        // wallet's approval: say so, and wait for the person to continue.
        const waitForApproval = (reason: string | null) => {
            setApproval(null);
            setSession(null);
            setNeedsApproval(true);
            setError(approvalPrompt(reason));
            setStatus('error');
        };
        void auth
            .app(host, {
                audience: DRIVE_AUDIENCE,
                silent,
                onApproval: (reason) => {
                    if (!cancelled) setApproval(approvalMessage(reason));
                }
            })
            .then(async (ch) => {
                if (cancelled) return;
                busyTries.current = 0;
                setApproval(null);
                offState = ch.onState((st, ended) => {
                    if (st !== 'signed-out' || cancelled) return;
                    // The person signed out: the session's change closes
                    // the drive. Drive changed, or the approval expired: the
                    // wallet must be asked, from a click. Anything else (a
                    // sign-in as someone else) opens again, silently.
                    if (ended?.needs === 'sign-in' && ended.reason === 'signed-out') return;
                    if (ended?.needs === 'approval') waitForApproval(ended.reason);
                    else setAttempt((n) => n + 1);
                });
                await bootstrap(ch.transport === 'direct' ? refusalAware(ch) : ch);
            })
            .catch((e: unknown) => {
                if (cancelled) return;
                if (e instanceof ApprovalRequiredError) {
                    busyTries.current = 0;
                    waitForApproval(e.reason);
                    return;
                }
                if (e instanceof Error && e.message === 'rate-limited' && busyTries.current < BUSY_TRIES) {
                    busyTries.current += 1;
                    asked.current = !silent; // the retry may ask if this one could
                    setApproval(BUSY);
                    again = setTimeout(() => setAttempt((n) => n + 1), BUSY_RETRY_MS);
                    return;
                }
                busyTries.current = 0;
                setApproval(null);
                setStatus('error');
                setError(e instanceof Error ? e.message : 'Could not connect to Drive.');
            });
        return () => {
            cancelled = true;
            clearTimeout(again);
            offState?.();
        };
    }, [signedIn, auth.loading, auth.app, host, bootstrap, stopAsking, attempt]);

    // A share link's sign-in: an open link is a minimal identity flow (no
    // PII), and a restricted one asks for exactly what it requires, so its
    // visitor is never prompted for their name or email otherwise (the link
    // page's frame, auth-provider). The link's billing grant pays for this
    // ceremony, so the sharer, not the client's owner, pays for a paid
    // attribute.
    const signInInto = useCallback(
        async (
            el: HTMLElement,
            attributes?: readonly string[],
            link?: { billingGrant?: string; methods?: readonly ('wallet' | 'passkey' | 'social')[] }
        ) => {
            setError(null);
            connecting.current = true;
            try {
                await auth.connect(el, {
                    ...(attributes?.length ? { attributes } : {}),
                    ...(link?.billingGrant ? { billingGrant: link.billingGrant } : {}),
                    ...(link?.methods ? { methods: link.methods } : {})
                });
                asked.current = true; // the visitor is here, signing in
            } catch (e) {
                if ((e as { code?: string }).code !== 'cancelled') {
                    setError(e instanceof Error ? e.message : 'The sign-in did not complete.');
                    setStatus('error');
                }
                // Rethrow so the caller can offer a retry: a swallowed
                // ceremony failure leaves its page stuck on a dead frame
                // (the wallet may have gone through an install or import
                // detour that outlived the ceremony session).
                throw e;
            } finally {
                connecting.current = false;
            }
        },
        [auth]
    );

    // The gate: connect() renders every state (silent restore, full
    // ceremony) inside `el`; the effect above opens the drive once signed in.
    const connectInto = useCallback(
        async (el: HTMLElement): Promise<'ready' | 'cancelled' | 'error'> => {
            if (connecting.current) return 'error';
            connecting.current = true;
            setError(null);
            try {
                await auth.connect(el);
                asked.current = true;
                setAttempt((n) => n + 1);
                return 'ready';
            } catch (e) {
                if ((e as { code?: string }).code === 'cancelled') {
                    setStatus('signed-out');
                    return 'cancelled';
                }
                setStatus('error');
                setError(e instanceof Error ? e.message : 'Could not connect to Drive.');
                return 'error';
            } finally {
                connecting.current = false;
            }
        },
        [auth]
    );

    const approveDrive = useCallback(() => {
        if (!session || approving.current) return;
        const ctl = new AbortController();
        approving.current = ctl;
        setAsking(true);
        setPending(null);
        setKeyError(null);
        approveKey(
            session,
            {
                api: RUNTIME.apiBase,
                idp: IDP_ORIGIN,
                appId: RUNTIME.appId,
                audience: RUNTIME.audience || PLATFORM_AUDIENCE_DEFAULT,
                token: () => auth.token()
            },
            (p) => {
                if (approving.current === ctl) setPending(p);
            },
            ctl.signal
        )
            .then(() => {
                if (approving.current === ctl) keyOpened();
            })
            .catch((e: unknown) => {
                if (approving.current !== ctl) return; // no longer waited for
                stopAsking();
                setKeyError(e instanceof ApprovalError ? e.message : 'The approval could not be asked for. Try again in a moment.');
            });
    }, [session, auth, keyOpened, stopAsking]);
    useEffect(() => () => approving.current?.abort(), []);

    // Approved in another tab, or from a script: noticed on coming back here.
    useEffect(() => {
        if (keyState !== 'locked' || asking || !session) return;
        const look = () => {
            if (document.visibilityState !== 'visible') return;
            checkKey(session)
                .then((s) => s === 'open' && keyOpened())
                .catch(() => undefined);
        };
        document.addEventListener('visibilitychange', look);
        return () => document.removeEventListener('visibilitychange', look);
    }, [keyState, asking, session, keyOpened]);

    const switchTenant = useCallback((t: Tenant) => setTenant(t), []);

    const newWorkspace = useCallback(
        async (wsName: string) => {
            if (!session) throw new Error('Not connected.');
            const t = await createWorkspace(session, wsName);
            // Refresh memberships so the switcher lists it with the role.
            const meRes = await getMe(session);
            setMe(meRes);
            const created = meRes.tenants.find((x) => x.id === t.id) ?? t;
            setTenant(created);
            return created;
        },
        [session]
    );

    // From a click: this opening may ask the wallet.
    const reconnect = useCallback(async () => {
        setError(null);
        asked.current = true;
        setAttempt((n) => n + 1);
    }, []);

    const signInAgain = useCallback(() => setSignedOut(false), []);

    const signOut = useCallback((opts?: { again?: boolean }) => {
        held.current = false;
        setSignedOut(!opts?.again);
        void auth.signOut();
        setSession(null);
        setMe(null);
        setProfile(null);
        setTenant(null);
        setStatus('signed-out');
    }, [auth]);

    return (
        <DriveContext.Provider
            value={{
                status,
                error,
                session,
                approval,
                needsApproval,
                me,
                profile,
                name: displayName(profile, me),
                tenant,
                tenants: me?.tenants ?? [],
                switchTenant,
                newWorkspace,
                signInInto,
                connectInto,
                signOut,
                signedOut,
                signInAgain,
                reconnect,
                driveKey: {
                    state: keyState,
                    asking,
                    pending,
                    error: keyError,
                    approve: approveDrive,
                    cancel: stopAsking,
                    opened
                },
                holderToken: driveToken
            }}
        >
            {children}
        </DriveContext.Provider>
    );
}
