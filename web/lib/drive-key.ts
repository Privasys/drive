// The holder's approval for Drive to open their key again.
//
// The vaults open a person's Drive key only to the builds and machines its
// owner approved. When Drive, or the machine it runs on, is updated, the new
// one is not among them, and only the owner can add it, in their wallet.
//
// Drive never holds a credential that could ask for that. It describes what
// needs approving, and this page, which holds the person's session, asks
// privasys.id. What comes back is good for that one change to that one key,
// and is all Drive is given: never the session's own token.
//
// The page speaks only for the person's key at this Drive: a description
// naming another key, another kind of operation or another platform is refused
// here, and what is sent on is rebuilt from the fields such an approval has.
// The rules are the wallet's own (drive-key-approval.ts).
//
// None of this defends anyone against Drive itself. The updated Drive being
// approved wrote the new rules AND serves this page, with the app id and the
// audience it checks against. What protects the person is outside Drive: the
// wallet, which reads the request back from privasys.id and shows what the
// rules become, and the vaults. So the wallet is the only way to approve
// offered here.

import type { AppChannel, AppResponse } from '@privasys/auth';
import { decodeError, ok, textOf, timed } from '@privasys/drive-client';

/** Where the key stands. 'unknown' until Drive has been asked. */
export type KeyState = 'unknown' | 'open' | 'locked' | 'operator';

/** An approval that was asked for and waits for its owner. */
export interface PendingApproval {
    /** A phone was notified. Without one, the person opens the wallet. */
    pushed: boolean;
    /** Opens this approval in the wallet, when the wallet is on this device. */
    walletLink?: string;
}

export interface KeyPlatform {
    /** Control plane base URL. */
    api: string;
    /** privasys.id. */
    idp: string;
    /** This Drive's app id. */
    appId: string;
    /** The platform's audience, which the vaults here accept. */
    audience: string;
    /** The session's platform token, fresh. For the platform and privasys.id only. */
    token: () => Promise<string>;
}

/** Why an approval did not come, in words for the person. */
export class ApprovalError extends Error {}

const KEY_PATH = '/v1/me/tenant/key';
const BINDING_VERSION = 2;
/** How long an approval lives; privasys.id allows no more. */
const TTL_SECONDS = 300;
const POLL_MS = 2500;

type FieldType = 'string' | 'number' | 'strings' | 'object' | 'identities';

/** The fields of an approval that are passed on, each with its type. All must be there. */
const FIELDS: Record<string, FieldType> = {
    operation: 'string',
    handle: 'string',
    audience: 'string',
    target: 'string',
    policy_version: 'number',
    members: 'strings',
    member_identities: 'identities',
    issuer_index: 'number',
    new_policy: 'object',
    current_policy: 'object'
};
const IDENTITY = ['member_id', 'member_public_key', 'billing_id', 'mrenclave', 'quote_b64'] as const;

type Obj = Record<string, unknown>;
const isObject = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

function wellFormed(type: FieldType, v: unknown): unknown {
    switch (type) {
        case 'string':
            return typeof v === 'string' && v ? v : undefined;
        case 'number':
            return typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : undefined;
        case 'strings':
            return Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string') ? v : undefined;
        case 'object':
            return isObject(v) ? v : undefined;
        case 'identities': {
            if (!Array.isArray(v) || v.length === 0) return undefined;
            const out: Record<string, string>[] = [];
            for (const id of v) {
                if (!isObject(id)) return undefined;
                const kept: Record<string, string> = {};
                for (const name of IDENTITY) {
                    const value = id[name];
                    if (typeof value !== 'string') return undefined;
                    kept[name] = value;
                }
                out.push(kept);
            }
            return out;
        }
    }
}

/**
 * The request to privasys.id for what Drive described, or an error when it is
 * not a change to this person's own key at this Drive, on this platform. The
 * words on the card are this page's, not Drive's.
 */
export function approvalRequest(described: unknown, appId: string, audience: string): Obj {
    const refuse = (why: string) => new ApprovalError(`Drive asked for something this page does not allow: ${why}.`);
    if (!isObject(described)) throw refuse('no approval was described');
    if (described.operation !== 'update_policy_from') throw refuse('it is not a change of the rules of your key');
    if (described.binding_version !== BINDING_VERSION) throw refuse('it is not bound to the exact change');
    const app = appId.replaceAll('-', '').toLowerCase();
    const key = /^[a-z0-9.-]+\/([0-9a-f]{32})\/data\/[0-9a-f]+\/mek\/v\d+$/.exec(String(described.handle));
    if (!/^[0-9a-f]{32}$/.test(app) || key?.[1] !== app) throw refuse('it names a key that is not your key at this Drive');
    if (described.audience !== audience) throw refuse('it is for another platform');
    const body: Obj = { binding_version: BINDING_VERSION, ttl_seconds: TTL_SECONDS };
    for (const [name, type] of Object.entries(FIELDS)) {
        const kept = wellFormed(type, described[name]);
        if (kept === undefined) throw refuse(`it is not well formed (${name})`);
        body[name] = kept;
    }
    body.context = {
        app_name: 'Privasys Drive',
        app_id: app,
        key_type: 'Your Drive key',
        summary: 'Privasys Drive, or the machine it runs on, was updated. Approve it to keep opening your files.'
    };
    return body;
}

/** What a refused re-arm means. */
function keyStateOf(res: AppResponse): KeyState {
    if (ok(res)) return 'open';
    const said = decodeError(res).message;
    if (/^\s*(measurement_approval_required|owner_approval_required)\b/.test(said)) return 'locked';
    if (/^\s*(approval_not_accepted_yet|move_needed|restage_needed)\b/.test(said)) return 'operator';
    return 'unknown';
}

/** Ask Drive whether the person's key opens. Sends no approval. */
export async function checkKey(channel: AppChannel): Promise<KeyState> {
    return keyStateOf(await timed(channel, 'POST', KEY_PATH, {}));
}

const sleep = (ms: number, signal: AbortSignal) =>
    new Promise<void>((resolve) => {
        const t = setTimeout(done, ms);
        function done() {
            clearTimeout(t);
            signal.removeEventListener('abort', done);
            resolve();
        }
        signal.addEventListener('abort', done);
    });

/** The wallet's own address for one approval, and nothing else. */
const WALLET_LINK = /^privasys-wallet(-dev|-preview)?:\/\/vault-approvals\?vault_op=[A-Za-z0-9_%-]+$/;

/**
 * Have the person approve Drive for their key, and open it. `onAsked` is told
 * once the request is with them. Resolves when the key opens; throws an
 * ApprovalError with what to tell them otherwise.
 */
export async function approveKey(
    channel: AppChannel,
    platform: KeyPlatform,
    onAsked: (p: PendingApproval) => void,
    signal: AbortSignal,
    wait: (ms: number, signal: AbortSignal) => Promise<void> = sleep
): Promise<void> {
    const asPerson = async (method: string, url: string, body?: unknown) =>
        fetch(url, {
            method,
            signal,
            cache: 'no-store',
            headers: {
                Authorization: `Bearer ${await platform.token()}`,
                ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
            },
            ...(body === undefined ? {} : { body: JSON.stringify(body) })
        });

    // What the key's rules should become: the platform says which build and
    // machine this Drive now runs on.
    const granted = await asPerson('POST', `${platform.api}/api/v1/apps/${platform.appId}/data-keys/grant`, {});
    if (!granted.ok) throw new ApprovalError('The platform did not describe the updated Drive. Try again in a moment.');
    const grant = (await granted.json()) as Obj;
    const bundle: Obj = { ...grant, handle: grant.handle_hint };

    // Drive puts it against the key's present rules, or finds the key opens.
    const asked = await timed(channel, 'POST', KEY_PATH, bundle);
    if (ok(asked)) return;
    const state = keyStateOf(asked);
    if (state === 'operator') throw new ApprovalError(OPERATOR_COPY);
    if (state !== 'locked') throw new ApprovalError('Drive could not reach the vaults that hold your key. Try again in a moment.');
    let described: unknown;
    try {
        described = (JSON.parse(textOf(asked)) as { approval?: unknown }).approval;
    } catch {
        described = undefined;
    }
    const request = approvalRequest(described, platform.appId, platform.audience);

    const began = await asPerson('POST', `${platform.idp}/fido2/vault-approval/begin`, request);
    if (!began.ok) throw new ApprovalError('The approval could not be asked for. Try again in a moment.');
    const opened = (await began.json()) as { vault_op?: string; push_registered?: boolean; approval_deeplink?: string };
    if (!opened.vault_op) throw new ApprovalError('The approval could not be asked for. Try again in a moment.');
    onAsked({
        pushed: opened.push_registered !== false,
        ...(opened.approval_deeplink && WALLET_LINK.test(opened.approval_deeplink)
            ? { walletLink: opened.approval_deeplink }
            : {})
    });

    const ends = Date.now() + TTL_SECONDS * 1000;
    while (Date.now() < ends) {
        await wait(POLL_MS, signal);
        signal.throwIfAborted();
        let polled: Response;
        try {
            polled = await asPerson(
                'GET',
                `${platform.idp}/fido2/vault-approval/token?challenge=${encodeURIComponent(opened.vault_op)}`
            );
        } catch {
            signal.throwIfAborted();
            continue; // the network, not an answer
        }
        if (polled.status === 202 || polled.status === 429 || polled.status >= 500) continue;
        if (polled.status === 410) {
            // Declined, or handed out already to an answer this page never got.
            const { status } = (await polled.json().catch(() => ({}))) as { status?: string };
            throw new ApprovalError(
                status === 'declined'
                    ? 'You declined the approval. Your files stay locked until you approve it.'
                    : 'Your approval was given but did not reach this page. Ask for a new one.'
            );
        }
        if (!polled.ok) throw new ApprovalError('The approval could not be collected. Try again.');
        const { access_token: approval } = (await polled.json()) as { access_token?: string };
        if (!approval) throw new ApprovalError('The approval could not be collected. Try again.');
        // Adding it to every vault can outlast an ordinary request.
        const done = await timed(channel, 'POST', KEY_PATH, { ...bundle, approval_token: approval }, 120_000);
        if (!ok(done)) throw new ApprovalError('Your approval was given, but your key did not open. Try again.');
        return;
    }
    throw new ApprovalError('The approval was not given in time. Ask for a new one when you are ready.');
}

export const OPERATOR_COPY =
    'Privasys has to update your Drive key before you can approve this version. Your files are safe.';

const MINE_LOCKED = 'This is locked until you approve the updated Privasys Drive.';
const THEIRS_LOCKED = 'This is locked until its owner approves the updated Privasys Drive. Ask them to open their Drive.';
const UNREACHABLE = 'Drive could not reach the vaults that hold the key to this. Try again in a moment.';

/**
 * What to tell the person when Drive refuses a request because a key does not
 * open, or null when the refusal is anything else. `mine` says whether a drive
 * is this person's own.
 */
export function lockedCopy(path: string, status: number, body: string, mine: (driveID: string) => boolean): { own: boolean; locked: boolean; message: string } | null {
    if (status !== 409) return null;
    let said: { error?: unknown; code?: unknown };
    try {
        said = JSON.parse(body) as typeof said;
    } catch {
        return null;
    }
    if (said?.code !== 'vault_key_stale') return null;
    const locked = String(said.error).includes('caller is not in policy.principals');
    const drive = /^\/v1\/tenants\/([^/?]+)/.exec(path)?.[1];
    const own = !!drive && mine(drive);
    return { own, locked, message: !locked ? UNREACHABLE : own ? MINE_LOCKED : THEIRS_LOCKED };
}

/** The channel, with a locked key said in words and reported to `onLocked` when it is the person's own. */
export function keyAware(ch: AppChannel, mine: (driveID: string) => boolean, onLocked: () => void): AppChannel {
    return {
        get transport() {
            return ch.transport;
        },
        get state() {
            return ch.state;
        },
        onState: (cb) => ch.onState(cb),
        async request(method, path, body, init) {
            const r = await ch.request(method, path, body, init);
            if (r.status !== 409) return r;
            const copy = lockedCopy(path, r.status, textOf(r), mine);
            if (!copy) return r;
            if (copy.own && copy.locked) onLocked();
            return { ...r, body: new TextEncoder().encode(JSON.stringify({ error: copy.message, code: 'vault_key_stale' })) };
        },
        stream: (method, path, body, init) => ch.stream(method, path, body, init),
        openWebSocket: (path) => ch.openWebSocket(path)
    };
}
