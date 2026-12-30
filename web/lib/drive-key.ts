// The holder's approval for Drive to open their key again.
//
// The vaults open a person's Drive key only to the builds and machines its
// owner approved. When Drive, or the machine it runs on, is updated, the new
// one is not among them, and only the owner can add it, in their wallet.
//
// Drive never holds a credential that could ask for that. It describes what
// needs approving, and this page, which holds the person's session, asks
// privasys.id through the sign-in SDK (AuthFrame.approve). What comes back is
// good for that one change to that one key, and is all Drive is given: never
// the session's own token.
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
import { withRequest } from './channel';

/** Where the key stands. 'unknown' until Drive has been asked. */
export type KeyState = 'unknown' | 'open' | 'locked' | 'operator';

export interface KeyPlatform {
    /** Control plane base URL. */
    api: string;
    /** This Drive's app id. */
    appId: string;
    /** The platform's audience, which the vaults here accept. */
    audience: string;
    /** The session's token, fresh. Before the switch to Drive's own subjects
     * a platform token, for the platform only; after it, Drive's own, used
     * only to ask privasys.id for owner-binding statements. */
    token: () => Promise<string>;
    /** Drive signs people in with subjects of its own (RUNTIME.ownSubjects). */
    ownSubjects?: boolean;
    /** privasys.id's origin (IDP_ORIGIN). */
    idp?: string;
}

/**
 * privasys.id's statement of the account behind the person's Drive subject,
 * made out to the control plane (to build the key grant for that account)
 * or to Drive (to record the account as the key's owner). Each is used once
 * and sent only to the one it is made out to.
 */
async function ownerBinding(platform: KeyPlatform, made: 'control-plane' | 'app'): Promise<string> {
    const res = await fetch(`${platform.idp ?? 'https://privasys.id'}/session/owner-binding`, {
        method: 'POST',
        cache: 'no-store',
        headers: { Authorization: `Bearer ${await platform.token()}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: platform.appId.replace(/-/g, '').toLowerCase(), for: made }),
        // Neither the token nor a statement ever follows a redirect.
        redirect: 'error'
    });
    if (res.status === 429) throw new ApprovalError('Too many tries for now. Try again in an hour.');
    if (!res.ok) throw new ApprovalError('privasys.id could not confirm your account for Drive. Try again in a moment.');
    const { statement } = (await res.json()) as { statement?: unknown };
    if (typeof statement !== 'string' || !statement) throw new ApprovalError('privasys.id could not confirm your account for Drive. Try again in a moment.');
    return statement;
}

/**
 * Asks the person to approve one operation on a key, the sign-in SDK's way
 * (AuthFrame.approve): privasys.id shows it, the wallet card shows what it
 * binds, and the approval token comes back. Rejects with the SDK's
 * ConnectError ('cancelled' when closed or declined).
 */
export type Approver = (request: Record<string, unknown>) => Promise<string>;

/** Why an approval did not come, in words for the person. */
export class ApprovalError extends Error {}

/** The person closed or declined the approval: nothing to say, the files stay locked. */
export class ApprovalCancelled extends ApprovalError {}

const KEY_PATH = '/v1/me/tenant/key';
const BINDING_VERSION = 2;
/** How long an approval lives; privasys.id allows no more. */
const TTL_SECONDS = 300;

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

/** Ask Drive whether the person's key opens, and whether it is due for
 * renewal. Sends no approval. */
export async function checkKey(channel: AppChannel): Promise<{ state: KeyState; due: boolean }> {
    const res = await timed(channel, 'POST', KEY_PATH, {});
    const state = keyStateOf(res);
    let due = false;
    if (state === 'open') {
        try {
            due = (JSON.parse(textOf(res)) as { renewal_due?: unknown }).renewal_due === true;
        } catch {
            due = false;
        }
    }
    return { state, due };
}

/**
 * What a new generation of the person's key is made with: the platform's
 * grant, and which vaults it is made on.
 */
async function keyGrant(platform: KeyPlatform): Promise<Obj> {
    const granted = await fetch(`${platform.api}/api/v1/apps/${platform.appId}/data-keys/grant`, {
        method: 'POST',
        cache: 'no-store',
        headers: {
            // After the switch the page holds no platform token: privasys.id
            // tells the control plane whose key it is, for this call only.
            Authorization: platform.ownSubjects
                ? `OwnerBinding ${await ownerBinding(platform, 'control-plane')}`
                : `Bearer ${await platform.token()}`,
            'Content-Type': 'application/json'
        },
        body: '{}',
        redirect: 'error'
    });
    if (!granted.ok) throw new ApprovalError('The platform did not describe the updated Drive. Try again in a moment.');
    const grant = (await granted.json()) as Obj;
    return { ...grant, handle: grant.handle_hint };
}

/**
 * Renew a key that is due, before it ends. The person has nothing to do: it
 * stays the same key with the same rules. If it fails they keep the key they
 * have, and the next visit tries again.
 */
export async function renewKey(channel: AppChannel, platform: KeyPlatform): Promise<void> {
    // Written to every vault and read back, which can outlast an ordinary request.
    await timed(channel, 'POST', KEY_PATH, await keyGrant(platform), 120_000);
}

/**
 * Have the person approve Drive for their key, and open it. Resolves when the
 * key opens; throws an ApprovalError with what to tell them otherwise.
 */
export async function approveKey(channel: AppChannel, platform: KeyPlatform, approve: Approver): Promise<void> {
    // What the key's rules should become: the platform says which build and
    // machine this Drive now runs on.
    const bundle = await keyGrant(platform);

    // Drive puts it against the key's present rules, or finds the key opens.
    let asked = await timed(channel, 'POST', KEY_PATH, bundle);
    // A Drive with no recorded key owner yet: privasys.id states it, once.
    if (platform.ownSubjects && !ok(asked) && /^\s*owner_account_missing\b/.test(decodeError(asked).message)) {
        asked = await timed(channel, 'POST', KEY_PATH, { ...bundle, owner_binding: await ownerBinding(platform, 'app') });
    }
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

    let approval: string;
    try {
        approval = await approve(request);
    } catch (e) {
        if ((e as { code?: string }).code === 'cancelled') {
            throw new ApprovalCancelled('The approval was closed or declined.');
        }
        throw new ApprovalError('The approval could not be asked for. Try again in a moment.');
    }
    if (!approval) throw new ApprovalError('The approval could not be collected. Try again.');
    // Adding it to every vault can outlast an ordinary request.
    const done = await timed(channel, 'POST', KEY_PATH, { ...bundle, approval_token: approval }, 120_000);
    if (!ok(done)) throw new ApprovalError('Your approval was given, but your key did not open. Try again.');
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
    return withRequest(ch, async (method, path, body, init) => {
        const r = await ch.request(method, path, body, init);
        if (r.status !== 409) return r;
        const copy = lockedCopy(path, r.status, textOf(r), mine);
        if (!copy) return r;
        if (copy.own && copy.locked) onLocked();
        return { ...r, body: new TextEncoder().encode(JSON.stringify({ error: copy.message, code: 'vault_key_stale' })) };
    });
}
