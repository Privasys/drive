import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AppChannel } from '@privasys/auth';
import { ApprovalCancelled, approvalRequest, approveKey, checkKey, keyAware, renewKey } from './drive-key';

const APP = 'cf7a0d58-5468-4168-84c3-41ebe0ce4025';
const HEX = APP.replaceAll('-', '');
const described = (over: Record<string, unknown> = {}) => ({
    binding_version: 2,
    operation: 'update_policy_from',
    handle: `apps.privasys.org/${HEX}/data/c5144d4b012d351cc3538d2fcda87f88/mek/v11`,
    audience: 'privasys-platform',
    target: 't',
    policy_version: 3,
    members: ['m1'],
    member_identities: [
        { member_id: 'm1', member_public_key: 'k', billing_id: 'b', mrenclave: 'e', quote_b64: 'q', extra: 'dropped' }
    ],
    issuer_index: 0,
    new_policy: { a: 1 },
    current_policy: { a: 0 },
    ttl_seconds: 999999,
    holder_id: 'dropped',
    context: { app_name: 'Something else', summary: 'Approve me' },
    ...over
});

const enc = (v: unknown) => new TextEncoder().encode(typeof v === 'string' ? v : JSON.stringify(v));
const channel = (answer: (body: unknown, path: string) => [number, unknown]) => {
    const sent: unknown[] = [];
    const ch = {
        transport: 'sealed',
        state: 'ok',
        onState: () => () => {},
        request: async (_m: string, path: string, body?: unknown) => {
            sent.push(body);
            const [status, b] = answer(body, path);
            return { status, headers: {}, body: enc(b), transport: 'sealed' };
        }
    } as unknown as AppChannel;
    return { ch, sent };
};

describe('approvalRequest', () => {
    it('keeps the fields of the change, and says what it is for in its own words', () => {
        const r = approvalRequest(described(), APP, 'privasys-platform');
        expect(r).not.toHaveProperty('holder_id');
        expect(r.ttl_seconds).toBe(300);
        expect((r.context as Record<string, string>).app_name).toBe('Privasys Drive');
        expect((r.member_identities as object[])[0]).not.toHaveProperty('extra');
        expect(r.new_policy).toEqual({ a: 1 });
    });
    it.each([
        ['another operation', { operation: 'export' }],
        ['a deletion', { operation: 'delete' }],
        ['an approval not bound to the change', { binding_version: 1 }],
        ["another app's key", { handle: `apps.privasys.org/${'0'.repeat(32)}/data/ab/mek/v1` }],
        ['a key that is not a holder key', { handle: `apps.privasys.org/${HEX}/mek/v1` }],
        ['another platform', { audience: 'privasys-platform-test' }],
        ['no platform', { audience: undefined }],
        ['no current policy', { current_policy: undefined }],
        ['no members', { members: [] }],
        ['a policy that is not an object', { new_policy: '{}' }]
    ])('refuses %s', (_what, over) => {
        expect(() => approvalRequest(described(over), APP, 'privasys-platform')).toThrow(/does not allow/);
    });
    it('refuses when this Drive has no id', () => {
        expect(() => approvalRequest(described(), '', 'privasys-platform')).toThrow(/does not allow/);
    });
});

describe('checkKey', () => {
    it.each([
        [200, { status: 'loaded' }, 'open'],
        [409, 'measurement_approval_required: the Drive app was upgraded', 'locked'],
        [409, 'move_needed: this key must be moved', 'operator'],
        [502, 'no vault answered', 'unknown'],
        [400, 'grant, handle and constellation.endpoints are required', 'unknown']
    ])('%s %j is %s', async (status, body, want) => {
        const { ch, sent } = channel(() => [status as number, body]);
        expect(await checkKey(ch)).toEqual({ state: want, due: false });
        expect(sent).toEqual([{}]);
    });
    it('says when the key is due for renewal', async () => {
        const { ch } = channel(() => [200, { status: 'loaded', renewal_due: true }]);
        expect(await checkKey(ch)).toEqual({ state: 'open', due: true });
    });
});

describe('renewKey', () => {
    afterEach(() => vi.unstubAllGlobals());
    const platform = { api: 'https://api', appId: APP, audience: 'privasys-platform', token: async () => 'platform-token' };
    it('hands Drive the grant whole, and never the session token', async () => {
        vi.stubGlobal('fetch', async () => Response.json({ grant: 'g', handle_hint: 'h', lost_endpoints: ['v3'] }));
        const { ch, sent } = channel(() => [200, { status: 'loaded', rotated: true }]);
        await renewKey(ch, platform);
        expect(sent).toEqual([{ grant: 'g', handle_hint: 'h', handle: 'h', lost_endpoints: ['v3'] }]);
    });
    it('sends Drive nothing without a grant', async () => {
        vi.stubGlobal('fetch', async () => new Response('no', { status: 503 }));
        const { ch, sent } = channel(() => [200, {}]);
        await expect(renewKey(ch, platform)).rejects.toThrow();
        expect(sent).toEqual([]);
    });
});

describe('approveKey', () => {
    afterEach(() => vi.unstubAllGlobals());
    const run = (approve: (req: Record<string, unknown>) => Promise<string>, driveAfter: [number, unknown] = [200, { status: 'loaded' }]) => {
        const calls: [string, string][] = [];
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            calls.push([init.method!, url]);
            expect((init.headers as Record<string, string>).Authorization).toBe('Bearer platform-token');
            if (url.endsWith('/data-keys/grant')) return Response.json({ grant: 'g', handle_hint: 'h' });
            throw new Error('unexpected fetch ' + url);
        });
        const drive = channel((body) =>
            (body as Record<string, unknown>).approval_token
                ? driveAfter
                : [409, { error: 'owner_approval_required: approve', approval: described() }]
        );
        const requests: Record<string, unknown>[] = [];
        const done = approveKey(
            drive.ch,
            { api: 'https://api', appId: APP, audience: 'privasys-platform', token: async () => 'platform-token' },
            (req) => {
                requests.push(req);
                return approve(req);
            }
        );
        return { done, calls, requests, sent: drive.sent };
    };

    it('asks through the SDK, then hands Drive the approval and never the session token', async () => {
        const r = run(async () => 'approval');
        await r.done;
        expect(r.requests).toHaveLength(1);
        expect(r.requests[0].operation).toBe('update_policy_from');
        expect(r.requests[0].handle).toBe(described().handle);
        expect(r.sent[1]).toEqual({ grant: 'g', handle_hint: 'h', handle: 'h', approval_token: 'approval' });
        expect(JSON.stringify(r.sent)).not.toContain('platform-token');
        // The platform is asked once; privasys.id only through the SDK.
        expect(r.calls).toEqual([['POST', 'https://api/api/v1/apps/' + APP + '/data-keys/grant']]);
    });
    it('says it was closed or declined', async () => {
        const r = run(async () => {
            throw Object.assign(new Error('x'), { code: 'cancelled' });
        });
        await expect(r.done).rejects.toBeInstanceOf(ApprovalCancelled);
        expect(r.sent).toHaveLength(1);
    });
    it('says when it could not be asked', async () => {
        const r = run(async () => {
            throw Object.assign(new Error('x'), { code: 'failed' });
        });
        await expect(r.done).rejects.toThrow(/could not be asked/);
        expect(r.sent).toHaveLength(1);
    });
    it('does not call the key open when it is not', async () => {
        const r = run(async () => 'approval', [502, 'no']);
        await expect(r.done).rejects.toThrow(/did not open/);
    });
});

describe('keyAware', () => {
    const stale = (why: string): [number, unknown] => [409, { code: 'vault_key_stale', error: `tenant vault key unavailable: ${why}` }];
    const read = async (path: string, answer: [number, unknown]) => {
        const onLocked = vi.fn();
        const ch = keyAware(channel(() => answer).ch, (id) => id === 'mine', onLocked);
        const r = await ch.request('GET', path);
        return { text: new TextDecoder().decode(r.body), onLocked };
    };
    it("says the person's own files wait for their approval", async () => {
        const r = await read('/v1/tenants/mine/files/f', stale('caller is not in policy.principals'));
        expect(r.text).toContain('until you approve');
        expect(r.onLocked).toHaveBeenCalledOnce();
    });
    it("says somebody else's wait for theirs", async () => {
        const r = await read('/v1/tenants/other/files/f', stale('caller is not in policy.principals'));
        expect(r.text).toContain('until its owner approves');
        expect(r.onLocked).not.toHaveBeenCalled();
    });
    it('does not ask for an approval when the vaults did not answer', async () => {
        const r = await read('/v1/tenants/mine/files/f', stale('timeout'));
        expect(r.text).toContain('could not reach');
        expect(r.onLocked).not.toHaveBeenCalled();
    });
    it('leaves every other answer alone', async () => {
        const r = await read('/v1/tenants/mine/files/f', [409, { error: 'conflict' }]);
        expect(r.text).toBe('{"error":"conflict"}');
    });
});

describe('approveKey on Drive\'s own subjects', () => {
    afterEach(() => vi.unstubAllGlobals());
    const run = (missingOwner: boolean) => {
        const calls: { url: string; auth: string; body: Record<string, unknown> }[] = [];
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            const body = init.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
            calls.push({ url, auth: (init.headers as Record<string, string>).Authorization, body });
            if (url === 'https://idp/session/owner-binding') {
                return Response.json({ statement: 'stmt-' + String(body.for), expires_in: 300 });
            }
            if (url.endsWith('/data-keys/grant')) return Response.json({ grant: 'g', handle_hint: 'h' });
            throw new Error('unexpected fetch ' + url);
        });
        let first = true;
        const drive = channel((body) => {
            const b = body as Record<string, unknown>;
            if (b.approval_token) return [200, { status: 'loaded' }];
            if (missingOwner && first) {
                first = false;
                return [409, { error: 'owner_account_missing: this Drive has no recorded key owner yet' }];
            }
            return [409, { error: 'owner_approval_required: approve', approval: described() }];
        });
        const done = approveKey(
            drive.ch,
            { api: 'https://api', appId: APP, audience: 'privasys-platform', token: async () => 'drive-token', ownSubjects: true, idp: 'https://idp' },
            async () => 'approval'
        );
        return { done, calls, sent: drive.sent };
    };

    it('names the account to the control plane with its own statement, never a token', async () => {
        const r = run(false);
        await r.done;
        const cp = r.calls.find((c) => c.url.endsWith('/data-keys/grant'))!;
        expect(cp.auth).toBe('OwnerBinding stmt-control-plane');
        const idp = r.calls.filter((c) => c.url === 'https://idp/session/owner-binding');
        expect(idp).toHaveLength(1);
        expect(idp[0].auth).toBe('Bearer drive-token');
        expect(idp[0].body).toEqual({ app_id: APP.replace(/-/g, '').toLowerCase(), for: 'control-plane' });
        // Drive never sees the control plane's statement, nor the token.
        expect(JSON.stringify(r.sent)).not.toContain('stmt-control-plane');
        expect(JSON.stringify(r.sent)).not.toContain('drive-token');
        expect(JSON.stringify(r.sent)).not.toContain('owner_binding');
    });
    it('states the key owner to Drive only when Drive asks for it', async () => {
        const r = run(true);
        await r.done;
        const kinds = r.calls.filter((c) => c.url === 'https://idp/session/owner-binding').map((c) => c.body.for);
        expect(kinds).toEqual(['control-plane', 'app']);
        expect(r.sent[1]).toEqual({ grant: 'g', handle_hint: 'h', handle: 'h', owner_binding: 'stmt-app' });
        expect(JSON.stringify(r.sent)).not.toContain('stmt-control-plane');
        // The approval that follows carries no statement.
        expect(r.sent[2]).toEqual({ grant: 'g', handle_hint: 'h', handle: 'h', approval_token: 'approval' });
    });
});

describe('approveKey redirects', () => {
    afterEach(() => vi.unstubAllGlobals());
    it('lets neither the token nor a statement follow a redirect', async () => {
        const redirects: [string, RequestRedirect | undefined][] = [];
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            redirects.push([url, init.redirect]);
            if (url === 'https://idp/session/owner-binding') return Response.json({ statement: 's' });
            if (url.endsWith('/data-keys/grant')) return Response.json({ grant: 'g', handle_hint: 'h' });
            throw new Error('unexpected fetch ' + url);
        });
        const drive = channel((body) =>
            (body as Record<string, unknown>).approval_token
                ? [200, { status: 'loaded' }]
                : [409, { error: 'owner_approval_required: approve', approval: described() }]
        );
        await approveKey(
            drive.ch,
            { api: 'https://api', appId: APP, audience: 'privasys-platform', token: async () => 't', ownSubjects: true, idp: 'https://idp' },
            async () => 'approval'
        );
        expect(redirects.length).toBe(2);
        for (const [, r] of redirects) expect(r).toBe('error');
    });
});
