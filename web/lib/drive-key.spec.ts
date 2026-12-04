import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AppChannel } from '@privasys/auth';
import { approvalRequest, approveKey, checkKey, keyAware, type PendingApproval } from './drive-key';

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
        expect(await checkKey(ch)).toBe(want);
        expect(sent).toEqual([{}]);
    });
});

describe('approveKey', () => {
    afterEach(() => vi.unstubAllGlobals());
    const LINK = 'privasys-wallet://vault-approvals?vault_op=op%2B1';
    const run = (tokenAnswers: Response[], driveAfter: [number, unknown] = [200, { status: 'loaded' }], link = LINK) => {
        const calls: [string, string, unknown][] = [];
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            calls.push([init.method!, url, init.body ? JSON.parse(init.body as string) : undefined]);
            expect((init.headers as Record<string, string>).Authorization).toBe('Bearer platform-token');
            if (url.endsWith('/data-keys/grant')) return Response.json({ grant: 'g', handle_hint: 'h' });
            if (url.endsWith('/begin')) return Response.json({ vault_op: 'op+1', push_registered: true, approval_deeplink: link });
            return tokenAnswers.shift()!;
        });
        const drive = channel((body) =>
            (body as Record<string, unknown>).approval_token
                ? driveAfter
                : [409, { error: 'owner_approval_required: approve', approval: described() }]
        );
        const asked: PendingApproval[] = [];
        const ctl = new AbortController();
        const done = approveKey(
            drive.ch,
            { api: 'https://api', idp: 'https://idp', appId: APP, audience: 'privasys-platform', token: async () => 'platform-token' },
            (p) => asked.push(p),
            ctl.signal,
            async () => {}
        );
        return { done, calls, asked, sent: drive.sent, ctl };
    };

    it('hands Drive the approval and never the session token', async () => {
        const r = run([new Response('{}', { status: 202 }), Response.json({ access_token: 'approval' })]);
        await r.done;
        expect(r.sent[1]).toEqual({ grant: 'g', handle_hint: 'h', handle: 'h', approval_token: 'approval' });
        expect(JSON.stringify(r.sent)).not.toContain('platform-token');
        expect(r.asked).toEqual([{ pushed: true, walletLink: LINK }]);
        expect(r.calls.filter(([m]) => m === 'POST')).toHaveLength(2);
        expect(r.calls.at(-1)![1]).toContain('challenge=op%2B1');
    });
    it('says it was declined', async () => {
        const r = run([new Response('{"status":"declined"}', { status: 410 })]);
        await expect(r.done).rejects.toThrow(/declined/);
        expect(r.sent).toHaveLength(1);
    });
    it('does not call an approval that was lost declined', async () => {
        const r = run([new Response('{"status":"collected"}', { status: 410 })]);
        await expect(r.done).rejects.toThrow(/did not reach this page/);
    });
    it.each(['https://evil.example/', 'javascript:alert(1)', 'privasys-wallet://vault-approvals?vault_op=a&x=https://b', 'privasys-wallet://connect?vault_op=a'])(
        'offers no link but the wallet approval: %s',
        async (link) => {
            const r = run([Response.json({ access_token: 'approval' })], undefined, link);
            await r.done;
            expect(r.asked).toEqual([{ pushed: true }]);
        }
    );
    it('does not call the key open when it is not', async () => {
        const r = run([Response.json({ access_token: 'approval' })], [502, 'no']);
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
