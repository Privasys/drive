import { beforeEach, describe, expect, it, vi } from 'vitest';
import { markRenewalSeen, unseenRenewal } from './key-renewals';

const at = '2027-02-23T10:00:00Z';
const detail = 'Why.';

describe('the notice that the operator renewed the key', () => {
    beforeEach(() => {
        const held = new Map<string, string>();
        vi.stubGlobal('localStorage', {
            getItem: (k: string) => held.get(k) ?? null,
            setItem: (k: string, v: string) => void held.set(k, v)
        });
    });

    it('is about the newest renewal, until closed', () => {
        const both = [{ seq: 9, at, detail }, { seq: 4, at, detail }];
        expect(unseenRenewal([], 'a')).toBeNull();
        expect(unseenRenewal(both, 'a')?.seq).toBe(9);
        markRenewalSeen('a', 9);
        expect(unseenRenewal(both, 'a')).toBeNull();
        expect(unseenRenewal([{ seq: 12, at, detail }, ...both], 'a')?.seq).toBe(12);
        expect(unseenRenewal(both, 'b')?.seq).toBe(9);
    });

    it('is shown when the browser keeps nothing', () => {
        vi.stubGlobal('localStorage', {
            getItem: () => {
                throw new Error('blocked');
            },
            setItem: () => {
                throw new Error('blocked');
            }
        });
        markRenewalSeen('a', 9);
        expect(unseenRenewal([{ seq: 9, at, detail }], 'a')?.seq).toBe(9);
    });
});
