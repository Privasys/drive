import { describe, expect, it } from 'vitest';
import { defaultSpendLimit } from './attribute-market';

describe('defaultSpendLimit', () => {
    it('pays for twenty visitors', () => {
        expect(defaultSpendLimit(150_000)).toBe('3.00');
    });
    it('rounds up, so it never pays for fewer', () => {
        expect(defaultSpendLimit(100)).toBe('0.01');
        expect(defaultSpendLimit(150_100)).toBe('3.01');
    });
    it('has nothing to offer without a price', () => {
        expect(defaultSpendLimit(undefined)).toBe('');
        expect(defaultSpendLimit(0)).toBe('');
    });
});
