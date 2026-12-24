import { describe, expect, it } from 'vitest';
import { linkRef } from './attribute-market';

describe('linkRef', () => {
    // The same digest Drive compares (attrbilling.LinkRef): sha256 of the link
    // id, lowercase hex, prefixed.
    it('is sha256 of the link id, as Drive computes it', async () => {
        expect(await linkRef('a4dcf06b-0df8-4a2d-baa0-7d305de22668')).toBe(
            'sha256:' + 'c'.repeat(0) + (await expectedHex('a4dcf06b-0df8-4a2d-baa0-7d305de22668'))
        );
        expect(await linkRef('abc')).toBe('sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    });
});

async function expectedHex(s: string): Promise<string> {
    const { createHash } = await import('node:crypto');
    return createHash('sha256').update(s).digest('hex');
}
