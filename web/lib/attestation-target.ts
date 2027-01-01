import type { AttestationExpectations } from '@privasys/attestation-view';

/** What a report must say to be about this Drive: its app id, as the
 *  certificate carries it. Without an id no report can be about it. */
export const expectedApp = (appId: string): AttestationExpectations => ({
    appId: appId.replace(/-/g, '').toLowerCase() || undefined
});

/** Whether this Drive runs on the Privasys test platform. Everywhere else a
 *  report from a test machine fails. */
export function onTestPlatform(apiBase: string): boolean {
    try {
        return new URL(apiBase).hostname.endsWith('.test.privasys.org');
    } catch {
        return false;
    }
}
