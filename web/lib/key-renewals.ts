// Which of the operator's renewals of a Drive key the person has not closed
// yet on this browser. Another browser says it once more, which is harmless.

import type { KeyRenewal } from './drive-api';

const key = (tenantID: string) => `drive.key-renewal-seen.${tenantID}`;

/** The newest renewal, unless it was already closed here. */
export function unseenRenewal(renewals: readonly KeyRenewal[], tenantID: string): KeyRenewal | null {
    const newest = renewals.reduce<KeyRenewal | null>((a, r) => (a && a.seq >= r.seq ? a : r), null);
    if (!newest) return null;
    let seen = 0;
    try {
        seen = Number(localStorage.getItem(key(tenantID))) || 0;
    } catch {
        // No storage: say it again.
    }
    return newest.seq > seen ? newest : null;
}

export function markRenewalSeen(tenantID: string, seq: number): void {
    try {
        localStorage.setItem(key(tenantID), String(seq));
    } catch {
        // No storage: it is said again on the next visit.
    }
}
