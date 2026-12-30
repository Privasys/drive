'use client';

// Says that the operator renewed the person's Drive key while they were away:
// a notice until they close it, and the dates on the Security page. The dates
// come from the drive's own history, which nobody can edit.

import { useEffect, useState } from 'react';
import type { AppChannel } from '@privasys/auth';
import { listKeyRenewals, type KeyRenewal } from '~/lib/drive-api';
import { formatDate } from '~/lib/format';
import { unseenRenewal, markRenewalSeen } from '~/lib/key-renewals';

function useKeyRenewals(session: AppChannel, tenantID: string): KeyRenewal[] {
    const [renewals, setRenewals] = useState<KeyRenewal[]>([]);
    useEffect(() => {
        let current = true;
        setRenewals([]);
        listKeyRenewals(session, tenantID)
            .then((r) => current && setRenewals(r))
            .catch(() => {}); // read again on the next visit
        return () => {
            current = false;
        };
    }, [session, tenantID]);
    return renewals;
}

export function KeyRenewalNotice({ session, tenantID }: { session: AppChannel; tenantID: string }) {
    const renewals = useKeyRenewals(session, tenantID);
    const [closed, setClosed] = useState(0);
    const renewal = unseenRenewal(renewals, tenantID);
    if (!renewal || renewal.seq <= closed) return null;
    return (
        <div
            role="status"
            className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b px-5 py-3 text-sm"
            style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-accent-weak)' }}
        >
            <div className="min-w-[16rem] flex-1">
                <div className="font-semibold">
                    Your Drive key was renewed for you on {formatDate(renewal.at)}
                </div>
                <div className="mt-0.5 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                    {renewal.detail} It is the same key with the same rules, and the operator of this Drive saw
                    neither the key nor your files.
                </div>
            </div>
            <button
                onClick={() => {
                    markRenewalSeen(tenantID, renewal.seq);
                    setClosed(renewal.seq);
                }}
                className="drv-btn-primary rounded-full px-4 py-1.5 text-sm"
            >
                Got it
            </button>
        </div>
    );
}

export function KeyRenewalList({ session, tenantID }: { session: AppChannel; tenantID: string }) {
    const renewals = useKeyRenewals(session, tenantID);
    if (renewals.length === 0) return null;
    return (
        <section
            className="mb-6 rounded-xl border p-5 text-sm"
            style={{ borderColor: 'var(--drv-border)', color: 'var(--drv-text-secondary)' }}
        >
            <h2 className="font-semibold" style={{ color: 'var(--drv-text)' }}>
                Your Drive key
            </h2>
            <p className="mt-1">
                A Drive key ends after 90 days. It is renewed when you open Drive and it is more than a month
                old. If you stay away, or before a platform update, the operator of this Drive can renew it. It
                stays the same key with the same rules, and the operator sees neither the key nor your files.
            </p>
            <ul className="mt-2 list-disc pl-5">
                {renewals.map((r) => (
                    <li key={r.seq}>
                        Renewed by the operator on {formatDate(r.at)}. {r.detail}
                    </li>
                ))}
            </ul>
        </section>
    );
}
