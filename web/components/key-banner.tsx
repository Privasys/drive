'use client';

// Says that the person's files are locked until they approve the updated
// Drive, and asks for that approval when they click: a phone is never
// notified by itself. The sign-in SDK shows the approval and the wait on the
// phone.

import { useDrive } from '~/lib/use-drive';
import { LockIcon } from './icons';

export function KeyBanner() {
    const { driveKey } = useDrive();
    const { state, asking, error, approve } = driveKey;
    if (state !== 'locked' && state !== 'operator') return null;

    return (
        <div
            role="status"
            className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b px-5 py-3 text-sm"
            style={{ borderColor: 'var(--drv-border)', background: 'var(--drv-accent-weak)' }}
        >
            <LockIcon width={18} height={18} style={{ color: 'var(--drv-accent)' }} />
            <div className="min-w-[16rem] flex-1">
                <div className="font-semibold">
                    {state === 'operator'
                        ? 'Your files are locked for now'
                        : asking
                          ? 'Approve Drive in your Privasys Wallet'
                          : 'Your files are locked until you approve this version of Drive'}
                </div>
                <div className="mt-0.5 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                    {state === 'operator'
                        ? 'Privasys has to update your Drive key before you can approve this version. Your files are safe.'
                        : asking
                          ? 'Follow the steps in the window that opened.'
                          : 'Privasys Drive, or the machine it runs on, was updated. Only you can let it open your Drive key.'}
                </div>
                {error && <div className="mt-1 text-xs text-red-500">{error}</div>}
            </div>
            {state === 'locked' && !asking && (
                <button onClick={approve} className="drv-btn-primary rounded-full px-4 py-1.5 text-sm">
                    {error ? 'Ask again' : 'Approve'}
                </button>
            )}
        </div>
    );
}
