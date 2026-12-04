'use client';

// Says that the person's files are locked until they approve the updated
// Drive, and asks for that approval when they click: a phone is never
// notified by itself.

import { useDrive } from '~/lib/use-drive';
import { LockIcon } from './icons';

export function KeyBanner() {
    const { driveKey } = useDrive();
    const { state, asking, pending, error, approve, cancel } = driveKey;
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
                        : pending
                          ? 'Approve Drive in your Privasys Wallet'
                          : 'Your files are locked until you approve this version of Drive'}
                </div>
                <div className="mt-0.5 text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                    {state === 'operator'
                        ? 'Privasys has to update your Drive key before you can approve this version. Your files are safe.'
                        : pending
                          ? pending.pushed
                              ? 'We sent a notification to your phone. If you do not see it, open Vault approvals in the wallet.'
                              : 'Open Vault approvals in the wallet on your phone.'
                          : 'Privasys Drive, or the machine it runs on, was updated. Only you can let it open your Drive key.'}
                </div>
                {error && <div className="mt-1 text-xs text-red-500">{error}</div>}
            </div>
            {state === 'locked' &&
                (asking ? (
                    <div className="flex items-center gap-3">
                        {!pending && (
                            <span className="text-xs" style={{ color: 'var(--drv-text-muted)' }}>
                                Asking…
                            </span>
                        )}
                        {/* Only where the wallet can be on this very device. */}
                        {pending?.walletLink && (
                            <a
                                href={pending.walletLink}
                                className="hidden text-xs underline pointer-coarse:inline"
                                style={{ color: 'var(--drv-accent)' }}
                            >
                                Open the Privasys Wallet
                            </a>
                        )}
                        <button
                            onClick={cancel}
                            className="rounded-full border px-4 py-1.5 text-sm"
                            style={{ borderColor: 'var(--drv-border)' }}
                        >
                            Stop waiting
                        </button>
                    </div>
                ) : (
                    <button onClick={approve} className="drv-btn-primary rounded-full px-4 py-1.5 text-sm">
                        {error ? 'Ask again' : 'Approve'}
                    </button>
                ))}
        </div>
    );
}
