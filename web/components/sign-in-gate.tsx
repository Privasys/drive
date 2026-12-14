'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { DIRECT_SIGN_IN_REFUSED, useDrive } from '~/lib/use-drive';

// Signed in, and the channel to the enclave not open yet: never an empty page.
// The words wait a moment, so an ordinary load does not flash them.
function Opening({ message }: { message: string | null }) {
    const [waited, setWaited] = useState(0);
    useEffect(() => {
        const soon = setTimeout(() => setWaited(1), 600);
        const late = setTimeout(() => setWaited(2), 10_000);
        return () => {
            clearTimeout(soon);
            clearTimeout(late);
        };
    }, []);
    if (!message && waited === 0) return null;
    return (
        <div role="status" className="mx-auto mt-[20vh] max-w-md px-6 text-center">
            <div className="text-lg font-semibold" style={{ color: 'var(--drv-text)' }}>
                Opening your drive…
            </div>
            {/* The wallet is asked to approve Drive (the first time, or again
                after the enclave changed), or the enclave makes us wait. */}
            <p className="mt-2 text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                {message ?? (waited === 2 ? 'This is taking longer than usual. It continues by itself, for up to a minute.' : '\u00a0')}
            </p>
        </div>
    );
}

// Full-page sign-in gate. The auth SDK renders the ENTIRE surface (page
// presentation, Option C): a templated header with Drive's logo and name,
// the "Secured by Privasys ID" seal and a Close control; Drive's pitch in
// the SDK-styled left panel; every ceremony state on the right; the SDK
// terms footer. Drive renders NO chrome of its own here — one container,
// and reactions to three outcomes: ready (drive bootstraps), cancelled
// (a quiet closed panel with a way back in), error (banner with retry).
export function SignInGate() {
    const { status, error, approval, needsApproval, reconnect, connectInto, signOut, signedOut, signInAgain } = useDrive();
    const ceremonyRef = useRef<HTMLDivElement>(null);
    const started = useRef(false);
    const [closed, setClosed] = useState(false);

    const start = useCallback(() => {
        const el = ceremonyRef.current;
        if (!el || started.current) return;
        started.current = true;
        setClosed(false);
        void connectInto(el)
            .then((outcome) => {
                if (outcome === 'cancelled') setClosed(true);
            })
            .finally(() => {
                started.current = false;
            });
    }, [connectInto]);

    useEffect(() => {
        if (status !== 'signed-out' || closed || signedOut) return;
        start();
    }, [status, closed, signedOut, start]);

    if (status === 'misconfigured') {
        return (
            <div className="flex min-h-screen items-center justify-center px-6" style={{ background: 'var(--drv-surface)' }}>
                <p className="max-w-md rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-600">
                    {error ?? 'Drive is not configured.'}
                </p>
            </div>
        );
    }

    if (closed || (signedOut && status === 'signed-out')) {
        return (
            <div className="flex min-h-screen flex-col items-center justify-center gap-4 px-6 text-center" style={{ background: 'var(--drv-surface)' }}>
                <h1 className="text-xl font-semibold" style={{ color: 'var(--drv-text)' }}>
                    {signedOut ? 'You are signed out' : 'Sign-in closed'}
                </h1>
                <p className="max-w-sm text-sm" style={{ color: 'var(--drv-text-muted)' }}>
                    {signedOut
                        ? 'Sign in with Privasys ID to open your drive again.'
                        : 'You need to sign in with Privasys ID to open your drive.'}
                </p>
                {/* Clearing `closed` remounts the ceremony container; the
                    effect then restarts connect() against it. */}
                <button
                    onClick={() => {
                        setClosed(false);
                        signInAgain();
                    }}
                    className="drv-btn-primary rounded-full px-6 py-2.5 text-[15px]"
                >
                    Sign in
                </button>
            </div>
        );
    }

    return (
        <div className="flex min-h-screen flex-col" style={{ background: 'var(--drv-surface)' }}>
            {status === 'error' && (
                <div className="mx-auto mt-6 flex max-w-md items-center gap-3 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-500">
                    <span className="flex-1">{error ?? 'Could not connect to Drive.'}</span>
                    {needsApproval ? (
                        // From this click only: it asks the person's wallet.
                        <button
                            onClick={() => void reconnect()}
                            className="shrink-0 rounded-full border border-red-500/40 px-3 py-1 text-xs font-medium hover:bg-red-500/10"
                        >
                            Continue
                        </button>
                    ) : error === DIRECT_SIGN_IN_REFUSED ? (
                        // Signing out drops the refused session; the gate
                        // then runs a fresh sign-in.
                        <button
                            onClick={() => signOut({ again: true })}
                            className="shrink-0 rounded-full border border-red-500/40 px-3 py-1 text-xs font-medium hover:bg-red-500/10"
                        >
                            Sign in again
                        </button>
                    ) : (
                        <button
                            onClick={start}
                            className="shrink-0 rounded-full border border-red-500/40 px-3 py-1 text-xs font-medium hover:bg-red-500/10"
                        >
                            Try again
                        </button>
                    )}
                </div>
            )}
            {status === 'connecting' && <Opening message={approval} />}
            {/* The SDK gate fills the viewport (page presentation). */}
            <div ref={ceremonyRef} className="min-h-[640px] w-full flex-1" />
        </div>
    );
}
