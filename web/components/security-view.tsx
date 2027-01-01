'use client';

import { AttestationResultView } from '@privasys/attestation-view';
import type { AppChannel } from '@privasys/auth';
import { KeyRenewalList } from './key-renewals';
import { useEnclaveAttestation, VERIFY_QUOTE_URL } from '~/lib/enclave-attestation';

// Full-pane Security view for the Drive enclave, reached from the header badge
// and the sidebar trust footer. Renders the full report (quote, certificate,
// platform extensions) of the check those two summarise, via the shared
// @privasys/attestation-view component: the wording and layout of the chat and
// developer-portal security surfaces.

export function SecurityView({
    session,
    tenantID,
    onBack
}: {
    session: AppChannel;
    tenantID: string;
    onBack?: () => void;
}) {
    const { configured, state, busy, refresh, regenerateChallenge } = useEnclaveAttestation();

    return (
        <div className="flex flex-1 flex-col overflow-y-auto">
            <div className="mx-auto w-full max-w-3xl px-6 py-8">
                <header className="mb-6">
                    {onBack && (
                        <button
                            type="button"
                            onClick={onBack}
                            className="mb-3 inline-flex items-center gap-1 rounded-md text-sm transition-colors hover:opacity-80"
                            style={{ color: 'var(--drv-text-secondary)' }}
                        >
                            <svg
                                width="16"
                                height="16"
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                strokeWidth="2"
                                strokeLinecap="round"
                                strokeLinejoin="round"
                                aria-hidden="true"
                            >
                                <path d="m15 18-6-6 6-6" />
                            </svg>
                            Back
                        </button>
                    )}
                    <h1 className="text-2xl font-semibold" style={{ color: 'var(--drv-text)' }}>
                        Security
                    </h1>
                    <p className="mt-1 text-sm" style={{ color: 'var(--drv-text-secondary)' }}>
                        Live attestation of the Drive enclave that seals and stores your files.
                        Verify it yourself: you don&apos;t have to trust the operator.
                    </p>
                </header>

                <KeyRenewalList session={session} tenantID={tenantID} />

                {!configured ? (
                    <div
                        className="rounded-xl border p-5 text-sm"
                        style={{ borderColor: 'var(--drv-border)', color: 'var(--drv-text-muted)' }}
                    >
                        Attestation is not configured for this instance.
                    </div>
                ) : state.error && !state.result ? (
                    <div className="space-y-3 rounded-xl border border-red-200/50 bg-red-50/40 p-5 text-sm text-red-700 dark:border-red-500/20 dark:bg-red-900/10 dark:text-red-300">
                        <div>{state.error}</div>
                        <button
                            type="button"
                            onClick={refresh}
                            className="rounded-lg border px-3 py-1.5 text-xs font-medium"
                            style={{ borderColor: 'var(--drv-border)' }}
                        >
                            Retry
                        </button>
                    </div>
                ) : !state.result ? (
                    <div
                        className="rounded-xl border p-5 text-sm"
                        style={{ borderColor: 'var(--drv-border)', color: 'var(--drv-text-muted)' }}
                    >
                        Verifying the enclave…
                    </div>
                ) : (
                    <>
                        {state.error && (
                            <div
                                role="alert"
                                className="mb-6 rounded-xl border border-red-200/50 bg-red-50/40 p-5 text-sm text-red-700 dark:border-red-500/20 dark:bg-red-900/10 dark:text-red-300"
                            >
                                The last check failed: {state.error}. The report below is from an earlier one.
                            </div>
                        )}
                        <AttestationResultView
                            result={state.result}
                            quoteVerify={state.quoteVerify}
                            quoteVerifying={state.verifying}
                            quoteVerifyError={state.quoteVerifyError}
                            challenge={state.challenge}
                            onRegenerateChallenge={regenerateChallenge}
                            onRefresh={refresh}
                            loading={busy}
                            verifyQuoteUrl={VERIFY_QUOTE_URL}
                        />
                    </>
                )}
            </div>
        </div>
    );
}
