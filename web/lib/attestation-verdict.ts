import type { AttestationBadgeStatus, AttestationState } from '@privasys/attestation-view';

export interface AttestationVerdict {
    status: AttestationBadgeStatus;
    /** Why the check failed, in a few words. */
    reason?: string;
}

/**
 * What the page says about its check of the enclave. Verified only when the
 * attestation server answered success for the quote of the report shown:
 * a check that is not finished, or that cannot be made, is never verified.
 */
export function attestationVerdict(state: AttestationState, configured: boolean): AttestationVerdict {
    if (!configured) return { status: 'unavailable' };
    if (state.loading) return { status: 'verifying' };
    // A report from an earlier check can still be on screen after one fails.
    if (state.error) return { status: 'failed', reason: 'Attestation error' };
    if (!state.result) return { status: 'verifying' };

    const quote = state.result.quote;
    if (!quote?.raw_base64) return { status: 'failed', reason: 'No quote' };
    if (quote.is_mock) return { status: 'failed', reason: 'Mock quote' };
    // The quote does not commit to the certificate key of the connection.
    if (quote.report_data_verified === false) return { status: 'failed', reason: 'Quote not bound' };

    if (state.verifying) return { status: 'verifying' };
    if (state.quoteVerifyError) return { status: 'failed', reason: 'Quote not checked' };
    if (!state.quoteVerify) return { status: 'verifying' };
    return state.quoteVerify.success ? { status: 'verified' } : { status: 'failed', reason: 'Quote failed' };
}
