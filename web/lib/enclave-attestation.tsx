'use client';

import { createContext, useContext, type ReactNode } from 'react';
import {
    attestationStatusOf,
    computeAttestationSummary,
    useAttestation,
    type AttestationActions,
    type AttestationBadgeStatus,
    type AttestationState
} from '@privasys/attestation-view';
import { useAuth } from './privasys-auth';
import { RUNTIME } from './runtime-config';

// The page's one live attestation of the Drive enclave. The header badge, the
// sidebar pill and the Security page all show this check, so they can never
// disagree.

export const VERIFY_QUOTE_URL = 'https://as.privasys.org/verify-quote';

// Addressed by the Drive app id, which the service writes into the page.
// Without it there is nothing to check, and the badges say "Not attested".
const ATTEST_URL = RUNTIME.appId ? `${RUNTIME.apiBase}/api/v1/apps/${RUNTIME.appId}/attest` : '';

interface EnclaveAttestation {
    /** False when this instance names no app to attest. */
    configured: boolean;
    state: AttestationState;
    actions: AttestationActions;
    status: AttestationBadgeStatus;
    reason?: string;
}

const Context = createContext<EnclaveAttestation | null>(null);

/** Runs the check once, for everything inside it. Render it signed in. */
export function EnclaveAttestationProvider({ children }: { children: ReactNode }) {
    const { token } = useAuth();
    const [state, actions] = useAttestation({
        attestUrl: ATTEST_URL,
        verifyQuoteUrl: VERIFY_QUOTE_URL,
        token: () => token('attestation-server'),
        verifyQuoteToken: () => token('attestation-server'),
        autoInspect: Boolean(ATTEST_URL),
        autoVerifyQuote: Boolean(ATTEST_URL)
    });
    const configured = Boolean(ATTEST_URL);
    const { status, reason } = attestationStatusOf(computeAttestationSummary(state, undefined), configured);
    return <Context.Provider value={{ configured, state, actions, status, reason }}>{children}</Context.Provider>;
}

export function useEnclaveAttestation(): EnclaveAttestation {
    const value = useContext(Context);
    if (!value) throw new Error('useEnclaveAttestation used outside EnclaveAttestationProvider');
    return value;
}
