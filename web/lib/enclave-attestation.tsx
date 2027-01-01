'use client';

import { createContext, useCallback, useContext, type ReactNode } from 'react';
import { useAttestation, type AttestationActions, type AttestationState } from '@privasys/attestation-view';
import { attestationVerdict, type AttestationVerdict } from './attestation-verdict';
import { useAuth } from './privasys-auth';
import { RUNTIME } from './runtime-config';

// The page's one live attestation of the Drive enclave. The header badge, the
// sidebar pill and the Security page all show this check, so they can never
// disagree.

export const VERIFY_QUOTE_URL = 'https://as.privasys.org/verify-quote';

// Addressed by the Drive app id, which the service writes into the page.
// Without it there is nothing to check, and the badges say "Not attested".
const ATTEST_URL = RUNTIME.appId ? `${RUNTIME.apiBase}/api/v1/apps/${RUNTIME.appId}/attest` : '';

interface EnclaveAttestation extends AttestationVerdict {
    /** False when this instance names no app to attest. */
    configured: boolean;
    state: AttestationState;
    /** A check is under way. `refresh` waits for it: an answer about an
     *  earlier report must never arrive during the check of a newer one. */
    busy: boolean;
    refresh: () => void;
    regenerateChallenge: AttestationActions['regenerateChallenge'];
}

const Context = createContext<EnclaveAttestation | null>(null);

/** Runs the check once, for everything inside it. Render it signed in. */
export function EnclaveAttestationProvider({ children }: { children: ReactNode }) {
    const { token } = useAuth();
    // One function for the life of the page: the hook checks the quote again
    // whenever it is given a new one.
    const serverToken = useCallback(() => token('attestation-server'), [token]);
    const [state, actions] = useAttestation({
        attestUrl: ATTEST_URL,
        verifyQuoteUrl: VERIFY_QUOTE_URL,
        token: serverToken,
        verifyQuoteToken: serverToken,
        autoInspect: Boolean(ATTEST_URL),
        autoVerifyQuote: Boolean(ATTEST_URL)
    });
    const configured = Boolean(ATTEST_URL);
    const verdict = attestationVerdict(state, configured);
    const busy = verdict.status === 'verifying';
    const value: EnclaveAttestation = {
        ...verdict,
        configured,
        state,
        busy,
        refresh: () => {
            if (!busy) void actions.inspect();
        },
        regenerateChallenge: actions.regenerateChallenge
    };
    return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useEnclaveAttestation(): EnclaveAttestation {
    const value = useContext(Context);
    if (!value) throw new Error('useEnclaveAttestation used outside EnclaveAttestationProvider');
    return value;
}
