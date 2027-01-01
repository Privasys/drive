'use client';

import { createContext, useCallback, useContext, type ReactNode } from 'react';
import {
    attestationStatusOf,
    computeAppSummary,
    useAttestation,
    type AttestationActions,
    type AttestationState
} from '@privasys/attestation-view';
import { expectedApp, onTestPlatform } from './attestation-target';
import { useAuth } from './privasys-auth';
import { RUNTIME } from './runtime-config';

// The page's one live attestation of the Drive enclave. The header badge, the
// sidebar pill and the Security page all show this check, so they can never
// disagree.

export const VERIFY_QUOTE_URL = 'https://as.privasys.org/verify-quote';

// Addressed by the Drive app id, which the service writes into the page.
// Without it there is nothing to check, and the badges say "Not attested".
const ATTEST_URL = RUNTIME.appId ? `${RUNTIME.apiBase}/api/v1/apps/${RUNTIME.appId}/attest` : '';

export const EXPECTED_APP = expectedApp(RUNTIME.appId);
export const ON_TEST_PLATFORM = onTestPlatform(RUNTIME.apiBase);

interface EnclaveAttestation {
    /** The result in short, for the shared badge. */
    badge: ReturnType<typeof attestationStatusOf>;
    /** False when this instance names no app to attest. */
    configured: boolean;
    state: AttestationState;
    refresh: () => void;
    regenerateChallenge: AttestationActions['regenerateChallenge'];
}

const Context = createContext<EnclaveAttestation | null>(null);

/** Runs the check once, for everything inside it. Render it signed in. */
export function EnclaveAttestationProvider({ children }: { children: ReactNode }) {
    const { token } = useAuth();
    const serverToken = useCallback(() => token('attestation-server'), [token]);
    const [state, actions] = useAttestation({
        attestUrl: ATTEST_URL,
        verifyQuoteUrl: VERIFY_QUOTE_URL,
        token: serverToken,
        verifyQuoteToken: serverToken,
        autoInspect: Boolean(ATTEST_URL),
        autoVerifyQuote: Boolean(ATTEST_URL),
        acceptDevelopmentFleet: ON_TEST_PLATFORM
    });
    const configured = Boolean(ATTEST_URL);
    const value: EnclaveAttestation = {
        badge: attestationStatusOf(computeAppSummary(state, EXPECTED_APP), configured),
        configured,
        state,
        refresh: () => void actions.inspect(),
        regenerateChallenge: actions.regenerateChallenge
    };
    return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useEnclaveAttestation(): EnclaveAttestation {
    const value = useContext(Context);
    if (!value) throw new Error('useEnclaveAttestation used outside EnclaveAttestationProvider');
    return value;
}
