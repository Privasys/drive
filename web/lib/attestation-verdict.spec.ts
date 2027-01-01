import type { AttestationState } from '@privasys/attestation-view';
import { attestationVerdict } from './attestation-verdict';

const quote = { type: 'TDX Quote', is_mock: false, raw_base64: 'AAAA', report_data_verified: true };
const report = (q: object | null) => ({ quote: q }) as unknown as AttestationState['result'];
const ok = { success: true, status: 'OK' };

/** A finished check that succeeded, with some of it changed. */
const verdict = (change: Partial<AttestationState> = {}, configured = true) =>
    attestationVerdict(
        {
            result: report(quote),
            quoteVerify: ok,
            challenge: '',
            loading: false,
            verifying: false,
            error: null,
            quoteVerifyError: null,
            ...change
        },
        configured
    );

describe('attestationVerdict', () => {
    it('is verified when the server answered success for the report shown', () => {
        expect(verdict()).toEqual({ status: 'verified' });
    });

    it('is verifying until the check has finished', () => {
        const verifying = { status: 'verifying' };
        expect(verdict({ result: null, quoteVerify: null })).toEqual(verifying); // not started
        expect(verdict({ result: null, quoteVerify: null, loading: true })).toEqual(verifying);
        expect(verdict({ quoteVerify: null })).toEqual(verifying); // report here, quote check not started
        expect(verdict({ quoteVerify: null, verifying: true })).toEqual(verifying);
        expect(verdict({ loading: true })).toEqual(verifying); // a refresh over an earlier success
        expect(verdict({ verifying: true })).toEqual(verifying);
    });

    it('has failed when a report has no quote that can be checked', () => {
        const unchecked = (q: object | null) => verdict({ result: report(q), quoteVerify: null });
        expect(unchecked(null)).toEqual({ status: 'failed', reason: 'No quote' });
        expect(unchecked({ ...quote, raw_base64: '' })).toEqual({ status: 'failed', reason: 'No quote' });
        expect(unchecked({ ...quote, is_mock: true })).toEqual({ status: 'failed', reason: 'Mock quote' });
    });

    it('has failed when a later check fails, with the earlier report still shown', () => {
        expect(verdict({ error: 'Attest request failed: 502', quoteVerify: null })).toEqual({
            status: 'failed',
            reason: 'Attestation error'
        });
    });

    it('has failed when there is no report at all', () => {
        expect(verdict({ result: null, quoteVerify: null, error: 'offline' }).status).toBe('failed');
    });

    it('has failed when the server refuses the quote, or cannot be asked', () => {
        expect(verdict({ quoteVerify: { success: false, status: 'FAILED' } })).toEqual({
            status: 'failed',
            reason: 'Quote failed'
        });
        expect(verdict({ quoteVerify: null, quoteVerifyError: '503' })).toEqual({
            status: 'failed',
            reason: 'Quote not checked'
        });
        expect(verdict({ quoteVerifyError: '503' }).status).toBe('failed'); // an earlier success kept
    });

    it('has failed when the quote is not bound to the certificate key', () => {
        expect(verdict({ result: report({ ...quote, report_data_verified: false }) })).toEqual({
            status: 'failed',
            reason: 'Quote not bound'
        });
    });

    it('is unavailable when there is nothing to check', () => {
        expect(verdict({}, false)).toEqual({ status: 'unavailable' });
    });
});
