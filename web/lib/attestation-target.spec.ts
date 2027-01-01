import { attestationStatusOf, computeAppSummary, type AttestationState } from '@privasys/attestation-view';
import { expectedApp, onTestPlatform } from './attestation-target';

const APP = 'D72EAE3C-8f2e-4e7b-9db2-57b4ae62adfa';

/** A finished, genuine check of the app with this id in its certificate. */
const genuine = (id: string) =>
    ({
        result: { quote: { raw_base64: 'AAAA', is_mock: false } },
        quoteVerify: { success: true, status: 'OK' },
        quoteCheckable: true,
        quoteBinding: { status: 'match', ownContext: true, appValues: new Map([['1.3.6.1.4.1.65230.4.1', id]]) }
    }) as unknown as AttestationState;
const badge = (reported: string, appId: string) =>
    attestationStatusOf(computeAppSummary(genuine(reported), expectedApp(appId)), true).status;

describe('expectedApp', () => {
    it('accepts a genuine report about this Drive', () => {
        expect(badge('d72eae3c8f2e4e7b9db257b4ae62adfa', APP)).toBe('verified');
    });

    it('refuses a genuine report about another app', () => {
        expect(badge('cf7a0d585468416884c341ebe0ce4025', APP)).toBe('failed');
    });

    it('refuses every report when the id is not known', () => {
        expect(badge('d72eae3c8f2e4e7b9db257b4ae62adfa', '')).toBe('failed');
    });
});

describe('onTestPlatform', () => {
    it.each([
        ['https://api.developer.test.privasys.org', true],
        ['https://api.developer.privasys.org', false],
        ['https://api.developer.test.privasys.org.example.com', false],
        ['https://example.com/.test.privasys.org', false],
        ['', false]
    ])('%s: %s', (base, test) => {
        expect(onTestPlatform(base)).toBe(test);
    });
});
