// What to tell the person when a request to Drive failed: Drive's own words,
// never the sign-in SDK's text, which is written for developers.

import { RequestRefusedError, RequestTimeoutError, UnsealedAnswerError } from '@privasys/auth';

export function errorText(e: unknown, fallback: string): string {
    if (e instanceof RequestTimeoutError) return 'Drive did not answer in time. Try again.';
    if (e instanceof RequestRefusedError) return 'Drive could not take this request just now. Try again in a moment.';
    if (e instanceof UnsealedAnswerError) return 'The answer from Drive could not be checked. Try again.';
    return e instanceof Error && e.message ? e.message : fallback;
}
