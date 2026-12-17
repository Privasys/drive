import { describe, expect, it } from 'vitest';
import { RequestTimeoutError, UnsealedAnswerError } from '@privasys/auth';
import { errorText } from './error-text';

describe('errorText', () => {
    it("says the SDK's errors in Drive's words", () => {
        expect(errorText(new RequestTimeoutError(60000, 'GET /x'), 'f')).toBe('Drive did not answer in time. Try again.');
        expect(errorText(new UnsealedAnswerError(502), 'f')).toMatch(/could not be checked/);
    });
    it("keeps Drive's own messages, and falls back", () => {
        expect(errorText(new Error('Folder not found.'), 'f')).toBe('Folder not found.');
        expect(errorText('x', 'Could not load this folder.')).toBe('Could not load this folder.');
    });
});
