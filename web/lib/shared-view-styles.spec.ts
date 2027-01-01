import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwind from '@tailwindcss/postcss';
import postcss from 'postcss';

// The shared attestation view brings its classes as source. If the stylesheet
// stops finding that source, the page still builds and the view loses its
// borders, spacing and colours without an error: this test is the error.
const web = fileURLToPath(new URL('..', import.meta.url));
const view = join(web, 'node_modules/@privasys/attestation-view/src');
const UTILITY =
    /^(dark:|hover:|sm:|md:)*(bg|text|border|rounded|p|px|py|mt|mb|space|flex|grid|gap|font|min|max|w|h|items|justify)-[\w/[\].-]+$/;

describe('the shared attestation view', () => {
    it('has every one of its styles in Drive', async () => {
        const used = new Set<string>();
        for (const f of readdirSync(view, { recursive: true }) as string[]) {
            if (!f.endsWith('.tsx')) continue;
            for (const [, text] of readFileSync(join(view, f), 'utf8').matchAll(/['"`]([^'"`\n]*)['"`]/g)) {
                text.split(/\s+/).filter((c) => UTILITY.test(c)).forEach((c) => used.add(c));
            }
        }
        expect(used.size).toBeGreaterThan(100);

        const file = join(web, 'styles/globals.css');
        const { css } = await postcss([tailwind({ base: web })]).process(readFileSync(file, 'utf8'), { from: file });
        const missing = [...used].filter((c) => !css.includes('.' + c.replace(/([:/[\].])/g, '\\$1')));
        expect(missing).toEqual([]);
    }, 30_000);
});
