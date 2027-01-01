import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
    resolve: {
        alias: { '~': fileURLToPath(new URL('.', import.meta.url)) }
    },
    test: {
        globals: true,
        environment: 'node',
        include: ['lib/**/*.spec.ts'],
        // The auth SDK ships extensionless ESM imports and the attestation view
        // TypeScript source, which Node refuses; let Vite resolve them like the
        // Next build does.
        server: { deps: { inline: ['@privasys/auth', '@privasys/attestation-view'] } }
    }
});
