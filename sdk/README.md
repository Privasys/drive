# `sdk/`: `@privasys/drive-sdk`

Tiny TypeScript client over the Privasys Drive REST API. Browser, Node
(≥20), and React Native compatible; uses `fetch` and Web Streams only.

```ts
import { PrivasysDrive, generateExportPassword } from "@privasys/drive-sdk";

const drive = PrivasysDrive.connect({
  baseUrl: "https://drive-demo.apps-test.privasys.org",
  token: idTokenFromWallet,
});

const me = await drive.createTenant({ name: "Bertrand" });
const node = await drive.uploadFile(me.id, "hello.txt", "hello drive", { mime: "text/plain" });

for (const child of await drive.listRoot(me.id)) {
  console.log(child.kind, child.name, child.size_bytes);
}

const zip = await drive.exportZip(me.id);

// Or protected by a password: an AES-256 ZIP that 7-Zip and WinZip open.
const password = generateExportPassword(); // show it once; nobody can recover it
const locked = await drive.exportZip(me.id, { password });
```

## Changes

- **0.4.0, breaking:** the second argument of `exportZip` is now
  `{ password }` instead of a mode. `"ciphertext"` is gone (that archive
  never held the files) and throws a `TypeError`; for the readable ZIP, pass
  nothing instead of `"plaintext"`. New: `generateExportPassword()`.

## Scripts

```bash
npm install
npm test           # node --test, no network
npm run build      # tsc → dist/
```

## Beyond the SDK

The SDK wraps the core REST surface. The filesystem-grade endpoints an
app or an agent uses to treat a folder as a disk (revisions and
`If-Match`, path addressing, append, byte ranges, the long-polling
change feed, `grep` / `glob`, `grants/mine`, quota breakdown, workspace
snapshots) are plain HTTP and are documented in
[docs/apps.md](../docs/apps.md); call them with the same bearer through
`fetch` until the SDK grows wrappers for them.
