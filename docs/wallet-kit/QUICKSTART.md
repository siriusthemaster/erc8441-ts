# Quickstart

Author: Sirius (@siriusthemaster)

Four commands, run in order from the root of a clean checkout of this repository on Node 22. Each one was run in this order on a fresh clone; the output summary is in the task report. Step 1 needs the npm registry; steps 2 to 4 are offline.

## build

```sh
npm ci
npm run build
npm run wallet-kit:demo
npm run wallet-kit:check
```

1. `npm ci` installs the locked dependencies.
2. `npm run build` compiles `src/` to `dist/`, including the wallet kit.
3. `npm run wallet-kit:demo` derives a receive address from a throwaway master, prints the short form and fingerprint, and scans one self-made payment. It prints `scan matches   1 of 1`.
4. `npm run wallet-kit:check` runs `tests/wallet-kit.test.ts` (zero outbound calls and zero writes) and `scripts/check-llms.mjs`.

Next: pick your wallet in [README.md](README.md) and replace the host stubs in the matching `src/wallet-kit/*.ts` file.
