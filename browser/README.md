# Packed-package browser Worker checks

```sh
npm ci
npx playwright install --with-deps chromium
npm run typecheck:browser
npm run test:browser
```

The runner builds the candidate package, creates a local npm tarball, installs it
in an empty OS temporary directory outside the repository, and bundles its public package
entry point with esbuild's browser platform. This checks the same package exports,
files and runtime dependency resolution a consumer receives; it does not publish
or test a different version fetched from the npm registry. Installation needs npm
registry access for dependencies; test execution allows only the local server.

Playwright uses real Chromium module Workers on a loopback secure context. Every
existing `scheme3-known-answers.json` vector is checked for key generation, fixed
payment generation, scanning and one-time key derivation. Additional cases check
malformed announcements, error codes, typed-array clone/transfer semantics and
unseeded key/payment generation using the browser CSPRNG. Expected private values
are public synthetic test fixtures; Worker replies expose only comparison booleans
and public fields. No RPC, wallet connection or transaction submission is used.

The transfer test deliberately transfers a synthetic seed into a Worker and a
public meta-address back. It is a serialization test, not a key-custody design.
These checks cover Chromium; they do not establish compatibility with every
browser, production CSP configuration, bundler or Worker lifecycle design.

`BROWSER_TEST_PORT` overrides the default loopback port `18441`. The server exposes
only the test HTML, browser SDK bundle and Worker file. Generated tarballs and browser
bundles stay under `.browser/` and never ship in the npm package. The temporary
consumer and its dependencies are removed after bundling, including on failure.
