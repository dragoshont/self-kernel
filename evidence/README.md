# Executed evidence

Run from the repository root:

```bash
npm run evidence
```

The script executes typecheck, the full Vitest suite, and the loopback two-kernel demo. It writes:

- `latest.json` — environment, exit statuses, test count, claim boundaries and public demo summary;
- `typecheck.log` — compiler output;
- `vitest.json` / `vitest.log` — machine-readable and human-readable test output;
- `local-demo.stdout.json` / `local-demo.stderr.log` — public demo output and errors;
- `sanitization.log` — files whose machine-local paths, private IP addresses or SSH destinations were redacted.

Runtime private keys and disposable state are removed. `scripts/sanitize-evidence.ts` replaces home paths, RFC1918 addresses and `<ssh-destination>` destinations while retaining loopback endpoints, digests, statuses and public certificate fingerprints. This directory never records a Linux, physical-machine, native-Pi or full-A2A claim unless those commands are actually run and the result file is separately identified.
