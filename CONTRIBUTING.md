# Contributing

Thanks for helping with the reference kernel.

## Start with the claim boundary

Before opening a pull request, read:

- `docs/contract.md`
- `docs/conformance.md`
- `docs/claim-to-evidence.md`
- `docs/unsupported.md`

A change is not complete when code compiles alone. It must name the platform actually executed, the protected effect being checked, and the claim that should or should not be promoted.

## Pull-request checklist

1. Create a focused branch from `main`.
2. Add or update an executable test whenever runtime behavior changes.
3. Add a `C09-*` row ID to the test name when the change corresponds to the research conformance matrix.
4. Run:

   ```bash
   npm ci
   npm run typecheck
   npm test
   npm run demo -- --state-dir .demo-run
   ```

5. If changing cross-platform behavior, provide separate Darwin and Linux evidence with the same source digest. A successful local run is not cross-platform evidence.
6. Update `docs/claim-to-evidence.md`, `docs/conformance.md` or `docs/unsupported.md` when support changes.
7. Never describe a same-user subprocess as sandboxed.
8. Do not commit private keys, certificate material, runtime state directories, generated snapshots or `.demo-run`.

## Scope

Large API surface changes, marketplace behavior, update systems or automatic discovery need an accepted ADR first. Prefer a narrow interface, a failing conformance row, and executable evidence over speculative compatibility code.
