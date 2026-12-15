# Verification Evidence

Local and release verification produces reproducible, non-fabricated evidence
artifacts without mutating repository trust roots:

- **DRIFT Bridge Provenance:** `make bridge-provenance` validates the SHA-256
  digests of every file in `tools/drift/bridges/drift_v/` against
  `PROVENANCE.sha256`.
- **DRIFT Contract & Mutation Receipts:** `make drift-gate` (and
  `tools/drift/run-drift.sh`) resolves `.drift/contracts/mcpbridge-core.toml`,
  generates fresh contract mutants, executes `tools/drift/tests/` under
  `-W -gc none`, and verifies `16/16` cases with `0` survived mutants.
- **Sanitizer Evidence:** `make lsan` executes standalone `-gc none` GCC
  binaries with ASan, LSan (`exitcode=23`), and UBSan across all test suites
  and `examples/basic/main.v` (`0` leaks); `make tsan` executes all unit and
  law concurrency suites under GCC ThreadSanitizer (`0` data races).
- **External Consumer & Cross-Platform Evidence:** `make ext-probe` validates
  external `VMODULES` consumption under GC and `-gc none` + LSan; CI validates
  Linux and Windows builds.
- **Release Archive Evidence:** `make package` produces deterministic
  `mcpbridge-<version>.tar.gz` and `SHA256SUMS` in `.build/dist/` with zero
  `.drift/` entries, zero `.sha256` sidecars, and verified inner/outer SHA-256
  manifests.
