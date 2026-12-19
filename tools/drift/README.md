# DRIFT tooling — `radoxv/mcpbridge`

- `bridges/drift_v/`: vendored MIT DRIFT V bridge pinned by `PROVENANCE.sha256` (`make bridge-provenance`).
- `tests/`: DRIFT bridge test suites executing repository SUTs via qualified imports.
- `run-drift.sh`: local runner writing isolated evidence shards under `.drift-work/run.*`.
- `run-pr-tests.sh`: candidate trusted-runner hook for protected CI.
- `cli-version` / `revision`: pinned DRIFT CLI version and upstream reference revision.

Contract approvals in `.drift/` belong exclusively to the repository owner (`docs/governance.md`). Never fabricate `cli.sha256` or self-approve contracts.
