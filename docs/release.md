# Release Checklist

1. Verify pinned compiler (`.v-version`, `tools/v-commit`), dependency tags in
   `.github/workflows/ci.yml` (`v_deps`), `vlint.toml`, and DRIFT pins
   (`tools/drift/cli-version`, `tools/drift/revision`). Run `make check` and
   confirm CI passes on Linux and Windows.
2. Verify `.drift/config.toml` and `.drift/contracts/mcpbridge-core.toml`
   (1 contract / 16 cases) are owner-approved, current, and green
   (`make drift-check`, `make drift-gate`), and vendored bridge hashes pass
   (`make bridge-provenance`).
3. Verify `v.mod` / `mcpbridge.version` parity, `vlint` (`0` errors / `0`
   warnings), `make lsan` (`0` leaks), `make tsan` (`0` data races),
   `make ext-probe`, and `CHANGELOG.md`. Confirm honest scope boundaries:
   `v0.1.0` exposes read-only tools only over stdio framing, and all
   credentials/capabilities/guardrails remain strictly inside the Host.
4. Run `tools/harden-github-repo.sh --repo radoxv/mcpbridge --ci-check "ci / ci-gate" --topics "vlang,library,gc-none,mcp,jsonrpc,ai" --discussions`
   (after dry-run review), then run `make package` and verify inner and outer
   `SHA256SUMS` manifests and archive contents (0 `.drift/` entries, 0 `.sha256`
   sidecars) in `.build/dist/` before creating annotated tag `v0.1.0` and
   publishing the GitHub Release (`attach_drift_evidence: true` in
   `.github/workflows/release.yml`).
