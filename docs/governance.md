# Governance

- **Repository Owner & Approver:** `Lukasz Radkiewicz` (pinned in
  `.drift/config.toml`).
- **Tooling Pins:**
  - V compiler version and commit: `.v-version`, `tools/v-commit`.
  - Static analyzer policy: `vlint.toml` (72 published rules; no suppressed
    diagnostics).
  - DRIFT CLI version and bridge provenance: `tools/drift/cli-version`,
    `tools/drift/revision`, `tools/drift/bridges/drift_v/PROVENANCE.sha256`.
  - CI & Release workflows: pinned by full commit SHA to
    `radoxv/.github` reusable workflows in `.github/workflows/ci.yml` and
    `.github/workflows/release.yml`.
- **Change Control:**
  - Code, build, and contract changes require a `CHANGELOG.md` entry under
    `## [Unreleased]` (or explicit `skip-changelog` label for non-behavioral
    chores).
  - Behaviour contract changes require explicit owner approval via
    `drift approve` after inspecting `drift review`; automated workers never
    approve contracts or bypass trust roots.
- **Security:** follow [`.github/SECURITY.md`](../.github/SECURITY.md) for
  private vulnerability disclosure.
