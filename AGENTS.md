# AGENTS.md — radoxv/mcpbridge

Explicit-authority MCP `2025-11-25` stdio read-only tool bridge over
`ai.toolcall` and `schemabridge` (pinned compiler in `.v-version` and
`tools/v-commit`).

## Read by task

- **Orient:** start with `README.md`, `mcpbridge.v`, `session.v`, `tools.v`,
  `dispatch.v`, `stdio.v`, and their tests.
- **Public API:** read `docs/api-design.md` and `docs/modules/mcpbridge.md`.
- **Ownership, Concurrency & `-gc none` rules:** read
  `docs/ownership-lifetime.md` and `docs/laws.md`.
- **Covered behaviour:** read `.drift/contracts/mcpbridge-core.toml` and
  `docs/contract.md`.
- **V compiler or `vlib` bugs:** follow the
  [upstream V guide](https://github.com/radoxv/.github/blob/main/docs/upstream-v.md).
- **Evidence & release claims:** verify completion and release claims against
  fresh receipts using [`Assertide`](https://github.com/rad-ox/assertide).

## Hard invariants

- **Strict import DAG:** direct `v.mod` dependencies are `radoxv/base`,
  `radoxv/ai`, and `radoxv/schemabridge` (with transitive `codec`, `observe`,
  and `security` surfaces explicitly allow-listed in `tools/check_imports.py`).
  Never modify `ai` or `schemabridge` from this repo and never import DRIFT or
  vlib `log`/`context` in production code. Run `make check-imports`.
- **Error-code range:** all `mcpbridge` error codes live in `268000..268099`
  (repo allocation `268000..269999`). Zero overlap, zero out-of-range codes.
- **Strict authority boundary & data/control separation:**
  - Credentials, identity mapping, `security.capabilities.CapabilityRegistry`,
    `ai.guard.Guard`, and `ai.toolcall.ToolRegistry.call` stay exclusively
    inside the Host behind `HostRef`.
  - Client JSON-RPC parameters can never choose or escalate permissions.
  - Unauthorized/unknown tools, invalid argument schemas, revoked capabilities,
    and premature operational calls before `notifications/initialized` produce
    **0** invocations of the underlying tool handler.
  - Tool outputs cross the host boundary as `ai.UntrustedBytes` with verified
    provenance and SHA-256 `content_digest`, remaining strictly untrusted data.
  - JSON-RPC protocol errors (`error: {code, message}`) are strictly separated
    from MCP tool execution errors (`result: {content, isError: true}`).
- **Protocol & framing strictness:**
  - Negotiate only `protocolVersion == "2025-11-25"`; advertise only
    `{"tools":{"listChanged":false}}`.
  - Distinguish integer `RequestId` (`1`) from string `RequestId` (`"1"`);
    reject `null`, floats (`1.5`, `1.0`, `1e0`, `-0`), booleans, containers,
    and duplicate JSON keys.
  - Notifications produce `0` response bytes (`dst` untouched).
  - Enforce `max_frame_bytes` and `max_depth` atomically before dispatch, and
    enforce `dst.len` atomically before writing any byte to `dst` (and before
    advancing session phase on `initialize`).
  - Keep protocol stdout serialized newline-delimited JSON-RPC only; route
    redacted diagnostics solely to stderr via `observe.logs`.
- **Concurrency & `-gc none` safety:**
  - Never hold the server mutex during `host.list_fn`, `host.call_fn`, or
    `bctx.Cancel.cancel()`.
  - `close()` and `destroy()` must cancel active calls and quiesce all active
    handlers/callbacks before clearing `HostRef` and freeing owned state
    (including re-entrant `destroy()` from inside a callback).
  - Keep `make lsan` at `0` leaks and `make tsan` at `0` races. Always set
    `V_C_ERROR_BUG_REPORT_DISABLED=1`.
- **Governance:** never weaken tests or oracles, fabricate or reuse stale
  evidence, edit trust roots, or run `drift approve` on the owner's behalf.
- Update `CHANGELOG.md` under `## [Unreleased]` for code, build, and contract
  PRs unless `skip-changelog` is applied.

## Verify

- Targeted: `make check-imports`, `make check-docs`, `make ext-probe`,
  `make fmt`, `make vet`, `make test`, `make lsan`, `make tsan`, `make lint`.
- Full: `make check` adds DRIFT contract checks, DRIFT gate with contract
  mutants, and bridge provenance verification.
