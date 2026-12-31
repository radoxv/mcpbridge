# Changelog

All notable changes to `radoxv/mcpbridge` will be documented in this file.

## 0.1.1 - 2026-12-17
- Hardened `Server.request_close()` to track already-entered callers in
  `close_waiters` and run deferred `ServerState` reclamation on exit, preventing
  premature state reclamation when `destroy()` runs after `request_close()`
  enters or re-entrantly from a triggered cancel callback.
- Hardened `Server.cancel()` / `Server.cancel_typed()` to return
  `CancelResult{ cancelled: false, found: false }` immediately once closing or
  closed, matching the documented API contract.
- Extended duplicate active typed `RequestId` exclusion (`err_duplicate_request_id`)
  across all request methods (including `ping` and `initialize`) when an
  operational call with the same typed ID is in flight.
- Hardened `SensorLatestHost` `tools/list` (`sensor_host_list_cb`) to verify
  live capability authorization (`CapabilityRegistry.check`) so revoked or
  expired capabilities immediately stop advertising `sensor.latest` and fail
  closed at authorization (`-32001`) before argument schema validation, and
  short-circuited any non-zero context cause (cancellation or deadline) in
  `sensor_host_call_cb`.
- Hardened `StdioTransport`: added resumable bounded overflow discard on
  oversized lines, terminal desynchronization (`err_io_failed`) on mid-frame
  read I/O errors and partial output write failures, rejection of bare trailing
  `\r` at EOF and raw NUL bytes in `write_frame`, fail-fast server/context
  liveness pre-checks in `serve_once`, 64-to-32-bit descriptor bounds checks in
  `fd_read_bytes`/`fd_write_bytes`, and unsigned `u64` attribute formatting in
  `StderrSink`.
- Bounded `tools/call` argument canonicalization scratch buffers from the
  actual incoming frame length rather than `Config.max_frame_bytes`, and kept
  `validate_initialize_params` errors alive until after RPC error encoding.
- Added the `Assertide` reference link to `AGENTS.md`, clarified teardown and
  stdio/buffer-atomicity semantics in `docs/`, and expanded unit/law regression
  test coverage across framing, capability expiry/revocation, deadlines,
  `-gc none` init error paths, and barrier-synchronized concurrency stress.

## 0.1.0 - 2026-12-15

- Initial release of `radoxv/mcpbridge`: explicit-authority MCP `2025-11-25`
  stdio read-only tool bridge over `ai.toolcall` and `schemabridge`.
- Added strict JSON-RPC 2.0 frame parsing with duplicate-key rejection, typed
  `RequestId` (`int` vs `string`, rejecting `null`/floats/booleans/containers),
  atomic `max_frame_bytes`/`max_depth`/`dst` enforcement, and 0-byte
  notifications (`notifications/initialized`, `notifications/cancelled`).
- Added fail-closed session lifecycle (`initialize` advertising only
  `{"tools":{"listChanged":false}}`, rejecting unknown options/capabilities and
  premature operational calls before `notifications/initialized`).
- Added bounded `tools/list` schema export via `schemabridge` and strictly
  validated `tools/call` dispatch enforcing 0 handler invocations on
  unauthorized tools, invalid argument schemas, or revoked host capabilities,
  while verifying `ai.UntrustedBytes` provenance/SHA-256 digests and separating
  JSON-RPC protocol errors from MCP tool execution errors (`isError: true`).
- Added bounded concurrent in-flight tracking (`max_inflight`, monotonic
  `call_id`), live cancellation (`notifications/cancelled`, `Server.cancel`,
  `Server.cancel_typed`), and quiescent `close()`/`destroy()` teardown
  (including re-entrant callback safety), verified with 0 LSan leaks and 0 TSan
  races.
- Added `SensorLatestHost` (`new_sensor_latest_host`) exposing the reference
  read-only `sensor.latest` tool over `ai.toolcall.ToolRegistry`,
  `ai.guard.Guard`, `security.capabilities.CapabilityRegistry`, and
  `schemabridge`.
- Added `StdioTransport` and `StderrSink` separating mutex-serialized
  newline-delimited JSON-RPC stdout framing from redacted `observe.logs` stderr
  diagnostics.
- Added DRIFT behaviour contract `.drift/contracts/mcpbridge-core.toml`
  (16 cases), unit/law/TSan test suites, runnable `examples/basic/main.v`, and
  complete repository documentation.

## [Unreleased]

- Require 55% line coverage per executable library source file in Linux CI.


- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
- **CI (`v_deps`):** sync pinned dependency refs to v0.2.2 (storage), v0.4.2 (bench), v0.4.0 (inspect).
