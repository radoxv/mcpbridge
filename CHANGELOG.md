# Changelog

All notable changes to `radoxv/mcpbridge` will be documented in this file.

## [Unreleased]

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
