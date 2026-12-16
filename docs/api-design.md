# API Design

All public surfaces in `mcpbridge` follow strict fail-closed configuration,
zero ambient authority, explicit caller-owned buffers (`*_into`), and
zero-boxing callback refs (`HostRef`, `StdioStreams`).

## Core Types & Signatures

```v
pub const version = '0.1.0'
pub const supported_protocol_version = '2025-11-25'

pub struct Config {
pub:
	protocol_version string
	max_frame_bytes  int
	max_depth        int
	max_inflight     int
	max_tools        int
	server_name      string
	server_version   string
}

pub struct HostRef {
pub:
	list_fn   HostListFn = unsafe { nil }
	call_fn   HostCallFn = unsafe { nil }
	user_data voidptr
}

pub struct CancelResult {
pub:
	cancelled bool
	found     bool
}

pub fn new_server(cfg Config, host HostRef) !Server
pub fn (mut s Server) handle_into(mut ctx bctx.Context, frame []u8, mut dst []u8) !int
pub fn (mut s Server) cancel(request_id string) !CancelResult
pub fn (mut s Server) cancel_typed(id RequestId) !CancelResult
pub fn (mut s Server) close()
pub fn (mut s Server) destroy()
```

## Error Boundary: V Errors vs JSON-RPC Errors vs MCP Tool Errors

`mcpbridge` maintains a crisp three-way error classification:

1. **V `IError` (`268001..268017`, `dst` left bit-for-bit untouched):**
   - Invalid/uninitialized handle (`err_uninitialized`, `err_closed`,
     `err_invalid_context`, `err_canceled`, `err_deadline_exceeded`).
   - Pre-dispatch frame rejection (`err_frame_too_large`, `err_depth_exceeded`,
     `err_invalid_frame`, `err_invalid_request_id` on `null`/float/boolean/container
     IDs, duplicate JSON keys, unknown top-level JSON-RPC keys).
   - Concurrency admission rejection (`err_inflight_limit`,
     `err_duplicate_request_id`).
   - Output buffer shortage (`err_buffer_too_small`) measured atomically before
     writing any byte to `dst`. For `initialize`, capacity is measured before
     advancing session phase (phase-atomic); for `tools/call`, capacity is
     measured after `host.call_fn` returns its payload (`dst` remains untouched,
     while the host invocation itself has already executed).
2. **JSON-RPC 2.0 Protocol Errors (`{"jsonrpc":"2.0","id":...,"error":{"code":...,"message":"..."}}`):**
   - `rpc_invalid_request` (`-32600`): duplicate `initialize` or notification
     method sent with an `id`.
   - `rpc_method_not_found` (`-32601`): unsupported MCP method.
   - `rpc_invalid_params` (`-32602`): unsupported `protocolVersion`, unknown
     options/capabilities, invalid `tools/call` params or argument schema
     failure (0 handler calls).
   - `rpc_unauthorized` (`-32001`): unknown/unexposed tool or denied/revoked
     host capability (0 handler calls).
   - `rpc_server_not_initialized` (`-32002`): operational method before
     `initialize` + `notifications/initialized` (0 handler calls).
   - `rpc_request_cancelled` (`-32800`): request cancelled via
     `notifications/cancelled`, `Server.cancel*`, or `Server.close()`.
   - `rpc_internal_error` (`-32603`): host output failed provenance/digest or
     `outputSchema` verification.
3. **MCP Tool Execution Errors (`{"jsonrpc":"2.0","id":...,"result":{"content":[...],"isError":true}}`):**
   - Returned strictly when an authorized, schema-valid tool invocation ran the
     underlying handler and the host reported `HostCallOutcome.tool_error`.

## Typed `RequestId` & Cancellation Semantics

- `int_request_id(1)` and `str_request_id('1')!` are distinct values
  (`equal()` returns `false`).
- `Server.cancel(request_id)` targets **only** string-typed IDs; integer IDs
  must be cancelled via `Server.cancel_typed(int_request_id(n))` or
  `notifications/cancelled` with a numeric `requestId`.
- Calling `cancel` or `cancel_typed` on an unknown, already-completed, or
  closed-server ID is an idempotent no-op returning
  `CancelResult{ cancelled: false, found: false }`.

## Reference Host & Stdio Helpers

- `new_sensor_latest_host(cfg SensorHostConfig) !SensorLatestHost`: exposes the
  single read-only tool `sensor.latest` backed by `ai.toolcall.ToolRegistry`,
  `ai.guard.Guard`, `security.capabilities.CapabilityRegistry`, and
  `schemabridge`, with `host_ref()`, `handler_call_count()`,
  `revoke_capability()`, `set_tool_exposed()`, `verify_audit_log()`, and
  `destroy()`.
- `new_stdio_transport(cfg StdioConfig) !StdioTransport` &
  `new_stderr_sink(write_fn, write_data, max_line_bytes) !StderrSink`: separate
  newline-delimited JSON-RPC stdout (backed by unbuffered `fd_read_bytes` /
  `fd_write_bytes` for interactive pipes) from redacted `observe.logs` stderr
  output. `serve_once` processes one frame synchronously; for concurrent live
  `notifications/cancelled` over stdio, read frames on one reader loop with
  `read_frame_into`, dispatch `notifications/cancelled` inline, and run slow
  `tools/call` frames on worker threads writing replies via `write_frame`.
  `read_frame_into` bounds per-call discard on oversized lines (resuming until
  `\n` on subsequent calls so tail bytes can never be smuggled) and enters a
  terminal desynchronized state (`err_io_failed`) on mid-frame read I/O errors;
  similarly `write_frame` enters a terminal output desynchronized state
  (`err_io_failed`) if `write_fn` fails after emitting partial frame bytes
  (already-transmitted bytes cannot be rolled back). `serve_once` validates
  `Server` liveness and `Context` cancellation/deadline before reading from
  stdin (`err_uninitialized`, `err_canceled`, `err_deadline_exceeded`,
  `err_closed` are terminal for a serve loop and leave input unconsumed).

## Protocol Profile & Platform Notes

- **Strict fail-closed MCP `2025-11-25` profile:** `v0.1.0` intentionally enforces
  a fail-closed read-only profile: `initialize` rejects mismatched
  `protocolVersion` (`-32602`), unknown top-level options, unknown client
  capabilities (nested fields inside known client capability objects `roots`,
  `sampling`, `elicitation`, and `tasks` are treated as opaque objects and never
  grant authority), and unknown request params (including `_meta`). Malformed
  JSON, invalid/null/float IDs, duplicate active IDs, unknown notifications, and
  `max_inflight` saturation fail atomically as V errors with `dst` untouched.
- **OS stdio host obligations (`os_stdio_streams()`):** hosts deploying over
  real OS pipes should ignore `SIGPIPE` on POSIX (so a disconnected client yields
  `err_io_failed` instead of terminating the process) and place stdin/stdout in
  binary mode (`_O_BINARY`) on Windows to avoid CR/LF translation.
- **Callback error ownership (`-gc none`):** custom `HostListFn`, `HostCallFn`,
  `StreamReadFn`, and `StreamWriteFn` callbacks should return
  `base.errors.StructuredError` (e.g. `errors.new_literal`) or static error
  literals so `mcpbridge` releases errors deterministically via
  `errors.destroy_error`.
