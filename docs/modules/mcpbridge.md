# Module `mcpbridge`

Root module (`import mcpbridge`) providing the MCP `2025-11-25` stdio read-only
tool bridge, typed `RequestId` dispatch, bounded concurrent cancellation,
reference `sensor.latest` Host, and newline-delimited stdio framing.

## Constants & Error Codes (`268000..268099`)

- `version = '0.1.0'`
- `supported_protocol_version = '2025-11-25'`
- Stable error codes:
  - `err_invalid_config = 268001`
  - `err_uninitialized = 268002`
  - `err_closed = 268003`
  - `err_invalid_frame = 268004`
  - `err_frame_too_large = 268005`
  - `err_depth_exceeded = 268006`
  - `err_buffer_too_small = 268007`
  - `err_inflight_limit = 268008`
  - `err_invalid_context = 268009`
  - `err_canceled = 268010`
  - `err_deadline_exceeded = 268011`
  - `err_host_failed = 268012`
  - `err_schema_export = 268013`
  - `err_encode_failed = 268014`
  - `err_invalid_request_id = 268015`
  - `err_io_failed = 268016`
  - `err_duplicate_request_id = 268017`
- Wire JSON-RPC / MCP error codes: `rpc_parse_error` (`-32700`),
  `rpc_invalid_request` (`-32600`), `rpc_method_not_found` (`-32601`),
  `rpc_invalid_params` (`-32602`), `rpc_internal_error` (`-32603`),
  `rpc_unauthorized` (`-32001`), `rpc_server_not_initialized` (`-32002`),
  `rpc_inflight_limit` (`-32003`), `rpc_request_cancelled` (`-32800`).

## Server & Session API

- `Config` (`validate()`): explicit `protocol_version`, `max_frame_bytes`,
  `max_depth`, `max_inflight`, `max_tools`, `server_name`, `server_version`.
- `RequestId` (`int_request_id`, `str_request_id`, `is_valid`, `equal`): strict
  typed identifier (`1 != "1"`).
- `HostRef` (`list_fn`, `call_fn`, `user_data`, `is_valid`): zero-boxing Host
  boundary.
- `new_server(cfg Config, host HostRef) !Server`
- `(mut s Server) handle_into(mut ctx bctx.Context, frame []u8, mut dst []u8) !int`
- `(mut s Server) cancel(request_id string) !CancelResult`
- `(mut s Server) cancel_typed(id RequestId) !CancelResult`
- `(s &Server) is_valid() bool`, `is_ready() bool`, `is_closed() bool`,
  `inflight_count() int`
- `(mut s Server) request_close()`, `(mut s Server) close()`, and `(mut s Server) destroy()` (quiescent,
  idempotent, re-entrant callback safe).

## Reference Read-Only Host (`sensor.latest`)

- `SensorReading`, `SensorReadFn`, `SensorHostConfig` (`validate()`),
  `SensorLatestHost`
- `new_sensor_latest_host(cfg SensorHostConfig) !SensorLatestHost`
- `(h &SensorLatestHost) host_ref() HostRef`
- `(h &SensorLatestHost) handler_call_count() u64`
- `(mut h SensorLatestHost) revoke_capability() !`
- `(mut h SensorLatestHost) set_tool_exposed(exposed bool)`
- `(mut h SensorLatestHost) verify_audit_log() !`
- `(mut h SensorLatestHost) destroy()`

## Stdio Framing & Redacted Stderr Diagnostics

- `StreamReadFn`, `StreamWriteFn`, `StdioStreams`, `fd_read_bytes`,
  `fd_write_bytes`, `os_stdio_streams()`, `os_stderr_write_fn`
- `StderrSink`: `new_stderr_sink(...) !StderrSink`, `as_log_sink_ref() !logs.LogSinkRef`,
  `destroy()`
- `StdioConfig`, `ServeStep`, `StdioTransport`: `new_stdio_transport(...) !StdioTransport`,
  `read_frame_into(mut dst []u8) !int` (resumable bounded overflow discard on oversized lines;
  terminal `err_io_failed` on mid-frame read I/O errors),
  `write_frame(frame []u8) !int` (terminal `err_io_failed` after partial write I/O failure),
  `serve_once(mut ctx bctx.Context, mut srv Server) !ServeStep` (pre-checks server/context liveness
  before consuming input), `destroy()`
