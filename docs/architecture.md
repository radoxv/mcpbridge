# Architecture & Import DAG

`radoxv/mcpbridge` implements a bounded, explicit-authority MCP `2025-11-25`
stdio bridge for read-only tools. It is intentionally layered as a thin
protocol and framing adapter: **all authority stays in the Host**.

## Module Structure

Root module `mcpbridge` is decomposed into five focused files:

- `mcpbridge.v` — public constants (`version`, `supported_protocol_version`,
  error codes `268001..268017`, JSON-RPC wire error codes), `Config`,
  `RequestId`, `CancelResult`, `ToolDescriptor`, `HostCallResult`, `HostRef`,
  `Server`, cancellation primitives, and quiescent `close()`/`destroy()`.
- `session.v` — MCP `2025-11-25` session phase machine (`.uninitialized` ->
  `.initialized_pending` -> `.ready` -> `.closed`), strict `initialize`
  negotiation, minimal capability advertisement (`tools.listChanged = false`),
  `notifications/initialized`, and `ping`.
- `tools.v` — `tools/list` deterministic sorted export via `schemabridge`,
  `tools/call` pre-authorization and authoritative `codec.schema` argument
  validation, verified `ai.UntrustedBytes` output encoding, and the reference
  `SensorLatestHost` (`sensor.latest`) over `ai.toolcall` + `ai.guard` +
  `security.capabilities`.
- `dispatch.v` — two-pass error-atomic `FrameWriter`, strict `codec.json`
  `.reject` parsing, typed `RequestId` parsing, `notifications/cancelled`,
  bounded in-flight slot acquisition/release, and `Server.handle_into`.
- `stdio.v` — `StdioTransport` (bounded newline-delimited reader +
  mutex-serialized single-line stdout writer) and `StderrSink` (redacted
  `observe.logs` diagnostics strictly on stderr).

## Authority & Data/Control Boundary

```text
  MCP Client (untrusted JSON-RPC frames over stdin/stdout)
       │
       ▼
  StdioTransport (newline framing, serialized stdout, redacted stderr logs)
       │
       ▼
  mcpbridge.Server (phase gate, typed RequestId, max_frame_bytes/max_depth,
                    max_inflight + child bctx.Context cancellation,
                    schemabridge export, pre-call schema check)
       │  HostRef (list_fn, call_fn) — mutex NEVER held across callbacks
       ▼
  Host (credentials, Principal, CapabilityRegistry, ai.guard.Guard,
        ai.toolcall.ToolRegistry, sensor.latest handler)
       │  returns ai.UntrustedBytes (origin=.tool_output + SHA-256 digest)
       ▼
  mcpbridge.Server verifies provenance & outputSchema -> emits CallToolResult
```

## Acyclic Dependency DAG

Direct `v.mod` dependencies:

- `radoxv/base` (`base.context`, `base.errors`, `base.resources`)
- `radoxv/ai` (`ai`, `ai.guard`, `ai.toolcall`)
- `radoxv/schemabridge` (`schemabridge`)

Transitive ecosystem surfaces used directly and strictly allow-listed in
`tools/check_imports.py`:

- `codec.json`, `codec.schema`, `observe`, `observe.logs`, `security`,
  `security.capabilities`
- Audited vlib only: `os`, `sync`, `sync.stdatomic`, `time`

Production code never imports `drift_v`, vlib `log`, vlib `context`, or any
upper/lateral repository. Enforced by `make check-imports`.
