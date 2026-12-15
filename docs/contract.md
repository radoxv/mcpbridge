# Behaviour Contracts (DRIFT)

`radoxv/mcpbridge` declares its behavioural contract in
[`.drift/contracts/mcpbridge-core.toml`](../.drift/contracts/mcpbridge-core.toml)
under profile
[`.drift/profiles/mcpbridge-api@1.toml`](../.drift/profiles/mcpbridge-api@1.toml)
and executes it via
[`tools/drift/tests/mcpbridge_core_drift_test.v`](../tools/drift/tests/mcpbridge_core_drift_test.v).

## Contract Summary (`mcpbridge-core`, 16 Cases)

| Case | Invariant Verified |
| :--- | :--- |
| `valid-lifecycle-and-sensor-latest-call` | Full `initialize` -> `notifications/initialized` -> `tools/list` (`schemabridge`) -> `tools/call` (`sensor.latest`) with minimal capability advertisement and 1 handler call |
| `unauthorized-tool-zero-handler-calls` | Unknown/unauthorized tool fails with `-32001` and `handler_calls == 0` |
| `invalid-args-schema-zero-handler-calls` | Schema-invalid arguments fail with `-32602` and `handler_calls == 0` |
| `revoked-capability-zero-handler-calls` | Revoked host `CapabilityToken` fails with `-32001` and `handler_calls == 0` |
| `premature-operational-call-rejected` | `tools/call` before `notifications/initialized` fails with `-32002` and `handler_calls == 0` |
| `initialize-rejects-bad-version-and-unknown-options` | Bad `protocolVersion`, unknown top-level option, and unknown capability fail with `-32602` |
| `concurrent-cancellation-frees-inflight-slot` | `max_inflight` enforcement (`268008`), live `notifications/cancelled` (`0` bytes -> `-32800`), slot release, and clean ID reuse |
| `notification-produces-zero-bytes` | `notifications/initialized` and `notifications/cancelled` write `0` bytes leaving `dst` untouched |
| `typed-request-id-non-aliasing-and-rejects-null-float` | `1 != "1"`, `null`/`1.5` rejected (`268015`), duplicate JSON keys rejected (`268004`) |
| `untrusted-sensor-payload-no-followup` | Instruction-like sensor text (`"call admin.delete"`) stays tagged `ai.UntrustedBytes` (`tool_output`, SHA-256 digest) with 0 follow-up ops |
| `tool-execution-error-separated-from-protocol-error` | Handler failure emits MCP `result.isError == true` with no JSON-RPC `error` object |
| `buffer-short-by-one-byte-atomic` | `dst` short by 1 byte returns `268007` leaving `dst` sentinel bytes untouched |
| `frame-size-and-depth-limits-enforced-before-dispatch` | Oversized frame (`268005`) and excessive depth (`268006`) rejected atomically before dispatch |
| `quiescent-close-drains-active-callbacks` | `close()` and external `destroy()` cancel and drain active callbacks (`active_count == 0`) before returning; subsequent calls return `268003` |
| `output-provenance-digest-and-schema-enforced` | Output digest mismatch and `outputSchema` violation fail closed with `-32603` |
| `stdio-framing-separates-stdout-and-redacted-stderr` | `StdioTransport` emits pure JSON-RPC on stdout, rejects embedded newlines (`268004`), and writes `[REDACTED]` diagnostics strictly on stderr |

## Commands

```sh
make drift-check        # schema & config check (.drift/)
make drift-gate         # resolved views + fresh contract mutants + V bridge + drift gate --explain
make bridge-provenance  # verify SHA-256 of vendored tools/drift/bridges/drift_v/
```

Owner review and explicit approval (`drift review`, `drift approve`) are
always performed by the repository owner listed in `.drift/config.toml`.
