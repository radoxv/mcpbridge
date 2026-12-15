# Testing & Verification

Every verification target runs offline with `V_C_ERROR_BUG_REPORT_DISABLED=1`
and preserves `~/.vmodules` in `VMODULES`.

## Suites

- **Unit suite (`mcpbridge_test.v`):** fail-closed configs and uninitialized
  handles, full `initialize` -> `notifications/initialized` -> `tools/list` ->
  `tools/call` lifecycle, minimal capability advertisement, premature call
  rejection, unknown options/capabilities rejection, unauthorized tool /
  invalid schema / injected param / revoked capability 0-call invariants,
  untrusted `ai.UntrustedBytes` data-only isolation, JSON-RPC vs MCP
  `isError: true` separation, typed `RequestId` and duplicate-key rejection,
  `max_frame_bytes` / `max_depth` / short-by-1-byte buffer atomicity,
  re-entrant `destroy()` inside a callback, and stdio framing + redacted
  stderr separation.
- **Laws & concurrency suite (`mcpbridge_laws_test.v`):** order-independent
  deterministic `tools/list`, live concurrent `notifications/cancelled` with
  `max_inflight` enforcement and slot reuse, concurrent typed `RequestId`
  (`1` vs `"1"`) cancellation isolation, duplicate active ID exclusion,
  quiescent `close()` callback draining, and multi-thread non-interleaving
  `StdioTransport.write_frame` serialization.
- **Example (`examples/basic/main.v`):** end-to-end newline-delimited stdio
  session over `SensorLatestHost` with redacted `observe.logs` stderr
  diagnostics.
- **External consumer probe (`make ext-probe`):** standalone consumer outside
  the package compiling and running under both default GC and `-gc none` +
  ASan/LSan/UBSan.

## Sanitizers & Cross-Platform Checks

- **ASan/LSan/UBSan (`make lsan`):** compiles and executes `mcpbridge_test.v`,
  `mcpbridge_laws_test.v`, and `examples/basic/main.v` with `-nocache -gc none
  -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined'` (`LSAN_OPTIONS=exitcode=23`,
  strictly `0` leaks).
- **GCC ThreadSanitizer (`make tsan`):** compiles and executes
  `mcpbridge_test.v` and `mcpbridge_laws_test.v` with `-nocache -gc none -cc gcc
  -cflags '-O0 -fsanitize=thread'` under `setarch "$(uname -m)" -R`
  (`TSAN_OPTIONS=halt_on_error=1`, strictly `0` data races).
- **Windows cross-check:** `v -os windows -W -gc none -check` validates
  platform portability of the library, tests, and example.
- **Static analysis (`make lint`, `make vet`, `make fmt`, `make check-imports`,
  `make check-docs`):** enforces formatting, zero `v vet` output, all 72
  published `vlint` rules (`--fail-on-warn`), acyclic import allow-list, and
  documentation/Quick Start snippet parity.
