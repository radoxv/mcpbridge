# Mathematical & Concurrency Laws

`mcpbridge_laws_test.v` verifies the following invariant laws under both
default GC, `-gc none` ASan/LSan/UBSan (`make lsan`), and `-gc none` GCC
ThreadSanitizer (`make tsan`):

1. **Order-Independent `tools/list` Determinism:**
   For any permutation of host-returned `ToolDescriptor` items, `tools/list`
   emits bit-for-bit identical canonical JSON sorted by UTF-8 byte order of
   tool `name` with deterministic `schemabridge` `inputSchema`/`outputSchema`.
2. **Typed `RequestId` Non-Aliasing:**
   `int_request_id(n)` and `str_request_id('${n}')` never compare equal and
   never cross-cancel under concurrent execution (`cancel('1')` cancels only
   string `"1"`, leaving integer `1` untouched).
3. **Bounded Admission & Slot Conservation:**
   At every instant `0 <= inflight_count <= max_inflight`. Exceeding
   `max_inflight` fails atomically with `err_inflight_limit` (leaving `dst`
   untouched). Every completed or cancelled call releases its slot so
   `inflight_count` returns to `0`, and late cancellations never poison a
   subsequent call reusing the same client ID.
4. **Duplicate Active ID Exclusion:**
   While a typed `RequestId` is actively in flight, any concurrent request
   carrying the same typed `RequestId` fails atomically with
   `err_duplicate_request_id`.
5. **Quiescent Teardown:**
   When `close()` returns (from outside a callback), zero `host.list_fn` or
   `host.call_fn` invocations remain executing (`active_count == 0`),
   `inflight_count == 0`, `HostRef` is cleared, and every subsequent
   `handle_into` fails closed with `err_closed`.
6. **Non-Interleaving Stdio Serialization:**
   Concurrent `StdioTransport.write_frame` calls serialize through `write_mtx`
   so every newline-delimited line on stdout is a complete, un-interleaved,
   valid RFC 8259 JSON frame, while diagnostics stay strictly on stderr.
7. **Error Atomicity:**
   Whenever `handle_into` returns an error (oversized frame, excessive depth,
   invalid/duplicate JSON, invalid `RequestId`, `err_buffer_too_small`,
   `err_inflight_limit`, `err_closed`) or handles a notification, `dst` is
   preserved bit-for-bit untouched.
