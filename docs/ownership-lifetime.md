# Ownership & Lifetime (`-gc none`)

`mcpbridge` is designed for zero-leak deterministic manual memory management
under `-gc none` and zero data races under GCC ThreadSanitizer (`make lsan`,
`make tsan`).

## Handle Ownership

All owning handles store their mutable state in a single heap-allocated
internal state struct and expose an idempotent `destroy()` method:

- **`Server`:** owns `ServerState` (`Config` cloned strings, pre-allocated
  `InflightSlot` array, handler thread-ID table, mutex). Borrows `HostRef`.
- **`SensorLatestHost`:** owns `SensorHostState` (`args_schema`,
  `result_schema`, `ai.toolcall.ToolRegistry`, `ai.guard.Guard`,
  `security.capabilities.CapabilityRegistry`, `security.Principal`, cloned
  `resource_scope`/`destination`). Borrows `observe.ClockRef`,
  `observe.RedactorRef`, and `SensorReadFn` `user_data`.
- **`StdioTransport`:** owns `StdioState` (pre-allocated framing buffers,
  read/write mutexes, optional ref-counted cloned `observe.logs.Logger` handle).
  Borrows `StdioStreams` callbacks.
- **`StderrSink`:** owns `StderrSinkState` (bounded line buffer, mutex).
  Borrows `StreamWriteFn` `user_data`.
- **`HostCallResult`:** single-owner transfer from `HostCallFn` to `Server`.
  `Server.handle_into` always calls `call_res.destroy()` via `defer`.

## Required Teardown Order

Destroy consumers before borrowed providers:

1. `transport.destroy()` (if used)
2. `srv.destroy()` (waits for all active `handle_into` / `host.*` callbacks to
   quiesce before clearing `HostRef` and freeing `ServerState`)
3. `host.destroy()`
4. `diag_log.destroy()`, `stderr_sink.destroy()`, `redactor.destroy()`,
   `clock.destroy()`

## Concurrency & Quiescence Protocol

- **No lock across callbacks:** `ServerState.mtx` is **never** held while
  calling `host.list_fn`, `host.call_fn`, or `bctx.Cancel.cancel()`.
- **Cancel-handle liveness (`cancel_refs`):** before invoking
  `bctx.Cancel.cancel()` outside `st.mtx`, the canceller increments
  `slot.cancel_refs` under `st.mtx`. `release_inflight_slot` marks
  `slot.releasing = true` (keeping `slot.active = true` so neither new
  acquirers nor cancellers touch the slot) and waits until
  `slot.cancel_refs == 0` before clearing the slot, calling
  `child_cancel.close()`, and letting `child_ctx.destroy()` free `ContextState`.
- **Quiescent `close()` / `destroy()`:** sets `st.closing = true` and
  `st.phase = .closed`, cancels all active slots, and waits until all
  `active_handlers`, `close_waiters` (including already-entered
  `request_close()` calls), and `cancel_refs` drain to `0` before clearing
  `st.host` and freeing `ServerState`. External `destroy()` is single-owner
  teardown: callers must not start new `handle_into`/`cancel`/`close`/
  `request_close` calls concurrently with an external `destroy()` or invoke
  external `destroy()` from two threads simultaneously.
- **Re-entrant `close()` / `destroy()` & `request_close()` safety:** if
  `close()` or `destroy()` is called from inside a `HostListFn`/`HostCallFn`
  callback or a server-initiated `bctx.on_cancel` callback on the same thread
  (tracked via `handler_tids` and `slot.cancel_tid`), it cancels active slots
  and returns immediately without self-deadlocking; an exclusive `reclaimed`
  latch ensures whichever of `handle_into`, `close`, or `cancel` decrements the
  last reference frees `ServerState` exactly once. For external parent-context
  `bctx.on_cancel` callbacks, use non-blocking `Server.request_close()` so the
  cancellation callback never blocks on a handler waiting in
  `CancellationRegistration.close()`.

## V 0.5.3 `-gc none` Discipline

- Public callback types return single structs or `int` (no multi-return
  function types).
- `Server.cancel` / `Server.cancel_typed` return `!CancelResult` instead of
  `!bool` to avoid V 0.5.3 narrow-scalar `memdup` near `defer` (`vlang/v#33658`).
- `StderrSink.as_log_sink_ref()` uses a by-value receiver to avoid `&T`
  receiver `memdup` (`vlang/v#32124`).
- No fixed arrays `[N]T` are embedded in owning structs with `destroy()`.
