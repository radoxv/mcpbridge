// Module mcpbridge implements an explicit-authority MCP 2025-11-25 stdio
// read-only tool bridge over ai.toolcall and schemabridge.
// Credentials, identity translation, capability checks, and ai.guard policy
// enforcement remain strictly inside the Host behind HostRef.
module mcpbridge

import ai
import base.context as bctx
import base.errors
import codec.json as cjson
import codec.schema
import schemabridge
import sync
import time

// version is the semantic release version of radoxv/mcpbridge matching v.mod.
pub const version = '0.1.0'

// supported_protocol_version is the exact MCP protocol revision negotiated by this bridge.
pub const supported_protocol_version = '2025-11-25'

// Stable error codes for module mcpbridge (268000..268099; repo allocation 268000..269999).
pub const err_invalid_config = 268001
pub const err_uninitialized = 268002
pub const err_closed = 268003
pub const err_invalid_frame = 268004
pub const err_frame_too_large = 268005
pub const err_depth_exceeded = 268006
pub const err_buffer_too_small = 268007
pub const err_inflight_limit = 268008
pub const err_invalid_context = 268009
pub const err_canceled = 268010
pub const err_deadline_exceeded = 268011
pub const err_host_failed = 268012
pub const err_schema_export = 268013
pub const err_encode_failed = 268014
pub const err_invalid_request_id = 268015
pub const err_io_failed = 268016
pub const err_duplicate_request_id = 268017

// Standard JSON-RPC 2.0 and MCP protocol wire error codes.
pub const rpc_parse_error = -32700
pub const rpc_invalid_request = -32600
pub const rpc_method_not_found = -32601
pub const rpc_invalid_params = -32602
pub const rpc_internal_error = -32603
pub const rpc_unauthorized = -32001
pub const rpc_server_not_initialized = -32002
pub const rpc_inflight_limit = -32003
pub const rpc_request_cancelled = -32800

const max_request_id_bytes = 256
const max_server_name_bytes = 128
const max_server_version_bytes = 64
const max_allowed_frame_bytes = 16 * 1024 * 1024
const max_allowed_inflight = 4096
const max_allowed_tools = 1024

// has_ambient_authority reports false: mcpbridge never holds or grants ambient authority.
pub fn has_ambient_authority() bool {
	return false
}

// client_can_escalate_authority reports false: client JSON-RPC parameters can never select
// or escalate host capabilities, roles, or principals.
pub fn client_can_escalate_authority() bool {
	return false
}

// Config configures explicit fail-closed protocol and resource bounds for Server.
// Zero-valued Config{} always fails validation.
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

// validate rejects any unset or out-of-range configuration field fail-closed.
pub fn (c Config) validate() ! {
	if c.protocol_version != supported_protocol_version {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unsupported or empty protocol_version')
	}
	if c.max_frame_bytes <= 0 || c.max_frame_bytes > max_allowed_frame_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_frame_bytes must be within 1..16777216')
	}
	if c.max_depth <= 0 || c.max_depth > cjson.max_supported_depth {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_depth must be within 1..256')
	}
	if c.max_inflight <= 0 || c.max_inflight > max_allowed_inflight {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_inflight must be within 1..4096')
	}
	if c.max_tools <= 0 || c.max_tools > max_allowed_tools {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_tools must be within 1..1024')
	}
	if !is_valid_text_no_ctrl(c.server_name) || c.server_name.len > max_server_name_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid server_name')
	}
	if !is_valid_text_no_ctrl(c.server_version) || c.server_version.len > max_server_version_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid server_version')
	}
}

// RequestIdKind distinguishes integer JSON-RPC IDs from string JSON-RPC IDs.
// Zero value .unset fails closed.
pub enum RequestIdKind {
	unset
	int_id
	str_id
}

// RequestId represents a strictly typed JSON-RPC 2.0 request identifier.
// Integer 1 is never equal to string "1". Null, floats, booleans, arrays, and objects are rejected.
pub struct RequestId {
pub:
	kind    RequestIdKind
	int_val i64
	str_val string
}

// int_request_id constructs an integer-typed JSON-RPC RequestId.
pub fn int_request_id(v i64) RequestId {
	return RequestId{
		kind:    .int_id
		int_val: v
	}
}

// str_request_id constructs a validated string-typed JSON-RPC RequestId.
pub fn str_request_id(s string) !RequestId {
	if !is_valid_text_no_ctrl(s) || s.len > max_request_id_bytes {
		return errors.new_literal(err_invalid_request_id, .invalid_input, 'invalid string request id')
	}
	return RequestId{
		kind:    .str_id
		str_val: s
	}
}

// is_valid reports whether id carries a valid integer or non-empty UTF-8 string identifier.
pub fn (id RequestId) is_valid() bool {
	if id.kind == .int_id {
		return true
	}
	if id.kind == .str_id {
		return is_valid_text_no_ctrl(id.str_val) && id.str_val.len <= max_request_id_bytes
	}
	return false
}

// equal reports exact typed equality: integer 1 never equals string "1".
pub fn (id RequestId) equal(other RequestId) bool {
	if !id.is_valid() || !other.is_valid() || id.kind != other.kind {
		return false
	}
	if id.kind == .int_id {
		return id.int_val == other.int_val
	}
	return id.str_val == other.str_val
}

// CancelResult reports whether an in-flight request matching the given ID was found and transitioned to cancelled.
// Struct return avoids narrow-scalar !bool unwrap hazards under V 0.5.3 -gc none.
pub struct CancelResult {
pub:
	cancelled bool
	found     bool
}

// ToolDescriptor describes one host-authorized read-only tool exposed via tools/list.
// Borrowed strings and Schema pointers must remain valid across list_fn, call_fn,
// and response encoding until Server.destroy() returns.
pub struct ToolDescriptor {
pub:
	name           string
	description    string
	input_schema   &schema.Schema = unsafe { nil }
	output_schema  &schema.Schema = unsafe { nil }
	schema_options schemabridge.BridgeOptions
	read_only      bool
}

// HostCallOutcome classifies the outcome returned by HostCallFn across the authority boundary.
// Zero value .unset fails closed.
pub enum HostCallOutcome {
	unset
	ok
	tool_error
	unauthorized
	invalid_args
	canceled
}

// HostCallResult carries the single-owner outcome of a HostCallFn invocation.
// On .ok, payload must be a valid owned ai.UntrustedBytes with matching SHA-256 content_digest.
// Server calls destroy() after encoding the response.
pub struct HostCallResult {
pub:
	outcome         HostCallOutcome
	payload         ai.UntrustedBytes
	error_message   string
	owned_error_msg bool
}

// destroy releases owned payload and error message memory idempotently under -gc none.
pub fn (mut r HostCallResult) destroy() {
	r.payload.destroy()
	if r.owned_error_msg && r.error_message != '' {
		unsafe { r.error_message.free() }
	}
	r = HostCallResult{}
}

// HostListFn fills dst with the session's currently authorized read-only ToolDescriptors
// and returns the count written (must satisfy 0 <= count <= dst.len).
// Under -gc none, callbacks should return base.errors.StructuredError (e.g. errors.new_literal)
// or static error literals so Server can release errors cleanly via errors.destroy_error.
pub type HostListFn = fn (user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int

// HostCallFn executes an authorized read-only tool strictly inside the Host boundary.
// Under -gc none, callbacks should return base.errors.StructuredError or static error literals.
pub type HostCallFn = fn (user_data voidptr, mut ctx bctx.Context, call_id u64, tool_name string, raw_args []u8) !HostCallResult

// HostRef binds Server to a Host implementation without V interface boxing.
// Lifetime contract: user_data and any Schema pointers referenced by ToolDescriptors
// must remain alive until Server.destroy() returns (quiescent teardown).
pub struct HostRef {
pub:
	list_fn   HostListFn = unsafe { nil }
	call_fn   HostCallFn = unsafe { nil }
	user_data voidptr
}

// is_valid reports whether both list_fn and call_fn callbacks are non-nil.
pub fn (h HostRef) is_valid() bool {
	return h.list_fn != unsafe { nil } && h.call_fn != unsafe { nil }
}

enum SessionPhase {
	uninitialized
	initialized_pending
	ready
	closed
}

struct InflightSlot {
mut:
	active      bool
	releasing   bool
	call_id     u64
	req_kind    RequestIdKind
	req_int     i64
	req_str     string
	cancel      bctx.Cancel
	cancelled   bool
	cancel_refs int
	cancel_tid  u64
}

struct ServerState {
mut:
	mtx                     &sync.Mutex = unsafe { nil }
	cfg                     Config
	host                    HostRef
	phase                   SessionPhase
	closing                 bool
	destroy_pending         bool
	external_destroy_active bool
	reclaimed               bool
	active_handlers         int
	close_waiters           int
	inflight_count          int
	next_call_id            u64
	slots                   []InflightSlot
	handler_tids            []u64
	handler_tid_len         int
}

// Server mediates MCP 2025-11-25 JSON-RPC session lifecycle, bounded concurrent
// in-flight cancellation, schema export, and strict authority delegation to HostRef.
// Single owner; call close() and/or destroy() idempotently under -gc none.
pub struct Server {
mut:
	state &ServerState = unsafe { nil }
}

fn clone_str_owned(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_owned(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn str_as_bytes(s string) []u8 {
	if s == '' {
		return []u8{}
	}
	return unsafe { s.str.vbytes(s.len) }
}

fn is_valid_utf8_bytes(data []u8, reject_ctrl bool) bool {
	mut i := 0
	for i < data.len {
		rem := data.len - i
		b0 := data[i]
		if b0 < 0x80 {
			if reject_ctrl && (b0 < 0x20 || b0 == 0x7f) {
				return false
			}
			i++
		} else if b0 >= 0xc2 && b0 <= 0xdf {
			if rem < 2 {
				return false
			}
			b1 := data[i + 1]
			if b1 < 0x80 || b1 > 0xbf {
				return false
			}
			i += 2
		} else if b0 == 0xe0 {
			if rem < 3 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			if b1 < 0xa0 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf {
				return false
			}
			i += 3
		} else if (b0 >= 0xe1 && b0 <= 0xec) || (b0 >= 0xee && b0 <= 0xef) {
			if rem < 3 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			if b1 < 0x80 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf {
				return false
			}
			i += 3
		} else if b0 == 0xed {
			if rem < 3 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			if b1 < 0x80 || b1 > 0x9f || b2 < 0x80 || b2 > 0xbf {
				return false
			}
			i += 3
		} else if b0 == 0xf0 {
			if rem < 4 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			b3 := data[i + 3]
			if b1 < 0x90 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf {
				return false
			}
			i += 4
		} else if b0 >= 0xf1 && b0 <= 0xf3 {
			if rem < 4 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			b3 := data[i + 3]
			if b1 < 0x80 || b1 > 0xbf || b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf {
				return false
			}
			i += 4
		} else if b0 == 0xf4 {
			if rem < 4 {
				return false
			}
			b1 := data[i + 1]
			b2 := data[i + 2]
			b3 := data[i + 3]
			if b1 < 0x80 || b1 > 0x8f || b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf {
				return false
			}
			i += 4
		} else {
			return false
		}
	}
	return true
}

fn is_valid_text_no_ctrl(s string) bool {
	if s == '' {
		return false
	}
	return is_valid_utf8_bytes(str_as_bytes(s), true)
}

fn compare_utf8_bytes(a string, b string) int {
	min_len := if a.len < b.len { a.len } else { b.len }
	for i := 0; i < min_len; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if a.len < b.len {
		return -1
	}
	if a.len > b.len {
		return 1
	}
	return 0
}

// new_server constructs a validated MCP Server bound to host.
// Fails closed on invalid Config or nil host callbacks.
pub fn new_server(cfg Config, host HostRef) !Server {
	cfg.validate()!
	if !host.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'host list_fn and call_fn must not be nil')
	}
	mut mtx := sync.new_mutex()
	mut slots := []InflightSlot{len: cfg.max_inflight}
	init_tids_cap := if cfg.max_inflight < 8 { 16 } else { cfg.max_inflight * 2 }
	mut tids := []u64{len: init_tids_cap}
	cloned_cfg := Config{
		protocol_version: clone_str_owned(cfg.protocol_version)
		max_frame_bytes:  cfg.max_frame_bytes
		max_depth:        cfg.max_depth
		max_inflight:     cfg.max_inflight
		max_tools:        cfg.max_tools
		server_name:      clone_str_owned(cfg.server_name)
		server_version:   clone_str_owned(cfg.server_version)
	}
	st := &ServerState{
		mtx:             mtx
		cfg:             cloned_cfg
		host:            host
		phase:           .uninitialized
		closing:         false
		destroy_pending: false
		active_handlers: 0
		inflight_count:  0
		next_call_id:    1
		slots:           slots
		handler_tids:    tids
		handler_tid_len: 0
	}
	return Server{
		state: st
	}
}

// is_valid reports whether s was constructed by new_server and not yet destroyed.
pub fn (s &Server) is_valid() bool {
	return s.state != unsafe { nil }
}

// is_ready reports whether the MCP initialize + notifications/initialized handshake completed.
pub fn (s &Server) is_ready() bool {
	if s.state == unsafe { nil } {
		return false
	}
	mut st := unsafe { &ServerState(s.state) }
	st.mtx.lock()
	ready := !st.closing && st.phase == .ready
	st.mtx.unlock()
	return ready
}

// is_closed reports whether s is closed or uninitialized.
pub fn (s &Server) is_closed() bool {
	if s.state == unsafe { nil } {
		return true
	}
	mut st := unsafe { &ServerState(s.state) }
	st.mtx.lock()
	closed := st.closing || st.phase == .closed
	st.mtx.unlock()
	return closed
}

// inflight_count returns the current number of active in-flight requests.
pub fn (s &Server) inflight_count() int {
	if s.state == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &ServerState(s.state) }
	st.mtx.lock()
	n := st.inflight_count
	st.mtx.unlock()
	return n
}

fn slot_matches_id(slot &InflightSlot, id RequestId) bool {
	if !slot.active || slot.releasing || slot.req_kind != id.kind {
		return false
	}
	if id.kind == .int_id {
		return slot.req_int == id.int_val
	}
	return slot.req_str == id.str_val
}

fn register_handler_tid_locked(mut st ServerState, tid u64) {
	if st.handler_tid_len >= st.handler_tids.len {
		new_len := if st.handler_tids.len < 16 { 16 } else { st.handler_tids.len * 2 }
		mut next_tids := []u64{len: new_len}
		for i := 0; i < st.handler_tid_len; i++ {
			next_tids[i] = st.handler_tids[i]
		}
		if st.handler_tids.cap > 0 {
			unsafe { st.handler_tids.free() }
		}
		st.handler_tids = next_tids
	}
	st.handler_tids[st.handler_tid_len] = tid
	st.handler_tid_len++
	st.active_handlers++
}

fn unregister_handler_tid_locked(mut st ServerState, tid u64) {
	for i := st.handler_tid_len - 1; i >= 0; i-- {
		if st.handler_tids[i] == tid {
			last := st.handler_tid_len - 1
			if i != last {
				st.handler_tids[i] = st.handler_tids[last]
			}
			st.handler_tids[last] = 0
			st.handler_tid_len--
			break
		}
	}
	if st.active_handlers > 0 {
		st.active_handlers--
	}
}

fn count_self_handlers_locked(st &ServerState, tid u64) int {
	mut count := 0
	for i := 0; i < st.handler_tid_len; i++ {
		if st.handler_tids[i] == tid {
			count++
		}
	}
	return count
}

fn any_cancel_refs_locked(st &ServerState) bool {
	for i := 0; i < st.slots.len; i++ {
		if st.slots[i].cancel_refs > 0 {
			return true
		}
	}
	return false
}

fn is_self_cancelling_locked(st &ServerState, tid u64) bool {
	for i := 0; i < st.slots.len; i++ {
		if st.slots[i].cancel_refs > 0 && st.slots[i].cancel_tid == tid {
			return true
		}
	}
	return false
}

// try_claim_deferred_free_locked atomically grants exclusive free_server_state ownership
// to the last exiting handler, close waiter, or cancellation caller after a re-entrant destroy().
fn try_claim_deferred_free_locked(mut st ServerState) bool {
	if st.reclaimed || !st.destroy_pending || st.external_destroy_active {
		return false
	}
	if st.active_handlers == 0 && st.close_waiters == 0 && !any_cancel_refs_locked(st) {
		st.host = HostRef{}
		st.reclaimed = true
		return true
	}
	return false
}

fn cancel_typed_state(mut st ServerState, id RequestId) CancelResult {
	mut matched_idx := -1
	mut did_cancel := false
	mut cancel_handle := bctx.Cancel{}
	tid := sync.thread_id()

	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return CancelResult{
			cancelled: false
			found:     false
		}
	}
	for i := 0; i < st.slots.len; i++ {
		if slot_matches_id(&st.slots[i], id) {
			matched_idx = i
			if !st.slots[i].cancelled {
				st.slots[i].cancelled = true
				st.slots[i].cancel_refs++
				st.slots[i].cancel_tid = tid
				cancel_handle = st.slots[i].cancel
				did_cancel = true
			}
			break
		}
	}
	st.mtx.unlock()

	if did_cancel {
		cancel_handle.cancel()
		st.mtx.lock()
		st.slots[matched_idx].cancel_refs--
		if st.slots[matched_idx].cancel_refs == 0 {
			st.slots[matched_idx].cancel_tid = 0
		}
		if st.closing && st.active_handlers == 0 && !any_cancel_refs_locked(st) {
			st.host = HostRef{}
		}
		should_free := try_claim_deferred_free_locked(mut st)
		st.mtx.unlock()
		if should_free {
			free_server_state(st)
		}
		return CancelResult{
			cancelled: true
			found:     true
		}
	}
	return CancelResult{
		cancelled: false
		found:     matched_idx >= 0
	}
}

fn cancel_all_inflight(mut st ServerState) {
	n := st.slots.len
	tid := sync.thread_id()
	for i := 0; i < n; i++ {
		st.mtx.lock()
		if st.slots[i].active && !st.slots[i].releasing && !st.slots[i].cancelled {
			st.slots[i].cancelled = true
			st.slots[i].cancel_refs++
			st.slots[i].cancel_tid = tid
			mut cancel_handle := st.slots[i].cancel
			st.mtx.unlock()
			cancel_handle.cancel()
			st.mtx.lock()
			st.slots[i].cancel_refs--
			if st.slots[i].cancel_refs == 0 {
				st.slots[i].cancel_tid = 0
			}
			st.mtx.unlock()
		} else {
			st.mtx.unlock()
		}
	}
}

fn free_server_state(st &ServerState) {
	if st == unsafe { nil } {
		return
	}
	mut s := unsafe { &ServerState(st) }
	for i := 0; i < s.slots.len; i++ {
		free_str_owned(s.slots[i].req_str)
		s.slots[i].cancel.close()
	}
	if s.slots.cap > 0 {
		unsafe { s.slots.free() }
	}
	if s.handler_tids.cap > 0 {
		unsafe { s.handler_tids.free() }
	}
	free_str_owned(s.cfg.protocol_version)
	free_str_owned(s.cfg.server_name)
	free_str_owned(s.cfg.server_version)
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
	unsafe { free(s) }
}

// cancel cancels an active in-flight request with string-typed ID request_id.
// Never matches integer-typed IDs (use cancel_typed for integer IDs).
pub fn (mut s Server) cancel(request_id string) !CancelResult {
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized server')
	}
	id := str_request_id(request_id)!
	return cancel_typed_state(mut s.state, id)
}

// cancel_typed cancels an active in-flight request matching the exact typed RequestId.
// Integer 1 never cancels string "1", and vice versa.
pub fn (mut s Server) cancel_typed(id RequestId) !CancelResult {
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized server')
	}
	if !id.is_valid() {
		return errors.new_literal(err_invalid_request_id, .invalid_input, 'invalid request id')
	}
	return cancel_typed_state(mut s.state, id)
}

// request_close transitions the server to closed and cancels all active in-flight calls
// without blocking for callback drain. Safe to invoke from any context (including external
// parent-context bctx.on_cancel callbacks where blocking on callback drain would deadlock).
// Participates in close_waiters so an external destroy() started after request_close() enters
// waits for request_close() to exit, and reclaims ServerState if a re-entrant destroy() runs inside.
pub fn (mut s Server) request_close() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	st.mtx.lock()
	st.closing = true
	st.phase = .closed
	st.close_waiters++
	st.mtx.unlock()
	cancel_all_inflight(mut st)
	st.mtx.lock()
	st.close_waiters--
	if st.active_handlers == 0 && !any_cancel_refs_locked(st) {
		st.host = HostRef{}
	}
	should_free := try_claim_deferred_free_locked(mut st)
	st.mtx.unlock()
	if should_free {
		free_server_state(st)
	}
}

// close marks the server closed, cancels all active in-flight calls, and waits for
// all active handle_into and host callbacks to drain before clearing HostRef.
// If invoked re-entrantly from inside a host or server-initiated cancel callback on the same
// thread, cancels active calls and returns immediately without deadlocking. External
// parent-context on_cancel callbacks must use non-blocking request_close() instead of close().
pub fn (mut s Server) close() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	tid := sync.thread_id()
	st.mtx.lock()
	st.closing = true
	st.phase = .closed
	reentrant := count_self_handlers_locked(st, tid) > 0 || is_self_cancelling_locked(st, tid)
	if !reentrant {
		st.close_waiters++
	}
	st.mtx.unlock()

	cancel_all_inflight(mut st)

	if reentrant {
		return
	}
	for {
		st.mtx.lock()
		if st.active_handlers == 0 && !any_cancel_refs_locked(st) {
			st.host = HostRef{}
			st.close_waiters--
			should_free := try_claim_deferred_free_locked(mut st)
			st.mtx.unlock()
			if should_free {
				free_server_state(st)
			}
			return
		}
		st.mtx.unlock()
		time.sleep(200 * time.microsecond)
	}
}

// destroy closes the server, waits for quiescent drain of all active handlers, close waiters,
// and host/cancel callbacks, clears HostRef, and frees owned state idempotently under -gc none.
// Single-owner teardown: do not start new handle_into/cancel/close/request_close calls
// concurrently with an external destroy(), do not invoke external destroy() from two threads
// simultaneously, and do not invoke blocking destroy() from a parent-context on_cancel callback
// (use request_close()). Safe if invoked re-entrantly from inside a host or server-cancel callback
// (defers free to exit).
pub fn (mut s Server) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	tid := sync.thread_id()
	st.mtx.lock()
	st.closing = true
	st.phase = .closed
	reentrant := count_self_handlers_locked(st, tid) > 0 || is_self_cancelling_locked(st, tid)
	if reentrant {
		if !st.external_destroy_active {
			st.destroy_pending = true
		}
		st.mtx.unlock()
		cancel_all_inflight(mut st)
		s.state = unsafe { nil }
		return
	}
	// External teardown becomes the sole owner of free_server_state once all handlers/waiters drain.
	st.external_destroy_active = true
	st.mtx.unlock()

	cancel_all_inflight(mut st)

	for {
		st.mtx.lock()
		if st.active_handlers == 0 && st.close_waiters == 0 && !any_cancel_refs_locked(st) {
			st.host = HostRef{}
			st.reclaimed = true
			st.mtx.unlock()
			s.state = unsafe { nil }
			free_server_state(st)
			return
		}
		st.mtx.unlock()
		time.sleep(200 * time.microsecond)
	}
}
