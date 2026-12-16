module mcpbridge

import base.context as bctx
import base.errors
import codec.json as cjson
import sync
import time

enum FrameState {
	root_empty
	root_done
	obj_first
	obj_value
	obj_comma
	arr_first
	arr_comma
}

// FrameWriter performs 0-heap two-pass RFC 8259 JSON encoding (Pass 1 measures exact length
// without touching dst; Pass 2 writes directly into dst), supporting embedding of pre-validated
// canonical JSON sub-objects emitted by schemabridge or codec.json.
struct FrameWriter {
	measure_only bool
mut:
	dst        []u8
	pos        int
	depth      int
	state      FrameState
	stack_bits u64
}

fn new_measure_writer() FrameWriter {
	return FrameWriter{
		measure_only: true
		state:        .root_empty
	}
}

fn new_frame_writer(mut dst []u8) FrameWriter {
	return FrameWriter{
		measure_only: false
		dst:          dst
		state:        .root_empty
	}
}

@[inline]
fn hex_lower_nibble(n u8) u8 {
	return if n < 10 { `0` + n } else { `a` + (n - 10) }
}

fn (w &FrameWriter) after_value_state() FrameState {
	if w.depth == 0 {
		return .root_done
	}
	bit := u64(1) << u64(w.depth - 1)
	if (w.stack_bits & bit) != 0 {
		return .obj_comma
	}
	return .arr_comma
}

fn (mut w FrameWriter) reserve(delta int) ! {
	if delta < 0 || w.pos > max_int - delta {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'json frame length overflow')
	}
	if !w.measure_only && w.pos + delta > w.dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}
}

fn (mut w FrameWriter) put_byte(b u8) {
	if !w.measure_only {
		w.dst[w.pos] = b
	}
	w.pos++
}

fn (mut w FrameWriter) begin_object() ! {
	if w.depth >= 64 {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'frame writer depth exceeded')
	}
	has_comma := w.state == .arr_comma
	needed := if has_comma { 2 } else { 1 }
	w.reserve(needed)!
	if has_comma {
		w.put_byte(`,`)
	}
	w.put_byte(`{`)
	w.stack_bits |= u64(1) << u64(w.depth)
	w.depth++
	w.state = .obj_first
}

fn (mut w FrameWriter) end_object() ! {
	if w.depth <= 0 {
		return errors.new_literal(err_encode_failed, .internal, 'unbalanced end_object')
	}
	w.reserve(1)!
	w.put_byte(`}`)
	w.depth--
	w.state = w.after_value_state()
}

fn (mut w FrameWriter) begin_array() ! {
	if w.depth >= 64 {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'frame writer depth exceeded')
	}
	has_comma := w.state == .arr_comma
	needed := if has_comma { 2 } else { 1 }
	w.reserve(needed)!
	if has_comma {
		w.put_byte(`,`)
	}
	w.put_byte(`[`)
	w.stack_bits &= ~(u64(1) << u64(w.depth))
	w.depth++
	w.state = .arr_first
}

fn (mut w FrameWriter) end_array() ! {
	if w.depth <= 0 {
		return errors.new_literal(err_encode_failed, .internal, 'unbalanced end_array')
	}
	w.reserve(1)!
	w.put_byte(`]`)
	w.depth--
	w.state = w.after_value_state()
}

fn measure_escaped_bytes_len(data []u8) !int {
	mut n := 0
	for i := 0; i < data.len; i++ {
		b := data[i]
		mut step := 1
		if b < 0x80 {
			if b == `"` || b == `\\` || b == 0x08 || b == 0x0c || b == 0x0a || b == 0x0d
				|| b == 0x09 {
				step = 2
			} else if b < 0x20 {
				step = 6
			}
		}
		if n > max_int - step {
			return errors.new_literal(err_encode_failed, .limit_exceeded, 'escaped string length overflow')
		}
		n += step
	}
	return n
}

fn (mut w FrameWriter) put_escaped_bytes(data []u8) {
	if w.measure_only {
		return
	}
	for i := 0; i < data.len; i++ {
		b := data[i]
		if b < 0x80 {
			match b {
				`"` {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `"`
					w.pos += 2
				}
				`\\` {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `\\`
					w.pos += 2
				}
				0x08 {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `b`
					w.pos += 2
				}
				0x0c {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `f`
					w.pos += 2
				}
				0x0a {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `n`
					w.pos += 2
				}
				0x0d {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `r`
					w.pos += 2
				}
				0x09 {
					w.dst[w.pos] = `\\`
					w.dst[w.pos + 1] = `t`
					w.pos += 2
				}
				else {
					if b < 0x20 {
						w.dst[w.pos] = `\\`
						w.dst[w.pos + 1] = `u`
						w.dst[w.pos + 2] = `0`
						w.dst[w.pos + 3] = `0`
						w.dst[w.pos + 4] = hex_lower_nibble((b >> 4) & 0x0f)
						w.dst[w.pos + 5] = hex_lower_nibble(b & 0x0f)
						w.pos += 6
					} else {
						w.dst[w.pos] = b
						w.pos++
					}
				}
			}
		} else {
			w.dst[w.pos] = b
			w.pos++
		}
	}
}

fn (mut w FrameWriter) write_key(k string) ! {
	kb := str_as_bytes(k)
	if !is_valid_utf8_bytes(kb, false) {
		return errors.new_literal(err_encode_failed, .invalid_input, 'invalid utf-8 in json key')
	}
	esc_len := measure_escaped_bytes_len(kb)!
	has_comma := w.state == .obj_comma
	overhead := if has_comma { 4 } else { 3 }
	if esc_len > max_int - overhead {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'json key length overflow')
	}
	needed := esc_len + overhead
	w.reserve(needed)!
	if w.measure_only {
		w.pos += needed
	} else {
		if has_comma {
			w.put_byte(`,`)
		}
		w.put_byte(`"`)
		w.put_escaped_bytes(kb)
		w.put_byte(`"`)
		w.put_byte(`:`)
	}
	w.state = .obj_value
}

fn (mut w FrameWriter) write_escaped_bytes_as_string(data []u8) ! {
	if !is_valid_utf8_bytes(data, false) {
		return errors.new_literal(err_encode_failed, .invalid_input, 'invalid utf-8 in json string')
	}
	esc_len := measure_escaped_bytes_len(data)!
	has_comma := w.state == .arr_comma
	overhead := if has_comma { 3 } else { 2 }
	if esc_len > max_int - overhead {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'json string length overflow')
	}
	needed := esc_len + overhead
	w.reserve(needed)!
	if w.measure_only {
		w.pos += needed
	} else {
		if has_comma {
			w.put_byte(`,`)
		}
		w.put_byte(`"`)
		w.put_escaped_bytes(data)
		w.put_byte(`"`)
	}
	w.state = w.after_value_state()
}

fn (mut w FrameWriter) write_string(s string) ! {
	w.write_escaped_bytes_as_string(str_as_bytes(s))!
}

fn (mut w FrameWriter) write_raw_json(raw []u8) ! {
	if raw.len == 0 {
		return errors.new_literal(err_encode_failed, .internal, 'empty raw json segment')
	}
	has_comma := w.state == .arr_comma
	overhead := if has_comma { 1 } else { 0 }
	if raw.len > max_int - overhead {
		return errors.new_literal(err_encode_failed, .limit_exceeded, 'raw json length overflow')
	}
	needed := raw.len + overhead
	w.reserve(needed)!
	if w.measure_only {
		w.pos += needed
	} else {
		if has_comma {
			w.put_byte(`,`)
		}
		for i := 0; i < raw.len; i++ {
			w.dst[w.pos + i] = raw[i]
		}
		w.pos += raw.len
	}
	w.state = w.after_value_state()
}

fn (mut w FrameWriter) write_bool(v bool) ! {
	has_comma := w.state == .arr_comma
	lit_len := if v { 4 } else { 5 }
	needed := lit_len + (if has_comma { 1 } else { 0 })
	w.reserve(needed)!
	if w.measure_only {
		w.pos += needed
	} else {
		if has_comma {
			w.put_byte(`,`)
		}
		if v {
			w.put_byte(`t`)
			w.put_byte(`r`)
			w.put_byte(`u`)
			w.put_byte(`e`)
		} else {
			w.put_byte(`f`)
			w.put_byte(`a`)
			w.put_byte(`l`)
			w.put_byte(`s`)
			w.put_byte(`e`)
		}
	}
	w.state = w.after_value_state()
}

fn (mut w FrameWriter) write_i64(v i64) ! {
	mut buf := [32]u8{}
	mut n := 0
	if v < 0 {
		buf[0] = `-`
		mag := if v == i64(-9223372036854775807 - 1) {
			u64(9223372036854775808)
		} else {
			u64(-v)
		}
		mut tmp := [24]u8{}
		mut dn := 0
		mut cur := mag
		for cur > 0 {
			tmp[dn] = `0` + u8(cur % 10)
			dn++
			cur /= 10
		}
		for i := 0; i < dn; i++ {
			buf[1 + i] = tmp[dn - 1 - i]
		}
		n = 1 + dn
	} else if v == 0 {
		buf[0] = `0`
		n = 1
	} else {
		mut tmp := [24]u8{}
		mut dn := 0
		mut cur := u64(v)
		for cur > 0 {
			tmp[dn] = `0` + u8(cur % 10)
			dn++
			cur /= 10
		}
		for i := 0; i < dn; i++ {
			buf[i] = tmp[dn - 1 - i]
		}
		n = dn
	}
	has_comma := w.state == .arr_comma
	needed := n + (if has_comma { 1 } else { 0 })
	w.reserve(needed)!
	if w.measure_only {
		w.pos += needed
	} else {
		if has_comma {
			w.put_byte(`,`)
		}
		for i := 0; i < n; i++ {
			w.dst[w.pos + i] = buf[i]
		}
		w.pos += n
	}
	w.state = w.after_value_state()
}

fn (mut w FrameWriter) write_request_id(id RequestId) ! {
	if id.kind == .int_id {
		w.write_i64(id.int_val)!
		return
	}
	if id.kind == .str_id {
		w.write_string(id.str_val)!
		return
	}
	return errors.new_literal(err_invalid_request_id, .invalid_input, 'unset request id')
}

fn (mut w FrameWriter) finish() ! {
	if w.state != .root_done || w.depth != 0 {
		return errors.new_literal(err_encode_failed, .internal, 'incomplete json frame')
	}
}

fn (w &FrameWriter) written_len() int {
	return w.pos
}

fn write_rpc_error(mut w FrameWriter, id RequestId, rpc_code int, message string) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('error')!
	w.begin_object()!
	w.write_key('code')!
	w.write_i64(i64(rpc_code))!
	w.write_key('message')!
	w.write_string(message)!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn emit_rpc_error_into(id RequestId, rpc_code int, message string, mut dst []u8) !int {
	mut mw := new_measure_writer()
	write_rpc_error(mut mw, id, rpc_code, message)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}
	mut ww := new_frame_writer(mut dst)
	write_rpc_error(mut ww, id, rpc_code, message)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'rpc error response measurement mismatch')
	}
	return ww.written_len()
}

fn write_rpc_empty_result(mut w FrameWriter, id RequestId) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('result')!
	w.begin_object()!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn emit_rpc_empty_result_into(id RequestId, mut dst []u8) !int {
	mut mw := new_measure_writer()
	write_rpc_empty_result(mut mw, id)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}
	mut ww := new_frame_writer(mut dst)
	write_rpc_empty_result(mut ww, id)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'empty result measurement mismatch')
	}
	return ww.written_len()
}

fn build_json_limits(max_bytes int, max_depth int) cjson.JsonLimits {
	toks := if max_bytes > max_int - 32 { max_int } else { max_bytes + 32 }
	mems := if max_bytes / 2 + 16 < 32 { 32 } else { max_bytes / 2 + 16 }
	return cjson.JsonLimits{
		max_bytes:        u64(max_bytes)
		max_depth:        max_depth
		max_tokens:       toks
		max_string_bytes: u64(max_bytes)
		max_members:      mems
	}
}

fn parse_request_id_owned(id_view cjson.JsonView) !RequestId {
	match id_view.kind() {
		.number_val {
			raw := id_view.raw_bytes() or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_request_id, .invalid_input, 'invalid numeric request id')
			}
			// Reject negative zero (-0) explicitly alongside floats/exponents rejected by as_i64().
			if raw.len == 2 && raw[0] == `-` && raw[1] == `0` {
				return errors.new_literal(err_invalid_request_id, .invalid_input, 'negative zero request id rejected')
			}
			iv := id_view.as_i64() or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_request_id, .invalid_input, 'request id number must be an exact integer')
			}
			return int_request_id(iv)
		}
		.string_val {
			sv := id_view.as_string() or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_request_id, .invalid_input, 'invalid string request id')
			}
			if !is_valid_text_no_ctrl(sv) || sv.len > max_request_id_bytes {
				free_str_owned(sv)
				return errors.new_literal(err_invalid_request_id, .invalid_input, 'invalid string request id')
			}
			return RequestId{
				kind:    .str_id
				str_val: sv
			}
		}
		else {
			return errors.new_literal(err_invalid_request_id, .invalid_input, 'request id must be integer or string')
		}
	}
}

fn free_owned_request_id(id RequestId) {
	if id.kind == .str_id {
		free_str_owned(id.str_val)
	}
}

struct AcquiredSlot {
	slot_idx int
	call_id  u64
}

fn acquire_inflight_slot(mut st ServerState, id RequestId, child_cancel bctx.Cancel) !AcquiredSlot {
	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	for i := 0; i < st.slots.len; i++ {
		if slot_matches_id(&st.slots[i], id) {
			st.mtx.unlock()
			return errors.new_literal(err_duplicate_request_id, .conflict, 'duplicate active request id')
		}
	}
	if st.inflight_count >= st.cfg.max_inflight {
		st.mtx.unlock()
		return errors.new_literal(err_inflight_limit, .limit_exceeded, 'max_inflight limit exceeded')
	}
	mut free_idx := -1
	for i := 0; i < st.slots.len; i++ {
		if !st.slots[i].active && !st.slots[i].releasing && st.slots[i].cancel_refs == 0 {
			free_idx = i
			break
		}
	}
	if free_idx < 0 {
		st.mtx.unlock()
		return errors.new_literal(err_inflight_limit, .limit_exceeded, 'no available inflight slot')
	}
	cid := st.next_call_id
	st.next_call_id++
	st.slots[free_idx].active = true
	st.slots[free_idx].releasing = false
	st.slots[free_idx].call_id = cid
	st.slots[free_idx].req_kind = id.kind
	st.slots[free_idx].req_int = id.int_val
	st.slots[free_idx].req_str = if id.kind == .str_id { clone_str_owned(id.str_val) } else { '' }
	st.slots[free_idx].cancel = child_cancel
	st.slots[free_idx].cancelled = false
	st.inflight_count++
	st.mtx.unlock()
	return AcquiredSlot{
		slot_idx: free_idx
		call_id:  cid
	}
}

fn release_inflight_slot(mut st ServerState, acq AcquiredSlot) {
	mut cancel_to_close := bctx.Cancel{}
	st.mtx.lock()
	if acq.slot_idx >= 0 && acq.slot_idx < st.slots.len
		&& st.slots[acq.slot_idx].call_id == acq.call_id && st.slots[acq.slot_idx].active {
		// Mark releasing while keeping active=true so no new acquirer or canceller can touch this slot.
		st.slots[acq.slot_idx].releasing = true
		for st.slots[acq.slot_idx].cancel_refs > 0 {
			st.mtx.unlock()
			time.sleep(100 * time.microsecond)
			st.mtx.lock()
		}
		cancel_to_close = st.slots[acq.slot_idx].cancel
		free_str_owned(st.slots[acq.slot_idx].req_str)
		st.slots[acq.slot_idx] = InflightSlot{}
		if st.inflight_count > 0 {
			st.inflight_count--
		}
	}
	st.mtx.unlock()
	cancel_to_close.close()
}

fn snapshot_host_ref(mut st ServerState) !HostRef {
	st.mtx.lock()
	if st.closing || st.phase == .closed || !st.host.is_valid() {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	h := st.host
	st.mtx.unlock()
	return h
}

fn handle_cancelled_notification(mut st ServerState, has_params bool, params cjson.JsonView) !int {
	if !has_params || params.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'notifications/cancelled requires params object')
	}
	check_object_allowed_keys_3(params, 'requestId', 'reason', '')!
	req_id_v := params.get('requestId') or {
		return errors.new_literal(err_invalid_request_id, .invalid_input, 'missing requestId in notifications/cancelled')
	}
	target_id := parse_request_id_owned(req_id_v)!
	defer {
		free_owned_request_id(target_id)
	}
	if reason_v := params.get('reason') {
		reason_s := reason_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'cancellation reason must be a string')
		}
		reason_ok := is_valid_utf8_bytes(str_as_bytes(reason_s), false) && reason_s.len <= 512
		free_str_owned(reason_s)
		if !reason_ok {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid cancellation reason')
		}
	}
	_ = cancel_typed_state(mut st, target_id)
	return 0
}

fn check_caller_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_context, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'context canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
		return errors.new_literal(err_invalid_context, .invalid_input, 'invalid context')
	}
}

// handle_into parses and dispatches one JSON-RPC 2.0 MCP frame into dst.
// Returns 0 for notifications (leaving dst untouched) or the exact response byte count written.
// Error-atomic on dst: enforces max_frame_bytes, max_depth, duplicate keys, and typed RequestId
// before dispatch/callbacks, and measures full response length before writing any byte to dst.
pub fn (mut s Server) handle_into(mut ctx bctx.Context, frame []u8, mut dst []u8) !int {
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized server')
	}
	check_caller_ctx(&ctx)!

	mut st := s.state
	tid := sync.thread_id()
	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	register_handler_tid_locked(mut st, tid)
	max_frame := st.cfg.max_frame_bytes
	max_depth := st.cfg.max_depth
	st.mtx.unlock()

	defer {
		st.mtx.lock()
		unregister_handler_tid_locked(mut st, tid)
		if st.closing && st.active_handlers == 0 && !any_cancel_refs_locked(st) {
			st.host = HostRef{}
		}
		should_free := try_claim_deferred_free_locked(mut st)
		st.mtx.unlock()
		if should_free {
			free_server_state(st)
		}
	}

	if frame.len == 0 {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'empty json-rpc frame')
	}
	if frame.len > max_frame {
		return errors.new_literal(err_frame_too_large, .limit_exceeded, 'frame exceeds max_frame_bytes')
	}

	jlim := build_json_limits(max_frame, max_depth)
	mut doc := cjson.parse(frame, jlim, .reject) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == cjson.err_depth_exceeded {
			return errors.new_literal(err_depth_exceeded, .limit_exceeded, 'frame exceeds max_depth')
		}
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid json-rpc frame')
	}
	defer {
		doc.destroy()
	}

	root := doc.root() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid json root')
	}
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'json-rpc frame root must be an object')
	}

	// Reject unknown top-level JSON-RPC keys fail-closed.
	mut known_top := 0
	jrpc_v := root.get('jsonrpc') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing jsonrpc field')
	}
	known_top++
	method_v := root.get('method') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing method field')
	}
	known_top++

	mut has_id := false
	mut req_id := RequestId{}
	if id_v := root.get('id') {
		known_top++
		has_id = true
		req_id = parse_request_id_owned(id_v)!
	}
	defer {
		free_owned_request_id(req_id)
	}

	mut has_params := false
	mut params_v := cjson.JsonView{}
	if pv := root.get('params') {
		known_top++
		if pv.kind() != .object_val {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'json-rpc params must be an object')
		}
		has_params = true
		params_v = pv
	}
	if root.len() != known_top {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'unknown top-level json-rpc key rejected')
	}

	jrpc_s := jrpc_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'jsonrpc field must be a string')
	}
	jrpc_ok := jrpc_s == '2.0'
	free_str_owned(jrpc_s)
	if !jrpc_ok {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'jsonrpc field must be 2.0')
	}

	method := method_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'method field must be a string')
	}
	defer {
		free_str_owned(method)
	}
	if !is_valid_text_no_ctrl(method) || method.len > 128 {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid method name')
	}

	// Dispatch notifications (must produce 0 response bytes).
	if !has_id {
		if method == 'notifications/initialized' {
			return handle_initialized_notification(mut st, has_params, params_v)
		}
		if method == 'notifications/cancelled' {
			return handle_cancelled_notification(mut st, has_params, params_v)
		}
		return errors.new_literal(err_invalid_frame, .invalid_input, 'unsupported notification method')
	}

	// Dispatch requests (has valid typed req_id).
	// Enforce typed duplicate active RequestId exclusion across ALL request methods (including ping/initialize).
	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	for i := 0; i < st.slots.len; i++ {
		if slot_matches_id(&st.slots[i], req_id) {
			st.mtx.unlock()
			return errors.new_literal(err_duplicate_request_id, .conflict, 'duplicate active request id')
		}
	}
	st.mtx.unlock()

	if method == 'notifications/initialized' || method == 'notifications/cancelled' {
		return emit_rpc_error_into(req_id, rpc_invalid_request, 'notification method must not include id', mut
			dst)
	}
	if method == 'initialize' {
		return handle_initialize_request(mut st, req_id, has_params, params_v, mut dst)
	}
	if method == 'ping' {
		return handle_ping_request(req_id, has_params, params_v, mut dst)
	}

	// Operational methods require completed initialize + notifications/initialized handshake.
	st.mtx.lock()
	phase := st.phase
	closing := st.closing
	st.mtx.unlock()
	if closing || phase == .closed {
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	if method != 'tools/list' && method != 'tools/call' {
		if phase != .ready {
			return emit_rpc_error_into(req_id, rpc_server_not_initialized, 'server not initialized', mut
				dst)
		}
		return emit_rpc_error_into(req_id, rpc_method_not_found, 'method not found', mut dst)
	}
	if phase != .ready {
		return emit_rpc_error_into(req_id, rpc_server_not_initialized, 'server not initialized', mut
			dst)
	}

	mut child_ctx, mut child_cancel := bctx.with_cancel_bounded(mut ctx, 4, 4) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_context, .invalid_input, 'failed to derive request context')
	}
	defer {
		child_ctx.destroy()
	}
	mut slot_owned := false
	acq := acquire_inflight_slot(mut st, req_id, child_cancel) or {
		child_cancel.close()
		return err
	}
	slot_owned = true
	defer {
		if slot_owned {
			release_inflight_slot(mut st, acq)
		}
	}

	if method == 'tools/list' {
		return handle_tools_list_request(mut st, mut child_ctx, req_id, has_params, params_v, mut
			dst)
	}
	return handle_tools_call_request(mut st, mut child_ctx, acq.call_id, req_id, frame.len,
		has_params, params_v, mut dst)
}
