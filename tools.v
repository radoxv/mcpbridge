module mcpbridge

import ai
import ai.guard
import ai.toolcall
import base.context as bctx
import base.errors
import base.resources
import codec.json as cjson
import codec.schema
import observe
import schemabridge
import security
import security.capabilities
import sync.stdatomic

const max_tool_desc_bytes = 512
const max_tool_error_msg_bytes = 256
const min_schema_scratch_bytes = 4096
const max_schema_scratch_bytes = 1048576

fn trust_origin_label(o ai.TrustOrigin) string {
	return match o {
		.unset { 'unset' }
		.system_policy { 'system_policy' }
		.verified_manifest { 'verified_manifest' }
		.user_input { 'user_input' }
		.retrieved_document { 'retrieved_document' }
		.tool_output { 'tool_output' }
		.model_output { 'model_output' }
		.physical_sensor { 'physical_sensor' }
		.synthetic_simulation { 'synthetic_simulation' }
	}
}

fn data_class_label(c ai.DataClass) string {
	return match c {
		.unset { 'unset' }
		.public_data { 'public_data' }
		.internal { 'internal' }
		.confidential { 'confidential' }
		.restricted_pii { 'restricted_pii' }
		.secret { 'secret' }
	}
}

fn validate_tool_descriptors(descs []ToolDescriptor, count int) ! {
	if count < 0 || count > descs.len {
		return errors.new_literal(err_host_failed, .invalid_input, 'host returned invalid tool descriptor count')
	}
	for i := 0; i < count; i++ {
		d := descs[i]
		if !ai.is_safe_id(d.name) {
			return errors.new_literal(err_host_failed, .invalid_input, 'invalid tool descriptor name')
		}
		if !is_valid_text_no_ctrl(d.description) || d.description.len > max_tool_desc_bytes {
			return errors.new_literal(err_host_failed, .invalid_input, 'invalid tool descriptor description')
		}
		if !d.read_only {
			return errors.new_literal(err_host_failed, .conflict, 'mcpbridge v0.1.0 only exposes read-only tools')
		}
		if d.input_schema == unsafe { nil } || !d.input_schema.is_valid() {
			return errors.new_literal(err_host_failed, .invalid_input, 'tool descriptor input_schema must be valid')
		}
		if d.output_schema != unsafe { nil } && !d.output_schema.is_valid() {
			return errors.new_literal(err_host_failed, .invalid_input, 'tool descriptor output_schema is invalid')
		}
		d.schema_options.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_schema_export, .invalid_input, 'tool descriptor schema_options invalid')
		}
		for j := 0; j < i; j++ {
			if descs[j].name == d.name {
				return errors.new_literal(err_host_failed, .conflict, 'duplicate tool descriptor name')
			}
		}
	}
}

fn sort_tool_descriptor_indices(descs []ToolDescriptor, mut order []int) {
	for i := 0; i < order.len; i++ {
		order[i] = i
	}
	for i := 1; i < order.len; i++ {
		key_idx := order[i]
		key_name := descs[key_idx].name
		mut j := i - 1
		for j >= 0 && compare_utf8_bytes(descs[order[j]].name, key_name) > 0 {
			order[j + 1] = order[j]
			j--
		}
		order[j + 1] = key_idx
	}
}

fn compute_schema_scratch_cap(max_frame_bytes int, dst_len int) int {
	mut cap_sz := min_schema_scratch_bytes
	if max_frame_bytes > cap_sz {
		cap_sz = max_frame_bytes
	}
	if dst_len > cap_sz {
		cap_sz = dst_len
	}
	if cap_sz > max_schema_scratch_bytes {
		cap_sz = max_schema_scratch_bytes
	}
	return cap_sz
}

fn write_tools_list_result(mut w FrameWriter, id RequestId, descs []ToolDescriptor, order []int, mut schema_buf []u8) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('result')!
	w.begin_object()!
	w.write_key('tools')!
	w.begin_array()!
	for idx in order {
		d := descs[idx]
		in_len := schemabridge.emit_with_options_into(d.input_schema, d.schema_options, mut
			schema_buf) or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == schemabridge.err_buffer_too_small
				&& schema_buf.len < max_schema_scratch_bytes {
				return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'schema scratch buffer too small')
			}
			return errors.new_literal(err_schema_export, .unsupported, 'failed to export tool inputSchema')
		}
		w.begin_object()!
		w.write_key('name')!
		w.write_string(d.name)!
		w.write_key('description')!
		w.write_string(d.description)!
		w.write_key('inputSchema')!
		w.write_raw_json(schema_buf[..in_len])!
		if d.output_schema != unsafe { nil } {
			out_len := schemabridge.emit_with_options_into(d.output_schema, d.schema_options, mut
				schema_buf) or {
				code := errors.code_of(err)
				errors.destroy_error(err)
				if code == schemabridge.err_buffer_too_small
					&& schema_buf.len < max_schema_scratch_bytes {
					return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'schema scratch buffer too small')
				}
				return errors.new_literal(err_schema_export, .unsupported, 'failed to export tool outputSchema')
			}
			w.write_key('outputSchema')!
			w.write_raw_json(schema_buf[..out_len])!
		}
		w.write_key('annotations')!
		w.begin_object()!
		w.write_key('readOnlyHint')!
		w.write_bool(true)!
		w.write_key('destructiveHint')!
		w.write_bool(false)!
		w.write_key('idempotentHint')!
		w.write_bool(true)!
		w.write_key('openWorldHint')!
		w.write_bool(false)!
		w.end_object()!
		w.end_object()!
	}
	w.end_array()!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn emit_ctx_done_rpc_error(id RequestId, cause int, mut dst []u8) !int {
	if cause == bctx.err_deadline_exceeded {
		return emit_rpc_error_into(id, rpc_request_cancelled, 'request deadline exceeded', mut
			dst)
	}
	return emit_rpc_error_into(id, rpc_request_cancelled, 'request cancelled', mut dst)
}

fn handle_tools_list_request(mut st ServerState, mut child_ctx bctx.Context, id RequestId, has_params bool, params cjson.JsonView, mut dst []u8) !int {
	if has_params && (params.kind() != .object_val || params.len() != 0) {
		return emit_rpc_error_into(id, rpc_invalid_params, 'tools/list rejects unexpected params', mut
			dst)
	}
	pre_cause := child_ctx.cause_code()
	if pre_cause != 0 {
		return emit_ctx_done_rpc_error(id, pre_cause, mut dst)
	}

	mut descs := []ToolDescriptor{len: st.cfg.max_tools}
	defer {
		unsafe { descs.free() }
	}
	host := snapshot_host_ref(mut st)!
	count := host.list_fn(host.user_data, mut child_ctx, mut descs) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		post_cause := child_ctx.cause_code()
		if code == bctx.err_canceled || code == bctx.err_deadline_exceeded || post_cause != 0 {
			eff := if post_cause != 0 { post_cause } else { code }
			return emit_ctx_done_rpc_error(id, eff, mut dst)
		}
		return errors.new_literal(err_host_failed, .unavailable, 'host list_fn failed')
	}
	post_cause := child_ctx.cause_code()
	if post_cause != 0 {
		return emit_ctx_done_rpc_error(id, post_cause, mut dst)
	}
	validate_tool_descriptors(descs, count)!

	mut order := []int{len: count}
	defer {
		if order.cap > 0 {
			unsafe { order.free() }
		}
	}
	sort_tool_descriptor_indices(descs, mut order)

	scratch_cap := compute_schema_scratch_cap(st.cfg.max_frame_bytes, dst.len)
	mut schema_buf := []u8{len: scratch_cap}
	defer {
		unsafe { schema_buf.free() }
	}

	// Pass 1: measure total response length without touching dst.
	mut mw := new_measure_writer()
	write_tools_list_result(mut mw, id, descs, order, mut schema_buf)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}

	// Pass 2: emit directly into caller dst.
	mut ww := new_frame_writer(mut dst)
	write_tools_list_result(mut ww, id, descs, order, mut schema_buf)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'tools/list response measurement mismatch')
	}
	return ww.written_len()
}

fn write_tool_call_success_result(mut w FrameWriter, id RequestId, canonical_json []u8, prov ai.ProvenanceTag, digest_str string) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('result')!
	w.begin_object()!
	w.write_key('content')!
	w.begin_array()!
	w.begin_object()!
	w.write_key('type')!
	w.write_string('text')!
	w.write_key('text')!
	w.write_escaped_bytes_as_string(canonical_json)!
	w.end_object()!
	w.end_array()!
	w.write_key('structuredContent')!
	w.write_raw_json(canonical_json)!
	w.write_key('isError')!
	w.write_bool(false)!
	w.write_key('_meta')!
	w.begin_object()!
	w.write_key('radoxv.untrusted')!
	w.write_bool(true)!
	w.write_key('radoxv.origin')!
	w.write_string(trust_origin_label(prov.origin))!
	w.write_key('radoxv.dataClass')!
	w.write_string(data_class_label(prov.data_class))!
	w.write_key('radoxv.sourceId')!
	w.write_string(prov.source_id)!
	w.write_key('radoxv.contentDigest')!
	w.write_string(digest_str)!
	w.end_object()!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn write_tool_call_error_result(mut w FrameWriter, id RequestId, err_text string) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('result')!
	w.begin_object()!
	w.write_key('content')!
	w.begin_array()!
	w.begin_object()!
	w.write_key('type')!
	w.write_string('text')!
	w.write_key('text')!
	w.write_string(err_text)!
	w.end_object()!
	w.end_array()!
	w.write_key('isError')!
	w.write_bool(true)!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn emit_tool_call_error_into(id RequestId, raw_msg string, mut dst []u8) !int {
	safe_msg := if is_valid_text_no_ctrl(raw_msg) && raw_msg.len <= max_tool_error_msg_bytes {
		raw_msg
	} else {
		'tool execution failed'
	}
	mut mw := new_measure_writer()
	write_tool_call_error_result(mut mw, id, safe_msg)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}
	mut ww := new_frame_writer(mut dst)
	write_tool_call_error_result(mut ww, id, safe_msg)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'tool error response measurement mismatch')
	}
	return ww.written_len()
}

fn parse_and_canonicalize_args(args_view cjson.JsonView, has_args bool, input_schema &schema.Schema, jlim cjson.JsonLimits, mut out_buf []u8) !int {
	if !has_args {
		empty_obj := '{}'
		mut empty_doc := cjson.parse(str_as_bytes(empty_obj), jlim, .reject) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'failed to parse empty arguments')
		}
		defer {
			empty_doc.destroy()
		}
		cjson.validate_against_schema(&empty_doc, input_schema, .reject) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'arguments failed schema validation')
		}
		if out_buf.len < 2 {
			return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'argument scratch buffer too small')
		}
		out_buf[0] = `{`
		out_buf[1] = `}`
		return 2
	}
	if args_view.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'arguments must be a json object')
	}
	canon_len := cjson.encode_canonical_from_view_into(mut out_buf, args_view, jlim, .minimal) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'failed to canonicalize tool arguments')
	}
	mut args_doc := cjson.parse(out_buf[..canon_len], jlim, .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'failed to parse canonical tool arguments')
	}
	defer {
		args_doc.destroy()
	}
	cjson.validate_against_schema(&args_doc, input_schema, .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'arguments failed schema validation')
	}
	return canon_len
}

fn compute_args_scratch_cap(frame_len int, max_frame_bytes int) int {
	base_len := if frame_len < 256 {
		256
	} else if frame_len > max_frame_bytes {
		max_frame_bytes
	} else {
		frame_len
	}
	return if base_len > max_int / 2 { max_int } else { base_len * 2 }
}

fn handle_tools_call_request(mut st ServerState, mut child_ctx bctx.Context, call_id u64, id RequestId, frame_len int, has_params bool, params cjson.JsonView, mut dst []u8) !int {
	if !has_params {
		return emit_rpc_error_into(id, rpc_invalid_params, 'tools/call requires params', mut dst)
	}
	check_object_allowed_keys_3(params, 'name', 'arguments', '') or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_invalid_params, 'unknown tools/call parameter rejected', mut
			dst)
	}
	name_v := params.get('name') or {
		return emit_rpc_error_into(id, rpc_invalid_params, 'missing tool name', mut dst)
	}
	tool_name := name_v.as_string() or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_invalid_params, 'tool name must be a string', mut dst)
	}
	defer {
		free_str_owned(tool_name)
	}
	if !ai.is_safe_id(tool_name) {
		return emit_rpc_error_into(id, rpc_invalid_params, 'invalid tool name', mut dst)
	}

	mut has_args := false
	mut args_v := cjson.JsonView{}
	if av := params.get('arguments') {
		if av.kind() != .object_val {
			return emit_rpc_error_into(id, rpc_invalid_params, 'tool arguments must be an object', mut
				dst)
		}
		has_args = true
		args_v = av
	}

	pre_cause := child_ctx.cause_code()
	if pre_cause != 0 {
		return emit_ctx_done_rpc_error(id, pre_cause, mut dst)
	}

	// Step 1: check live authorized tool list BEFORE invoking host.call_fn (0 calls on unauthorized tool).
	mut descs := []ToolDescriptor{len: st.cfg.max_tools}
	defer {
		unsafe { descs.free() }
	}
	host := snapshot_host_ref(mut st)!
	count := host.list_fn(host.user_data, mut child_ctx, mut descs) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		c_after := child_ctx.cause_code()
		if code == bctx.err_canceled || code == bctx.err_deadline_exceeded || c_after != 0 {
			eff := if c_after != 0 { c_after } else { code }
			return emit_ctx_done_rpc_error(id, eff, mut dst)
		}
		return errors.new_literal(err_host_failed, .unavailable, 'host list_fn failed')
	}
	list_cause := child_ctx.cause_code()
	if list_cause != 0 {
		return emit_ctx_done_rpc_error(id, list_cause, mut dst)
	}
	validate_tool_descriptors(descs, count)!

	mut found_idx := -1
	for i := 0; i < count; i++ {
		if descs[i].name == tool_name {
			found_idx = i
			break
		}
	}
	if found_idx < 0 {
		return emit_rpc_error_into(id, rpc_unauthorized, 'tool not authorized', mut dst)
	}
	desc := descs[found_idx]

	// Step 2: validate arguments against authoritative codec.schema BEFORE invoking host.call_fn.
	// Size canonicalization scratch from the actual incoming frame length (bounded by max_frame_bytes)
	// so large configured max_frame_bytes ceilings cannot cause memory amplification on small requests.
	args_cap := compute_args_scratch_cap(frame_len, st.cfg.max_frame_bytes)
	args_jlim := build_json_limits(args_cap, st.cfg.max_depth)
	mut args_buf := []u8{len: args_cap}
	defer {
		unsafe { args_buf.free() }
	}
	args_len := parse_and_canonicalize_args(args_v, has_args, desc.input_schema, args_jlim, mut
		args_buf) or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_invalid_params, 'tool arguments failed schema validation', mut
			dst)
	}

	mid_cause := child_ctx.cause_code()
	if mid_cause != 0 {
		return emit_ctx_done_rpc_error(id, mid_cause, mut dst)
	}

	// Step 3: invoke host.call_fn strictly outside server mutex.
	mut call_res := host.call_fn(host.user_data, mut child_ctx, call_id, tool_name, args_buf[..args_len]) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		c_after := child_ctx.cause_code()
		if code == bctx.err_canceled || code == bctx.err_deadline_exceeded
			|| code == toolcall.err_canceled || code == toolcall.err_deadline_exceeded
			|| c_after != 0 {
			eff := if c_after != 0 {
				c_after
			} else if code == toolcall.err_deadline_exceeded {
				bctx.err_deadline_exceeded
			} else {
				bctx.err_canceled
			}
			return emit_ctx_done_rpc_error(id, eff, mut dst)
		}
		return emit_rpc_error_into(id, rpc_internal_error, 'host call failed', mut dst)
	}
	defer {
		call_res.destroy()
	}

	// If cancellation or deadline expiry occurred during execution, never silently emit a success result.
	post_cause := child_ctx.cause_code()
	if call_res.outcome == .canceled || post_cause != 0 {
		eff := if post_cause != 0 { post_cause } else { bctx.err_canceled }
		return emit_ctx_done_rpc_error(id, eff, mut dst)
	}

	match call_res.outcome {
		.unauthorized {
			return emit_rpc_error_into(id, rpc_unauthorized, 'tool authorization denied', mut dst)
		}
		.invalid_args {
			return emit_rpc_error_into(id, rpc_invalid_params, 'tool arguments rejected by host', mut
				dst)
		}
		.tool_error {
			return emit_tool_call_error_into(id, call_res.error_message, mut dst)
		}
		.ok {
			return encode_verified_tool_output(id, call_res.payload, desc.output_schema,
				st.cfg.max_frame_bytes, st.cfg.max_depth, mut dst)
		}
		.unset, .canceled {
			return emit_rpc_error_into(id, rpc_internal_error, 'invalid host call outcome', mut
				dst)
		}
	}
}

fn encode_verified_tool_output(id RequestId, payload ai.UntrustedBytes, output_schema &schema.Schema, max_frame_bytes int, max_depth int, mut dst []u8) !int {
	// Verify UntrustedBytes provenance, tool/sensor origin, and SHA-256 content_digest integrity fail-closed.
	payload.validate() or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output missing valid untrusted provenance', mut
			dst)
	}
	if payload.provenance.origin != .tool_output && payload.provenance.origin != .physical_sensor {
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output origin must be tool_output or physical_sensor', mut
			dst)
	}
	if payload.data.len == 0 {
		return emit_rpc_error_into(id, rpc_internal_error, 'empty tool output payload', mut dst)
	}
	if payload.data.len > max_allowed_frame_bytes {
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output payload exceeds maximum allowed size', mut
			dst)
	}
	actual_digest := ai.digest_bytes(payload.data)
	if !payload.provenance.content_digest.is_valid()
		|| !payload.provenance.content_digest.equal(actual_digest) {
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output provenance digest mismatch', mut
			dst)
	}

	out_max_bytes := if payload.data.len > max_frame_bytes {
		payload.data.len
	} else {
		max_frame_bytes
	}
	out_jlim := build_json_limits(out_max_bytes, max_depth)
	mut out_doc := cjson.parse(payload.data, out_jlim, .reject) or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output is not valid json', mut
			dst)
	}
	defer {
		out_doc.destroy()
	}
	out_root := out_doc.root() or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output root invalid', mut dst)
	}
	if out_root.kind() != .object_val {
		return emit_rpc_error_into(id, rpc_internal_error, 'tool output must be a json object', mut
			dst)
	}
	if output_schema != unsafe { nil } {
		cjson.validate_against_schema(&out_doc, output_schema, .reject) or {
			errors.destroy_error(err)
			return emit_rpc_error_into(id, rpc_internal_error, 'tool output failed schema validation', mut
				dst)
		}
	}

	canon_cap := if payload.data.len < 256 { 256 } else { payload.data.len * 2 + 64 }
	mut canon_buf := []u8{len: canon_cap}
	defer {
		unsafe { canon_buf.free() }
	}
	canon_jlim := build_json_limits(canon_cap, max_depth)
	canon_len := cjson.encode_canonical_from_view_into(mut canon_buf, out_root, canon_jlim,
		.minimal) or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_internal_error, 'failed to canonicalize tool output', mut
			dst)
	}

	// Emit the SHA-256 digest of the exact emitted canonical JSON bytes.
	canon_digest := ai.digest_bytes(canon_buf[..canon_len])
	mut digest_buf := []u8{len: 71}
	defer {
		unsafe { digest_buf.free() }
	}
	d_len := ai.format_sha256_prefixed_into(canon_digest, mut digest_buf) or {
		errors.destroy_error(err)
		return emit_rpc_error_into(id, rpc_internal_error, 'failed to format provenance digest', mut
			dst)
	}
	digest_view := unsafe { tos(digest_buf.data, d_len) }

	// Pass 1: measure total response atomically before touching dst.
	mut mw := new_measure_writer()
	write_tool_call_success_result(mut mw, id, canon_buf[..canon_len], payload.provenance,
		digest_view)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}

	// Pass 2: write verified MCP CallToolResult into dst.
	mut ww := new_frame_writer(mut dst)
	write_tool_call_success_result(mut ww, id, canon_buf[..canon_len], payload.provenance,
		digest_view)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'tools/call response measurement mismatch')
	}
	return ww.written_len()
}

// --- Reference Read-Only Host: sensor.latest ---

// SensorReading holds one read-only measurement returned by SensorReadFn.
// Strings are borrowed views valid during the return of SensorReadFn.
pub struct SensorReading {
pub:
	sensor_id    string
	celsius      f64
	timestamp_ns u64
	note         string
	has_note     bool
}

// SensorReadFn reads the latest measurement for sensor_id cooperatively observing ctx.
// Under -gc none, callbacks should return base.errors.StructuredError (e.g. errors.new_literal)
// or static error literals so ai.toolcall releases errors cleanly via errors.destroy_error.
pub type SensorReadFn = fn (user_data voidptr, mut ctx bctx.Context, sensor_id string) !SensorReading

// SensorHostConfig configures the reference read-only sensor.latest Host backed by
// ai.toolcall.ToolRegistry, ai.guard.Guard, security.capabilities.CapabilityRegistry, and schemabridge.
// Zero-valued SensorHostConfig{} fails closed.
pub struct SensorHostConfig {
pub:
	tenant_id          string
	subject            string
	issuer             string
	resource_scope     string
	destination        string
	data_class         ai.DataClass
	max_calls          int
	permit_ttl_ns      u64
	capability_ttl_sec i64
	schema_options     schemabridge.BridgeOptions
	clock              observe.ClockRef
	redactor           observe.RedactorRef
	read_fn            SensorReadFn = unsafe { nil }
	user_data          voidptr
}

// validate rejects any unset policy, identifier, clock, redactor, or nil read_fn fail-closed.
pub fn (c SensorHostConfig) validate() ! {
	if !ai.is_safe_id(c.tenant_id) || !ai.is_safe_id(c.subject) || !ai.is_safe_id(c.issuer) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensor host principal identifiers')
	}
	if !security.is_canonical_path(c.resource_scope) || c.destination == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensor host resource_scope or destination')
	}
	if c.data_class == .unset || c.max_calls <= 0 || c.permit_ttl_ns == 0
		|| c.capability_ttl_sec <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensor host limits or data_class')
	}
	c.schema_options.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensor host schema_options')
	}
	if !c.clock.is_valid() || !c.redactor.is_valid() || c.read_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensor host clock, redactor, or read_fn')
	}
}

struct SensorHostState {
mut:
	args_schema    schema.Schema
	result_schema  schema.Schema
	registry       toolcall.ToolRegistry
	guard_inst     guard.Guard
	cap_reg        capabilities.CapabilityRegistry
	cap_tok        capabilities.CapabilityToken
	principal      security.Principal
	resource_scope string
	destination    string
	data_class     ai.DataClass
	schema_options schemabridge.BridgeOptions
	read_fn        SensorReadFn = unsafe { nil }
	read_user_data voidptr
	exposed        u64
	handler_calls  u64
}

// SensorLatestHost is a reference read-only MCP Host exposing the single tool `sensor.latest`
// over ai.toolcall, ai.guard, security.capabilities, schemabridge, and ai.UntrustedBytes.
// Single owner; call destroy() after Server.destroy() under -gc none.
pub struct SensorLatestHost {
mut:
	state &SensorHostState = unsafe { nil }
}

fn format_call_id_into(call_id u64, mut buf []u8) int {
	buf[0] = `c`
	buf[1] = `-`
	if call_id == 0 {
		buf[2] = `0`
		return 3
	}
	mut tmp := [24]u8{}
	mut n := 0
	mut cur := call_id
	for cur > 0 {
		tmp[n] = `0` + u8(cur % 10)
		n++
		cur /= 10
	}
	for i := 0; i < n; i++ {
		buf[2 + i] = tmp[n - 1 - i]
	}
	return 2 + n
}

fn sensor_latest_tool_handler(self voidptr, mut ctx bctx.Context, args &cjson.JsonDocument, mut dst []u8) !int {
	if self == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'nil sensor host state')
	}
	mut st := unsafe { &SensorHostState(self) }
	stdatomic.add_u64(&st.handler_calls, 1)

	root := args.root()!
	sid_view := root.get('sensor_id') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing sensor_id')
	}
	mut sid_buf := []u8{len: 64}
	defer {
		unsafe { sid_buf.free() }
	}
	sid_len := sid_view.unescape_string_into(mut sid_buf)!
	sid_str := if sid_len > 0 { unsafe { tos(sid_buf.data, sid_len) } } else { '' }

	reading := st.read_fn(st.read_user_data, mut ctx, sid_str)!

	enc_lim := cjson.JsonLimits{
		max_bytes:        u64(dst.len)
		max_depth:        8
		max_tokens:       64
		max_string_bytes: 512
		max_members:      16
	}
	mut enc := cjson.new_encoder_into(mut dst, enc_lim, .minimal)!
	enc.begin_object()!
	enc.write_key('celsius')!
	enc.write_f64(reading.celsius)!
	if reading.has_note {
		enc.write_key('note')!
		enc.write_string(reading.note)!
	}
	enc.write_key('sensor_id')!
	enc.write_string(reading.sensor_id)!
	enc.write_key('timestamp_ns')!
	enc.write_u64(reading.timestamp_ns)!
	enc.end_object()!
	enc.finish()!
	return enc.written_len()
}

fn sensor_host_list_cb(user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int {
	ctx.check()!
	if user_data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized sensor host')
	}
	mut st := unsafe { &SensorHostState(user_data) }
	if stdatomic.load_u64(&st.exposed) == 0 {
		return 0
	}
	// Advertise sensor.latest only while the host's read-only capability is live (not revoked or expired).
	st.cap_reg.check(st.cap_tok, capabilities.right_read, st.resource_scope) or {
		errors.destroy_error(err)
		return 0
	}
	if dst.len < 1 {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'tool list buffer too small')
	}
	dst[0] = ToolDescriptor{
		name:           'sensor.latest'
		description:    'Read latest measurement for a sensor (read-only)'
		input_schema:   &st.args_schema
		output_schema:  &st.result_schema
		schema_options: st.schema_options
		read_only:      true
	}
	return 1
}

fn sensor_host_call_cb(user_data voidptr, mut ctx bctx.Context, call_id u64, tool_name string, raw_args []u8) !HostCallResult {
	if user_data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized sensor host')
	}
	mut st := unsafe { &SensorHostState(user_data) }
	if stdatomic.load_u64(&st.exposed) == 0 || tool_name != 'sensor.latest' {
		return HostCallResult{
			outcome: .unauthorized
		}
	}
	if ctx.cause_code() != 0 {
		return HostCallResult{
			outcome: .canceled
		}
	}

	mut cid_buf := []u8{len: 32}
	defer {
		unsafe { cid_buf.free() }
	}
	cid_len := format_call_id_into(call_id, mut cid_buf)
	cid_view := unsafe { tos(cid_buf.data, cid_len) }

	req := toolcall.ToolRequest{
		call_id:        cid_view
		tool_name:      'sensor.latest'
		principal:      st.principal
		resource_scope: st.resource_scope
		destination:    st.destination
		raw_args:       raw_args
		provenance:     ai.ProvenanceTag{
			origin:         .user_input
			data_class:     st.data_class
			source_id:      'mcp.client'
			tenant_id:      st.principal.tenant_id
			content_digest: ai.digest_bytes(raw_args)
		}
		estimated_cost: 1
	}

	mut receipt := st.registry.call(mut ctx, req, mut st.guard_inst, mut st.cap_reg, st.cap_tok,
		none) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == toolcall.err_canceled || code == toolcall.err_deadline_exceeded
			|| ctx.cause_code() != 0 {
			return HostCallResult{
				outcome: .canceled
			}
		}
		if code == toolcall.err_authorization_failed || code == toolcall.err_not_found
			|| code == toolcall.err_limit_exceeded {
			return HostCallResult{
				outcome: .unauthorized
			}
		}
		if code == toolcall.err_invalid_args {
			return HostCallResult{
				outcome: .invalid_args
			}
		}
		if code == toolcall.err_invalid_result {
			return errors.new_literal(err_host_failed, .corrupt, 'tool result failed schema validation')
		}
		return HostCallResult{
			outcome:       .tool_error
			error_message: 'sensor read failed'
		}
	}
	defer {
		receipt.destroy()
	}

	// Clone UntrustedBytes so HostCallResult has exclusive single ownership independent of receipt.
	owned_payload := ai.new_owned_untrusted_bytes(receipt.result_bytes.data, receipt.result_bytes.provenance) or {
		errors.destroy_error(err)
		return errors.new_literal(err_host_failed, .internal, 'failed to clone untrusted tool output')
	}
	return HostCallResult{
		outcome: .ok
		payload: owned_payload
	}
}

// new_sensor_latest_host constructs the reference read-only sensor.latest Host backed by
// ai.toolcall.ToolRegistry, ai.guard.Guard, and security.capabilities.CapabilityRegistry.
pub fn new_sensor_latest_host(cfg SensorHostConfig) !SensorLatestHost {
	cfg.validate()!

	slim := schema.SchemaLimits{
		max_fields:     8
		max_name_bytes: 64
	}
	sver := schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}
	args_fields := [
		schema.FieldSpec{
			id:          1
			name:        'sensor_id'
			kind:        .string_t
			requirement: .required
			max_bytes:   64
		},
	]
	res_fields := [
		schema.FieldSpec{
			id:          1
			name:        'sensor_id'
			kind:        .string_t
			requirement: .required
			max_bytes:   64
		},
		schema.FieldSpec{
			id:          2
			name:        'celsius'
			kind:        .f64_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          3
			name:        'timestamp_ns'
			kind:        .u64_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          4
			name:        'note'
			kind:        .string_t
			requirement: .optional
			max_bytes:   256
		},
	]
	defer {
		unsafe {
			args_fields.free()
			res_fields.free()
		}
	}

	mut ok := false
	mut args_s := schema.new_schema('SensorLatestArgs', sver, args_fields, slim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to build sensor args schema')
	}
	defer {
		if !ok {
			args_s.destroy()
		}
	}
	mut res_s := schema.new_schema('SensorLatestResult', sver, res_fields, slim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to build sensor result schema')
	}
	defer {
		if !ok {
			res_s.destroy()
		}
	}

	jlim := cjson.JsonLimits{
		max_bytes:        4096
		max_depth:        8
		max_tokens:       128
		max_string_bytes: 512
		max_members:      16
	}
	mut reg := toolcall.new_registry(toolcall.ToolRegistryConfig{
		max_tools:   4
		json_limits: jlim
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to create tool registry')
	}
	defer {
		if !ok {
			reg.destroy()
		}
	}

	egress_rules := [
		guard.EgressRule{
			host_pattern:      cfg.destination
			allowed_max_class: cfg.data_class
			tls_mode:          .allow_plaintext_local
		},
	]
	defer {
		unsafe { egress_rules.free() }
	}
	max_calls_u64 := u64(cfg.max_calls)
	token_lim := if max_calls_u64 > max_u64 / u64(1000) {
		max_u64
	} else {
		max_calls_u64 * u64(1000)
	}
	mut g := guard.new_guard(guard.GuardConfig{
		tenant_id:       cfg.tenant_id
		max_permits:     cfg.max_calls
		max_approvals:   4
		max_receipts:    cfg.max_calls
		permit_ttl_ns:   cfg.permit_ttl_ns
		write_approval:  .required
		egress_approval: .required
		egress_policy:   guard.EgressPolicy{
			default_deny:      true
			rules:             egress_rules
			max_payload_bytes: 4096
		}
		audit_cfg:       security.AuditConfig{
			max_entries:          cfg.max_calls
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             cfg.redactor
			clock:                cfg.clock
		}
		token_budget:    resources.finite_limit(token_lim)
		effect_budget:   resources.finite_limit(max_calls_u64)
		clock:           cfg.clock
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to initialize ai.guard')
	}
	defer {
		if !ok {
			g.destroy()
		}
	}

	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 2
		clock:                cfg.clock
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to initialize capability registry')
	}
	defer {
		if !ok {
			cap_reg.destroy()
		}
	}

	now_wall := cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .unavailable, 'sensor host clock failed')
	}
	now_sec := now_wall.unix_seconds()
	if now_sec > max_i64 - cfg.capability_ttl_sec {
		return errors.new_literal(err_invalid_config, .invalid_input, 'capability ttl overflow')
	}
	cap_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           cfg.resource_scope
		tenant_id:       cfg.tenant_id
		rights:          capabilities.right_read
		expires_at_unix: now_sec + cfg.capability_ttl_sec
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to issue read-only capability')
	}

	empty_roles := []string{}
	mut principal := security.new_owned_principal(cfg.subject, cfg.issuer, cfg.tenant_id,
		empty_roles) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to construct host principal')
	}
	defer {
		if !ok {
			principal.destroy()
		}
	}

	mut st := &SensorHostState{
		args_schema:    args_s
		result_schema:  res_s
		registry:       reg
		guard_inst:     g
		cap_reg:        cap_reg
		cap_tok:        cap_tok
		principal:      principal
		resource_scope: clone_str_owned(cfg.resource_scope)
		destination:    clone_str_owned(cfg.destination)
		data_class:     cfg.data_class
		schema_options: cfg.schema_options
		read_fn:        cfg.read_fn
		read_user_data: cfg.user_data
		exposed:        1
		handler_calls:  0
	}

	// Register sensor.latest with stable pointers into heap-allocated st.
	st.registry.register(toolcall.ToolSpec{
		name:              'sensor.latest'
		version:           '1.0.0'
		args_schema:       &st.args_schema
		result_schema:     &st.result_schema
		effect_kind:       .read_data
		required_right:    capabilities.right_read
		requires_approval: false
		max_arg_bytes:     1024
		max_result_bytes:  4096
		handler:           sensor_latest_tool_handler
		self:              voidptr(st)
	}) or {
		errors.destroy_error(err)
		// Ownership was moved into st; clean up st explicitly before returning.
		free_sensor_host_state(st)
		ok = true // prevent double-free in defers above
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to register sensor.latest tool')
	}

	ok = true
	return SensorLatestHost{
		state: st
	}
}

fn free_sensor_host_state(st &SensorHostState) {
	if st == unsafe { nil } {
		return
	}
	mut s := unsafe { &SensorHostState(st) }
	s.registry.destroy()
	s.guard_inst.destroy()
	s.cap_reg.destroy()
	s.args_schema.destroy()
	s.result_schema.destroy()
	s.principal.destroy()
	free_str_owned(s.resource_scope)
	free_str_owned(s.destination)
	unsafe { free(s) }
}

// host_ref returns a borrowed HostRef bound to h's heap-allocated state.
// Valid until h.destroy() is called (after Server.destroy()).
pub fn (h &SensorLatestHost) host_ref() HostRef {
	if h.state == unsafe { nil } {
		return HostRef{}
	}
	return HostRef{
		list_fn:   sensor_host_list_cb
		call_fn:   sensor_host_call_cb
		user_data: voidptr(h.state)
	}
}

// handler_call_count returns the exact atomic count of underlying sensor.latest handler invocations.
pub fn (h &SensorLatestHost) handler_call_count() u64 {
	if h.state == unsafe { nil } {
		return 0
	}
	return stdatomic.load_u64(&h.state.handler_calls)
}

// revoke_capability revokes the host's read-only CapabilityToken so subsequent calls fail closed
// with 0 handler invocations.
pub fn (mut h SensorLatestHost) revoke_capability() ! {
	if h.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized sensor host')
	}
	h.state.cap_reg.revoke(h.state.cap_tok) or {
		errors.destroy_error(err)
		return errors.new_literal(err_host_failed, .conflict, 'failed to revoke host capability')
	}
}

// set_tool_exposed toggles whether sensor.latest is advertised in this session's authorized tool list.
pub fn (mut h SensorLatestHost) set_tool_exposed(exposed bool) {
	if h.state == unsafe { nil } {
		return
	}
	stdatomic.store_u64(&h.state.exposed, if exposed { u64(1) } else { u64(0) })
}

// verify_audit_log verifies the hash-chained integrity of the host's internal ai.guard AuditLog.
pub fn (mut h SensorLatestHost) verify_audit_log() ! {
	if h.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized sensor host')
	}
	h.state.guard_inst.verify_audit_log() or {
		errors.destroy_error(err)
		return errors.new_literal(err_host_failed, .corrupt, 'host audit log verification failed')
	}
}

// destroy releases all owned schemas, registries, guard, and principal idempotently under -gc none.
pub fn (mut h SensorLatestHost) destroy() {
	if h.state == unsafe { nil } {
		return
	}
	st := h.state
	h.state = unsafe { nil }
	free_sensor_host_state(st)
}
