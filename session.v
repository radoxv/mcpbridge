module mcpbridge

import base.errors
import codec.json as cjson

const max_client_name_bytes = 128
const max_client_version_bytes = 64

fn check_object_allowed_keys_3(obj cjson.JsonView, k0 string, k1 string, k2 string) ! {
	if obj.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'expected json object')
	}
	mut count := 0
	if k0 != '' && obj.get(k0) != none {
		count++
	}
	if k1 != '' && obj.get(k1) != none {
		count++
	}
	if k2 != '' && obj.get(k2) != none {
		count++
	}
	if obj.len() != count {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'unknown object member rejected')
	}
}

fn validate_client_capabilities(cap_view cjson.JsonView) ! {
	if cap_view.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'capabilities must be an object')
	}
	mut matched := 0
	if rv := cap_view.get('roots') {
		if rv.kind() != .object_val {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'roots capability must be an object')
		}
		matched++
	}
	if sv := cap_view.get('sampling') {
		if sv.kind() != .object_val {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'sampling capability must be an object')
		}
		matched++
	}
	if ev := cap_view.get('elicitation') {
		if ev.kind() != .object_val {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'elicitation capability must be an object')
		}
		matched++
	}
	if tv := cap_view.get('tasks') {
		if tv.kind() != .object_val {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'tasks capability must be an object')
		}
		matched++
	}
	if cap_view.len() != matched {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'unknown client capability rejected')
	}
}

fn validate_client_info(info_view cjson.JsonView) ! {
	if info_view.kind() != .object_val {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo must be an object')
	}
	mut known := 0
	name_v := info_view.get('name') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing clientInfo.name')
	}
	known++
	name_s := name_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo.name must be a string')
	}
	name_ok := is_valid_text_no_ctrl(name_s) && name_s.len <= max_client_name_bytes
	free_str_owned(name_s)
	if !name_ok {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid clientInfo.name')
	}

	ver_v := info_view.get('version') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing clientInfo.version')
	}
	known++
	ver_s := ver_v.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo.version must be a string')
	}
	ver_ok := is_valid_text_no_ctrl(ver_s) && ver_s.len <= max_client_version_bytes
	free_str_owned(ver_s)
	if !ver_ok {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid clientInfo.version')
	}

	if title_v := info_view.get('title') {
		known++
		title_s := title_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo.title must be a string')
		}
		title_ok := is_valid_text_no_ctrl(title_s) && title_s.len <= max_client_name_bytes
		free_str_owned(title_s)
		if !title_ok {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid clientInfo.title')
		}
	}
	if desc_v := info_view.get('description') {
		known++
		desc_s := desc_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo.description must be a string')
		}
		desc_ok := is_valid_text_no_ctrl(desc_s) && desc_s.len <= 256
		free_str_owned(desc_s)
		if !desc_ok {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid clientInfo.description')
		}
	}
	if url_v := info_view.get('websiteUrl') {
		known++
		url_s := url_v.as_string() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_frame, .invalid_input, 'clientInfo.websiteUrl must be a string')
		}
		url_ok := is_valid_text_no_ctrl(url_s) && url_s.len <= 256
		free_str_owned(url_s)
		if !url_ok {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'invalid clientInfo.websiteUrl')
		}
	}
	if info_view.len() != known {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'unknown clientInfo member rejected')
	}
}

fn validate_initialize_params(params cjson.JsonView, expected_version string) ! {
	check_object_allowed_keys_3(params, 'protocolVersion', 'capabilities', 'clientInfo')!

	pv := params.get('protocolVersion') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing protocolVersion')
	}
	ver_s := pv.as_string() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_frame, .invalid_input, 'protocolVersion must be a string')
	}
	ver_match := ver_s == expected_version
	free_str_owned(ver_s)
	if !ver_match {
		return errors.new_literal(err_invalid_frame, .unsupported, 'unsupported protocolVersion')
	}

	cap_v := params.get('capabilities') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing capabilities')
	}
	validate_client_capabilities(cap_v)!

	info_v := params.get('clientInfo') or {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'missing clientInfo')
	}
	validate_client_info(info_v)!
}

fn write_initialize_result(mut w FrameWriter, id RequestId, cfg &Config) ! {
	w.begin_object()!
	w.write_key('jsonrpc')!
	w.write_string('2.0')!
	w.write_key('id')!
	w.write_request_id(id)!
	w.write_key('result')!
	w.begin_object()!
	w.write_key('protocolVersion')!
	w.write_string(cfg.protocol_version)!
	w.write_key('capabilities')!
	w.begin_object()!
	// Advertise ONLY tools capability (never absent resources/prompts/sampling/roots).
	w.write_key('tools')!
	w.begin_object()!
	w.write_key('listChanged')!
	w.write_bool(false)!
	w.end_object()!
	w.end_object()!
	w.write_key('serverInfo')!
	w.begin_object()!
	w.write_key('name')!
	w.write_string(cfg.server_name)!
	w.write_key('version')!
	w.write_string(cfg.server_version)!
	w.end_object()!
	w.end_object()!
	w.end_object()!
	w.finish()!
}

fn handle_initialize_request(mut st ServerState, id RequestId, has_params bool, params cjson.JsonView, mut dst []u8) !int {
	st.mtx.lock()
	init_closing := st.closing || st.phase == .closed
	init_phase := st.phase
	st.mtx.unlock()
	if init_closing {
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	if init_phase != .uninitialized {
		return emit_rpc_error_into(id, rpc_invalid_request, 'session already initialized', mut
			dst)
	}
	if !has_params {
		return emit_rpc_error_into(id, rpc_invalid_params, 'initialize requires params', mut dst)
	}
	mut init_invalid := false
	mut init_err_msg := ''
	validate_initialize_params(params, st.cfg.protocol_version) or {
		init_invalid = true
		init_err_msg = err.msg()
		errors.destroy_error(err)
	}
	if init_invalid {
		return emit_rpc_error_into(id, rpc_invalid_params, init_err_msg, mut dst)
	}

	// Pass 1: measure exact response before mutating session phase (atomic on err_buffer_too_small).
	mut mw := new_measure_writer()
	write_initialize_result(mut mw, id, &st.cfg)!
	measured := mw.written_len()
	if measured > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}

	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	if st.phase != .uninitialized {
		st.mtx.unlock()
		return emit_rpc_error_into(id, rpc_invalid_request, 'session already initialized', mut
			dst)
	}
	st.phase = .initialized_pending
	st.mtx.unlock()

	// Pass 2: write exact response into dst.
	mut ww := new_frame_writer(mut dst)
	write_initialize_result(mut ww, id, &st.cfg)!
	if ww.written_len() != measured {
		return errors.new_literal(err_encode_failed, .internal, 'initialize response measurement mismatch')
	}
	return ww.written_len()
}

fn handle_initialized_notification(mut st ServerState, has_params bool, params cjson.JsonView) !int {
	if has_params {
		if params.kind() != .object_val || params.len() != 0 {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'notifications/initialized rejects unexpected params')
		}
	}
	st.mtx.lock()
	if st.closing || st.phase == .closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	if st.phase != .initialized_pending {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_frame, .conflict, 'notifications/initialized requires prior initialize')
	}
	st.phase = .ready
	st.mtx.unlock()
	return 0
}

fn handle_ping_request(id RequestId, has_params bool, params cjson.JsonView, mut dst []u8) !int {
	if has_params && (params.kind() != .object_val || params.len() != 0) {
		return emit_rpc_error_into(id, rpc_invalid_params, 'ping rejects unexpected params', mut
			dst)
	}
	return emit_rpc_empty_result_into(id, mut dst)
}
