module mcpbridge

import base.clock as bclock
import base.context as bctx
import base.errors
import codec.json as cjson
import codec.schema
import observe
import os
import schemabridge
import sync
import sync.stdatomic
import time

fn wait_until_u64_ge(addr &u64, target u64, max_ms int) bool {
	mut waited_us := 0
	limit_us := max_ms * 1000
	for stdatomic.load_u64(addr) < target {
		if waited_us >= limit_us {
			return false
		}
		time.sleep(500 * time.microsecond)
		waited_us += 500
	}
	return true
}

struct SlowSensorState {
mut:
	entered_count u64
	active_count  u64
	release_all   u64
}

fn slow_sensor_read_cb(user_data voidptr, mut ctx bctx.Context, sensor_id string) !SensorReading {
	mut st := unsafe { &SlowSensorState(user_data) }
	stdatomic.add_u64(&st.entered_count, 1)
	stdatomic.add_u64(&st.active_count, 1)
	defer {
		stdatomic.sub_u64(&st.active_count, 1)
	}
	for {
		if ctx.is_done() {
			ctx.check()!
		}
		if stdatomic.load_u64(&st.release_all) != 0 {
			break
		}
		time.sleep(500 * time.microsecond)
	}
	return SensorReading{
		sensor_id:    sensor_id
		celsius:      24.5
		timestamp_ns: 2000
		note:         'released'
		has_note:     true
	}
}

struct WorkerOutcome {
mut:
	rpc_code int
	v_err    int
	ok_res   bool
	written  int
}

struct CallWorkerJob {
mut:
	srv   Server
	frame string
	out   WorkerOutcome
}

fn run_call_worker(mut job CallWorkerJob) {
	mut ctx := bctx.background()
	mut dst := []u8{len: 8192}
	defer {
		unsafe { dst.free() }
	}
	n := job.srv.handle_into(mut ctx, str_as_bytes(job.frame), mut dst) or {
		job.out.v_err = errors.code_of(err)
		errors.destroy_error(err)
		return
	}
	job.out.written = n
	jlim := cjson.JsonLimits{
		max_bytes:        8192
		max_depth:        16
		max_tokens:       512
		max_string_bytes: 4096
		max_members:      64
	}
	mut doc := cjson.parse(dst[..n], jlim, .reject) or {
		job.out.v_err = errors.code_of(err)
		errors.destroy_error(err)
		return
	}
	defer {
		doc.destroy()
	}
	root := doc.root() or {
		errors.destroy_error(err)
		return
	}
	if err_obj := root.get('error') {
		if cv := err_obj.get('code') {
			job.out.rpc_code = int(cv.as_i64() or {
				errors.destroy_error(err)
				i64(0)
			})
		}
		return
	}
	if root.get('result') != none {
		job.out.ok_res = true
	}
}

fn make_law_clock_and_redactor() !(bclock.ManualClock, observe.Redactor) {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(ts, 1000)!
	sk := ['token', 'secret']
	sv := ['token=', 'secret=']
	defer {
		unsafe {
			(&array(&sk)).free()
			(&array(&sv)).free()
		}
	}
	red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	}) or {
		mc.destroy()
		return err
	}
	return mc, red
}

fn law_handshake(mut srv Server) ! {
	mut ctx := bctx.background()
	mut dst := []u8{len: 4096}
	defer {
		unsafe { dst.free() }
	}
	init_f := '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"law","version":"1.0"}}}'
	assert srv.handle_into(mut ctx, str_as_bytes(init_f), mut dst)! > 0
	assert srv.handle_into(mut ctx, str_as_bytes('{"jsonrpc":"2.0","method":"notifications/initialized"}'), mut
		dst)! == 0
}

// Law 1: Deterministic sorted tools/list output regardless of host emission order.
struct PermutedToolsHost {
mut:
	s1      schema.Schema
	s2      schema.Schema
	reverse bool
}

fn permuted_list_cb(user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int {
	ctx.check()!
	h := unsafe { &PermutedToolsHost(user_data) }
	t_alpha := ToolDescriptor{
		name:           'alpha.read'
		description:    'Read alpha'
		input_schema:   &h.s1
		schema_options: schemabridge.strict_options(.exact, 16)
		read_only:      true
	}
	t_zeta := ToolDescriptor{
		name:           'zeta.read'
		description:    'Read zeta'
		input_schema:   &h.s2
		schema_options: schemabridge.strict_options(.exact, 16)
		read_only:      true
	}
	if h.reverse {
		dst[0] = t_zeta
		dst[1] = t_alpha
	} else {
		dst[0] = t_alpha
		dst[1] = t_zeta
	}
	return 2
}

fn noop_call_cb(_ voidptr, mut _ bctx.Context, _ u64, _ string, _ []u8) !HostCallResult {
	return HostCallResult{
		outcome: .unauthorized
	}
}

fn test_law_tools_list_order_independent_determinism() ! {
	f := [
		schema.FieldSpec{
			id:          1
			name:        'flag'
			kind:        .bool_t
			requirement: .required
		},
	]
	defer {
		unsafe { f.free() }
	}
	slim := schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	}
	sver := schema.SchemaVersion{
		major: 1
	}
	mut ph := &PermutedToolsHost{
		s1:      schema.new_schema('S1', sver, f, slim)!
		s2:      schema.new_schema('S2', sver, f, slim)!
		reverse: false
	}
	defer {
		ph.s1.destroy()
		ph.s2.destroy()
		unsafe { free(ph) }
	}
	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     2
		max_tools:        4
		server_name:      'det-srv'
		server_version:   '0.1.0'
	}, HostRef{
		list_fn:   permuted_list_cb
		call_fn:   noop_call_cb
		user_data: voidptr(ph)
	})!
	defer {
		srv.destroy()
	}
	law_handshake(mut srv)!

	mut ctx := bctx.background()
	mut dst1 := []u8{len: 8192}
	mut dst2 := []u8{len: 8192}
	defer {
		unsafe {
			dst1.free()
			dst2.free()
		}
	}
	list_f := '{"jsonrpc":"2.0","id":10,"method":"tools/list"}'
	n1 := srv.handle_into(mut ctx, str_as_bytes(list_f), mut dst1)!
	ph.reverse = true
	n2 := srv.handle_into(mut ctx, str_as_bytes(list_f), mut dst2)!
	assert n1 == n2
	for i := 0; i < n1; i++ {
		assert dst1[i] == dst2[i]
	}
}

// Law 2: Live concurrent cancellation via notifications/cancelled frees max_inflight slot
// and late cancellation never poisons a reused client ID (verified under TSan + LSan).
fn test_law_concurrent_cancellation_and_slot_release() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!
	mut slow := &SlowSensorState{}
	defer {
		unsafe { free(slow) }
	}
	mut host := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-tsan'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          16
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host.destroy()
	}

	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     1
		max_tools:        4
		server_name:      'tsan-srv'
		server_version:   '0.1.0'
	}, host.host_ref())!
	defer {
		srv.destroy()
	}
	law_handshake(mut srv)!

	call1 := '{"jsonrpc":"2.0","id":"slow-1","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"s1"}}}'
	mut job1 := &CallWorkerJob{
		srv:   srv
		frame: call1
	}
	defer {
		unsafe { free(job1) }
	}
	t1 := spawn run_call_worker(mut job1)

	// Wait until worker is actively executing inside slow_sensor_read_cb.
	for stdatomic.load_u64(&slow.active_count) == 0 {
		time.sleep(500 * time.microsecond)
	}
	assert srv.inflight_count() == 1

	// While max_inflight (1) is full, another tools/call fails closed with err_inflight_limit.
	mut ctx := bctx.background()
	mut dst := []u8{len: 4096}
	defer {
		unsafe { dst.free() }
	}
	for i := 0; i < dst.len; i++ {
		dst[i] = 0x77
	}
	call_extra := '{"jsonrpc":"2.0","id":"extra-2","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"s2"}}}'
	if _ := srv.handle_into(mut ctx, str_as_bytes(call_extra), mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_inflight_limit
		errors.destroy_error(err)
	}
	for i := 0; i < dst.len; i++ {
		assert dst[i] == 0x77
	}

	// Send notifications/cancelled from concurrent reader thread -> returns 0 bytes!
	cancel_notif := '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"slow-1","reason":"user_cancelled"}}'
	n_cn := srv.handle_into(mut ctx, str_as_bytes(cancel_notif), mut dst)!
	assert n_cn == 0

	t1.wait()
	assert job1.out.v_err == 0
	assert job1.out.rpc_code == rpc_request_cancelled
	assert srv.inflight_count() == 0

	// Late duplicate cancellation for already-finished "slow-1" is a safe no-op.
	res_late := srv.cancel('slow-1')!
	assert !res_late.found && !res_late.cancelled

	// Reusing "slow-1" succeeds once slot is freed (late cancel never poisons reused ID).
	stdatomic.store_u64(&slow.release_all, 1)
	n_reuse := srv.handle_into(mut ctx, str_as_bytes(call1), mut dst)!
	assert n_reuse > 0
	mut doc_r := cjson.parse(dst[..n_reuse], cjson.JsonLimits{
		max_bytes:        8192
		max_depth:        16
		max_tokens:       512
		max_string_bytes: 4096
		max_members:      64
	}, .reject)!
	assert doc_r.root()!.get('result') != none
	doc_r.destroy()
	assert srv.inflight_count() == 0
}

// Law 3: Typed RequestId non-aliasing under live concurrent cancellation (int 1 != string "1").
fn test_law_typed_id_cancellation_isolation_tsan() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!
	mut slow := &SlowSensorState{}
	defer {
		unsafe { free(slow) }
	}
	mut host := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-ids'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          16
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host.destroy()
	}
	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     4
		max_tools:        4
		server_name:      'id-srv'
		server_version:   '0.1.0'
	}, host.host_ref())!
	defer {
		srv.destroy()
	}
	law_handshake(mut srv)!

	f_int := '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"s-int"}}}'
	f_str := '{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"s-str"}}}'
	mut job_int := &CallWorkerJob{
		srv:   srv
		frame: f_int
	}
	mut job_str := &CallWorkerJob{
		srv:   srv
		frame: f_str
	}
	defer {
		unsafe {
			free(job_int)
			free(job_str)
		}
	}
	ti := spawn run_call_worker(mut job_int)
	ts := spawn run_call_worker(mut job_str)

	for stdatomic.load_u64(&slow.active_count) < 2 {
		time.sleep(500 * time.microsecond)
	}
	assert srv.inflight_count() == 2

	// Duplicate active RequestId "1" rejected on tools/call, tools/list, and ping (cross-method exclusion),
	// leaving dst untouched; non-colliding ID 2 succeeds.
	mut ctx := bctx.background()
	mut dst := []u8{len: 2048}
	defer {
		unsafe { dst.free() }
	}
	for i := 0; i < dst.len; i++ {
		dst[i] = 0x5c
	}
	if _ := srv.handle_into(mut ctx, str_as_bytes(f_str), mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_request_id
		errors.destroy_error(err)
	}
	if _ := srv.handle_into(mut ctx, str_as_bytes('{"jsonrpc":"2.0","id":1,"method":"ping"}'), mut
		dst)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_request_id
		errors.destroy_error(err)
	}
	if _ := srv.handle_into(mut ctx, str_as_bytes('{"jsonrpc":"2.0","id":"1","method":"tools/list"}'), mut
		dst)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_request_id
		errors.destroy_error(err)
	}
	for i := 0; i < dst.len; i++ {
		assert dst[i] == 0x5c
	}
	assert srv.handle_into(mut ctx, str_as_bytes('{"jsonrpc":"2.0","id":2,"method":"ping"}'), mut
		dst)! > 0

	// Cancel string "1" ONLY; integer 1 MUST remain active and succeed!
	c_res := srv.cancel('1')!
	assert c_res.found && c_res.cancelled
	ts.wait()
	assert job_str.out.rpc_code == rpc_request_cancelled
	assert srv.inflight_count() == 1

	stdatomic.store_u64(&slow.release_all, 1)
	ti.wait()
	assert job_int.out.ok_res
	assert job_int.out.v_err == 0
	assert srv.inflight_count() == 0
}

// Law 4: Quiescent close()/destroy() drains all active host callbacks before returning.
fn test_law_quiescent_close_drains_callbacks_tsan() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!
	mut slow := &SlowSensorState{}
	defer {
		unsafe { free(slow) }
	}
	mut host := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-q'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          16
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host.destroy()
	}
	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     4
		max_tools:        4
		server_name:      'q-srv'
		server_version:   '0.1.0'
	}, host.host_ref())!
	defer {
		srv.destroy()
	}
	law_handshake(mut srv)!

	fa := '{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"sa"}}}'
	fb := '{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"sb"}}}'
	mut job_a := &CallWorkerJob{
		srv:   srv
		frame: fa
	}
	mut job_b := &CallWorkerJob{
		srv:   srv
		frame: fb
	}
	defer {
		unsafe {
			free(job_a)
			free(job_b)
		}
	}
	ta := spawn run_call_worker(mut job_a)
	tb := spawn run_call_worker(mut job_b)

	for stdatomic.load_u64(&slow.active_count) < 2 {
		time.sleep(500 * time.microsecond)
	}

	// close() cancels both calls and blocks until all host callbacks have completely exited!
	srv.close()
	assert stdatomic.load_u64(&slow.active_count) == 0
	assert srv.is_closed()
	assert srv.inflight_count() == 0

	ta.wait()
	tb.wait()
	assert job_a.out.rpc_code == rpc_request_cancelled
	assert job_b.out.rpc_code == rpc_request_cancelled

	// Post-close dispatch fails closed with err_closed.
	mut ctx := bctx.background()
	mut dst := []u8{len: 1024}
	defer {
		unsafe { dst.free() }
	}
	if _ := srv.handle_into(mut ctx, str_as_bytes('{"jsonrpc":"2.0","id":103,"method":"ping"}'), mut
		dst)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

// Law 5: Concurrent StdioTransport.write_frame calls never interleave frames under TSan.
struct SharedOutBuf {
mut:
	mtx  &sync.Mutex = unsafe { nil }
	data []u8
	len  int
}

fn shared_write_cb(user_data voidptr, chunk []u8) !int {
	mut sb := unsafe { &SharedOutBuf(user_data) }
	sb.mtx.lock()
	defer {
		sb.mtx.unlock()
	}
	for i := 0; i < chunk.len && sb.len < sb.data.len; i++ {
		sb.data[sb.len] = chunk[i]
		sb.len++
	}
	return chunk.len
}

fn dummy_read_cb(_ voidptr, mut _ []u8) !int {
	return 0
}

struct StdioWriteJob {
mut:
	tr    StdioTransport
	frame string
	iters int
	errs  u64
}

fn stdio_writer_worker(mut job StdioWriteJob) {
	for _ in 0 .. job.iters {
		if _ := job.tr.write_frame(str_as_bytes(job.frame)) {
		} else {
			errors.destroy_error(err)
			job.errs++
		}
	}
}

fn test_law_stdio_concurrent_writes_never_interleave_tsan() ! {
	mut sb := &SharedOutBuf{
		mtx:  sync.new_mutex()
		data: []u8{len: 32768}
		len:  0
	}
	defer {
		unsafe { sb.data.free() }
		sb.mtx.destroy()
		unsafe { free(sb.mtx) }
		unsafe { free(sb) }
	}
	mut tr := new_stdio_transport(StdioConfig{
		max_frame_bytes:    256
		max_response_bytes: 256
		streams:            StdioStreams{
			read_fn:    dummy_read_cb
			read_data:  unsafe { nil }
			write_fn:   shared_write_cb
			write_data: voidptr(sb)
		}
	})!
	defer {
		tr.destroy()
	}

	mut j1 := &StdioWriteJob{
		tr:    tr
		frame: '{"jsonrpc":"2.0","id":1,"result":{"worker":"w1"}}'
		iters: 20
	}
	mut j2 := &StdioWriteJob{
		tr:    tr
		frame: '{"jsonrpc":"2.0","id":2,"result":{"worker":"w2"}}'
		iters: 20
	}
	mut j3 := &StdioWriteJob{
		tr:    tr
		frame: '{"jsonrpc":"2.0","id":3,"result":{"worker":"w3"}}'
		iters: 20
	}
	mut j4 := &StdioWriteJob{
		tr:    tr
		frame: '{"jsonrpc":"2.0","id":4,"result":{"worker":"w4"}}'
		iters: 20
	}
	defer {
		unsafe {
			free(j1)
			free(j2)
			free(j3)
			free(j4)
		}
	}
	t1 := spawn stdio_writer_worker(mut j1)
	t2 := spawn stdio_writer_worker(mut j2)
	t3 := spawn stdio_writer_worker(mut j3)
	t4 := spawn stdio_writer_worker(mut j4)
	t1.wait()
	t2.wait()
	t3.wait()
	t4.wait()
	assert j1.errs == 0 && j2.errs == 0 && j3.errs == 0 && j4.errs == 0

	// Every newline-delimited frame must parse cleanly as valid JSON without interleaving.
	jlim := cjson.JsonLimits{
		max_bytes:        512
		max_depth:        8
		max_tokens:       64
		max_string_bytes: 256
		max_members:      16
	}
	mut lines := 0
	mut start := 0
	for i := 0; i < sb.len; i++ {
		if sb.data[i] == `\n` {
			mut d := cjson.parse(sb.data[start..i], jlim, .reject)!
			assert d.root()!.get('result') != none
			d.destroy()
			lines++
			start = i + 1
		}
	}
	assert lines == 80
	assert start == sb.len
}

// Law 6: External destroy() while a handler is actively executing in another thread
// cancels the call, waits for complete drain, and frees ServerState once (0 UAF, 0 double-free, 0 races).
fn test_law_external_destroy_drains_inflight_tsan() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!
	mut slow := &SlowSensorState{}
	defer {
		unsafe { free(slow) }
	}
	mut host := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-dest'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          16
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host.destroy()
	}
	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     4
		max_tools:        4
		server_name:      'dest-srv'
		server_version:   '0.1.0'
	}, host.host_ref())!
	defer {
		srv.destroy()
	}
	law_handshake(mut srv)!

	mut job := &CallWorkerJob{
		srv:   srv
		frame: '{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"sd"}}}'
	}
	defer {
		unsafe { free(job) }
	}
	th := spawn run_call_worker(mut job)

	for stdatomic.load_u64(&slow.active_count) == 0 {
		time.sleep(500 * time.microsecond)
	}

	// External destroy() must cancel the in-flight call, wait until active_count == 0, and free once.
	srv.destroy()
	assert stdatomic.load_u64(&slow.active_count) == 0
	assert !srv.is_valid()
	srv.destroy() // idempotent

	th.wait()
	assert job.out.rpc_code == rpc_request_cancelled
	assert job.out.v_err == 0
}

// Law 7: Unbuffered fd_read_bytes/fd_write_bytes over real OS pipes serve interactive frames
// smaller than the 512-byte reader buffer immediately without waiting for EOF.
struct PipePairData {
mut:
	in_fd  int
	out_fd int
}

fn pipe_read_cb(user_data voidptr, mut dst []u8) !int {
	pd := unsafe { &PipePairData(user_data) }
	return fd_read_bytes(pd.in_fd, mut dst)
}

fn pipe_write_cb(user_data voidptr, data []u8) !int {
	pd := unsafe { &PipePairData(user_data) }
	return fd_write_bytes(pd.out_fd, data)
}

fn test_law_interactive_os_pipe_stdio_no_deadlock() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!
	mut slow := &SlowSensorState{
		release_all: 1
	}
	defer {
		unsafe { free(slow) }
	}
	mut host := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-pipe'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          8
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host.destroy()
	}
	mut srv := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     2
		max_tools:        4
		server_name:      'pipe-srv'
		server_version:   '0.1.0'
	}, host.host_ref())!
	defer {
		srv.destroy()
	}

	mut in_pipe := os.pipe()!
	defer {
		in_pipe.close()
	}
	mut out_pipe := os.pipe()!
	defer {
		out_pipe.close()
	}
	mut pd := &PipePairData{
		in_fd:  in_pipe.read_fd
		out_fd: out_pipe.write_fd
	}
	defer {
		unsafe { free(pd) }
	}

	mut tr := new_stdio_transport(StdioConfig{
		max_frame_bytes:    4096
		max_response_bytes: 4096
		streams:            StdioStreams{
			read_fn:    pipe_read_cb
			read_data:  voidptr(pd)
			write_fn:   pipe_write_cb
			write_data: voidptr(pd)
		}
	})!
	defer {
		tr.destroy()
	}

	// Write a single ~145-byte initialize frame (< 512B pending buffer) WITHOUT closing in_pipe.write_fd!
	req := '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"pipe-cli","version":"1.0"}}}\n'
	_ = fd_write_bytes(in_pipe.write_fd, str_as_bytes(req))!

	mut ctx := bctx.background()
	step := tr.serve_once(mut ctx, mut srv)!
	assert step.handled && !step.eof && step.response_bytes > 0

	mut resp := []u8{len: 1024}
	defer {
		unsafe { resp.free() }
	}
	rn := fd_read_bytes(out_pipe.read_fd, mut resp)!
	assert rn == step.response_bytes + 1
	assert resp[rn - 1] == `\n`
	mut doc := cjson.parse(resp[..rn - 1], cjson.JsonLimits{
		max_bytes:        2048
		max_depth:        16
		max_tokens:       128
		max_string_bytes: 512
		max_members:      32
	}, .reject)!
	assert doc.root()!.get('result') != none
	doc.destroy()
}

// Law 8: A synchronous bctx.on_cancel callback invoking srv.close() must never self-deadlock
// on its own cancel_refs slot under TSan + LSan.
struct OnCancelCloseHost {
mut:
	srv        Server
	in_schema  schema.Schema
	out_schema schema.Schema
	active     u64
	cb_fired   u64
}

fn on_cancel_close_cb(_ int, user_data voidptr) {
	mut h := unsafe { &OnCancelCloseHost(user_data) }
	stdatomic.add_u64(&h.cb_fired, 1)
	// Synchronous re-entrant close() during Cancel.cancel() must not deadlock on cancel_refs!
	h.srv.close()
}

fn on_cancel_list_cb(user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int {
	ctx.check()!
	h := unsafe { &OnCancelCloseHost(user_data) }
	dst[0] = ToolDescriptor{
		name:           'cancel.hook'
		description:    'Cancel hook probe'
		input_schema:   &h.in_schema
		output_schema:  &h.out_schema
		schema_options: schemabridge.strict_options(.exact, 16)
		read_only:      true
	}
	return 1
}

fn on_cancel_call_cb(user_data voidptr, mut ctx bctx.Context, _ u64, _ string, _ []u8) !HostCallResult {
	mut h := unsafe { &OnCancelCloseHost(user_data) }
	mut reg := ctx.on_cancel(on_cancel_close_cb, user_data)!
	defer {
		reg.close()
	}
	stdatomic.store_u64(&h.active, 1)
	mut waited_us := 0
	for (!ctx.is_done() || stdatomic.load_u64(&h.cb_fired) == 0) && waited_us < 5_000_000 {
		time.sleep(500 * time.microsecond)
		waited_us += 500
	}
	return HostCallResult{
		outcome: .canceled
	}
}

fn test_law_sync_on_cancel_callback_close_no_deadlock_tsan() ! {
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'ok'
			kind:        .bool_t
			requirement: .required
		},
	]
	defer {
		unsafe { fields.free() }
	}
	slim := schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	}
	sver := schema.SchemaVersion{
		major: 1
	}
	mut h := &OnCancelCloseHost{
		in_schema:  schema.new_schema('In', sver, fields, slim)!
		out_schema: schema.new_schema('Out', sver, fields, slim)!
	}
	defer {
		h.in_schema.destroy()
		h.out_schema.destroy()
		unsafe { free(h) }
	}
	h.srv = new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     2
		max_tools:        4
		server_name:      'cb-srv'
		server_version:   '0.1.0'
	}, HostRef{
		list_fn:   on_cancel_list_cb
		call_fn:   on_cancel_call_cb
		user_data: voidptr(h)
	})!
	defer {
		h.srv.destroy()
	}
	law_handshake(mut h.srv)!

	mut job := &CallWorkerJob{
		srv:   h.srv
		frame: '{"jsonrpc":"2.0","id":"cb-1","method":"tools/call","params":{"name":"cancel.hook","arguments":{"ok":true}}}'
	}
	defer {
		unsafe { free(job) }
	}
	th := spawn run_call_worker(mut job)
	active_ok := wait_until_u64_ge(&h.active, 1, 5000)
	// Cancel from main thread -> invokes on_cancel_close_cb synchronously -> calls h.srv.close() -> no deadlock!
	mut cancel_ok := true
	cres := h.srv.cancel('cb-1') or {
		errors.destroy_error(err)
		cancel_ok = false
		CancelResult{}
	}
	if !cancel_ok || !cres.cancelled {
		h.srv.close()
	}
	th.wait()
	assert active_ok && cancel_ok
	assert cres.found && cres.cancelled
	assert stdatomic.load_u64(&h.cb_fired) == 1
	assert h.srv.is_closed()
	assert job.out.rpc_code == rpc_request_cancelled
}

// Law 9: Propagated parent-context cancellation invoking Server.request_close() inside
// a synchronous bctx.on_cancel callback completes without deadlock under TSan + LSan.
struct ParentCancelWorkerJob {
mut:
	srv   Server
	pctx  bctx.Context
	frame string
	out   WorkerOutcome
}

fn on_parent_cancel_req_close_cb(_ int, user_data voidptr) {
	mut h := unsafe { &OnCancelCloseHost(user_data) }
	stdatomic.add_u64(&h.cb_fired, 1)
	h.srv.request_close()
}

fn on_parent_cancel_call_cb(user_data voidptr, mut ctx bctx.Context, _ u64, _ string, _ []u8) !HostCallResult {
	mut h := unsafe { &OnCancelCloseHost(user_data) }
	mut reg := ctx.on_cancel(on_parent_cancel_req_close_cb, user_data)!
	defer {
		reg.close()
	}
	stdatomic.store_u64(&h.active, 1)
	mut waited_us := 0
	for (!ctx.is_done() || stdatomic.load_u64(&h.cb_fired) == 0) && waited_us < 5_000_000 {
		time.sleep(500 * time.microsecond)
		waited_us += 500
	}
	return HostCallResult{
		outcome: .canceled
	}
}

fn run_parent_ctx_worker(mut job ParentCancelWorkerJob) {
	mut dst := []u8{len: 4096}
	defer {
		unsafe { dst.free() }
	}
	n := job.srv.handle_into(mut job.pctx, str_as_bytes(job.frame), mut dst) or {
		job.out.v_err = errors.code_of(err)
		errors.destroy_error(err)
		return
	}
	mut doc := cjson.parse(dst[..n], cjson.JsonLimits{
		max_bytes:        4096
		max_depth:        16
		max_tokens:       256
		max_string_bytes: 2048
		max_members:      32
	}, .reject) or {
		job.out.v_err = errors.code_of(err)
		errors.destroy_error(err)
		return
	}
	defer {
		doc.destroy()
	}
	if eo := doc.root() or {
		errors.destroy_error(err)
		return
	}.get('error') {
		if cv := eo.get('code') {
			job.out.rpc_code = int(cv.as_i64() or {
				errors.destroy_error(err)
				i64(0)
			})
		}
	}
}

fn test_law_parent_ctx_cancel_request_close_no_deadlock_tsan() ! {
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'ok'
			kind:        .bool_t
			requirement: .required
		},
	]
	defer {
		unsafe { fields.free() }
	}
	slim := schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	}
	sver := schema.SchemaVersion{
		major: 1
	}
	mut h := &OnCancelCloseHost{
		in_schema:  schema.new_schema('In', sver, fields, slim)!
		out_schema: schema.new_schema('Out', sver, fields, slim)!
	}
	defer {
		h.in_schema.destroy()
		h.out_schema.destroy()
		unsafe { free(h) }
	}
	h.srv = new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     2
		max_tools:        4
		server_name:      'pc-srv'
		server_version:   '0.1.0'
	}, HostRef{
		list_fn:   on_cancel_list_cb
		call_fn:   on_parent_cancel_call_cb
		user_data: voidptr(h)
	})!
	defer {
		h.srv.destroy()
	}
	law_handshake(mut h.srv)!

	mut root := bctx.background()
	mut pctx, mut pcancel := bctx.with_cancel_bounded(mut root, 4, 4)!
	defer {
		pcancel.close()
		pctx.destroy()
	}
	mut job := &ParentCancelWorkerJob{
		srv:   h.srv
		pctx:  pctx
		frame: '{"jsonrpc":"2.0","id":"pc-1","method":"tools/call","params":{"name":"cancel.hook","arguments":{"ok":true}}}'
	}
	defer {
		unsafe { free(job) }
	}
	th := spawn run_parent_ctx_worker(mut job)
	active_ok := wait_until_u64_ge(&h.active, 1, 5000)
	pcancel.cancel()
	th.wait()
	assert active_ok
	assert stdatomic.load_u64(&h.cb_fired) == 1
	assert h.srv.is_closed()
	assert job.out.rpc_code == rpc_request_cancelled
}

// Law 10: Re-entrant destroy() from inside a synchronous on_cancel callback triggered by
// request_close() must free ServerState safely without UAF or leak under ASan/LSan + TSan.
struct ReqCloseDestroyHost {
mut:
	srv        Server
	in_schema  schema.Schema
	out_schema schema.Schema
	active     u64
	cb_fired   u64
}

fn req_close_destroy_cb(_ int, user_data voidptr) {
	mut h := unsafe { &ReqCloseDestroyHost(user_data) }
	stdatomic.add_u64(&h.cb_fired, 1)
	h.srv.destroy()
}

fn req_close_list_cb(user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int {
	ctx.check()!
	h := unsafe { &ReqCloseDestroyHost(user_data) }
	dst[0] = ToolDescriptor{
		name:           'reqclose.probe'
		description:    'Request close destroy probe'
		input_schema:   &h.in_schema
		output_schema:  &h.out_schema
		schema_options: schemabridge.strict_options(.exact, 16)
		read_only:      true
	}
	return 1
}

fn req_close_call_cb(user_data voidptr, mut ctx bctx.Context, _ u64, _ string, _ []u8) !HostCallResult {
	mut h := unsafe { &ReqCloseDestroyHost(user_data) }
	mut reg := ctx.on_cancel(req_close_destroy_cb, user_data)!
	defer {
		reg.close()
	}
	stdatomic.store_u64(&h.active, 1)
	mut waited_us := 0
	for (!ctx.is_done() || stdatomic.load_u64(&h.cb_fired) == 0) && waited_us < 5_000_000 {
		// Tight spin once done so worker exits promptly while request_close scans remaining slots.
		if !ctx.is_done() {
			time.sleep(100 * time.microsecond)
			waited_us += 100
		} else {
			time.sleep(10 * time.microsecond)
			waited_us += 10
		}
	}
	return HostCallResult{
		outcome: .canceled
	}
}

fn test_law_request_close_reentrant_destroy_zero_leak_lsan() ! {
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'ok'
			kind:        .bool_t
			requirement: .required
		},
	]
	defer {
		unsafe { fields.free() }
	}
	slim := schema.SchemaLimits{
		max_fields:     4
		max_name_bytes: 32
	}
	sver := schema.SchemaVersion{
		major: 1
	}
	mut h := &ReqCloseDestroyHost{
		in_schema:  schema.new_schema('In', sver, fields, slim)!
		out_schema: schema.new_schema('Out', sver, fields, slim)!
	}
	defer {
		h.in_schema.destroy()
		h.out_schema.destroy()
		unsafe { free(h) }
	}
	for _ in 0 .. 10 {
		stdatomic.store_u64(&h.active, 0)
		stdatomic.store_u64(&h.cb_fired, 0)
		h.srv = new_server(Config{
			protocol_version: supported_protocol_version
			max_frame_bytes:  4096
			max_depth:        16
			max_inflight:     4096
			max_tools:        4
			server_name:      'rc-srv'
			server_version:   '0.1.0'
		}, HostRef{
			list_fn:   req_close_list_cb
			call_fn:   req_close_call_cb
			user_data: voidptr(h)
		})!
		law_handshake(mut h.srv)!

		mut job := &CallWorkerJob{
			srv:   h.srv
			frame: '{"jsonrpc":"2.0","id":"rc-1","method":"tools/call","params":{"name":"reqclose.probe","arguments":{"ok":true}}}'
		}
		th := spawn run_call_worker(mut job)
		active_ok := wait_until_u64_ge(&h.active, 1, 5000)
		h.srv.request_close()
		th.wait()
		h.srv.destroy()
		rpc_code := job.out.rpc_code
		unsafe { free(job) }
		assert active_ok
		assert stdatomic.load_u64(&h.cb_fired) == 1
		assert !h.srv.is_valid()
		assert rpc_code == rpc_request_cancelled
	}
}

// Law 11: Two-way barrier-synchronized overlap of request_close() and external destroy(),
// cancel() no-op during shutdown drain, and barrier-synchronized concurrent revoke_capability()
// racing with tools/list + tools/call remain race-free and semantically exact under TSan + LSan.
struct ReqCloseBarrierHost {
mut:
	in_schema  schema.Schema
	out_schema schema.Schema
	st_ptr     &ServerState = unsafe { nil }
	active     u64
	cb_entered u64
	dest_seen  u64
	cb_done    u64
}

fn req_close_barrier_cb(_ int, user_data voidptr) {
	mut h := unsafe { &ReqCloseBarrierHost(user_data) }
	stdatomic.store_u64(&h.cb_entered, 1)
	// h.st_ptr is unconditionally pinned alive while this callback executes under cancel_refs/close_waiters.
	if wait_for_external_destroy_active(h.st_ptr, 5000) {
		stdatomic.store_u64(&h.dest_seen, 1)
	}
	stdatomic.store_u64(&h.cb_done, 1)
}

fn req_close_barrier_list_cb(user_data voidptr, mut ctx bctx.Context, mut dst []ToolDescriptor) !int {
	ctx.check()!
	h := unsafe { &ReqCloseBarrierHost(user_data) }
	dst[0] = ToolDescriptor{
		name:           'rc.barrier'
		description:    'Barrier probe'
		input_schema:   &h.in_schema
		output_schema:  &h.out_schema
		schema_options: schemabridge.strict_options(.exact, 16)
		read_only:      true
	}
	return 1
}

fn req_close_barrier_call_cb(user_data voidptr, mut ctx bctx.Context, _ u64, _ string, _ []u8) !HostCallResult {
	mut h := unsafe { &ReqCloseBarrierHost(user_data) }
	mut reg := ctx.on_cancel(req_close_barrier_cb, user_data)!
	defer {
		reg.close()
	}
	stdatomic.store_u64(&h.active, 1)
	mut waited_us := 0
	for (!ctx.is_done() || stdatomic.load_u64(&h.cb_done) == 0) && waited_us < 5_000_000 {
		if !ctx.is_done() {
			time.sleep(200 * time.microsecond)
			waited_us += 200
		} else {
			time.sleep(10 * time.microsecond)
			waited_us += 10
		}
	}
	return HostCallResult{
		outcome: .canceled
	}
}

struct ReqCloseJob {
mut:
	srv  Server
	done u64
}

fn run_req_close_bg(mut j ReqCloseJob) {
	j.srv.request_close()
	stdatomic.store_u64(&j.done, 1)
}

fn wait_for_external_destroy_active(st &ServerState, max_ms int) bool {
	mut waited_us := 0
	limit_us := max_ms * 1000
	mut s := unsafe { &ServerState(st) }
	for waited_us < limit_us {
		s.mtx.lock()
		active := s.external_destroy_active
		s.mtx.unlock()
		if active {
			return true
		}
		time.sleep(200 * time.microsecond)
		waited_us += 200
	}
	return false
}

struct RevokeStressJob {
mut:
	srv          Server
	frame        string
	is_list      bool
	revoked_flag &u64 = unsafe { nil }
	pre_ready    &u64 = unsafe { nil }
	saw_pre      u64
	saw_post     u64
	errs         u64
}

fn run_revoke_stress_worker(mut j RevokeStressJob) {
	mut ctx := bctx.background()
	mut dst := []u8{len: 8192}
	defer {
		unsafe { dst.free() }
	}
	jlim := cjson.JsonLimits{
		max_bytes:        8192
		max_depth:        16
		max_tokens:       512
		max_string_bytes: 4096
		max_members:      64
	}
	mut post_iters := 0
	mut signaled := false
	for post_iters < 10 {
		was_revoked := stdatomic.load_u64(j.revoked_flag) != 0
		n := j.srv.handle_into(mut ctx, str_as_bytes(j.frame), mut dst) or {
			errors.destroy_error(err)
			j.errs++
			return
		}
		if n <= 0 {
			j.errs++
			return
		}
		mut doc := cjson.parse(dst[..n], jlim, .reject) or {
			errors.destroy_error(err)
			j.errs++
			return
		}
		root := doc.root() or {
			errors.destroy_error(err)
			doc.destroy()
			j.errs++
			return
		}
		if j.is_list {
			res := root.get('result') or {
				doc.destroy()
				j.errs++
				return
			}
			tools_v := res.get('tools') or {
				doc.destroy()
				j.errs++
				return
			}
			if tools_v.len() == 1 {
				stdatomic.add_u64(&j.saw_pre, 1)
				if !signaled {
					signaled = true
					stdatomic.add_u64(j.pre_ready, 1)
				}
			} else if tools_v.len() == 0 {
				stdatomic.add_u64(&j.saw_post, 1)
			} else {
				doc.destroy()
				j.errs++
				return
			}
		} else {
			if root.get('result') != none {
				stdatomic.add_u64(&j.saw_pre, 1)
				if !signaled {
					signaled = true
					stdatomic.add_u64(j.pre_ready, 1)
				}
			} else if eo := root.get('error') {
				code := eo.get('code') or {
					doc.destroy()
					j.errs++
					return
				}.as_i64() or {
					errors.destroy_error(err)
					doc.destroy()
					j.errs++
					return
				}
				if code == rpc_unauthorized {
					stdatomic.add_u64(&j.saw_post, 1)
				} else {
					doc.destroy()
					j.errs++
					return
				}
			} else {
				doc.destroy()
				j.errs++
				return
			}
		}
		doc.destroy()
		if was_revoked {
			post_iters++
		} else {
			time.sleep(200 * time.microsecond)
		}
	}
}

fn test_law_concurrent_request_close_destroy_and_revoke_tsan() ! {
	mut mc, mut red := make_law_clock_and_redactor()!
	defer {
		mc.destroy()
		red.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	red_ref := red.ref()!

	// Part A: deterministic barrier-synchronized overlap where request_close() enters first
	// and is actively inside cancel_all_inflight when main invokes cancel() (no-op) and destroy().
	b_fields := [
		schema.FieldSpec{
			id:          1
			name:        'ok'
			kind:        .bool_t
			requirement: .required
		},
	]
	defer {
		unsafe { b_fields.free() }
	}
	mut bh := &ReqCloseBarrierHost{
		in_schema:  schema.new_schema('BIn', schema.SchemaVersion{ major: 1 }, b_fields,
			schema.SchemaLimits{ max_fields: 4, max_name_bytes: 32 })!
		out_schema: schema.new_schema('BOut', schema.SchemaVersion{ major: 1 }, b_fields,
			schema.SchemaLimits{ max_fields: 4, max_name_bytes: 32 })!
	}
	defer {
		bh.in_schema.destroy()
		bh.out_schema.destroy()
		unsafe { free(bh) }
	}
	for _ in 0 .. 5 {
		stdatomic.store_u64(&bh.active, 0)
		stdatomic.store_u64(&bh.cb_entered, 0)
		stdatomic.store_u64(&bh.dest_seen, 0)
		stdatomic.store_u64(&bh.cb_done, 0)
		mut srv := new_server(Config{
			protocol_version: supported_protocol_version
			max_frame_bytes:  4096
			max_depth:        16
			max_inflight:     4096
			max_tools:        4
			server_name:      'rc-race'
			server_version:   '0.1.0'
		}, HostRef{
			list_fn:   req_close_barrier_list_cb
			call_fn:   req_close_barrier_call_cb
			user_data: voidptr(bh)
		})!
		law_handshake(mut srv)!
		bh.st_ptr = srv.state
		mut wjob := &CallWorkerJob{
			srv:   srv
			frame: '{"jsonrpc":"2.0","id":"rc-race-1","method":"tools/call","params":{"name":"rc.barrier","arguments":{"ok":true}}}'
		}
		mut rjob := &ReqCloseJob{
			srv: srv
		}
		tw := spawn run_call_worker(mut wjob)
		active_ok := wait_until_u64_ge(&bh.active, 1, 5000)
		tr := spawn run_req_close_bg(mut rjob)
		entered_ok := wait_until_u64_ge(&bh.cb_entered, 1, 5000)
		// During closing drain, cancel() must already return {found: false, cancelled: false}.
		mut cancel_ok := true
		c_drain := srv.cancel('rc-race-1') or {
			errors.destroy_error(err)
			cancel_ok = false
			CancelResult{}
		}
		if entered_ok {
			// External destroy() sets external_destroy_active while request_close() is inside
			// cancel_all_inflight; the callback observes external_destroy_active == true directly
			// while st is pinned alive, then exits so worker exits while request_close() scans
			// the remaining slots under close_waiters protection.
			srv.destroy()
			tr.wait()
			tw.wait()
		} else {
			tr.wait()
			tw.wait()
			srv.destroy()
		}
		rpc_code := wjob.out.rpc_code
		r_done := stdatomic.load_u64(&rjob.done)
		unsafe {
			free(wjob)
			free(rjob)
		}
		assert active_ok && entered_ok && cancel_ok
		assert !c_drain.found && !c_drain.cancelled
		assert stdatomic.load_u64(&bh.dest_seen) == 1
		assert stdatomic.load_u64(&bh.cb_done) == 1
		assert r_done == 1
		assert rpc_code == rpc_request_cancelled
	}

	// Part B: barrier-synchronized concurrent revoke_capability() racing with tools/list and tools/call under TSan.
	mut slow := &SlowSensorState{
		release_all: 1
	}
	defer {
		unsafe { free(slow) }
	}
	mut host_b := new_sensor_latest_host(SensorHostConfig{
		tenant_id:          'tenant-rev-race'
		subject:            'worker'
		issuer:             'local-idp'
		resource_scope:     '/sensors/latest'
		destination:        'local-sensor'
		data_class:         .internal
		max_calls:          512
		permit_ttl_ns:      60_000_000_000
		capability_ttl_sec: 3600
		schema_options:     schemabridge.strict_options(.annotated, 32)
		clock:              clk
		redactor:           red_ref
		read_fn:            slow_sensor_read_cb
		user_data:          voidptr(slow)
	})!
	defer {
		host_b.destroy()
	}
	mut srv_b := new_server(Config{
		protocol_version: supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     8
		max_tools:        4
		server_name:      'rev-race'
		server_version:   '0.1.0'
	}, host_b.host_ref())!
	defer {
		srv_b.destroy()
	}
	law_handshake(mut srv_b)!
	mut pre_ready := u64(0)
	mut revoked_flag := u64(0)
	mut j_list := &RevokeStressJob{
		srv:          srv_b
		frame:        '{"jsonrpc":"2.0","id":"rl","method":"tools/list"}'
		is_list:      true
		revoked_flag: &revoked_flag
		pre_ready:    &pre_ready
	}
	mut j_call := &RevokeStressJob{
		srv:          srv_b
		frame:        '{"jsonrpc":"2.0","id":"rc","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"sr"}}}'
		is_list:      false
		revoked_flag: &revoked_flag
		pre_ready:    &pre_ready
	}
	defer {
		unsafe {
			free(j_list)
			free(j_call)
		}
	}
	tl := spawn run_revoke_stress_worker(mut j_list)
	tc := spawn run_revoke_stress_worker(mut j_call)
	pre_ok := wait_until_u64_ge(&pre_ready, 2, 5000)
	mut revoke_ok := true
	host_b.revoke_capability() or {
		errors.destroy_error(err)
		revoke_ok = false
	}
	stdatomic.store_u64(&revoked_flag, 1)
	tl.wait()
	tc.wait()
	assert pre_ok && revoke_ok
	assert j_list.errs == 0 && j_call.errs == 0
	assert stdatomic.load_u64(&j_list.saw_pre) > 0 && stdatomic.load_u64(&j_list.saw_post) >= 10
	assert stdatomic.load_u64(&j_call.saw_pre) > 0 && stdatomic.load_u64(&j_call.saw_post) >= 10
	assert srv_b.inflight_count() == 0
}
