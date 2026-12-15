module main

import base.clock as bclock
import base.context as bctx
import base.errors
import codec.json as cjson
import mcpbridge
import observe
import observe.logs
import schemabridge

struct MemStream {
mut:
	input  string
	in_pos int
	output []u8
	out_n  int
}

fn mem_read_cb(user_data voidptr, mut dst []u8) !int {
	mut ms := unsafe { &MemStream(user_data) }
	if ms.in_pos >= ms.input.len {
		return 0
	}
	rem := ms.input.len - ms.in_pos
	take := if rem < dst.len { rem } else { dst.len }
	for i := 0; i < take; i++ {
		dst[i] = ms.input[ms.in_pos + i]
	}
	ms.in_pos += take
	return take
}

fn mem_write_cb(user_data voidptr, data []u8) !int {
	mut ms := unsafe { &MemStream(user_data) }
	for i := 0; i < data.len && ms.out_n < ms.output.len; i++ {
		ms.output[ms.out_n] = data[i]
		ms.out_n++
	}
	return data.len
}

fn demo_sensor_read(_ voidptr, mut ctx bctx.Context, sensor_id string) !mcpbridge.SensorReading {
	ctx.check()!
	return mcpbridge.SensorReading{
		sensor_id:    sensor_id
		celsius:      22.25
		timestamp_ns: 1_700_000_000_000
		note:         'lab-rack-a'
		has_note:     true
	}
}

fn run_demo() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(ts, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	sens_keys := ['token', 'secret']
	sens_vals := ['token=', 'secret=']
	defer {
		unsafe {
			(&array(&sens_keys)).free()
			(&array(&sens_vals)).free()
		}
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sens_keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sens_vals
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut host := mcpbridge.new_sensor_latest_host(mcpbridge.SensorHostConfig{
		tenant_id:          'tenant-demo'
		subject:            'reader-agent'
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
		read_fn:            demo_sensor_read
		user_data:          unsafe { nil }
	})!
	defer {
		host.destroy()
	}

	mut srv := mcpbridge.new_server(mcpbridge.Config{
		protocol_version: mcpbridge.supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     4
		max_tools:        8
		server_name:      'mcpbridge-demo'
		server_version:   mcpbridge.version
	}, host.host_ref())!
	defer {
		srv.destroy()
	}

	mut stderr_buf := MemStream{
		output: []u8{len: 4096}
	}
	defer {
		unsafe { stderr_buf.output.free() }
	}
	mut stderr_sink := mcpbridge.new_stderr_sink(mem_write_cb, voidptr(&stderr_buf), 512)!
	defer {
		stderr_sink.destroy()
	}
	sink_ref := stderr_sink.as_log_sink_ref()!
	mut diag_log := logs.new_logger(logs.LoggerConfig{
		target:            'mcpbridge.demo'
		min_level:         .info
		max_attrs:         8
		max_message_bytes: 256
		overflow:          .truncate
		redactor:          red_ref
		clock:             clk
		sink:              sink_ref
	})!
	defer {
		diag_log.destroy()
	}

	session_frames := '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"demo-client","version":"1.0"}}}\n' +
		'{"jsonrpc":"2.0","method":"notifications/initialized"}\n' +
		'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' +
		'{"jsonrpc":"2.0","id":"read-1","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"rack-a"}}}\n'
	mut proto_stream := MemStream{
		input:  session_frames
		output: []u8{len: 16384}
	}
	defer {
		unsafe { proto_stream.output.free() }
	}

	mut transport := mcpbridge.new_stdio_transport(mcpbridge.StdioConfig{
		max_frame_bytes:    4096
		max_response_bytes: 8192
		streams:            mcpbridge.StdioStreams{
			read_fn:    mem_read_cb
			read_data:  voidptr(&proto_stream)
			write_fn:   mem_write_cb
			write_data: voidptr(&proto_stream)
		}
		has_logger:         true
		logger:             diag_log
	})!
	defer {
		transport.destroy()
	}

	mut ctx := bctx.background()
	mut handled_frames := 0
	for {
		step := transport.serve_once(mut ctx, mut srv)!
		if step.eof {
			break
		}
		handled_frames++
	}
	assert handled_frames == 4
	assert host.handler_call_count() == 1
	assert stderr_buf.out_n > 0

	// Verify the last newline-delimited frame on protocol stdout is valid JSON-RPC with isError=false.
	mut line_start := 0
	mut line_count := 0
	mut last_start := 0
	mut last_end := 0
	for i := 0; i < proto_stream.out_n; i++ {
		if proto_stream.output[i] == `\n` {
			last_start = line_start
			last_end = i
			line_start = i + 1
			line_count++
		}
	}
	assert line_count == 3 // initialize + tools/list + tools/call (0 bytes for notification)
	jlim := cjson.JsonLimits{
		max_bytes:        8192
		max_depth:        16
		max_tokens:       512
		max_string_bytes: 4096
		max_members:      64
	}
	mut doc := cjson.parse(proto_stream.output[last_start..last_end], jlim, .reject)!
	defer {
		doc.destroy()
	}
	res := doc.root()!.get('result') or { return error('missing result') }
	sc := res.get('structuredContent') or { return error('missing structuredContent') }
	c_val := sc.get('celsius') or { return error('missing celsius') }
	assert c_val.as_f64()! == 22.25
	host.verify_audit_log()!
	println('mcpbridge basic example OK')
}

fn main() {
	run_demo() or {
		errors.destroy_error(err)
		eprintln('mcpbridge example failed')
		exit(1)
	}
}
