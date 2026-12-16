module mcpbridge

import base.context as bctx
import base.errors
import observe
import observe.logs
import os
import sync

// StreamReadFn reads up to dst.len bytes from an input stream into dst, returning 0 on EOF.
// Under -gc none, callbacks should return base.errors.StructuredError or static error literals.
pub type StreamReadFn = fn (user_data voidptr, mut dst []u8) !int

// StreamWriteFn writes data to an output stream, returning the number of bytes written.
// Under -gc none, callbacks should return base.errors.StructuredError or static error literals.
pub type StreamWriteFn = fn (user_data voidptr, data []u8) !int

// StdioStreams binds protocol input and output byte streams without V interface boxing.
pub struct StdioStreams {
pub:
	read_fn    StreamReadFn = unsafe { nil }
	read_data  voidptr
	write_fn   StreamWriteFn = unsafe { nil }
	write_data voidptr
}

// is_valid reports whether both read_fn and write_fn are non-nil.
pub fn (s StdioStreams) is_valid() bool {
	return s.read_fn != unsafe { nil } && s.write_fn != unsafe { nil }
}

// fd_read_bytes performs an unbuffered read of up to dst.len bytes from file descriptor fd,
// retrying on EINTR so interactive pipe clients receive partial frames immediately without
// waiting for a full stdio buffer or EOF. Returns 0 on clean EOF, err_io_failed on error.
pub fn fd_read_bytes(fd int, mut dst []u8) !int {
	if fd < 0 || i64(fd) > i64(max_i32) {
		return errors.new_literal(err_io_failed, .invalid_input, 'invalid file descriptor')
	}
	if dst.len == 0 {
		return 0
	}
	take := if dst.len > max_allowed_frame_bytes { max_allowed_frame_bytes } else { dst.len }
	for {
		$if !windows {
			C.errno = 0
		}
		n := int(C.read(i32(fd), dst.data, u32(take)))
		if n >= 0 {
			return n
		}
		$if !windows {
			if C.errno == C.EINTR {
				continue
			}
		}
		return errors.new_literal(err_io_failed, .unavailable, 'fd read failed')
	}
	return 0
}

// fd_write_bytes performs an unbuffered write of data to file descriptor fd, retrying on EINTR.
pub fn fd_write_bytes(fd int, data []u8) !int {
	if fd < 0 || i64(fd) > i64(max_i32) {
		return errors.new_literal(err_io_failed, .invalid_input, 'invalid file descriptor')
	}
	if data.len == 0 {
		return 0
	}
	take := if data.len > max_allowed_frame_bytes { max_allowed_frame_bytes } else { data.len }
	for {
		$if !windows {
			C.errno = 0
		}
		n := int(C.write(i32(fd), data.data, u32(take)))
		if n > 0 {
			return n
		}
		if n == 0 {
			return errors.new_literal(err_io_failed, .unavailable, 'fd write returned 0 bytes')
		}
		$if !windows {
			if C.errno == C.EINTR {
				continue
			}
		}
		return errors.new_literal(err_io_failed, .unavailable, 'fd write failed')
	}
	return 0
}

fn os_stdin_read_cb(_ voidptr, mut dst []u8) !int {
	// Keep os imported and use unbuffered fd 0 (stdin) so interactive pipes never block on fread buffering.
	_ = os.args.len
	return fd_read_bytes(0, mut dst)
}

fn os_stdout_write_cb(_ voidptr, data []u8) !int {
	return fd_write_bytes(1, data)
}

// os_stderr_write_fn writes diagnostic bytes directly to OS stderr (fd 2, never stdout).
pub fn os_stderr_write_fn(_ voidptr, data []u8) !int {
	return fd_write_bytes(2, data)
}

// os_stdio_streams returns StdioStreams wired to OS stdin and OS stdout.
pub fn os_stdio_streams() StdioStreams {
	return StdioStreams{
		read_fn:    os_stdin_read_cb
		read_data:  unsafe { nil }
		write_fn:   os_stdout_write_cb
		write_data: unsafe { nil }
	}
}

struct StderrSinkState {
mut:
	mtx        &sync.Mutex   = unsafe { nil }
	write_fn   StreamWriteFn = unsafe { nil }
	write_data voidptr
	line_buf   []u8
}

// StderrSink is a serialized, bounded LogSink writing redacted observe.logs diagnostics
// strictly to a dedicated stderr stream (completely separated from protocol stdout).
// Single owner; call destroy() after all Loggers referencing it are destroyed.
pub struct StderrSink {
mut:
	state &StderrSinkState = unsafe { nil }
}

fn write_all_stream(write_fn StreamWriteFn, write_data voidptr, data []u8) ! {
	mut off := 0
	for off < data.len {
		n := write_fn(write_data, data[off..]) or {
			errors.destroy_error(err)
			return errors.new_literal(err_io_failed, .unavailable, 'stream write failed')
		}
		if n <= 0 || n > data.len - off {
			return errors.new_literal(err_io_failed, .unavailable, 'invalid stream write count')
		}
		off += n
	}
}

fn append_bytes_clamped(mut dst []u8, pos int, limit int, src []u8) int {
	mut p := pos
	for i := 0; i < src.len && p < limit; i++ {
		b := src[i]
		// Prevent diagnostic log injection via embedded newlines/control chars.
		dst[p] = if b == `\n` || b == `\r` || b < 0x20 || b == 0x7f { ` ` } else { b }
		p++
	}
	return p
}

fn format_i64_into(v i64, mut dst []u8, pos int, limit int) int {
	mut tmp := [32]u8{}
	mut n := 0
	if v < 0 {
		tmp[0] = `-`
		mag := if v == i64(-9223372036854775807 - 1) {
			u64(9223372036854775808)
		} else {
			u64(-v)
		}
		mut d := [24]u8{}
		mut dn := 0
		mut cur := mag
		for cur > 0 {
			d[dn] = `0` + u8(cur % 10)
			dn++
			cur /= 10
		}
		for i := 0; i < dn; i++ {
			tmp[1 + i] = d[dn - 1 - i]
		}
		n = 1 + dn
	} else if v == 0 {
		tmp[0] = `0`
		n = 1
	} else {
		mut d := [24]u8{}
		mut dn := 0
		mut cur := u64(v)
		for cur > 0 {
			d[dn] = `0` + u8(cur % 10)
			dn++
			cur /= 10
		}
		for i := 0; i < dn; i++ {
			tmp[i] = d[dn - 1 - i]
		}
		n = dn
	}
	return append_bytes_clamped(mut dst, pos, limit, unsafe { (&u8(&tmp[0])).vbytes(n) })
}

fn format_u64_into(v u64, mut dst []u8, pos int, limit int) int {
	mut tmp := [24]u8{}
	mut n := 0
	if v == 0 {
		tmp[0] = `0`
		n = 1
	} else {
		mut d := [24]u8{}
		mut dn := 0
		mut cur := v
		for cur > 0 {
			d[dn] = `0` + u8(cur % 10)
			dn++
			cur /= 10
		}
		for i := 0; i < dn; i++ {
			tmp[i] = d[dn - 1 - i]
		}
		n = dn
	}
	return append_bytes_clamped(mut dst, pos, limit, unsafe { (&u8(&tmp[0])).vbytes(n) })
}

fn stderr_log_write_cb(user_data voidptr, rec logs.LogRecordView) ! {
	if user_data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized stderr sink')
	}
	mut st := unsafe { &StderrSinkState(user_data) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	// Reserve 1 byte at end for trailing '\n'.
	limit := st.line_buf.len - 1
	mut p := 0
	p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(logs.level_name(rec.level)))
	p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(' '))
	p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(rec.target))
	p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(': '))
	p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(rec.message))
	for i := 0; i < rec.attrs.len && p < limit; i++ {
		av := rec.attrs[i]
		p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(' '))
		p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(av.key))
		p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes('='))
		match av.kind {
			.str_val, .redacted {
				p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(av.str_val))
			}
			.int_val {
				p = format_i64_into(av.int_val, mut st.line_buf, p, limit)
			}
			.uint_val {
				p = format_u64_into(av.uint_val, mut st.line_buf, p, limit)
			}
			.bool_val {
				p = append_bytes_clamped(mut st.line_buf, p, limit, str_as_bytes(if av.bool_val {
					'true'
				} else {
					'false'
				}))
			}
			else {}
		}
	}
	st.line_buf[p] = `\n`
	p++
	write_all_stream(st.write_fn, st.write_data, st.line_buf[..p])!
}

// new_stderr_sink constructs a bounded, mutex-serialized stderr diagnostic LogSink.
pub fn new_stderr_sink(write_fn StreamWriteFn, write_data voidptr, max_line_bytes int) !StderrSink {
	if write_fn == unsafe { nil } || max_line_bytes < 64
		|| max_line_bytes > max_allowed_frame_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid stderr sink write_fn or max_line_bytes')
	}
	mut mtx := sync.new_mutex()
	mut buf := []u8{len: max_line_bytes + 1}
	st := &StderrSinkState{
		mtx:        mtx
		write_fn:   write_fn
		write_data: write_data
		line_buf:   buf
	}
	return StderrSink{
		state: st
	}
}

// as_log_sink_ref returns a borrowed observe.logs.LogSinkRef pointing to s's heap state.
pub fn (s StderrSink) as_log_sink_ref() !logs.LogSinkRef {
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized stderr sink')
	}
	return logs.new_log_sink_ref(stderr_log_write_cb, unsafe { nil }, voidptr(s.state))
}

// destroy releases StderrSink resources idempotently under -gc none.
pub fn (mut s StderrSink) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	if st.line_buf.cap > 0 {
		unsafe { st.line_buf.free() }
	}
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

// StdioConfig configures newline-delimited JSON-RPC framing over StdioStreams
// with an optional redacted observe.logs.Logger writing diagnostics to stderr.
pub struct StdioConfig {
pub:
	max_frame_bytes    int
	max_response_bytes int
	streams            StdioStreams
	has_logger         bool
	logger             logs.Logger
}

// validate rejects invalid or out-of-range bounds or nil stream callbacks fail-closed.
pub fn (c StdioConfig) validate() ! {
	if c.max_frame_bytes <= 0 || c.max_frame_bytes > max_allowed_frame_bytes
		|| c.max_response_bytes <= 0 || c.max_response_bytes > max_allowed_frame_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'stdio frame limits must be within 1..16777216')
	}
	if !c.streams.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'stdio streams must be valid')
	}
}

// ServeStep reports the outcome of one StdioTransport.serve_once iteration.
pub struct ServeStep {
pub:
	eof            bool
	handled        bool
	response_bytes int
	error_code     int
}

struct StdioState {
mut:
	read_mtx       &sync.Mutex = unsafe { nil }
	write_mtx      &sync.Mutex = unsafe { nil }
	cfg            StdioConfig
	has_logger     bool
	logger         logs.Logger
	in_buf         []u8
	out_buf        []u8
	pending        []u8
	pend_start     int
	pend_end       int
	eof_seen       bool
	discarding     bool
	read_desynced  bool
	write_desynced bool
}

// StdioTransport provides bounded newline-delimited JSON-RPC framing with a serialized
// protocol stdout writer and separated redacted stderr diagnostics via observe.logs.
// Single owner; call destroy() idempotently under -gc none.
pub struct StdioTransport {
mut:
	state &StdioState = unsafe { nil }
}

// new_stdio_transport constructs a validated StdioTransport.
pub fn new_stdio_transport(cfg StdioConfig) !StdioTransport {
	cfg.validate()!
	mut cloned_logger := logs.Logger{}
	if cfg.has_logger {
		cloned_logger = cfg.logger.clone_handle() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid stdio diagnostic logger')
		}
	}
	mut read_mtx := sync.new_mutex()
	mut write_mtx := sync.new_mutex()
	// Allocate +1 byte so an exact max_frame_bytes payload terminated by CRLF fits before CR strip.
	mut in_buf := []u8{len: cfg.max_frame_bytes + 1}
	mut out_buf := []u8{len: cfg.max_response_bytes + 1}
	mut pending := []u8{len: 512}
	st := &StdioState{
		read_mtx:   read_mtx
		write_mtx:  write_mtx
		cfg:        cfg
		has_logger: cfg.has_logger
		logger:     cloned_logger
		in_buf:     in_buf
		out_buf:    out_buf
		pending:    pending
		pend_start: 0
		pend_end:   0
		eof_seen:   false
	}
	return StdioTransport{
		state: st
	}
}

fn (t &StdioTransport) log_diag(level logs.Level, msg string, code int, bytes_n int) {
	if t.state == unsafe { nil } || !t.state.has_logger {
		return
	}
	attrs := [
		observe.attr_int('error_code', i64(code)),
		observe.attr_int('bytes', i64(bytes_n)),
	]
	defer {
		unsafe { attrs.free() }
	}
	t.state.logger.emit(level, msg, attrs) or { errors.destroy_error(err) }
}

struct ReadByteResult {
	b  u8
	ok bool
}

fn read_next_byte_locked(mut st StdioState) !ReadByteResult {
	if st.pend_start < st.pend_end {
		b := st.pending[st.pend_start]
		st.pend_start++
		return ReadByteResult{
			b:  b
			ok: true
		}
	}
	if st.eof_seen {
		return ReadByteResult{
			b:  0
			ok: false
		}
	}
	n := st.cfg.streams.read_fn(st.cfg.streams.read_data, mut st.pending) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'stdio read failed')
	}
	if n < 0 || n > st.pending.len {
		return errors.new_literal(err_io_failed, .unavailable, 'invalid stdio read byte count')
	}
	if n == 0 {
		st.eof_seen = true
		return ReadByteResult{
			b:  0
			ok: false
		}
	}
	st.pend_start = 1
	st.pend_end = n
	return ReadByteResult{
		b:  st.pending[0]
		ok: true
	}
}

// read_frame_into reads one newline-delimited JSON-RPC frame into dst, returning 0 on clean EOF.
// Enforces max_frame_bytes fail-closed and leaves dst untouched on error.
pub fn (mut t StdioTransport) read_frame_into(mut dst []u8) !int {
	if t.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized stdio transport')
	}
	mut st := t.state
	st.read_mtx.lock()
	defer {
		st.read_mtx.unlock()
	}
	if st.read_desynced {
		return errors.new_literal(err_io_failed, .corrupt, 'stdio input stream desynchronized after mid-frame read error')
	}
	// Resumable bounded discard for very large or unterminated lines: bounds per-call work
	// while still resynchronizing cleanly once the line terminator arrives (never smuggling tail bytes).
	if st.discarding {
		mut discarded := 0
		for {
			rb := read_next_byte_locked(mut st) or {
				st.read_desynced = true
				return err
			}
			if !rb.ok {
				st.discarding = false
				return 0
			}
			if rb.b == `\n` {
				st.discarding = false
				break
			}
			discarded++
			if discarded >= st.cfg.max_frame_bytes {
				return errors.new_literal(err_frame_too_large, .limit_exceeded, 'stdio frame exceeds max_frame_bytes')
			}
		}
	}

	mut frame_len := 0
	mut saw_any := false
	mut saw_lf := false
	mut overflow := false
	mut overflow_discarded := 0
	for {
		rb := read_next_byte_locked(mut st) or {
			if saw_any {
				st.read_desynced = true
			}
			return err
		}
		if !rb.ok {
			if !saw_any {
				return 0
			}
			break
		}
		saw_any = true
		if rb.b == `\n` {
			saw_lf = true
			break
		}
		if overflow {
			overflow_discarded++
			if overflow_discarded >= st.cfg.max_frame_bytes {
				st.discarding = true
				return errors.new_literal(err_frame_too_large, .limit_exceeded, 'stdio frame exceeds max_frame_bytes')
			}
			continue
		}
		if frame_len >= st.in_buf.len {
			overflow = true
			continue
		}
		st.in_buf[frame_len] = rb.b
		frame_len++
	}
	if overflow {
		return errors.new_literal(err_frame_too_large, .limit_exceeded, 'stdio frame exceeds max_frame_bytes')
	}
	// Strip single trailing CR from CRLF line endings only when terminated by LF.
	if saw_lf && frame_len > 0 && st.in_buf[frame_len - 1] == `\r` {
		frame_len--
	}
	if frame_len > st.cfg.max_frame_bytes {
		return errors.new_literal(err_frame_too_large, .limit_exceeded, 'stdio frame exceeds max_frame_bytes')
	}
	if frame_len == 0 {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'empty stdio frame')
	}
	for i := 0; i < frame_len; i++ {
		if st.in_buf[i] == `\r` || st.in_buf[i] == 0 {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'control byte inside stdio frame')
		}
	}
	if frame_len > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small for stdio frame')
	}
	for i := 0; i < frame_len; i++ {
		dst[i] = st.in_buf[i]
	}
	return frame_len
}

// write_frame serializes one newline-delimited JSON-RPC frame to protocol stdout atomically
// under write_mtx so concurrent responses never interleave. If the underlying write_fn fails
// after emitting partial frame bytes, marks the output stream terminally desynchronized
// so subsequent writes fail closed with err_io_failed rather than corrupting framing.
pub fn (mut t StdioTransport) write_frame(frame []u8) !int {
	if t.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized stdio transport')
	}
	mut st := t.state
	if frame.len == 0 {
		return errors.new_literal(err_invalid_frame, .invalid_input, 'empty output frame')
	}
	if frame.len > st.cfg.max_response_bytes {
		return errors.new_literal(err_frame_too_large, .limit_exceeded, 'output frame exceeds max_response_bytes')
	}
	for i := 0; i < frame.len; i++ {
		if frame[i] == `\n` || frame[i] == `\r` || frame[i] == 0 {
			return errors.new_literal(err_invalid_frame, .invalid_input, 'embedded newline or nul forbidden in stdio frame')
		}
	}
	st.write_mtx.lock()
	defer {
		st.write_mtx.unlock()
	}
	if st.write_desynced {
		return errors.new_literal(err_io_failed, .corrupt, 'stdio output stream desynchronized after partial write failure')
	}
	for i := 0; i < frame.len; i++ {
		st.out_buf[i] = frame[i]
	}
	st.out_buf[frame.len] = `\n`
	total := frame.len + 1
	mut off := 0
	for off < total {
		n := st.cfg.streams.write_fn(st.cfg.streams.write_data, st.out_buf[off..total]) or {
			errors.destroy_error(err)
			if off > 0 {
				st.write_desynced = true
			}
			return errors.new_literal(err_io_failed, .unavailable, 'stream write failed')
		}
		if n <= 0 || n > total - off {
			if off > 0 {
				st.write_desynced = true
			}
			return errors.new_literal(err_io_failed, .unavailable, 'invalid stream write count')
		}
		off += n
	}
	return total
}

// serve_once reads one stdio frame, dispatches it through srv.handle_into, writes any
// non-empty response frame to stdout, and logs redacted diagnostics to stderr.
pub fn (mut t StdioTransport) serve_once(mut ctx bctx.Context, mut srv Server) !ServeStep {
	if t.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized stdio transport')
	}
	if !srv.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized server')
	}
	check_caller_ctx(&ctx)!
	if srv.is_closed() {
		return errors.new_literal(err_closed, .closed, 'server is closed')
	}
	mut st := t.state
	mut frame_buf := []u8{len: st.cfg.max_frame_bytes}
	defer {
		unsafe { frame_buf.free() }
	}
	n_in := t.read_frame_into(mut frame_buf) or {
		code := errors.code_of(err)
		t.log_diag(.warn, 'stdio frame rejected', code, 0)
		return err
	}
	if n_in == 0 {
		t.log_diag(.info, 'stdio eof', 0, 0)
		return ServeStep{
			eof: true
		}
	}
	mut resp_buf := []u8{len: st.cfg.max_response_bytes}
	defer {
		unsafe { resp_buf.free() }
	}
	n_out := srv.handle_into(mut ctx, frame_buf[..n_in], mut resp_buf) or {
		code := errors.code_of(err)
		t.log_diag(.warn, 'frame dispatch failed', code, n_in)
		return err
	}
	if n_out > 0 {
		t.write_frame(resp_buf[..n_out]) or {
			code := errors.code_of(err)
			t.log_diag(.err, 'stdout write failed', code, n_out)
			return err
		}
	}
	t.log_diag(.info, 'frame handled', 0, n_out)
	return ServeStep{
		eof:            false
		handled:        true
		response_bytes: n_out
		error_code:     0
	}
}

// destroy releases StdioTransport buffers, cloned logger handle, and mutexes idempotently.
pub fn (mut t StdioTransport) destroy() {
	if t.state == unsafe { nil } {
		return
	}
	mut st := t.state
	t.state = unsafe { nil }
	if st.has_logger {
		st.logger.destroy()
	}
	if st.in_buf.cap > 0 {
		unsafe { st.in_buf.free() }
	}
	if st.out_buf.cap > 0 {
		unsafe { st.out_buf.free() }
	}
	if st.pending.cap > 0 {
		unsafe { st.pending.free() }
	}
	if st.read_mtx != unsafe { nil } {
		st.read_mtx.destroy()
		unsafe { free(st.read_mtx) }
		st.read_mtx = unsafe { nil }
	}
	if st.write_mtx != unsafe { nil } {
		st.write_mtx.destroy()
		unsafe { free(st.write_mtx) }
		st.write_mtx = unsafe { nil }
	}
	unsafe { free(st) }
}
