SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export V_C_ERROR_BUG_REPORT_DISABLED := 1

# Verified compiler baseline is pinned in .v-version and tools/v-commit.
# If bootstrapping a local compiler archive under .toolchain/v, verify its
# SHA-256 before extraction and remove .toolchain/v/AGENTS.md after unzipping.
V ?= $(or $(wildcard .toolchain/v/v),$(shell command -v v))
VLINT ?= $(shell command -v vlint)
DRIFT ?= $(shell command -v drift)
VERSION := $(shell sed -n "s/^[[:space:]]*version: '\(.*\)'[[:space:]]*$$/\1/p" v.mod)
EPOCH := $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
OUT ?= .build/dist
BIN ?=
FMT_TARGETS := $(wildcard *.v) examples
VMOD_ROOT := $(CURDIR)/.build/vmodules
VMODULES_PATH := $(VMOD_ROOT):$(shell dirname '$(CURDIR)'):$(HOME)/.vmodules
TSAN_TESTS := mcpbridge_test.v mcpbridge_laws_test.v

COVERAGE_FILES := dispatch.v mcpbridge.v session.v stdio.v tools.v

.PHONY: vmod-shim test coverage fmt vet lsan tsan lint check-imports check-docs ext-probe drift-check drift-gate bridge-provenance check package clean

vmod-shim:
	@mkdir -p '$(VMOD_ROOT)'
	@ln -sfn '$(CURDIR)' '$(VMOD_ROOT)/mcpbridge'

test: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/test.py

coverage: vmod-shim
	rm -rf -- .build/cover
	mkdir -p .build/cover
	VMODULES='$(VMODULES_PATH)' '$(V)' -coverage .build/cover test ./*_test.v
	'$(V)' cover --json .build/cover/report.json .build/cover
	@expected=(); for file in $(COVERAGE_FILES); do \
		path=$$(realpath -e -- "$$file"); expected+=(--expect "$$path"); \
	done; python3 tools/check_v_coverage.py .build/cover/report.json --fail-under 55 "$${expected[@]}"

fmt:
	'$(V)' fmt -verify $(FMT_TARGETS)

vet: vmod-shim
	@out=$$(VMODULES='$(VMODULES_PATH)' '$(V)' vet $(FMT_TARGETS) 2>&1); \
	if [ -n "$$out" ]; then echo "$$out" >&2; exit 1; fi

# Compile and run every module test binary AND public example directly under
# -gc none + ASan/LSan/UBSan to verify 0 leaks without instrumenting vtest.
lsan: vmod-shim
	@mkdir -p .build/lsan
	@mapfile -t test_files < <(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*_test.v' -print | sed 's|^\./||' | sort); \
	if [ "$${#test_files[@]}" -eq 0 ]; then echo "no *_test.v files found" >&2; exit 1; fi; \
	for f in "$${test_files[@]}"; do \
		slug="$${f%.v}"; \
		slug="$${slug//\//_}"; \
		out=".build/lsan/$$slug"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$f"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out"; \
	done
	@shopt -s nullglob; examples=(examples/*/main.v); \
	if [ "$${#examples[@]}" -eq 0 ]; then echo "no examples/*/main.v files found" >&2; exit 1; fi; \
	for f in "$${examples[@]}"; do \
		dir="$${f%/main.v}"; \
		out=".build/lsan/$${dir//\//_}"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$dir"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out" >/dev/null; \
	done

# Run all unit + law test suites under GCC ThreadSanitizer (-gc none).
# Disable ASLR for GCC TSan's shadow memory.
tsan: vmod-shim
	@mkdir -p .build/tsan
	@for f in $(TSAN_TESTS); do \
		slug="$${f%.v}"; \
		out=".build/tsan/$${slug//\//_}"; \
		echo "[tsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O0 -fsanitize=thread' -o "$$out" "$$f"; \
		TSAN_OPTIONS=halt_on_error=1 setarch "$$(uname -m)" -R "$$out"; \
	done

# Verify external VMODULES consumer can import and execute mcpbridge alongside
# base.context, ai, schemabridge, and codec.json under GC default and -gc none + LSan.
ext-probe: vmod-shim
	@tmp='$(CURDIR)/.build/ext-probe.'$$$$; mkdir "$$tmp"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf 'module main\nimport base.clock as bclock\nimport base.context as bctx\nimport base.errors\nimport codec.json as cjson\nimport observe\nimport schemabridge\nimport mcpbridge\nfn probe_read(_ voidptr, mut ctx bctx.Context, sensor_id string) !mcpbridge.SensorReading {\n\tctx.check()!\n\treturn mcpbridge.SensorReading{ sensor_id: sensor_id, celsius: 21.5, timestamp_ns: 1000, note: \x27ok\x27, has_note: true }\n}\nfn probe() ! {\n\tassert mcpbridge.version == \x27$(VERSION)\x27\n\tassert mcpbridge.supported_protocol_version == \x272025-11-25\x27\n\tassert !mcpbridge.has_ambient_authority()\n\tts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!\n\tmut mc := bclock.new_manual_clock(ts, 1000)!\n\tdefer { mc.destroy() }\n\tclk := observe.manual_clock_ref(mc)!\n\tsk := [\x27token\x27, \x27secret\x27]\n\tsv := [\x27token=\x27, \x27secret=\x27]\n\tdefer { unsafe { (&array(&sk)).free(); (&array(&sv)).free() } }\n\tmut red := observe.new_redactor(observe.RedactionConfig{ policy: errors.RedactionPolicy{ sensitive_keys: sk, replacement: \x27[REDACTED]\x27 }, sensitive_value_substrings: sv, max_key_bytes: 64, max_value_bytes: 256, max_input_bytes: 1024, value_overflow: .reject })!\n\tdefer { red.destroy() }\n\tred_ref := red.ref()!\n\tmut host := mcpbridge.new_sensor_latest_host(mcpbridge.SensorHostConfig{ tenant_id: \x27tenant-probe\x27, subject: \x27reader-1\x27, issuer: \x27local-idp\x27, resource_scope: \x27/sensors/latest\x27, destination: \x27local-sensor\x27, data_class: .internal, max_calls: 16, permit_ttl_ns: 60_000_000_000, capability_ttl_sec: 3600, schema_options: schemabridge.strict_options(.annotated, 32), clock: clk, redactor: red_ref, read_fn: probe_read, user_data: unsafe { nil } })!\n\tdefer { host.destroy() }\n\tmut srv := mcpbridge.new_server(mcpbridge.Config{ protocol_version: mcpbridge.supported_protocol_version, max_frame_bytes: 4096, max_depth: 16, max_inflight: 4, max_tools: 8, server_name: \x27probe\x27, server_version: \x270.1.0\x27 }, host.host_ref())!\n\tdefer { srv.destroy() }\n\tmut ctx := bctx.background()\n\tmut dst := []u8{len: 8192}\n\tdefer { unsafe { dst.free() } }\n\tf1 := \x27{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}\x27\n\tn1 := srv.handle_into(mut ctx, unsafe { f1.str.vbytes(f1.len) }, mut dst)!\n\tassert n1 > 0\n\tf2 := \x27{"jsonrpc":"2.0","method":"notifications/initialized"}\x27\n\tn2 := srv.handle_into(mut ctx, unsafe { f2.str.vbytes(f2.len) }, mut dst)!\n\tassert n2 == 0\n\tf3 := \x27{"jsonrpc":"2.0","id":"c1","method":"tools/call","params":{"name":"sensor.latest","arguments":{"sensor_id":"s-1"}}}\x27\n\tn3 := srv.handle_into(mut ctx, unsafe { f3.str.vbytes(f3.len) }, mut dst)!\n\tassert n3 > 0\n\tmut doc := cjson.parse(dst[..n3], cjson.JsonLimits{ max_bytes: 8192, max_depth: 16, max_tokens: 256, max_string_bytes: 2048, max_members: 64 }, .reject)!\n\tdefer { doc.destroy() }\n\tassert doc.root()!.get(\x27result\x27) != none\n}\nfn main() {\n\tprobe() or {\n\t\terrors.destroy_error(err)\n\t\teprintln(\x27ext-probe failed\x27)\n\t\texit(1)\n\t}\n}\n' > "$$tmp/ext_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/ext_gc" "$$tmp/ext_probe.v"; \
	"$$tmp/ext_gc"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$tmp/ext_lsan" "$$tmp/ext_probe.v"; \
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$tmp/ext_lsan"

lint:
	@test -n '$(VLINT)' || { echo 'vlint not found in PATH' >&2; exit 2; }
	'$(VLINT)' check-config --config vlint.toml .
	'$(VLINT)' --config vlint.toml --fail-on-warn --check-suppressions .

check-imports:
	python3 tools/check_imports.py

check-docs: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/check_docs.py --check-snippets

drift-check:
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	'$(DRIFT)' check .drift

drift-gate: vmod-shim bridge-provenance
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	@rm -rf .build/events .build/mut-events .build/resolved
	@mkdir -p .build/resolved .build/events .build/mut-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/resolved >/dev/null
	'$(DRIFT)' mutants .drift/contracts --out .build/mutants.json >/dev/null
	VJOBS=1 VMODULES='$(VMODULES_PATH):$(CURDIR)/tools/drift/bridges' DRIFT_CLI='$(DRIFT)' \
		DRIFT_RESOLVED=.build/resolved DRIFT_EVENTS=.build/events \
		DRIFT_MUTANTS=.build/mutants.json DRIFT_MUTATION_EVENTS=.build/mut-events \
		'$(V)' -W -gc none test tools/drift/tests
	'$(DRIFT)' gate .drift/contracts --events .build/events \
		--mutants .build/mutants.json --mutation-events .build/mut-events --explain

bridge-provenance:
	sha256sum -c --quiet tools/drift/bridges/drift_v/PROVENANCE.sha256

check: check-imports check-docs ext-probe fmt vet test lsan tsan lint drift-check drift-gate bridge-provenance

package:
	tools/package.sh mcpbridge '$(VERSION)' '$(EPOCH)' '$(OUT)' $(if $(BIN),'$(BIN)')

clean:
	rm -rf .build dist
