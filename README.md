# mcpbridge

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/mcpbridge/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/mcpbridge/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-authority MCP `2025-11-25` stdio read-only tool bridge for V over
`ai.toolcall` and `schemabridge`, with `sensor.latest` as the reference
read-only Host implementation.

- **Strict authority boundary:** credentials, local principal mapping,
  `security.capabilities.CapabilityRegistry`, `ai.guard.Guard`, and
  `ai.toolcall.ToolRegistry` stay exclusively inside the Host behind `HostRef`.
  Client parameters can never choose or escalate permissions.
- **Fail-closed protocol & data/control separation:** negotiates exact
  `2025-11-25`, advertises only `{"tools":{"listChanged":false}}`, enforces
  typed `RequestId` (`1 != "1"`, rejecting `null`/floats/duplicate keys),
  preserves `ai.UntrustedBytes` provenance, and separates JSON-RPC errors from
  MCP tool execution errors (`isError: true`).
- **Bounded concurrency & quiescent teardown:** tracks in-flight calls under
  `max_inflight`, supports live cancellation via `notifications/cancelled` and
  `Server.cancel*`, drains active callbacks before releasing `HostRef`, and is
  verified under `-gc none` with Linux ASan/LSan/UBSan (`0` leaks) and GCC TSan
  (`0` races).

## Installation

Compiler, static-analyzer, and DRIFT baselines are pinned in [`.v-version`](.v-version)
(**V 0.5.3**), [`tools/v-commit`](tools/v-commit), [`vlint.toml`](vlint.toml),
[`tools/drift/cli-version`](tools/drift/cli-version), and
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).

### Recommended: verified ecosystem BOM bootstrap

`radoxv/mcpbridge` has a 23-module transitive dependency closure. Install the
exact verified release tarballs from the organization Bill of Materials
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/41fda62f453ea936ca1753de58ae71637ce2e967/ecosystem/versions.json))
using [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/41fda62f453ea936ca1753de58ae71637ce2e967/tools/bootstrap_vmodules.py)
(see the [organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)):

```sh
git clone https://github.com/radoxv/.github.git radoxv-distribution
cd radoxv-distribution
git checkout 41fda62f453ea936ca1753de58ae71637ce2e967
python3 tools/bootstrap_vmodules.py --bom ecosystem/versions.json \
  --dest "$PWD/.vmodules-mcpbridge" --modules mcpbridge --source tarball --verify-v
export VMODULES="$PWD/.vmodules-mcpbridge"
```

### Manual fallback (`v.mod`)

<details>
<summary>Direct dependency list for manual <code>v.mod</code> configuration</summary>

```v
Module {
	name: 'my_app'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/mcpbridge',
		'https://github.com/radoxv/schemabridge',
		'https://github.com/radoxv/ai',
		'https://github.com/radoxv/base',
	]
}
```

Exact tested refs and the full transitive closure live in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).

</details>

## Quick Start

Wire the reference read-only `sensor.latest` Host (`ai.toolcall` + `ai.guard` +
`security.capabilities` + `schemabridge`) into an MCP `Server` and execute the
`initialize` -> `notifications/initialized` -> `tools/call` handshake:

```v
module main

import base.clock as bclock
import base.context as bctx
import base.errors
import mcpbridge
import observe
import schemabridge

fn read_sensor(_ voidptr, mut ctx bctx.Context, sensor_id string) !mcpbridge.SensorReading {
	ctx.check()!
	return mcpbridge.SensorReading{
		sensor_id:    sensor_id
		celsius:      21.5
		timestamp_ns: 1_700_000_000_000
		note:         'ok'
		has_note:     true
	}
}

fn run() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(ts, 1000)!
	defer { mc.destroy() }
	clk := observe.manual_clock_ref(mc)!

	mut sk := []string{cap: 1}
	sk << 'token'.clone()
	mut sv := []string{cap: 1}
	sv << 'token='.clone()
	defer { unsafe { sk.free(); sv.free() } }
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sk
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sv
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .reject
	})!
	defer { red.destroy() }
	red_ref := red.ref()!

	mut host := mcpbridge.new_sensor_latest_host(mcpbridge.SensorHostConfig{
		tenant_id:          'tenant-1'
		subject:            'reader-1'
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
		read_fn:            read_sensor
		user_data:          unsafe { nil }
	})!
	defer { host.destroy() }

	mut srv := mcpbridge.new_server(mcpbridge.Config{
		protocol_version: mcpbridge.supported_protocol_version
		max_frame_bytes:  4096
		max_depth:        16
		max_inflight:     4
		max_tools:        8
		server_name:      'demo'
		server_version:   mcpbridge.version
	}, host.host_ref())!
	defer { srv.destroy() }
	assert srv.is_valid()
}

fn main() {
	run() or {
		errors.destroy_error(err)
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for a full newline-delimited
stdio session with separated redacted `observe.logs` stderr diagnostics
(verified leak-free under `-gc none` with `make lsan`).

## Modules

| Module | Import | Summary |
| :--- | :--- | :--- |
| [MCPBridge](docs/modules/mcpbridge.md) | `import mcpbridge` | MCP `2025-11-25` session lifecycle, typed `RequestId`, bounded concurrent `handle_into` + live cancellation, `schemabridge` tool export, `ai.toolcall` `sensor.latest` reference Host, and serialized stdio framing |

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md)
- [Ownership & Lifetime (`-gc none`)](docs/ownership-lifetime.md) · [Mathematical & Concurrency Laws](docs/laws.md)
- [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md) · [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (1 contract / 16
cases, pending owner approval for `v0.1.0`). Install the dependencies listed in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) in `~/.vmodules` or as
sibling checkouts.

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check   # full local verification gate
make package                                  # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

```sh
make check-imports     # enforce acyclic DAG and strict runtime import allow-list
make check-docs        # version parity, Markdown links, DRIFT counts, Quick Start check
make ext-probe         # external VMODULES consumer build (GC default and -gc none + LSan)
make fmt               # check V formatting
make vet               # reject any v vet diagnostic
make test              # run unit/law suites + example (GC default)
make lsan              # run suites + example under -gc none + ASan/LSan/UBSan
make tsan              # run unit/law suites under -gc none + GCC ThreadSanitizer
make lint              # run vlint against vlint.toml
make drift-check       # validate .drift/ config, profile, and contract
make drift-gate        # run bridge suite + contract mutants + drift gate
make bridge-provenance # verify SHA-256 digests of vendored tools/drift/bridges/drift_v
```

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan checks, Linux TSan
checks, `vlint`, and DRIFT schema validation. The mutation-backed DRIFT gate
runs locally and on protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
