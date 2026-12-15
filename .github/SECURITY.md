# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Do not disclose vulnerabilities in public issues, discussions, or pull requests.
Use one of these private channels:

1. [GitHub Private Vulnerability Reporting](https://github.com/radoxv/mcpbridge/security/advisories/new).
2. Email `rad-ox@users.noreply.github.com` with `[SECURITY] mcpbridge` in the subject.

Include the affected version, OS and architecture, V version (`v version`),
a minimal reproduction, and the impact and conditions needed to trigger it.

## Security Model and Verification

- **Strict authority boundary.** Credentials, identity translation,
  `security.capabilities.CapabilityRegistry`, `ai.guard.Guard`, and
  `ai.toolcall.ToolRegistry` stay exclusively inside the Host behind `HostRef`.
  Client JSON-RPC parameters can never select or escalate permissions.
- **Data/control separation.** Tool outputs cross the host boundary as
  `ai.UntrustedBytes` with verified provenance and SHA-256 digests, and are
  serialized strictly as data without triggering follow-up actions.
- **Fail-closed protocol validation.** Duplicate JSON keys, untyped/null/float
  request IDs, oversized or overly deep frames, premature operational calls
  before `notifications/initialized`, unknown options/capabilities, and
  unauthorized tools fail closed with zero handler invocations.
- **Memory & concurrency safety.** `make lsan` verifies ASan/LSan/UBSan (`0`
  leaks) under `-gc none`, and `make tsan` verifies concurrent cancellation and
  quiescent teardown under GCC ThreadSanitizer (`0` data races).
- **Offline verification.** The Makefile exports
  `V_C_ERROR_BUG_REPORT_DISABLED=1` and `make bridge-provenance` checks the
  vendored MIT DRIFT V bridge against
  `tools/drift/bridges/drift_v/PROVENANCE.sha256`.
