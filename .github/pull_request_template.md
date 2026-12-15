## Summary & linked issue

<!-- Explain what changed and why. Link related issues (e.g. Fixes #123) and call out any intentional behaviour changes. -->

## Affected surface

- [ ] `mcpbridge` (`mcpbridge.v`, `session.v`, `tools.v`, `dispatch.v`, `stdio.v`)
- [ ] Tests (`mcpbridge_test.v`, `mcpbridge_laws_test.v`)
- [ ] Build, Tools & CI (`Makefile`, `tools/`, `.github/`)
- [ ] DRIFT Contracts (`.drift/`, `tools/drift/tests/`)
- [ ] Documentation (`*.md`, `docs/`)

## Engineering & Compatibility Checklist

- [ ] Acyclic import DAG and explicit allow-list preserved (`make check-imports`).
- [ ] Strict authority boundary (`HostRef`, `ai.toolcall`, `ai.UntrustedBytes`), fail-closed protocol rules, and buffer atomicity preserved.
- [ ] Manual-memory safety under `-gc none` verified (`make lsan` passes with 0 leaks on Linux).
- [ ] Concurrent cancellation and quiescent teardown verified (`make tsan` passes with 0 races on Linux).
- [ ] `v fmt -verify` and `v vet` produce no diagnostics.
- [ ] Docs and DRIFT contracts updated where behaviour changed (no weakened tests or unapproved contract edits).
- [ ] *(Recommended on green PRs)* Test-adequacy review considered with [Countergreen](https://github.com/rad-ox/countergreen) before merge.

## Local validation

```bash
make check-imports
make check-docs
make ext-probe
make fmt
make vet
make test
make lsan
make tsan
make bridge-provenance
# When DRIFT and vlint are available:
make check
```

## License

- [ ] I confirm that this contribution is submitted under the MIT License as set out in [LICENSE](../LICENSE) and [CONTRIBUTING.md](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md).
