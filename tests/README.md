# P3a test suite

Clean-room integration suite and runner for the PMG AI Classifier. Every fixture here was
authored for this project from the implementation plan; nothing is copied from any upstream
project. The Perl unit suites for the individual modules live in `../t/` and are run by the same
runner.

## Running

The unit suites run anywhere:

```
tests/run-tests.sh --unit-only
```

The integration cases and the lint gate install the plugin into the SpamAssassin paths and write
the frozen config path, so they run only inside the P0 Docker sandbox:

```
docker compose -f sandbox/docker-compose.yml up -d --build
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/tests/run-tests.sh
```

Flags:

| Flag | Stages |
|---|---|
| none | static, unit, integration, lint |
| `--unit-only` | static, unit |
| `--integration-only` | static, integration, lint |
| `--seeded-faults` | prove that deliberately damaged fixtures make the suite fail |

A stage failure never aborts the remaining stages; the runner exits non-zero if any stage failed.
The static stage also runs `sandbox/probes/docs-content-probe.sh` and
`sandbox/probes/defaults-sync-probe.pl`; both are host-safe, so the unit, integration and full
runs execute the documentation/comment content assertions and the three-source defaults
synchronization assertions.
The integration stages refuse to run on a systemd host or as a non-root user, because they write
the sandbox production paths and then restore every file they touched.

## Layout

| Path | Purpose |
|---|---|
| `run-tests.sh` | Stage runner: static checks, docs-content and defaults-sync contract probes, `prove` on `t/`, integration cases, lint gate |
| `seed-faults.pl` | Copies the fixture tree, damages one thing, and requires a failing exit |
| `lib/TestEnv.pm` | Temp-aware install/restore, frozen config writer, CLI and log parsers |
| `lib/StubServer.pm` | Loopback OpenRouter stub keyed on a marker in the request body |
| `integration/00-manifest.t` | Static contract on the case manifest and fixtures |
| `integration/10-cli-cases.t` | Real `spamassassin` CLI run per case against the stub |
| `integration/20-lint.t` | `spamassassin --lint` gate with and without a config file |
| `fixtures/cases.json` | Case manifest: fixture, marker, reply, status, config, expectations |
| `fixtures/mail/*.eml` | Message fixtures, each tagged `X-Clean-Room-Tag` |
| `fixtures/model/*.txt` | Model reply text served by the stub |
| `fixtures/tools/make-oversized-fixture.pl` | Regenerates the long-body fixture deterministically |

## The case manifest

Each entry names one message, the marker the stub routes on, the reply fixture, the HTTP status,
optional config overrides and the expected outcome:

- `expect.symbols`: the exact set of classifier symbols that may fire (`[]` for none).
- `expect.scores`: the effective score asserted for each fired symbol.
- `expect.verdict`: `low`, `high`, `clean` or `fail_open`.
- `expect.probability`: asserted as the log's four decimal place field; absent for fail-open.
- `expect.error`: the fail-open category, or null.
- `expect.requests`: the number of API calls the message may cost (always one).
- `expect.explanation`: optional; a string asserts the sanitized explanation field, null asserts
  the field is absent, and omitting it also asserts the default-off five-field line shape.
- `reasoning`: optional provider reasoning text the stub places beside `content`; the log must
  never contain it.
- `request`: optional payload bounds: `contains`, `excludes`, `body_min`, `body_max`.

`expected_case_count` is pinned, and every mail and reply fixture must be referenced by a case.
Those two rules are what make a deleted case or a stale fixture a hard failure.

## Adding a case

1. Add `fixtures/mail/<name>.eml` with `X-Clean-Room-Tag: pmg-ai-classifier-p3a`, an
   `X-Fixture-Purpose` line, a `Message-ID: <p3a-<name>@example.invalid>` and a unique
   `P3A-CASE-<NAME>` marker in the body.
2. Add `fixtures/model/<name>.txt` with the assistant reply the stub should return.
3. Add a manifest entry and bump `expected_case_count`.
4. Run `tests/run-tests.sh` in the sandbox.

## Seeded faults

`--seeded-faults` copies the fixture tree to a temp directory, applies one of four faults and
requires the affected test to fail with the diagnostic that names the damage: a deleted case
entry, a deleted mail fixture, a deleted reply fixture, and a reply with no sentinel (the last one
runs the CLI path for a single case). A fault the suite does not notice fails the harness.

## Sandbox safety

`TestEnv` stages the original content and mode of every path it writes, restores them from an
`END` block, and removes only the directories it created. The stub records the case id, status,
Authorization presence, body size and synthetic marker tokens, never the request body, so the
request transcript does not persist message content.
