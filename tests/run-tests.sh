#!/usr/bin/env bash
# Runs the P3a suite: static syntax, shell and contract-probe checks, the Perl unit suites under
# t/, the SpamAssassin CLI integration cases on the clean-room fixtures, and the installer-facing
# lint gate. Integration stages write sandbox production paths, so they refuse to run outside the
# P0 Docker sandbox.

set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 1

MODE='full'
FAILED=0

# Prints the accepted flags and the sandbox invocation for the integration stages.
usage() {
    cat <<'USAGE'
Usage: tests/run-tests.sh [--unit-only | --integration-only | --seeded-faults] [--help]

  (no flag)           static checks, unit suites, integration cases and the lint gate
  --unit-only         static checks and the t/ prove suites (works on any host)
  --integration-only  static checks, integration cases and lint (P0 sandbox only)
  --seeded-faults     prove the suite fails on deliberately damaged fixtures (P0 sandbox only)

The integration stages install the plugin into the sandbox production paths and write the frozen
config path, so they run only inside the disposable sandbox:

  docker compose -f sandbox/docker-compose.yml up -d --build
  docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/tests/run-tests.sh
USAGE
}

# Refuses an integration stage on a real host: those stages touch shared install paths.
sandbox_required() {
    if [ -d /run/systemd/system ]; then
        printf 'ERROR: integration stages run only inside the P0 Docker sandbox (systemd host detected)\n' >&2
        return 1
    fi
    if [ "$(id -u)" -ne 0 ]; then
        printf 'ERROR: integration stages must run as root inside the P0 Docker sandbox\n' >&2
        return 1
    fi
    return 0
}

# Runs one named stage through an explicit case so shellcheck can see every call site, and records
# a failure without aborting the remaining stages.
run_stage() {
    local name="$1"
    local rc=0

    printf '\n== %s ==\n' "$name"
    case "$name" in
        static)
            stage_static || rc=1
            ;;
        unit)
            stage_unit || rc=1
            ;;
        integration)
            stage_integration || rc=1
            ;;
        lint)
            stage_lint || rc=1
            ;;
        seeded-faults)
            stage_seeded_faults || rc=1
            ;;
        *)
            printf 'ERROR: unknown stage: %s\n' "$name" >&2
            rc=1
            ;;
    esac

    if [ "$rc" -eq 0 ]; then
        printf 'STAGE PASS: %s\n' "$name"
    else
        printf 'STAGE FAIL: %s\n' "$name"
        FAILED=$((FAILED + 1))
    fi
}

# Syntax-checks every Bash and Perl file the suite depends on and runs shellcheck when present.
stage_static() {
    local rc=0
    local script

    bash -n tests/run-tests.sh || rc=1
    bash -n install.sh || rc=1
    bash -n bootstrap.sh || rc=1

    for script in sandbox/bin/sa sandbox/probes/*.sh; do
        bash -n "$script" || rc=1
    done

    for script in tests/lib/*.pm tests/integration/*.t tests/seed-faults.pl tests/fixtures/tools/*.pl; do
        if ! perl -c -Ilib -Itests/lib "$script" >/dev/null 2>&1; then
            printf 'perl -c failed: %s\n' "$script" >&2
            rc=1
        fi
    done

    for script in sandbox/probes/*.pl; do
        if ! perl -c -Ilib "$script" >/dev/null 2>&1; then
            printf 'perl -c failed: %s\n' "$script" >&2
            rc=1
        fi
    done

    if command -v shellcheck >/dev/null 2>&1; then
        shellcheck -s bash tests/run-tests.sh install.sh bootstrap.sh sandbox/probes/*.sh || rc=1
        shellcheck -s sh sandbox/bin/sa || rc=1
    else
        printf 'SKIP: shellcheck is not installed\n'
    fi

    # The docs/comment content probe and the three-source defaults sync probe need no root or
    # sandbox access, so run them here to make both audit-contract gates part of every suite run.
    printf '\n-- docs and defaults contract probes --\n'
    bash sandbox/probes/docs-content-probe.sh || rc=1
    perl sandbox/probes/defaults-sync-probe.pl || rc=1

    return "$rc"
}

# Runs every Perl unit suite under t/.
stage_unit() {
    prove -I lib -I t t/
}

# Runs the static manifest contract and the real SpamAssassin CLI cases against the stub.
stage_integration() {
    sandbox_required || return 1
    prove -I lib -I tests/lib tests/integration/00-manifest.t tests/integration/10-cli-cases.t
}

# Runs the installer-facing lint gate as its own stage so a lint failure is unmistakable.
stage_lint() {
    sandbox_required || return 1
    prove -I lib -I tests/lib tests/integration/20-lint.t
}

# Proves the suite reports a failing exit on deliberately damaged fixture trees.
stage_seeded_faults() {
    sandbox_required || return 1
    perl -I lib -I tests/lib tests/seed-faults.pl
}

while [ $# -gt 0 ]; do
    case "$1" in
        --unit-only)
            MODE='unit'
            ;;
        --integration-only)
            MODE='integration'
            ;;
        --seeded-faults)
            MODE='seeded'
            ;;
        --help | -h)
            usage
            exit 0
            ;;
        *)
            printf 'ERROR: unknown argument: %s\n\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

printf 'P3a suite at %s (mode: %s)\n' "$ROOT" "$MODE"

case "$MODE" in
    unit)
        run_stage static
        run_stage unit
        ;;
    integration)
        run_stage static
        run_stage integration
        run_stage lint
        ;;
    seeded)
        run_stage seeded-faults
        ;;
    *)
        run_stage static
        run_stage unit
        run_stage integration
        run_stage lint
        ;;
esac

printf '\n'
if [ "$FAILED" -ne 0 ]; then
    printf 'RESULT: %d stage(s) failed\n' "$FAILED"
    exit 1
fi

printf 'RESULT: all stages passed\n'
exit 0
