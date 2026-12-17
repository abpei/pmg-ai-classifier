#!/usr/bin/env bash
# shellcheck disable=SC2016 # Markdown needles are literal, not shell expanded.
# Standalone content probe for the C5 install documentation and the D2 stale-text cleanup.
# It normalizes whitespace so assertions survive Markdown and comment line wrapping, prints one
# PASS or FAIL line per assertion, and exits non-zero when any assertion fails.

set -u

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
DOCS="$ROOT/docs/install.md"
CONFIG_DOCS="$ROOT/docs/configuration.md"
README_DOC="$ROOT/README.md"
INSTALLER="$ROOT/install.sh"
PLUGIN_PROBE="$ROOT/sandbox/probes/plugin-probe.pl"
PLUGIN_MODULE="$ROOT/lib/PMG/AIClassifier.pm"
CLIENT_MODULE="$ROOT/lib/PMG/AIClassifier/Client.pm"

PASSED=0
FAILED=0

# Records one passing assertion and prints its label.
pass() {
    PASSED=$((PASSED + 1))
    printf 'PASS %s\n' "$1"
}

# Records one failing assertion and prints its label plus a short diagnostic.
fail() {
    FAILED=$((FAILED + 1))
    printf 'FAIL %s' "$1"
    if [[ -n ${2:-} ]]; then
        printf ' (%s)' "$2"
    fi
    printf '\n'
}

# Normalizes all whitespace in a file so assertions match across wrapped lines.
normalized_file() {
    tr -s '[:space:]' ' ' <"$1"
}

# Requires a normalized file to contain an exact literal substring.
assert_contains() {
    local label=$1 path=$2 needle=$3 normalized
    if [[ ! -f $path ]]; then
        fail "$label" "missing file: $path"
        return 0
    fi
    normalized=$(normalized_file "$path")
    if [[ $normalized == *"$needle"* ]]; then
        pass "$label"
    else
        fail "$label" "missing expected text: $needle"
    fi
}

# Requires a normalized file to omit a stale literal substring.
assert_lacks() {
    local label=$1 path=$2 needle=$3 normalized
    if [[ ! -f $path ]]; then
        fail "$label" "missing file: $path"
        return 0
    fi
    normalized=$(normalized_file "$path")
    if [[ $normalized == *"$needle"* ]]; then
        fail "$label" "stale text still present: $needle"
    else
        pass "$label"
    fi
}

printf '== content probe: C5 invalid config.json documentation ==\n'

# The Step 2 key guidance must state that install aborts on an invalid JSON object.
assert_contains 'docs Step 2 says install aborts on invalid JSON config' "$DOCS" \
    'If the existing file is not a valid JSON object, `install` aborts instead of retaining it and continuing: fix or remove the file and rerun.'

# The install command step list must state the abort happens before payload installation.
assert_contains 'docs install steps say invalid config aborts before payload' "$DOCS" \
    'If an existing `/etc/pmg-ai-classifier/config.json` is not a valid JSON object, `install` aborts before installing the payload rather than retaining it and continuing; fix or remove the config file and rerun.'

# The updating section must cover both install and update aborting on an invalid config.
assert_contains 'docs updating section says install and update abort on invalid JSON' "$DOCS" \
    '`install` and `update` both abort when an existing `/etc/pmg-ai-classifier/config.json` is not a valid JSON object, rather than retaining it and continuing. `update` stops before replacing the payload, so the installed files and the existing config are left unchanged; fix or remove the file and rerun.'

# The uninstall-adjacent text must explain that a kept invalid config blocks reinstall.
assert_contains 'docs uninstall-adjacent text says kept invalid config blocks reinstall' "$DOCS" \
    'The configuration file is kept by design, so if that kept `/etc/pmg-ai-classifier/config.json` is not a valid JSON object, the next `install` or `update` aborts rather than retaining it and continuing. Fix or remove the file before reinstalling.'

# The failure reference row must describe the abort behavior and fix path.
assert_contains 'docs failure reference row explains invalid config abort' "$DOCS" \
    '| `existing configuration is not a valid JSON object` | `install` and `update` abort before changing the payload or the configuration file, rather than retaining it and continuing. Fix or remove `/etc/pmg-ai-classifier/config.json`, then rerun |'

printf '\n== content probe: D2 stale release text ==\n'

# The installer comment must name all three release assets published per tag.
assert_contains 'install.sh comment says three assets per tag' "$INSTALLER" \
    '# The release workflow publishes three assets per tag: a node-facing zip assembled'
assert_contains 'install.sh comment lists the zip and checksum assets' "$INSTALLER" \
    '# from an explicit allowlist, named pmg-ai-classifier-<tag>.zip, sha256sums.txt'
assert_contains 'install.sh comment lists bootstrap.sh as the third asset' "$INSTALLER" \
    '# and bootstrap.sh.'
assert_lacks 'install.sh has no stale two-assets comment' "$INSTALLER" \
    'publishes two assets per tag'

# The plugin probe label must name all three eval tests.
assert_contains 'plugin-probe label says three eval tests' "$PLUGIN_PROBE" \
    "'three eval tests on one message cost exactly one API call'"
assert_lacks 'plugin-probe has no stale two-eval-tests label' "$PLUGIN_PROBE" \
    "'two eval tests on one message cost exactly one API call'"

# The plugin cache comment must not claim only the second eval test reuses the outcome.
assert_contains 'AIClassifier.pm comment says a later eval test reuses cache' "$PLUGIN_MODULE" \
    'reusing the cached one when a later'
assert_lacks 'AIClassifier.pm has no stale second-eval-test comment' "$PLUGIN_MODULE" \
    'when the second eval test asks'

# The client user agent must identify the 0.1.5 line.
assert_contains 'Client.pm user agent is pmg-ai-classifier/0.1.5' "$CLIENT_MODULE" \
    "our \$AGENT = 'pmg-ai-classifier/0.1.5';"
assert_lacks 'Client.pm has no stale 0.1 user agent' "$CLIENT_MODULE" \
    "our \$AGENT = 'pmg-ai-classifier/0.1';"

printf '\n== content probe: provider privacy recommendation ==\n'

# The README privacy section must state the recommendation and its scope as guidance only.
assert_contains 'README privacy section recommends local endpoint or ZDR provider' "$README_DOC" \
    'Because the evidence extract leaves the host for every classified message, and mail content is sensitive, prefer a local LLM served behind an OpenAI-compatible endpoint, or a provider contractually committed to zero data retention and no-training terms.'
assert_contains 'README privacy section says any compatible base URL works' "$README_DOC" \
    'The `openrouter_url` key accepts any compatible base URL, so a local server such as llama.cpp or vLLM works unchanged.'
assert_contains 'README privacy section frames the note as a recommendation' "$README_DOC" \
    'This is a recommendation, not a requirement: the plugin is endpoint-agnostic by design.'

# The configuration guide must point at the recommendation where the endpoint is discussed.
assert_contains 'configuration guide points to the provider privacy recommendation' "$CONFIG_DOCS" \
    'Because each classified message sends an evidence extract off the host, prefer a local OpenAI-compatible endpoint or a provider contractually committed to zero data retention and no-training terms, as recommended in the [privacy section](../README.md#privacy-what-leaves-the-host), while the plugin stays endpoint-agnostic either way.'

# The install walkthrough must carry the one-sentence pointer at the API key step.
assert_contains 'install walkthrough points to the provider privacy recommendation' "$DOCS" \
    'Before configuring the key and endpoint, note that every classified message sends an evidence extract off the host, so prefer a local OpenAI-compatible endpoint or a provider contractually committed to zero data retention and no-training terms; see the [privacy section](../README.md#privacy-what-leaves-the-host).'

printf '\ncontent probe summary: %d passed, %d failed\n' "$PASSED" "$FAILED"
if ((FAILED > 0)); then
    exit 1
fi
exit 0
