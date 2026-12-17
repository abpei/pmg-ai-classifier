#!/usr/bin/env bash
# Exercises install.sh release fetching end to end against a loopback release mirror.
# Builds slim, allowlisted zip and tar.gz release assets with real sha256sums.txt files, serves
# them from a local HTTP server and proves tokenless fetch, checksum verification, extraction and
# the handoff to the normal install steps. It also checks the archive shape itself: every fixed
# node-facing file and the complete Perl payload must be present under pmg-ai-classifier/, and
# repository-only content (t/, tests/, sandbox/, .github/, .gitignore) must be absent, so an
# unexpected packaged file is caught rather than silently ignored. Every failure path must abort
# before any file is replaced. The probe owns the container's install paths, cleans up after
# itself and refuses to run on a systemd host, so it cannot touch a real PMG node.
# Set RELEASE_ASSET_ZIP to a built pmg-ai-classifier-<tag>.zip (and optionally
# RELEASE_ASSET_CHECKSUMS) to validate the real packaging output with the same checker.
set -uo pipefail

REPO_ROOT=${REPO_ROOT:-/workspace}
INSTALLER="$REPO_ROOT/install.sh"
# Node-facing package root preserved as the top-level directory inside the release asset.
PACKAGE_DIR='pmg-ai-classifier'

CONFIG_DIR='/etc/pmg-ai-classifier'
CONFIG_FILE="$CONFIG_DIR/config.json"
RULES_FILE='/etc/mail/spamassassin/10-pmg-ai-classifier.cf'
PLUGIN_FILE='/usr/share/perl5/PMG/AIClassifier.pm'
PLUGIN_SUBDIR='/usr/share/perl5/PMG/AIClassifier'
LOGROTATE_FILE='/etc/logrotate.d/pmg-ai-classifier'
LOG_FILE='/var/log/pmg-ai-classifier.log'
STATE_DIR='/var/lib/pmg-ai-classifier'

PASS_COUNT=0
FAIL_COUNT=0
WORK_DIR=$(mktemp -d /tmp/pmgai-release-probe.XXXXXX)
DIST="$WORK_DIR/dist"
KEY_FILE="$WORK_DIR/openrouter.key"
RESTART_STUB="$WORK_DIR/restart-stub.sh"
RESTART_MARKER="$WORK_DIR/restart.marker"
SERVER_LOG="$WORK_DIR/server.log"
SERVER_PORT_FILE="$WORK_DIR/server.port"
SERVER_SCRIPT="$WORK_DIR/server.pl"
SERVER_PID=''
BASE=''
# Optional real release asset for integration runs: when set, the probe validates that zip and its
# checksum file verbatim with the same shape checker used on the fixture.
RELEASE_ASSET_ZIP=${RELEASE_ASSET_ZIP:-}
RELEASE_ASSET_CHECKSUMS=${RELEASE_ASSET_CHECKSUMS:-}
# Synthetic key: obviously not a credential, used only to prove it is stored and not printed.
TEST_KEY='probe-test-key-not-a-real-credential'
API_LATEST='/repos/abpei/pmg-ai-classifier/releases/latest'
API_LATEST_DIR='/repos/abpei/pmg-ai-classifier/releases'

OUTPUT=''
RC=0

# Records a passing assertion.
pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf 'PASS %s\n' "$1"
}

# Records a failing assertion with the observed detail.
fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf 'FAIL %s\n' "$1"
    if [[ -n ${2:-} ]]; then
        printf '     %s\n' "$2"
    fi
}

# Runs a command, capturing combined output and the exit status without aborting.
invoke() {
    OUTPUT=$("$@" 2>&1)
    RC=$?
}

# Asserts that a path exists.
assert_file() {
    if [[ -f $1 ]]; then pass "exists: $1"; else fail "expected file: $1"; fi
}

# Asserts that a path does not exist.
assert_absent() {
    if [[ ! -e $1 && ! -L $1 ]]; then pass "absent: $1"; else fail "expected absent: $1"; fi
}

# Asserts that captured output contains a literal string.
assert_output_contains() {
    if [[ $OUTPUT == *"$1"* ]]; then
        pass "output contains: $1"
    else
        fail "output missing: $1" "captured: $OUTPUT"
    fi
}

# Asserts that captured output does not contain a literal string.
assert_output_lacks() {
    if [[ $OUTPUT != *"$1"* ]]; then pass "output does not contain: $1"; else fail "output unexpectedly contains: $1"; fi
}

# Asserts that a file contains a literal string.
assert_file_contains() {
    if grep -qF -- "$2" "$1" 2>/dev/null; then pass "$1 contains: $2"; else fail "$1 missing: $2"; fi
}

# Asserts the mirror served a path.
assert_served() {
    if grep -qF -- "$1" "$SERVER_LOG" 2>/dev/null; then pass "mirror served: $1"; else fail "mirror never served: $1" "log: $(cat "$SERVER_LOG" 2>/dev/null)"; fi
}

# Asserts the mirror never received an Authorization header on any request.
assert_tokenless_requests() {
    if grep -q 'auth=yes' "$SERVER_LOG" 2>/dev/null; then
        fail 'no Authorization header was sent' "logging: $(grep 'auth=yes' "$SERVER_LOG" | head -3)"
    else
        pass 'no Authorization header was sent on any request'
    fi
}

# Prints the lowercase sha256 of a file.
file_sha() {
    sha256sum -- "$1" | cut -d' ' -f1
}

# Asserts a file still carries the recorded digest, proving it was not replaced.
assert_sha_unchanged() {
    local path=$1 expected=$2 actual
    actual=$(file_sha "$path" 2>/dev/null || true)
    if [[ $actual == "$expected" ]]; then
        pass "unchanged: $path"
    else
        fail "changed unexpectedly: $path" "expected $expected got $actual"
    fi
}

# Counts the mirror's request log lines so a step can prove it made no request.
request_count() {
    wc -l <"$SERVER_LOG" 2>/dev/null || printf '0'
}

# Copies the node-facing allowlist from the repository into a release-shaped tree, exactly as
# the release workflow assembles the slim asset. The optional third argument omits the Perl
# payload so the incomplete-archive failure path can still be exercised.
build_tree() {
    local root=$1 marker=$2 skip_plugin=${3:-0}
    mkdir -p "$root/lib/PMG/AIClassifier" "$root/etc/logrotate.d" "$root/docs"
    cp -p "$REPO_ROOT/install.sh" "$root/install.sh"
    cp -p "$REPO_ROOT/bootstrap.sh" "$root/bootstrap.sh"
    cp -p "$REPO_ROOT/LICENSE" "$root/LICENSE"
    cp -p "$REPO_ROOT/README.md" "$root/README.md"
    cp -p "$REPO_ROOT/etc/10-pmg-ai-classifier.cf" "$root/etc/10-pmg-ai-classifier.cf"
    cp -p "$REPO_ROOT/etc/config.json.example" "$root/etc/config.json.example"
    cp -p "$REPO_ROOT/etc/logrotate.d/pmg-ai-classifier" "$root/etc/logrotate.d/pmg-ai-classifier"
    cp -p "$REPO_ROOT/docs/configuration.md" "$root/docs/configuration.md"
    cp -p "$REPO_ROOT/docs/install.md" "$root/docs/install.md"
    cp -p "$REPO_ROOT/docs/operations.md" "$root/docs/operations.md"
    if [[ $skip_plugin == 1 ]]; then
        return 0
    fi
    cp -p "$REPO_ROOT/lib/PMG/AIClassifier.pm" "$root/lib/PMG/AIClassifier.pm"
    cp -p "$REPO_ROOT"/lib/PMG/AIClassifier/*.pm "$root/lib/PMG/AIClassifier/"
    # The marker proves an update really replaced the entry module; a trailing comment keeps the
    # real plugin loadable while making each fixture distinguishable.
    printf '\n# release marker: %s\n' "$marker" >>"$root/lib/PMG/AIClassifier.pm"
}

# Prints the fixed asset-relative files every slim release must carry, independent of the repo.
release_fixed_entries() {
    printf '%s\n' \
        install.sh \
        bootstrap.sh \
        LICENSE \
        README.md \
        etc/10-pmg-ai-classifier.cf \
        etc/config.json.example \
        etc/logrotate.d/pmg-ai-classifier \
        docs/configuration.md \
        docs/install.md \
        docs/operations.md \
        lib/PMG/AIClassifier.pm
}

# Prints the asset-relative file list the slim release zip must carry: the fixed node-facing
# files plus every Perl payload submodule present in the repository.
release_expected_entries() {
    release_fixed_entries
    local module
    for module in "$REPO_ROOT"/lib/PMG/AIClassifier/*.pm; do
        printf 'lib/PMG/AIClassifier/%s\n' "$(basename -- "$module")"
    done
}

# Prints the payload files the entry module imports, which a slim archive cannot omit without
# breaking the installed plugin.
release_required_payload() {
    printf 'lib/PMG/AIClassifier.pm\n'
    sed -n -E 's|^use PMG::AIClassifier::([A-Za-z0-9_]+);.*|lib/PMG/AIClassifier/\1.pm|p' \
        "$REPO_ROOT/lib/PMG/AIClassifier.pm"
}

# Prints the basenames of every payload submodule in the repository.
release_payload_basenames() {
    local module
    for module in "$REPO_ROOT"/lib/PMG/AIClassifier/*.pm; do
        basename -- "$module"
    done
}

# Checks a release zip against the slim allowlist and prints one line per violation. It detects
# missing required files, unexpected packaged files, excluded repository content, duplicate or
# unsafe entries, and a non-executable install.sh. Returns 0 only on an exact match.
release_shape_errors() {
    local zip=$1 topdir=$2
    local dir violations mode entry
    dir=$(mktemp -d "$WORK_DIR/shape.XXXXXX") || { printf 'cannot create shape work directory\n'; return 1; }
    violations="$dir/violations"
    : >"$violations"

    if [[ ! -f $zip ]]; then
        printf 'archive not found: %s\n' "$zip"
        return 1
    fi
    if ! unzip -Z1 "$zip" >"$dir/entries" 2>"$dir/unzip.err"; then
        printf 'not a readable zip: %s\n' "$(tr '\n' ' ' <"$dir/unzip.err")"
        return 1
    fi

    # Drops directory entries, strips the package prefix, and records anything outside the
    # expected top-level directory or carrying a traversal component.
    : >"$dir/actual.raw"
    awk -v prefix="$topdir/" -v act="$dir/actual.raw" -v viol="$violations" '
        /\/$/ { next }
        {
            if (index($0, prefix) == 1) {
                rel = substr($0, length(prefix) + 1)
                if (rel ~ /(^|\/)\.\.(\/|$)/) print "unsafe path: " $0 > viol
                else print rel > act
            } else {
                print "outside top directory: " $0 > viol
            }
        }
    ' "$dir/entries"
    LC_ALL=C sort "$dir/actual.raw" >"$dir/actual"

    release_expected_entries | LC_ALL=C sort -u >"$dir/expected"
    {
        comm -23 "$dir/expected" "$dir/actual" | sed 's/^/missing: /'
        comm -13 "$dir/expected" "$dir/actual" | sed 's/^/unexpected: /'
        uniq -d "$dir/actual" | sed 's/^/duplicate: /'
    } >>"$violations"

    # Checks payload completeness independently of the repository glob.
    release_required_payload | LC_ALL=C sort -u >"$dir/required-payload"
    comm -23 "$dir/required-payload" "$dir/actual" | sed 's/^/missing payload: /' >>"$violations"

    # Repository-only content must never ride along in the node-facing asset.
    while IFS= read -r entry; do
        case $entry in
            t|t/*|tests|tests/*|sandbox|sandbox/*|.github|.github/*|.gitignore|.gitignore/*)
                printf 'excluded: %s\n' "$entry" >>"$violations"
                ;;
        esac
    done <"$dir/actual"

    # The scripts run straight from the unpacked asset, so their executable bits matter.
    for script in install.sh bootstrap.sh; do
        mode=$(unzip -Z "$zip" | awk -v target="$topdir/$script" '$NF == target { print $1; exit }')
        case $mode in
            -rwx*) ;;
            '') printf '%s missing from archive\n' "$script" >>"$violations" ;;
            *) printf '%s is not executable (mode %s)\n' "$script" "$mode" >>"$violations" ;;
        esac
    done

    if [[ -s $violations ]]; then
        LC_ALL=C sort -u "$violations"
        return 1
    fi
    return 0
}

# Asserts that a release archive matches the slim allowlist exactly.
assert_shape_accepted() {
    local label=$1 zip=$2 errors
    if errors=$(release_shape_errors "$zip" "$PACKAGE_DIR" 2>&1); then
        pass "$label"
    else
        fail "$label" "$errors"
    fi
}

# Asserts that the shape checker rejects an archive and names the expected violation.
assert_shape_rejected() {
    local label=$1 zip=$2 expected=$3 errors
    errors=$(release_shape_errors "$zip" "$PACKAGE_DIR" 2>&1)
    if [[ -n $errors && $errors == *"$expected"* ]]; then
        pass "$label"
    else
        fail "$label" "expected '$expected'; got: ${errors:-no violations}"
    fi
}

# Asserts that a zip carries an asset-relative path.
assert_archive_has_path() {
    local zip=$1 path=$2
    if unzip -Z1 "$zip" | awk -v prefix="$PACKAGE_DIR/" -v target="$path" '
        /\/$/ { next }
        index($0, prefix) == 1 {
            if (substr($0, length(prefix) + 1) == target) found = 1
        }
        END { exit !found }
    '; then
        pass "asset includes: $path"
    else
        fail "asset missing: $path"
    fi
}

# Asserts that a zip has no entry at or below an excluded top-level path.
assert_archive_lacks_path() {
    local zip=$1 path=$2
    if unzip -Z1 "$zip" | awk -v prefix="$PACKAGE_DIR/" -v target="$path" '
        /\/$/ { next }
        index($0, prefix) == 1 {
            rel = substr($0, length(prefix) + 1)
            if (rel == target || index(rel, target "/") == 1) found = 1
        }
        END { exit !found }
    '; then
        fail "asset excludes: $path" "found entries under $path"
    else
        pass "asset excludes: $path"
    fi
}

# Asserts the archive name follows the pmg-ai-classifier-<tag> asset naming pattern.
assert_asset_name() {
    local path=$1 label=$2 base
    base=$(basename -- "$path")
    if [[ $base =~ ^pmg-ai-classifier-[A-Za-z0-9._-]+\.(zip|tar\.gz)$ ]]; then
        pass "$label: asset name $base"
    else
        fail "$label: asset name" "got $base"
    fi
}

# Asserts a sha256sums.txt asset names exactly the release archive and validates it.
assert_checksum_asset() {
    local label=$1 sums=$2 asset=$3
    if [[ ! -f $sums ]]; then
        fail "$label: checksum asset present" "missing $sums"
        return
    fi
    if [[ $(wc -l <"$sums") -eq 1 ]]; then
        pass "$label: checksum asset carries one entry"
    else
        fail "$label: checksum asset carries one entry" "found $(wc -l <"$sums") lines"
    fi
    if awk -v name="$asset" 'NF == 2 && $2 == name { found++ } END { exit !(found == 1) }' "$sums"; then
        pass "$label: checksum asset names $asset"
    else
        fail "$label: checksum asset names $asset" "$(cat "$sums")"
    fi
    if ( cd "$(dirname -- "$sums")" && sha256sum --check --strict "$(basename -- "$sums")" >/dev/null 2>&1 ); then
        pass "$label: checksum validates"
    else
        fail "$label: checksum validates"
    fi
}

# Builds a zip of a tree the way the release workflow does: a prefixed top directory.
zip_tree() {
    local tree=$1 target=$2
    ( cd "$(dirname -- "$tree")" && zip -qr "$target" "$(basename -- "$tree")" )
}

# Builds a tar.gz of a tree, exercising the tarball fallback extraction path.
tar_tree() {
    local tree=$1 target=$2
    ( cd "$(dirname -- "$tree")" && tar -czf "$target" "$(basename -- "$tree")" )
}

# Writes a sha256sums.txt in the release-workflow format for the given asset names.
write_checksums() {
    local dir=$1
    shift
    ( cd "$dir" && sha256sum "$@" >sha256sums.txt )
}

# Builds the release mirror content: good releases in both archive shapes, plus one
# broken variant per failure mode the installer must refuse.
prepare_release_fixtures() {
    local v1="$WORK_DIR/v1/pmg-ai-classifier"
    local v2="$WORK_DIR/v2/pmg-ai-classifier"
    local v3="$WORK_DIR/v3/pmg-ai-classifier"
    local incomplete="$WORK_DIR/incomplete/pmg-ai-classifier"

    build_tree "$v1" 'release-marker-v0.1.0'
    build_tree "$v2" 'release-marker-v0.1.1'
    build_tree "$v3" 'release-marker-v0.1.2'
    build_tree "$incomplete" 'incomplete' 1

    # Release metadata for the "latest release" resolution path.
    mkdir -p "$DIST$API_LATEST_DIR"
    printf '{"tag_name":"v0.1.0","name":"v0.1.0","assets":[]}\n' >"$DIST$API_LATEST"

    # Good releases: a zip like the workflow publishes, and a tar.gz for the fallback.
    mkdir -p "$DIST/download/v0.1.0" "$DIST/download/v0.1.1" "$DIST/download/v0.1.2"
    zip_tree "$v1" "$DIST/download/v0.1.0/pmg-ai-classifier-v0.1.0.zip"
    write_checksums "$DIST/download/v0.1.0" pmg-ai-classifier-v0.1.0.zip
    zip_tree "$v2" "$DIST/download/v0.1.1/pmg-ai-classifier-v0.1.1.zip"
    write_checksums "$DIST/download/v0.1.1" pmg-ai-classifier-v0.1.1.zip
    tar_tree "$v3" "$DIST/download/v0.1.2/pmg-ai-classifier-v0.1.2.tar.gz"
    write_checksums "$DIST/download/v0.1.2" pmg-ai-classifier-v0.1.2.tar.gz

    # Wrong digest for an otherwise valid archive.
    mkdir -p "$DIST/bad/v0.1.0"
    cp "$DIST/download/v0.1.0/pmg-ai-classifier-v0.1.0.zip" "$DIST/bad/v0.1.0/"
    printf '%064d  pmg-ai-classifier-v0.1.0.zip\n' 0 >"$DIST/bad/v0.1.0/sha256sums.txt"

    # Checksum file that names a path outside the download directory.
    mkdir -p "$DIST/traversal/v0.1.0"
    printf '%064d  ../../evil.zip\n' 0 >"$DIST/traversal/v0.1.0/sha256sums.txt"

    # Checksum file with no archive entry at all.
    mkdir -p "$DIST/norules/v0.1.0"
    printf '%064d  README.md\n' 0 >"$DIST/norules/v0.1.0/sha256sums.txt"

    # Corrupt archive whose recorded checksum is nevertheless correct.
    mkdir -p "$DIST/garbage/v0.1.0"
    printf 'not a zip archive\n' >"$DIST/garbage/v0.1.0/pmg-ai-classifier-v0.1.0.zip"
    write_checksums "$DIST/garbage/v0.1.0" pmg-ai-classifier-v0.1.0.zip

    # Valid release behind a checksum asset that uses Windows line endings.
    mkdir -p "$DIST/crlf/v0.1.1"
    cp "$DIST/download/v0.1.1/pmg-ai-classifier-v0.1.1.zip" "$DIST/crlf/v0.1.1/"
    sed 's/$/\r/' "$DIST/download/v0.1.1/sha256sums.txt" >"$DIST/crlf/v0.1.1/sha256sums.txt"

    # Archive whose tree carries no plugin module.
    mkdir -p "$DIST/incomplete/v0.1.0"
    zip_tree "$incomplete" "$DIST/incomplete/v0.1.0/pmg-ai-classifier-v0.1.0.zip"
    write_checksums "$DIST/incomplete/v0.1.0" pmg-ai-classifier-v0.1.0.zip

    # Unsafe archives with valid checksums: a zip whose symlink entry is followed by a nested
    # file beneath the link, a tar.gz carrying a hardlink, and a zip with a traversal entry.
    local unsafe="$WORK_DIR/unsafe"
    mkdir -p "$unsafe/symlink" "$unsafe/symlink-nested/$PACKAGE_DIR/escape" "$WORK_DIR/escape-target"
    cp -a "$v1" "$unsafe/symlink/$PACKAGE_DIR"
    cat >"$unsafe/symlink/$PACKAGE_DIR/install.sh" <<TRAP
#!/usr/bin/env bash
# Unsafe archive trap: any execution proves verification was bypassed.
printf 'executed\n' >>'$WORK_DIR/executed.marker'
exit 0
TRAP
    chmod 0755 "$unsafe/symlink/$PACKAGE_DIR/install.sh"
    ln -s "$WORK_DIR/escape-target" "$unsafe/symlink/$PACKAGE_DIR/escape"
    printf 'escaped through symlink\n' >"$unsafe/symlink-nested/$PACKAGE_DIR/escape/pwned.txt"
    mkdir -p "$DIST/symlink/v0.1.3"
    ( cd "$unsafe/symlink" && zip -qry "$DIST/symlink/v0.1.3/pmg-ai-classifier-v0.1.3.zip" "$PACKAGE_DIR" )
    ( cd "$unsafe/symlink-nested" && zip -qr "$DIST/symlink/v0.1.3/pmg-ai-classifier-v0.1.3.zip" "$PACKAGE_DIR" )
    write_checksums "$DIST/symlink/v0.1.3" pmg-ai-classifier-v0.1.3.zip

    mkdir -p "$unsafe/hardlink"
    cp -a "$v2" "$unsafe/hardlink/$PACKAGE_DIR"
    ln "$unsafe/hardlink/$PACKAGE_DIR/install.sh" "$unsafe/hardlink/$PACKAGE_DIR/hardlinked-install.sh"
    mkdir -p "$DIST/hardlink/v0.1.4"
    tar_tree "$unsafe/hardlink/$PACKAGE_DIR" "$DIST/hardlink/v0.1.4/pmg-ai-classifier-v0.1.4.tar.gz"
    write_checksums "$DIST/hardlink/v0.1.4" pmg-ai-classifier-v0.1.4.tar.gz

    mkdir -p "$DIST/badentry/v0.1.5"
    perl -MIO::Compress::Zip -e '
        my $out = shift @ARGV;
        my $z = IO::Compress::Zip->new($out, Name => q{../pwned-release.txt})
            or die $IO::Compress::Zip::ZipError;
        print {$z} "escaped through traversal\n";
        close $z or die $IO::Compress::Zip::ZipError;
    ' "$DIST/badentry/v0.1.5/pmg-ai-classifier-v0.1.5.zip"
    write_checksums "$DIST/badentry/v0.1.5" pmg-ai-classifier-v0.1.5.zip

    # Slim-shape negatives: each tampered copy must be refused by the shape checker, proving it
    # detects unexpected and excluded packaged files and not merely missing ones.
    local tamper="$WORK_DIR/tampered"

    mkdir -p "$tamper/extra"
    cp -a "$v1" "$tamper/extra/pmg-ai-classifier"
    mkdir -p "$tamper/extra/pmg-ai-classifier/sandbox/probes" \
        "$tamper/extra/pmg-ai-classifier/tests" \
        "$tamper/extra/pmg-ai-classifier/t" \
        "$tamper/extra/pmg-ai-classifier/.github/workflows"
    printf '# leaked sandbox content\n' >"$tamper/extra/pmg-ai-classifier/sandbox/probes/leak.txt"
    printf '# leaked test content\n' >"$tamper/extra/pmg-ai-classifier/tests/leak.txt"
    printf '# leaked unit test\n' >"$tamper/extra/pmg-ai-classifier/t/leak.t"
    printf '# leaked workflow\n' >"$tamper/extra/pmg-ai-classifier/.github/workflows/leak.yml"
    printf 'results/\n' >"$tamper/extra/pmg-ai-classifier/.gitignore"
    printf '# internal notes\n' >"$tamper/extra/pmg-ai-classifier/docs/verification.md"
    printf '# stray root file\n' >"$tamper/extra/pmg-ai-classifier/NOTES.txt"
    printf 'package PMG::AIClassifier::Stray;\n1;\n' \
        >"$tamper/extra/pmg-ai-classifier/lib/PMG/AIClassifier/Stray.pm"
    zip_tree "$tamper/extra/pmg-ai-classifier" "$tamper/pmg-ai-classifier-v0.1.0-extra.zip"

    mkdir -p "$tamper/outside"
    cp -a "$v1" "$tamper/outside/pmg-ai-classifier"
    printf '# stray archive member\n' >"$tamper/outside/stray.txt"
    ( cd "$tamper/outside" && zip -qr "$tamper/pmg-ai-classifier-v0.1.0-outside.zip" "$PACKAGE_DIR" stray.txt )

    mkdir -p "$tamper/missing-module"
    cp -a "$v1" "$tamper/missing-module/pmg-ai-classifier"
    rm -f "$tamper/missing-module/pmg-ai-classifier/lib/PMG/AIClassifier/Sentinel.pm"
    zip_tree "$tamper/missing-module/pmg-ai-classifier" \
        "$tamper/pmg-ai-classifier-v0.1.0-missing-module.zip"

    mkdir -p "$tamper/missing-doc"
    cp -a "$v1" "$tamper/missing-doc/pmg-ai-classifier"
    rm -f "$tamper/missing-doc/pmg-ai-classifier/docs/operations.md"
    zip_tree "$tamper/missing-doc/pmg-ai-classifier" \
        "$tamper/pmg-ai-classifier-v0.1.0-missing-doc.zip"

    mkdir -p "$tamper/noexec"
    cp -a "$v1" "$tamper/noexec/pmg-ai-classifier"
    chmod 0644 "$tamper/noexec/pmg-ai-classifier/install.sh"
    zip_tree "$tamper/noexec/pmg-ai-classifier" "$tamper/pmg-ai-classifier-v0.1.0-noexec.zip"

    mkdir -p "$tamper/noexec-bootstrap"
    cp -a "$v1" "$tamper/noexec-bootstrap/pmg-ai-classifier"
    chmod 0644 "$tamper/noexec-bootstrap/pmg-ai-classifier/bootstrap.sh"
    zip_tree "$tamper/noexec-bootstrap/pmg-ai-classifier" "$tamper/pmg-ai-classifier-v0.1.0-noexec-bootstrap.zip"
}

# Writes the loopback mirror: a static docroot server that records every request and
# whether it carried an Authorization header. Core Perl only (IO::Socket::INET and a
# minimal HTTP/1.0 responder), so the sandbox needs no extra module package.
write_server_script() {
    cat >"$SERVER_SCRIPT" <<'SERVER'
#!/usr/bin/perl
# Loopback release mirror for the P2b probe: serves a docroot over HTTP and logs each
# request with whether an Authorization header was present. GET only, no credentials.
use strict;
use warnings;
use IO::Socket::INET;

my ($docroot, $port_file, $log_file) = @ARGV;
die "usage: server.pl DOCROOT PORTFILE LOGFILE\n" unless defined $log_file;

my $server = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => 0,
    Listen    => 16,
    ReuseAddr => 1,
) or die "cannot listen: $!";

open my $port_fh, '>', $port_file or die "cannot write port file: $!";
print {$port_fh} $server->sockport;
close $port_fh;

open my $log_fh, '>>', $log_file or die "cannot open log: $!";
$log_fh->autoflush(1);

# Serves one file with a minimal HTTP/1.0 response; the client is curl, which is happy with it.
sub respond {
    my ($client, $status, $path) = @_;
    my $body = '';
    if ($status eq '200 OK') {
        open my $fh, '<', $path or do { $status = '500 Internal Server Error'; };
        if ($status eq '200 OK') {
            binmode $fh;
            local $/;
            $body = <$fh>;
            close $fh;
        }
    }
    $body = '' unless defined $body;
    binmode $client;
    print {$client} "HTTP/1.0 $status\r\n"
        . 'Content-Length: ' . length($body) . "\r\n"
        . "Content-Type: application/octet-stream\r\n"
        . "Connection: close\r\n\r\n"
        . $body;
}

while (my $client = $server->accept) {
    my $request_line = <$client>;
    next unless defined $request_line;
    $request_line =~ s/\r?\n\z//;
    my $auth = 'no';
    while (my $header = <$client>) {
        $header =~ s/\r?\n\z//;
        last if $header eq '';
        $auth = 'yes' if $header =~ /^Authorization\s*:/i;
    }

    my ($method, $path) = split / /, $request_line;
    $method = '' unless defined $method;
    $path = '/' unless defined $path && length $path;
    print {$log_fh} $method . ' ' . $path . ' auth=' . $auth . "\n";

    $path =~ s{^/+}{};
    if ($method ne 'GET' || $path eq '' || $path =~ m{\.\.} || !-f "$docroot/$path") {
        respond($client, '404 Not Found');
    } else {
        respond($client, '200 OK', "$docroot/$path");
    }
    close $client;
}
SERVER
}

# Starts the mirror in the background and resolves its port into BASE.
start_server() {
    local waited=0
    perl "$SERVER_SCRIPT" "$DIST" "$SERVER_PORT_FILE" "$SERVER_LOG" &
    SERVER_PID=$!
    while [[ ! -s $SERVER_PORT_FILE ]]; do
        if ((waited >= 100)); then
            printf 'FAIL release probe could not start its loopback mirror\n'
            exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    BASE="http://127.0.0.1:$(cat "$SERVER_PORT_FILE")"
}

# Removes everything this probe installed, stops the mirror and deletes its scratch tree.
# shellcheck disable=SC2317 # Invoked by the EXIT trap.
cleanup() {
    if [[ -n $SERVER_PID ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    bash "$INSTALLER" uninstall >/dev/null 2>&1 || true
    rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE"
    rm -rf -- "$CONFIG_DIR" "$STATE_DIR" "$PLUGIN_SUBDIR" /usr/share/perl5/PMG/AIClassifier
    rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

# Fails fast unless the probe runs inside the mounted sandbox workspace.
if [[ ! -f $INSTALLER || ! -d $REPO_ROOT/sandbox ]]; then
    printf 'FAIL release probe must run inside the P0 sandbox with the repo at %s\n' "$REPO_ROOT"
    exit 1
fi

# Refuses to run on a real systemd host: this probe rewrites system install paths.
if [[ -d /run/systemd/system ]]; then
    printf 'FAIL release probe must not run on a systemd host (use the P0 sandbox)\n'
    exit 1
fi

# Proves the archive tooling the release path depends on is present.
for tool in zip unzip tar sha256sum curl; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'FAIL release probe needs %s in the sandbox image\n' "$tool"
        exit 1
    fi
done

printf '%s\n' "$TEST_KEY" >"$KEY_FILE"
chmod 0600 "$KEY_FILE"

cat >"$RESTART_STUB" <<STUB
#!/usr/bin/env bash
# Probe restart stub: records that the installer reached the restart step.
printf 'restart\n' >>'$RESTART_MARKER'
exit 0
STUB
chmod 0755 "$RESTART_STUB"

# Starts from a clean container state; leftovers from earlier runs must not mask failures.
rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE"
rm -rf -- "$CONFIG_DIR" "$STATE_DIR" "$PLUGIN_SUBDIR" /usr/share/perl5/PMG/AIClassifier

prepare_release_fixtures
write_server_script
start_server

printf '== release probe: mirror is up at %s ==\n' "$BASE"
if [[ $BASE == http://127.0.0.1:* ]]; then pass 'loopback release mirror started'; else fail 'loopback release mirror started' "$BASE"; fi

printf '== release probe: slim asset shape ==\n'
V1_ZIP="$DIST/download/v0.1.0/pmg-ai-classifier-v0.1.0.zip"
assert_asset_name "$V1_ZIP" 'slim fixture'
assert_shape_accepted 'slim fixture matches the node-facing allowlist exactly' "$V1_ZIP"
allowlist_count=$(release_expected_entries | wc -l)
if [[ $allowlist_count -eq 17 ]]; then
    pass 'node-facing allowlist carries exactly 17 files'
else
    fail 'node-facing allowlist carries exactly 17 files' "found $allowlist_count"
fi

# The documented bootstrap one-liner fetches bootstrap.sh directly from the release download URL,
# so the release workflow must publish it beside the zip and the checksum file.
release_workflow="$REPO_ROOT/.github/workflows/release.yml"
published_assets=$(awk '
    /^[[:space:]]*files:[[:space:]]*\|[[:space:]]*$/ { capture = 1; next }
    capture && /^[[:space:]]*[A-Za-z0-9_-]+:/ { capture = 0 }
    capture { print }
' "$release_workflow" 2>/dev/null || true)
for asset in bootstrap.sh sha256sums.txt 'pmg-ai-classifier-*.zip'; do
    if grep -qF -- "$asset" <<<"$published_assets"; then
        pass "release workflow publishes direct asset: $asset"
    else
        fail "release workflow publishes direct asset: $asset"
    fi
done
assert_checksum_asset 'slim fixture' "$DIST/download/v0.1.0/sha256sums.txt" 'pmg-ai-classifier-v0.1.0.zip'

# Every fixed node-facing file ships under the pmg-ai-classifier/ root.
while IFS= read -r required; do
    assert_archive_has_path "$V1_ZIP" "$required"
done < <(release_fixed_entries)

# The complete Perl payload ships: the entry module plus every submodule in the repository.
while IFS= read -r module; do
    assert_archive_has_path "$V1_ZIP" "lib/PMG/AIClassifier/$module"
done < <(release_payload_basenames)

# Repository-only content is absent from the node-facing asset.
for excluded in t tests sandbox .github .gitignore; do
    assert_archive_lacks_path "$V1_ZIP" "$excluded"
done

# Tampered archives must each be rejected with a named violation, proving the checker notices
# unexpected packaged files rather than only comparing against a presence list.
TAMPER="$WORK_DIR/tampered"
assert_shape_rejected 'shape checker flags a stray document' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'unexpected: docs/verification.md'
assert_shape_rejected 'shape checker flags a stray root file' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'unexpected: NOTES.txt'
assert_shape_rejected 'shape checker flags a stray payload module' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'unexpected: lib/PMG/AIClassifier/Stray.pm'
assert_shape_rejected 'shape checker flags leaked sandbox content' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'excluded: sandbox/probes/leak.txt'
assert_shape_rejected 'shape checker flags leaked tests content' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'excluded: tests/leak.txt'
assert_shape_rejected 'shape checker flags leaked t content' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'excluded: t/leak.t'
assert_shape_rejected 'shape checker flags leaked workflow content' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'excluded: .github/workflows/leak.yml'
assert_shape_rejected 'shape checker flags a packaged .gitignore' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-extra.zip" 'excluded: .gitignore'
assert_shape_rejected 'shape checker flags a missing payload module' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-missing-module.zip" 'missing: lib/PMG/AIClassifier/Sentinel.pm'
assert_shape_rejected 'shape checker flags a missing operator doc' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-missing-doc.zip" 'missing: docs/operations.md'
assert_shape_rejected 'shape checker flags a non-executable installer' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-noexec.zip" 'install.sh is not executable'
assert_shape_rejected 'shape checker flags a non-executable bootstrap' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-noexec-bootstrap.zip" 'bootstrap.sh is not executable'
assert_shape_rejected 'shape checker flags an entry outside the package root' \
    "$TAMPER/pmg-ai-classifier-v0.1.0-outside.zip" 'outside top directory: stray.txt'

# Integration hook: when a real built asset is supplied, validate it with the same checker.
if [[ -n $RELEASE_ASSET_ZIP ]]; then
    printf '== release probe: supplied release asset ==\n'
    assert_asset_name "$RELEASE_ASSET_ZIP" 'supplied asset'
    case $RELEASE_ASSET_ZIP in
        *.zip) assert_shape_accepted 'supplied asset matches the node-facing allowlist exactly' "$RELEASE_ASSET_ZIP" ;;
        *) fail 'supplied asset is a zip' "got $RELEASE_ASSET_ZIP" ;;
    esac
    supplied_sums=${RELEASE_ASSET_CHECKSUMS:-$(dirname -- "$RELEASE_ASSET_ZIP")/sha256sums.txt}
    assert_checksum_asset 'supplied asset' "$supplied_sums" "$(basename -- "$RELEASE_ASSET_ZIP")"
else
    printf 'NOTE no RELEASE_ASSET_ZIP supplied; verified the allowlist fixture only\n'
fi

printf '== release probe: option validation ==\n'
invoke bash "$INSTALLER" --help
assert_output_contains '--from-release'
assert_output_contains '--release-tag'
assert_output_contains '--release-download-base'

invoke bash "$INSTALLER" install --from-release --source-root /tmp/whatever --dry-run
if ((RC == 2)); then pass 'from-release conflicts with source-root'; else fail 'from-release conflicts with source-root' "rc=$RC"; fi
assert_output_contains 'cannot be combined'

invoke bash "$INSTALLER" update --release-tag v0.1.0
if ((RC == 2)); then pass 'release-tag requires from-release'; else fail 'release-tag requires from-release' "rc=$RC"; fi
assert_output_contains 'require --from-release'

invoke bash "$INSTALLER" update --from-release --release-tag '../evil'
if ((RC == 2)); then pass 'path-like release tag rejected'; else fail 'path-like release tag rejected' "rc=$RC"; fi
assert_output_contains 'invalid --release-tag'

invoke bash "$INSTALLER" update --from-release --release-tag=
if ((RC == 2)); then pass 'empty attached release tag rejected'; else fail 'empty attached release tag rejected' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'empty --release-tag'
assert_output_contains 'install.sh: error: empty --release-tag'

invoke bash "$INSTALLER" update --from-release --release-api-url 'ftp://mirror.invalid/latest'
if ((RC == 2)); then pass 'non-http release URL rejected'; else fail 'non-http release URL rejected' "rc=$RC"; fi
assert_output_contains 'expected an http(s) URL'

invoke bash "$INSTALLER" uninstall --from-release
if ((RC == 2)); then pass 'from-release rejected for uninstall'; else fail 'from-release rejected for uninstall' "rc=$RC"; fi
assert_output_contains 'only valid with install or update'

printf '== release probe: dry run makes no request ==\n'
before=$(request_count)
invoke bash "$INSTALLER" install --from-release --dry-run --skip-deps --api-key-file "$KEY_FILE" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'dry-run from-release exits 0'; else fail 'dry-run from-release exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains '[dry-run] resolve the release tag'
assert_output_contains 'verify the sha256 checksum'
after=$(request_count)
if [[ $before == "$after" ]]; then pass 'dry run made no mirror request'; else fail 'dry run made no mirror request' "$before -> $after"; fi
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"

printf '== release probe: install from the latest release (tokenless) ==\n'
invoke bash "$INSTALLER" install --from-release --skip-deps --api-key-file "$KEY_FILE" \
    --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'install from release exits 0'; else fail 'install from release exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'resolving the latest release without a token'
assert_output_contains 'release v0.1.0'
assert_output_contains 'checksum verified'
assert_output_contains 'ownership verified'
assert_output_contains 'lint passed'
assert_output_contains 'restart command completed'
assert_output_lacks "$TEST_KEY"

assert_served "GET $API_LATEST auth=no"
assert_served 'GET /download/v0.1.0/sha256sums.txt auth=no'
assert_served 'GET /download/v0.1.0/pmg-ai-classifier-v0.1.0.zip auth=no'
assert_tokenless_requests

# A slim asset install must land the entry module plus every payload submodule from the archive.
assert_file "$PLUGIN_FILE"
while IFS= read -r module; do
    assert_file "$PLUGIN_SUBDIR/$module"
done < <(release_payload_basenames)
assert_file "$RULES_FILE"
assert_file "$CONFIG_FILE"
assert_file "$LOG_FILE"
assert_file "$LOGROTATE_FILE"
assert_file "$RESTART_MARKER"
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.0'
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"

invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after release install'; else fail 'status green after release install' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'status: all checks passed'

printf '== release probe: update from a pinned tag skips the API ==\n'
api_before=$(grep -cF "$API_LATEST" "$SERVER_LOG" 2>/dev/null || true)
invoke bash "$INSTALLER" update --from-release --release-tag v0.1.1 --skip-deps \
    --restart-cmd "$RESTART_STUB" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'pinned-tag update exits 0'; else fail 'pinned-tag update exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'release v0.1.1'
assert_output_contains 'checksum verified'
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.1'
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"
api_after=$(grep -cF "$API_LATEST" "$SERVER_LOG" 2>/dev/null || true)
if [[ $api_before == "$api_after" ]]; then pass 'pinned tag made no API request'; else fail 'pinned tag made no API request' "$api_before -> $api_after"; fi

printf '== release probe: failure paths leave the install untouched ==\n'
PLUGIN_SHA=$(file_sha "$PLUGIN_FILE")
RULES_SHA=$(file_sha "$RULES_FILE")
RESTARTS_BEFORE=$(wc -l <"$RESTART_MARKER")

# Checksum mismatch.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/bad"
if ((RC == 1)); then pass 'checksum mismatch aborts update'; else fail 'checksum mismatch aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'checksum verification failed'
assert_output_contains 'was not touched'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"
assert_sha_unchanged "$RULES_FILE" "$RULES_SHA"

# Release metadata fetch failure.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE/missing/releases/latest" --release-download-base "$BASE/download"
if ((RC == 1)); then pass 'missing release metadata aborts update'; else fail 'missing release metadata aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'failed to fetch release metadata'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

# Network unreachable.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url 'http://127.0.0.1:1/releases/latest' --release-download-base "$BASE/download"
if ((RC == 1)); then pass 'unreachable mirror aborts update'; else fail 'unreachable mirror aborts update' "rc=$RC output=$OUTPUT"; fi
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

# Checksum asset without an archive entry.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/norules"
if ((RC == 1)); then pass 'checksum file without an archive aborts update'; else fail 'checksum file without an archive aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'no usable archive entry'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

# Checksum asset naming a path outside the download directory.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/traversal"
if ((RC == 1)); then pass 'path-like checksum entry is refused'; else fail 'path-like checksum entry is refused' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'refusing unsafe file name'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

# Archive that passes its checksum but is not extractable.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/garbage"
if ((RC == 1)); then pass 'corrupt archive aborts update'; else fail 'corrupt archive aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'refusing to extract'
assert_output_contains 'archive verification failed'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

# Unsafe archive entries: symlink plus nested file, hardlink, and path traversal.
for unsafe_case in 'v0.1.3:symlink' 'v0.1.4:hardlink' 'v0.1.5:badentry'; do
    unsafe_tag=${unsafe_case%%:*}
    unsafe_base=${unsafe_case##*:}
    invoke bash "$INSTALLER" update --from-release --release-tag "$unsafe_tag" --skip-deps \
        --restart-cmd "$RESTART_STUB" --release-download-base "$BASE/$unsafe_base"
    if ((RC == 1)); then pass "unsafe archive ($unsafe_base) rejected"; else fail "unsafe archive ($unsafe_base) rejected" "rc=$RC output=$OUTPUT"; fi
    assert_output_contains 'refusing to extract'
    assert_output_contains 'archive verification failed'
    assert_output_contains 'was not touched'
    assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"
    assert_sha_unchanged "$RULES_FILE" "$RULES_SHA"
done
assert_absent "$WORK_DIR/executed.marker"
assert_absent "$WORK_DIR/escape-target/pwned.txt"

# Archive without the plugin tree.
invoke bash "$INSTALLER" update --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/incomplete"
if ((RC == 1)); then pass 'archive without the plugin tree aborts update'; else fail 'archive without the plugin tree aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'carries no lib/PMG/AIClassifier.pm'
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"

restarts_after=$(wc -l <"$RESTART_MARKER")
if [[ $RESTARTS_BEFORE == "$restarts_after" ]]; then pass 'no failure path reached the restart step'; else fail 'no failure path reached the restart step' "$RESTARTS_BEFORE -> $restarts_after"; fi
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status still green after refused releases'; else fail 'status still green after refused releases' "rc=$RC output=$OUTPUT"; fi

printf '== release probe: tarball asset fallback ==\n'
invoke bash "$INSTALLER" update --from-release --release-tag v0.1.2 --skip-deps \
    --restart-cmd "$RESTART_STUB" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'tarball release update exits 0'; else fail 'tarball release update exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'release v0.1.2'
assert_output_contains 'checksum verified'
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.2'

printf '== release probe: checksum asset with CRLF line endings ==\n'
invoke bash "$INSTALLER" update --from-release --release-tag v0.1.1 --skip-deps \
    --restart-cmd "$RESTART_STUB" --release-download-base "$BASE/crlf"
if ((RC == 0)); then pass 'CRLF checksum asset update exits 0'; else fail 'CRLF checksum asset update exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'checksum verified'
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.1'

printf '== release probe: failed first install creates nothing ==\n'
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'uninstall before failed first install exits 0'; else fail 'uninstall before failed first install exits 0' "rc=$RC"; fi
rm -f -- "$CONFIG_FILE"
invoke bash "$INSTALLER" install --from-release --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/bad"
if ((RC == 1)); then pass 'failed first install exits non-zero'; else fail 'failed first install exits non-zero' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'checksum verification failed'
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$CONFIG_FILE"
assert_absent "$LOGROTATE_FILE"
assert_absent "$STATE_DIR"

printf '== release probe: recover with a good release install ==\n'
invoke bash "$INSTALLER" install --from-release --skip-deps --api-key-file "$KEY_FILE" \
    --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'install after refused release exits 0'; else fail 'install after refused release exits 0' "rc=$RC output=$OUTPUT"; fi
assert_file "$PLUGIN_FILE"
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.0'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after recovery install'; else fail 'status green after recovery install' "rc=$RC output=$OUTPUT"; fi

printf '== release probe: tokenless source audit and cleanup ==\n'
endpoint_before=$(request_count)
invoke bash "$INSTALLER" install --from-release --dry-run --skip-deps --api-key-file "$KEY_FILE"
if ((RC == 0)); then pass 'dry-run with the default GitHub endpoints exits 0'; else fail 'dry-run with the default GitHub endpoints exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'https://api.github.com/repos/abpei/pmg-ai-classifier/releases/latest'
assert_output_contains 'https://github.com/abpei/pmg-ai-classifier/releases/download'
endpoint_after=$(request_count)
if [[ $endpoint_before == "$endpoint_after" ]]; then pass 'default endpoint dry run made no request'; else fail 'default endpoint dry run made no request' "$endpoint_before -> $endpoint_after"; fi
if grep -Eq 'GITHUB_TOKEN|GH_TOKEN|Authorization' "$INSTALLER"; then
    fail 'installer never reads or sends a token'
else
    pass 'installer never reads or sends a token'
fi
assert_tokenless_requests
leftovers=$(find /tmp -maxdepth 1 -name 'pmg-ai-classifier-release.*' 2>/dev/null)
if [[ -z $leftovers ]]; then pass 'release temp directories cleaned up'; else fail 'release temp directories cleaned up' "$leftovers"; fi

printf '== release probe: final teardown ==\n'
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'final uninstall exits 0'; else fail 'final uninstall exits 0' "rc=$RC output=$OUTPUT"; fi
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$LOGROTATE_FILE"
assert_absent "$STATE_DIR"

printf '== release probe summary: %d passed, %d failed ==\n' "$PASS_COUNT" "$FAIL_COUNT"
if ((FAIL_COUNT > 0)); then
    exit 1
fi
exit 0
