#!/usr/bin/env bash
# Exercises bootstrap.sh end to end against a loopback release mirror in the P0 sandbox.
# Proves tokenless tag resolution, pinned-tag fetching, checksum verification before extraction or
# execution, fresh install and update selection through install.sh status, and atomic persistent
# installer creation or replacement including running from the persistent path. It also proves a
# checksum mismatch aborts before anything from the archive runs or any installation file changes.
# The probe owns the container's install paths, backs up the persistent installer, and refuses to
# run on a systemd host.
set -uo pipefail

REPO_ROOT=${REPO_ROOT:-/workspace}
BOOTSTRAP="$REPO_ROOT/bootstrap.sh"
INSTALLER="$REPO_ROOT/install.sh"
PACKAGE_DIR='pmg-ai-classifier'

CONFIG_DIR='/etc/pmg-ai-classifier'
CONFIG_FILE="$CONFIG_DIR/config.json"
RULES_FILE='/etc/mail/spamassassin/10-pmg-ai-classifier.cf'
PLUGIN_FILE='/usr/share/perl5/PMG/AIClassifier.pm'
PLUGIN_SUBDIR='/usr/share/perl5/PMG/AIClassifier'
LOGROTATE_FILE='/etc/logrotate.d/pmg-ai-classifier'
LOG_FILE='/var/log/pmg-ai-classifier.log'
STATE_DIR='/var/lib/pmg-ai-classifier'
MANIFEST="$STATE_DIR/installed-files.txt"
PERSISTENT_INSTALLER='/usr/local/sbin/pmg-ai-classifier'

PASS_COUNT=0
FAIL_COUNT=0
WORK_DIR=$(mktemp -d /tmp/pmgai-bootstrap-probe.XXXXXX)
DIST="$WORK_DIR/dist"
KEY_FILE="$WORK_DIR/openrouter.key"
RESTART_STUB="$WORK_DIR/restart-stub.sh"
RESTART_MARKER="$WORK_DIR/restart.marker"
EXEC_SENTINEL="$WORK_DIR/executed.marker"
SERVER_LOG="$WORK_DIR/server.log"
SERVER_PORT_FILE="$WORK_DIR/server.port"
SERVER_SCRIPT="$WORK_DIR/server.pl"
SERVER_PID=''
BASE=''
PERSISTENT_BACKUP="$WORK_DIR/persistent-installer.backup"
PERSISTENT_HAD_FILE=0
API_LATEST='/repos/abpei/pmg-ai-classifier/releases/latest'
TEST_KEY='probe-test-key-not-a-real-credential'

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

# Asserts that a path is executable.
assert_executable() {
    if [[ -x $1 ]]; then pass "executable: $1"; else fail "expected executable: $1"; fi
}

# Asserts owner and mode as reported by stat.
assert_owner_mode() {
    local path=$1 expected=$2 actual
    actual=$(stat -c '%U:%G %a' -- "$path" 2>/dev/null || true)
    if [[ $actual == "$expected" ]]; then
        pass "ownership/mode $path is $expected"
    else
        fail "ownership/mode $path expected '$expected' got '$actual'"
    fi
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

# Asserts two files have identical bytes.
assert_files_equal() {
    if cmp -s -- "$1" "$2"; then
        pass "files match: $1 == $2"
    else
        fail "files differ: $1 != $2"
    fi
}

# Prints the sha256 digest of a file.
file_sha() {
    sha256sum -- "$1" 2>/dev/null | cut -d' ' -f1
}

# Asserts a file still carries the recorded digest, proving it was not replaced.
assert_sha_unchanged() {
    local path=$1 expected=$2 actual
    actual=$(file_sha "$path" || true)
    if [[ $actual == "$expected" ]]; then
        pass "unchanged: $path"
    else
        fail "changed unexpectedly: $path" "expected $expected got $actual"
    fi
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

# Counts mirror requests so a step can prove it made no request.
request_count() {
    wc -l <"$SERVER_LOG" 2>/dev/null || printf '0'
}

# Asserts no temporary persistent-installer staging files remain in /usr/local/sbin.
assert_no_persistent_leftovers() {
    local leftovers
    leftovers=$(find /usr/local/sbin -maxdepth 1 -name '.pmg-ai-classifier.*' -print 2>/dev/null || true)
    if [[ -z $leftovers ]]; then
        pass 'no persistent installer temp files remain'
    else
        fail 'no persistent installer temp files remain' "$leftovers"
    fi
}

# Builds a release-shaped tree matching the 17-file node-facing allowlist, with release markers in
# the plugin module and installer so installs and persistent copies are distinguishable per tag.
build_tree() {
    local root=$1 tag=$2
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
    cp -p "$REPO_ROOT/lib/PMG/AIClassifier.pm" "$root/lib/PMG/AIClassifier.pm"
    cp -p "$REPO_ROOT"/lib/PMG/AIClassifier/*.pm "$root/lib/PMG/AIClassifier/"
    printf '\n# release marker: release-marker-%s\n' "$tag" >>"$root/lib/PMG/AIClassifier.pm"
    printf '\n# bootstrap installer marker: %s\n' "$tag" >>"$root/install.sh"
    chmod 0755 "$root/install.sh" "$root/bootstrap.sh"
}

# Prints a shell function definition body from a script for drift comparison.
function_body() {
    local script=$1 name=$2
    awk -v def="$name() {" '
        $0 == def { capture = 1 }
        capture { print }
        capture && $0 == "}" { exit }
    ' "$script"
}

# Builds a zip from a release tree with the prefixed top-level directory.
zip_tree() {
    local tree=$1 target=$2
    ( cd "$(dirname -- "$tree")" && zip -qr "$target" "$(basename -- "$tree")" )
}

# Builds a tree whose installer writes a sentinel if anything from the archive is ever executed.
build_trap_tree() {
    local root=$1
    build_tree "$root" 'trap'
    cat >"$root/install.sh" <<TRAP
#!/usr/bin/env bash
# Trap installer: any execution proves verification was bypassed.
printf 'executed\\n' >>'$EXEC_SENTINEL'
exit 0
TRAP
    chmod 0755 "$root/install.sh"
}

# Writes release fixtures and a loopback mirror docroot.
prepare_fixtures() {
    local v015="$WORK_DIR/v015/$PACKAGE_DIR"
    local v016="$WORK_DIR/v016/$PACKAGE_DIR"
    local trap="$WORK_DIR/trap/$PACKAGE_DIR"

    build_tree "$v015" 'v0.1.5'
    build_tree "$v016" 'v0.1.6'
    build_trap_tree "$trap"

    mkdir -p "$DIST/repos/abpei/pmg-ai-classifier/releases" "$DIST/download/v0.1.5" "$DIST/download/v0.1.6" "$DIST/bad/v0.1.5"
    printf '{"tag_name":"v0.1.5","name":"v0.1.5","assets":[]}\n' >"$DIST/repos/abpei/pmg-ai-classifier/releases/latest"

    zip_tree "$v015" "$DIST/download/v0.1.5/pmg-ai-classifier-v0.1.5.zip"
    ( cd "$DIST/download/v0.1.5" && sha256sum pmg-ai-classifier-v0.1.5.zip >sha256sums.txt )
    zip_tree "$v016" "$DIST/download/v0.1.6/pmg-ai-classifier-v0.1.6.zip"
    ( cd "$DIST/download/v0.1.6" && sha256sum pmg-ai-classifier-v0.1.6.zip >sha256sums.txt )

    # Correct zip entry name with a deliberately wrong digest and a trapped installer inside.
    zip_tree "$trap" "$DIST/bad/v0.1.5/pmg-ai-classifier-v0.1.5.zip"
    printf '%064d  pmg-ai-classifier-v0.1.5.zip\n' 0 >"$DIST/bad/v0.1.5/sha256sums.txt"

    # Archive carrying a symlink entry followed by a nested file under that link, with a trapped
    # installer: verification must refuse it before extracting or executing anything.
    local symlink_src="$WORK_DIR/symlink-src/$PACKAGE_DIR"
    local symlink_nested="$WORK_DIR/symlink-nested/$PACKAGE_DIR/escape"
    local symlink_dir="$DIST/symlink/v0.1.5"
    local symlink_zip="$symlink_dir/pmg-ai-classifier-v0.1.5.zip"
    mkdir -p "$WORK_DIR/escape-target" "$symlink_dir"
    build_trap_tree "$symlink_src"
    mkdir -p "$symlink_nested"
    ln -s "$WORK_DIR/escape-target" "$symlink_src/escape"
    printf 'escaped through symlink\n' >"$symlink_nested/pwned.txt"
    ( cd "$WORK_DIR/symlink-src" && zip -qry "$symlink_zip" "$PACKAGE_DIR" )
    ( cd "$WORK_DIR/symlink-nested" && zip -qr "$symlink_zip" "$PACKAGE_DIR" )
    ( cd "$symlink_dir" && sha256sum pmg-ai-classifier-v0.1.5.zip >sha256sums.txt )

    # Archive carrying a path traversal entry with a valid checksum.
    local traverse_dir="$DIST/traverse/v0.1.5"
    mkdir -p "$traverse_dir"
    perl -MIO::Compress::Zip -e '
        my $out = shift @ARGV;
        my $z = IO::Compress::Zip->new($out, Name => q{../pwned.txt})
            or die $IO::Compress::Zip::ZipError;
        print {$z} "escaped through traversal\n";
        close $z or die $IO::Compress::Zip::ZipError;
    ' "$traverse_dir/pmg-ai-classifier-v0.1.5.zip"
    ( cd "$traverse_dir" && sha256sum pmg-ai-classifier-v0.1.5.zip >sha256sums.txt )
}

# Writes the loopback HTTP mirror: GET only, logs each request and whether it carried auth.
write_server_script() {
    cat >"$SERVER_SCRIPT" <<'SERVER'
#!/usr/bin/perl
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

# Starts the loopback mirror and resolves its port into BASE.
start_server() {
    local waited=0
    perl "$SERVER_SCRIPT" "$DIST" "$SERVER_PORT_FILE" "$SERVER_LOG" &
    SERVER_PID=$!
    while [[ ! -s $SERVER_PORT_FILE ]]; do
        if ((waited >= 100)); then
            printf 'FAIL bootstrap probe could not start its loopback mirror\n'
            exit 1
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    BASE="http://127.0.0.1:$(cat "$SERVER_PORT_FILE")"
}

# Removes everything this probe installed, restores the persistent installer, stops the mirror and
# deletes its scratch tree.
# shellcheck disable=SC2317 # Invoked by the EXIT trap.
cleanup() {
    if [[ -n $SERVER_PID ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    bash "$INSTALLER" uninstall >/dev/null 2>&1 || true
    rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE"
    rm -rf -- "$CONFIG_DIR" "$STATE_DIR" "$PLUGIN_SUBDIR" /usr/share/perl5/PMG/AIClassifier
    rm -f -- /usr/local/sbin/.pmg-ai-classifier.*
    if ((PERSISTENT_HAD_FILE)); then
        cp -p -- "$PERSISTENT_BACKUP" "$PERSISTENT_INSTALLER" >/dev/null 2>&1 || true
    else
        rm -f -- "$PERSISTENT_INSTALLER"
    fi
    rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

# Preserves any pre-existing persistent installer before the probe manipulates it.
if [[ -f $PERSISTENT_INSTALLER ]]; then
    cp -p -- "$PERSISTENT_INSTALLER" "$PERSISTENT_BACKUP"
    PERSISTENT_HAD_FILE=1
fi

# Fails fast unless the probe runs inside the mounted sandbox workspace.
if [[ ! -f $BOOTSTRAP || ! -d $REPO_ROOT/sandbox ]]; then
    printf 'FAIL bootstrap probe must run inside the P0 sandbox with the repo at %s\n' "$REPO_ROOT"
    exit 1
fi

# Refuses to run on a real systemd host: this probe rewrites system install paths.
if [[ -d /run/systemd/system ]]; then
    printf 'FAIL bootstrap probe must not run on a systemd host (use the P0 sandbox)\n'
    exit 1
fi

# Proves the archive and download tooling the probe and bootstrap depend on is present.
for tool in zip unzip sha256sum curl perl; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'FAIL bootstrap probe needs %s in the sandbox image\n' "$tool"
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

# Starts from a clean container state with no installation and no persistent installer.
rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE" "$PERSISTENT_INSTALLER"
rm -rf -- "$CONFIG_DIR" "$STATE_DIR" "$PLUGIN_SUBDIR" /usr/share/perl5/PMG/AIClassifier

prepare_fixtures
write_server_script
start_server

V015_TREE="$WORK_DIR/v015/$PACKAGE_DIR"
V016_TREE="$WORK_DIR/v016/$PACKAGE_DIR"

printf '== bootstrap probe: mirror is up at %s ==\n' "$BASE"
if [[ $BASE == http://127.0.0.1:* ]]; then pass 'loopback release mirror started'; else fail 'loopback release mirror started' "$BASE"; fi

printf '== bootstrap probe: duplicated helper bodies match install.sh ==\n'
for helper in download_file persistent_installer_from_manifest \
    resolve_persistent_installer_target replace_persistent_installer archive_entries_safe; do
    installer_body=$(function_body "$INSTALLER" "$helper")
    bootstrap_body=$(function_body "$BOOTSTRAP" "$helper")
    if [[ -n $installer_body && $installer_body == "$bootstrap_body" ]]; then
        pass "helper body matches install.sh: $helper"
    else
        fail "helper body matches install.sh: $helper" "$(diff <(printf '%s\n' "$installer_body") <(printf '%s\n' "$bootstrap_body") 2>&1)"
    fi
done
if grep -qF 'resolve_persistent_installer_target >/dev/null' "$BOOTSTRAP"; then
    fail 'discarded persistent installer resolver call removed from bootstrap.sh'
else
    pass 'discarded persistent installer resolver call removed from bootstrap.sh'
fi

printf '== bootstrap probe: option validation and dry run ==\n'
invoke bash "$BOOTSTRAP" --help
assert_output_contains '--release-tag'
assert_output_contains '--api-key-file'
invoke bash "$BOOTSTRAP" --release-tag '../evil'
if ((RC == 2)); then pass 'path-like release tag rejected'; else fail 'path-like release tag rejected' "rc=$RC"; fi
assert_output_contains 'invalid --release-tag'
invoke bash "$BOOTSTRAP" --release-tag=
if ((RC == 2)); then pass 'empty attached release tag rejected'; else fail 'empty attached release tag rejected' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'empty --release-tag'
invoke bash "$BOOTSTRAP" --release-tag ''
if ((RC == 2)); then pass 'empty separate release tag rejected'; else fail 'empty separate release tag rejected' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'empty --release-tag'
invoke bash "$BOOTSTRAP" --release-api-url 'ftp://mirror.invalid/latest'
if ((RC == 2)); then pass 'non-http release metadata URL rejected'; else fail 'non-http release metadata URL rejected' "rc=$RC"; fi
assert_output_contains 'expected an http(s) URL'

printf '== bootstrap probe: piped script names bootstrap.sh in usage, errors and sudo hint ==\n'
# shellcheck disable=SC2002 # cat simulates a script piped to bash on standard input.
OUTPUT=$(cat "$BOOTSTRAP" | bash -s -- --help 2>&1)
RC=$?
if ((RC == 0)); then pass 'piped --help exits 0'; else fail 'piped --help exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'Usage: bootstrap.sh'
assert_output_lacks 'Usage: bash'
# shellcheck disable=SC2002 # cat simulates a script piped to bash on standard input.
OUTPUT=$(cat "$BOOTSTRAP" | bash -s -- --release-tag= --dry-run 2>&1)
RC=$?
if ((RC == 2)); then pass 'piped empty release tag exits 2'; else fail 'piped empty release tag exits 2' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'bootstrap.sh: error: empty --release-tag'
assert_output_contains 'Try "bootstrap.sh --help"'
if [[ ${EUID:-$(id -u)} -eq 0 ]] && command -v runuser >/dev/null 2>&1; then
    # shellcheck disable=SC2002 # cat simulates a script piped to bash on standard input.
    OUTPUT=$(cat "$BOOTSTRAP" | runuser -u nobody -- bash -s -- --dry-run --release-tag v0.1.5 2>&1)
    RC=$?
    if ((RC == 1)); then pass 'piped non-root invocation exits 1'; else fail 'piped non-root invocation exits 1' "rc=$RC output=$OUTPUT"; fi
    assert_output_contains 'must run as root (try: sudo bootstrap.sh)'
else
    pass 'piped sudo hint check skipped (not root or runuser missing)'
fi

printf '== bootstrap probe: piped script refuses --api-key-stdin before partial state ==\n'
before_piped=$(request_count)
# shellcheck disable=SC2002 # cat simulates a script piped to bash on standard input.
OUTPUT=$(cat "$BOOTSTRAP" | bash -s -- --api-key-stdin --release-tag v0.1.5 --skip-deps \
    --restart-cmd "$RESTART_STUB" --release-api-url "$BASE$API_LATEST" \
    --release-download-base "$BASE/download" 2>&1)
RC=$?
if ((RC == 2)); then pass 'piped bootstrap --api-key-stdin exits 2'; else fail 'piped bootstrap --api-key-stdin exits 2' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'piped to bash'
assert_output_contains '--api-key-file'
assert_output_contains 'download bootstrap.sh to a file first'
assert_absent "$CONFIG_FILE"
assert_absent "$CONFIG_DIR"
assert_absent "$STATE_DIR"
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$PERSISTENT_INSTALLER"
after_piped=$(request_count)
if [[ $before_piped == "$after_piped" ]]; then pass 'piped bootstrap refusal made no mirror request'; else fail 'piped bootstrap refusal made no mirror request' "$before_piped -> $after_piped"; fi

before=$(request_count)
invoke bash "$BOOTSTRAP" --dry-run --release-tag v0.1.5 --skip-deps \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'dry-run exits 0'; else fail 'dry-run exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains '[dry-run] resolve the release tag'
assert_output_contains 'verify the zip sha256 checksum'
assert_output_contains 'persistent installer'
after=$(request_count)
if [[ $before == "$after" ]]; then pass 'dry run made no mirror request'; else fail 'dry run made no mirror request' "$before -> $after"; fi
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$PERSISTENT_INSTALLER"

printf '== bootstrap probe: checksum mismatch aborts before execution on a clean node ==\n'
invoke bash "$BOOTSTRAP" --release-tag v0.1.5 --skip-deps --api-key-file "$KEY_FILE" \
    --restart-cmd "$RESTART_STUB" --release-download-base "$BASE/bad"
if ((RC == 1)); then pass 'checksum mismatch aborts on clean node'; else fail 'checksum mismatch aborts on clean node' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'checksum verification failed'
assert_output_contains 'nothing from the release was extracted or executed'
assert_absent "$EXEC_SENTINEL"
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$CONFIG_FILE"
assert_absent "$STATE_DIR"
assert_absent "$PERSISTENT_INSTALLER"

printf '== bootstrap probe: fresh node resolves latest release and creates persistent copy ==\n'
invoke bash "$BOOTSTRAP" --skip-deps --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB" \
    --release-api-url "$BASE$API_LATEST" --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'fresh bootstrap exits 0'; else fail 'fresh bootstrap exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'resolving the latest release without a token'
assert_output_contains 'release v0.1.5'
assert_output_contains 'checksum verified'
assert_output_contains 'fresh node detected'
assert_output_contains 'selecting install.sh install'
assert_output_contains "persistent installer replaced atomically: $PERSISTENT_INSTALLER"
assert_output_contains 'bootstrap complete for release v0.1.5'
assert_output_lacks "$TEST_KEY"

assert_served "GET $API_LATEST auth=no"
assert_served 'GET /download/v0.1.5/sha256sums.txt auth=no'
assert_served 'GET /download/v0.1.5/pmg-ai-classifier-v0.1.5.zip auth=no'
assert_tokenless_requests

assert_file "$PLUGIN_FILE"
for module in "$REPO_ROOT"/lib/PMG/AIClassifier/*.pm; do
    assert_file "$PLUGIN_SUBDIR/$(basename -- "$module")"
done
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.5'
assert_file "$RULES_FILE"
assert_file "$CONFIG_FILE"
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"
assert_file "$LOG_FILE"
assert_file "$LOGROTATE_FILE"
assert_file "$RESTART_MARKER"

# The persistent copy was absent before the run and must now exist with the release installer.
assert_file "$PERSISTENT_INSTALLER"
assert_executable "$PERSISTENT_INSTALLER"
assert_owner_mode "$PERSISTENT_INSTALLER" 'root:root 755'
assert_files_equal "$PERSISTENT_INSTALLER" "$V015_TREE/install.sh"
assert_file_contains "$PERSISTENT_INSTALLER" 'bootstrap installer marker: v0.1.5'
if bash -n "$PERSISTENT_INSTALLER"; then pass 'persistent installer remains syntactically valid'; else fail 'persistent installer remains syntactically valid'; fi
assert_no_persistent_leftovers
assert_file_contains "$MANIFEST" "$PERSISTENT_INSTALLER"
if [[ $(grep -cxF -- "$PERSISTENT_INSTALLER" "$MANIFEST") == 1 ]]; then
    pass 'fresh bootstrap records the persistent installer once in the manifest'
else
    fail 'fresh bootstrap records the persistent installer once in the manifest' "$(cat "$MANIFEST" 2>/dev/null)"
fi

invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after fresh bootstrap'; else fail 'status green after fresh bootstrap' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'status: all checks passed'

printf '== bootstrap probe: update path selects update and replaces persistent copy ==\n'
CONFIG_SHA=$(file_sha "$CONFIG_FILE")
PERSISTENT_SHA=$(file_sha "$PERSISTENT_INSTALLER")
api_before=$(grep -cF "$API_LATEST" "$SERVER_LOG" 2>/dev/null || true)
invoke bash "$BOOTSTRAP" --release-tag v0.1.6 --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'update bootstrap exits 0'; else fail 'update bootstrap exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'release v0.1.6'
assert_output_contains 'checksum verified'
assert_output_contains 'existing installation detected'
assert_output_contains 'selecting install.sh update'
assert_output_contains "persistent installer replaced atomically: $PERSISTENT_INSTALLER"
assert_output_contains "persistent installer already current: $PERSISTENT_INSTALLER"
assert_output_contains 'bootstrap complete for release v0.1.6'
assert_file_contains "$PLUGIN_FILE" 'release marker: release-marker-v0.1.6'
assert_sha_unchanged "$CONFIG_FILE" "$CONFIG_SHA"
assert_file "$PERSISTENT_INSTALLER"
assert_executable "$PERSISTENT_INSTALLER"
assert_owner_mode "$PERSISTENT_INSTALLER" 'root:root 755'
assert_files_equal "$PERSISTENT_INSTALLER" "$V016_TREE/install.sh"
assert_file_contains "$PERSISTENT_INSTALLER" 'bootstrap installer marker: v0.1.6'
if [[ $(file_sha "$PERSISTENT_INSTALLER") != "$PERSISTENT_SHA" ]]; then pass 'persistent installer content changed for the new tag'; else fail 'persistent installer content changed for the new tag'; fi
assert_no_persistent_leftovers
assert_file_contains "$MANIFEST" "$PERSISTENT_INSTALLER"
if [[ $(grep -cxF -- "$PERSISTENT_INSTALLER" "$MANIFEST") == 1 ]]; then
    pass 'update bootstrap keeps a single persistent installer manifest entry'
else
    fail 'update bootstrap keeps a single persistent installer manifest entry' "$(cat "$MANIFEST" 2>/dev/null)"
fi
api_after=$(grep -cF "$API_LATEST" "$SERVER_LOG" 2>/dev/null || true)
if [[ $api_before == "$api_after" ]]; then pass 'pinned tag made no API request'; else fail 'pinned tag made no API request' "$api_before -> $api_after"; fi
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after bootstrap update'; else fail 'status green after bootstrap update' "rc=$RC output=$OUTPUT"; fi

printf '== bootstrap probe: unsafe archive entries rejected before extraction ==\n'
PLUGIN_SHA=$(file_sha "$PLUGIN_FILE")
RULES_SHA=$(file_sha "$RULES_FILE")
CONFIG_SHA=$(file_sha "$CONFIG_FILE")
PERSISTENT_SHA=$(file_sha "$PERSISTENT_INSTALLER")
RESTARTS_BEFORE=$(wc -l <"$RESTART_MARKER")

for unsafe in symlink traverse; do
    invoke bash "$BOOTSTRAP" --release-tag v0.1.5 --skip-deps --restart-cmd "$RESTART_STUB" \
        --release-download-base "$BASE/$unsafe"
    if ((RC == 1)); then pass "unsafe archive ($unsafe) rejected"; else fail "unsafe archive ($unsafe) rejected" "rc=$RC output=$OUTPUT"; fi
    assert_output_contains 'refusing to extract'
    assert_output_contains 'archive verification failed'
    assert_output_contains 'no installation files were modified'
    assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"
    assert_sha_unchanged "$RULES_FILE" "$RULES_SHA"
    assert_sha_unchanged "$CONFIG_FILE" "$CONFIG_SHA"
    assert_sha_unchanged "$PERSISTENT_INSTALLER" "$PERSISTENT_SHA"
done
assert_absent "$EXEC_SENTINEL"
assert_absent "$WORK_DIR/escape-target/pwned.txt"
RESTARTS_AFTER=$(wc -l <"$RESTART_MARKER")
if [[ $RESTARTS_BEFORE == "$RESTARTS_AFTER" ]]; then pass 'unsafe archives did not reach the restart step'; else fail 'unsafe archives did not reach the restart step' "$RESTARTS_BEFORE -> $RESTARTS_AFTER"; fi

printf '== bootstrap probe: checksum mismatch leaves existing installation untouched ==\n'
PLUGIN_SHA=$(file_sha "$PLUGIN_FILE")
RULES_SHA=$(file_sha "$RULES_FILE")
CONFIG_SHA=$(file_sha "$CONFIG_FILE")
PERSISTENT_SHA=$(file_sha "$PERSISTENT_INSTALLER")
RESTARTS_BEFORE=$(wc -l <"$RESTART_MARKER")
invoke bash "$BOOTSTRAP" --release-tag v0.1.5 --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-download-base "$BASE/bad"
if ((RC == 1)); then pass 'checksum mismatch aborts update'; else fail 'checksum mismatch aborts update' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'checksum verification failed'
assert_output_contains 'no installation files were modified'
assert_absent "$EXEC_SENTINEL"
assert_sha_unchanged "$PLUGIN_FILE" "$PLUGIN_SHA"
assert_sha_unchanged "$RULES_FILE" "$RULES_SHA"
assert_sha_unchanged "$CONFIG_FILE" "$CONFIG_SHA"
assert_sha_unchanged "$PERSISTENT_INSTALLER" "$PERSISTENT_SHA"
RESTARTS_AFTER=$(wc -l <"$RESTART_MARKER")
if [[ $RESTARTS_BEFORE == "$RESTARTS_AFTER" ]]; then pass 'checksum mismatch did not reach the restart step'; else fail 'checksum mismatch did not reach the restart step' "$RESTARTS_BEFORE -> $RESTARTS_AFTER"; fi
assert_no_persistent_leftovers

printf '== bootstrap probe: update with the persistent copy initially absent creates it ==\n'
rm -f -- "$PERSISTENT_INSTALLER"
assert_absent "$PERSISTENT_INSTALLER"
# Simulate a legacy install whose manifest has no persistent installer entry.
grep -vxF -- "$PERSISTENT_INSTALLER" "$MANIFEST" >"$WORK_DIR/manifest.legacy" || true
install -m 0640 -o root -g pmg-smtp-filter "$WORK_DIR/manifest.legacy" "$MANIFEST"
if [[ -f $MANIFEST ]] && ! grep -qxF -- "$PERSISTENT_INSTALLER" "$MANIFEST"; then
    pass 'legacy manifest lacks the persistent installer entry'
else
    fail 'legacy manifest lacks the persistent installer entry' "$(cat "$MANIFEST" 2>/dev/null)"
fi
invoke bash "$BOOTSTRAP" --release-tag v0.1.6 --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'update with absent persistent copy exits 0'; else fail 'update with absent persistent copy exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'existing installation detected'
assert_output_contains 'selecting install.sh update'
assert_file "$PERSISTENT_INSTALLER"
assert_executable "$PERSISTENT_INSTALLER"
assert_owner_mode "$PERSISTENT_INSTALLER" 'root:root 755'
assert_files_equal "$PERSISTENT_INSTALLER" "$V016_TREE/install.sh"
assert_file_contains "$MANIFEST" "$PERSISTENT_INSTALLER"
if [[ $(grep -cxF -- "$PERSISTENT_INSTALLER" "$MANIFEST") == 1 ]]; then
    pass 'update bootstrap records the persistent installer once in a legacy manifest'
else
    fail 'update bootstrap records the persistent installer once in a legacy manifest' "$(cat "$MANIFEST" 2>/dev/null)"
fi
assert_no_persistent_leftovers

printf '== bootstrap probe: self-overwrite from the persistent path is atomic ==\n'
cp "$BOOTSTRAP" "$PERSISTENT_INSTALLER"
chown root:root "$PERSISTENT_INSTALLER"
chmod 0755 "$PERSISTENT_INSTALLER"
invoke "$PERSISTENT_INSTALLER" --release-tag v0.1.6 --skip-deps --restart-cmd "$RESTART_STUB" \
    --release-download-base "$BASE/download"
if ((RC == 0)); then pass 'bootstrap running from the persistent path exits 0'; else fail 'bootstrap running from the persistent path exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'bootstrap complete for release v0.1.6'
assert_files_equal "$PERSISTENT_INSTALLER" "$V016_TREE/install.sh"
if bash -n "$PERSISTENT_INSTALLER"; then pass 'persistent installer valid after self-overwrite'; else fail 'persistent installer valid after self-overwrite'; fi
assert_owner_mode "$PERSISTENT_INSTALLER" 'root:root 755'
assert_no_persistent_leftovers

printf '== bootstrap probe: persistent installer replacement function replaces and skips ==\n'
BOOTSTRAP_FUNCS="$WORK_DIR/bootstrap-functions.sh"
awk '$0 != "main \"$@\"" { print }' "$BOOTSTRAP" >"$BOOTSTRAP_FUNCS"
REPLACE_DIR="$WORK_DIR/replace-check"
mkdir -p "$REPLACE_DIR"
REPLACE_TARGET="$REPLACE_DIR/pmg-ai-classifier"
REPLACE_SOURCE="$REPLACE_DIR/new-installer.sh"
printf '#!/usr/bin/env bash\n# old installed persistent installer\n' >"$REPLACE_TARGET"
chown root:root "$REPLACE_TARGET"
chmod 0755 "$REPLACE_TARGET"
cp "$BOOTSTRAP" "$REPLACE_SOURCE"
printf '\n# replacement probe marker\n' >>"$REPLACE_SOURCE"
# shellcheck disable=SC1090,SC2016 # Sourced from a generated copy without the final main call.
invoke bash -c '
    set -euo pipefail
    source "$1"
    shift
    replace_persistent_installer "$1" "$2"
' _ "$BOOTSTRAP_FUNCS" "$REPLACE_TARGET" "$REPLACE_SOURCE"
if ((RC == 0)); then pass 'bootstrap replacement function replaces differing content'; else fail 'bootstrap replacement function replaces differing content' "rc=$RC output=$OUTPUT"; fi
assert_output_contains "persistent installer replaced atomically: $REPLACE_TARGET"
assert_files_equal "$REPLACE_TARGET" "$REPLACE_SOURCE"
assert_owner_mode "$REPLACE_TARGET" 'root:root 755'
before_inode=$(stat -c '%i' -- "$REPLACE_TARGET")
# shellcheck disable=SC1090,SC2016 # Sourced from a generated copy without the final main call.
invoke bash -c '
    set -euo pipefail
    source "$1"
    shift
    replace_persistent_installer "$1" "$2"
' _ "$BOOTSTRAP_FUNCS" "$REPLACE_TARGET" "$REPLACE_SOURCE"
if ((RC == 0)); then pass 'bootstrap replacement function skips identical content'; else fail 'bootstrap replacement function skips identical content' "rc=$RC output=$OUTPUT"; fi
assert_output_contains "persistent installer already current: $REPLACE_TARGET"
after_inode=$(stat -c '%i' -- "$REPLACE_TARGET")
if [[ $before_inode == "$after_inode" ]]; then pass 'skipped replacement leaves the installed inode unchanged'; else fail 'skipped replacement leaves the installed inode unchanged' "$before_inode -> $after_inode"; fi
if find "$REPLACE_DIR" -maxdepth 1 -name '.pmg-ai-classifier.*' -print -quit 2>/dev/null | grep -q .; then
    fail 'bootstrap replacement leaves no staging temp files'
else
    pass 'bootstrap replacement leaves no staging temp files'
fi

printf '== bootstrap probe: tokenless source audit and temp cleanup ==\n'
if grep -Eq 'GITHUB_TOKEN|GH_TOKEN|Authorization' "$BOOTSTRAP"; then
    fail 'bootstrap never reads or sends a token'
else
    pass 'bootstrap never reads or sends a token'
fi
assert_tokenless_requests
leftovers=$(find /tmp -maxdepth 1 -name 'pmg-ai-classifier-bootstrap.*' 2>/dev/null)
if [[ -z $leftovers ]]; then pass 'bootstrap temp directories cleaned up'; else fail 'bootstrap temp directories cleaned up' "$leftovers"; fi

printf '== bootstrap probe: final teardown ==\n'
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'final uninstall exits 0'; else fail 'final uninstall exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains "removed $PERSISTENT_INSTALLER"
assert_absent "$PERSISTENT_INSTALLER"
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent "$PLUGIN_SUBDIR"
assert_absent "$LOGROTATE_FILE"
assert_absent "$STATE_DIR"

printf '== bootstrap probe summary: %d passed, %d failed ==\n' "$PASS_COUNT" "$FAIL_COUNT"
if ((FAIL_COUNT > 0)); then
    exit 1
fi
exit 0
