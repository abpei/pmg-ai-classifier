#!/usr/bin/env bash
# Exercises install, update, uninstall and status of install.sh inside the P0 sandbox.
# The probe owns the container's real install paths, removes everything it installs and
# refuses to run unless the repo is mounted at /workspace, so it cannot touch a PMG node.
set -uo pipefail

REPO_ROOT=${REPO_ROOT:-/workspace}
INSTALLER="$REPO_ROOT/install.sh"
RUNTIME_USER='pmg-smtp-filter'

CONFIG_DIR='/etc/pmg-ai-classifier'
CONFIG_FILE="$CONFIG_DIR/config.json"
RULES_FILE='/etc/mail/spamassassin/10-pmg-ai-classifier.cf'
PLUGIN_FILE='/usr/share/perl5/PMG/AIClassifier.pm'
LOGROTATE_FILE='/etc/logrotate.d/pmg-ai-classifier'
LOG_FILE='/var/log/pmg-ai-classifier.log'
STATE_DIR='/var/lib/pmg-ai-classifier'

PASS_COUNT=0
FAIL_COUNT=0
WORK_DIR=$(mktemp -d /tmp/pmgai-installer-probe.XXXXXX)
SOURCE_DIR="$WORK_DIR/source"
KEY_FILE="$WORK_DIR/openrouter.key"
RESTART_STUB="$WORK_DIR/restart-stub.sh"
RESTART_MARKER="$WORK_DIR/restart.marker"
SHIM_DIR="$WORK_DIR/shim"
REAL_PERL=''

# Synthetic key: obviously not a credential, used only to prove it is stored and not printed.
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

# Asserts that a path is a directory.
assert_dir() {
    if [[ -d $1 ]]; then pass "directory exists: $1"; else fail "expected directory: $1"; fi
}

# Asserts that a path does not exist.
assert_absent() {
    if [[ ! -e $1 && ! -L $1 ]]; then pass "absent: $1"; else fail "expected absent: $1"; fi
}

# Asserts exact owner:group and mode, as reported by stat.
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
    local needle=$1
    if [[ $OUTPUT == *"$needle"* ]]; then
        pass "output contains: $needle"
    else
        fail "output missing: $needle" "captured: $OUTPUT"
    fi
}

# Asserts that captured output does not contain a literal string.
assert_output_lacks() {
    local needle=$1
    if [[ $OUTPUT != *"$needle"* ]]; then
        pass "output does not contain: $needle"
    else
        fail "output unexpectedly contains: $needle"
    fi
}

# Asserts a file contains a literal string.
assert_file_contains() {
    local path=$1 needle=$2
    if grep -qF -- "$needle" "$path" 2>/dev/null; then
        pass "$path contains: $needle"
    else
        fail "$path missing: $needle"
    fi
}

# Asserts the runtime identity can read a file.
assert_runtime_read() {
    if runuser -u "$RUNTIME_USER" -- cat -- "$1" >/dev/null 2>&1; then
        pass "runtime can read $1"
    else
        fail "runtime cannot read $1"
    fi
}

# Rewrites openrouter_url in the installed config, keeping the existing owner and mode.
set_config_url() {
    local url=$1
    # shellcheck disable=SC2016 # Perl code is intentionally literal, not shell expanded.
    if perl -MJSON::PP -e '
        my ($path, $url) = @ARGV;
        open(my $in, q{<}, $path) or exit 1;
        local $/;
        my $data = decode_json(<$in>);
        close($in);
        $data->{openrouter_url} = $url;
        open(my $out, q{>}, $path) or exit 1;
        print {$out} encode_json($data), qq{\n};
        close($out) or exit 1;
    ' -- "$CONFIG_FILE" "$url"; then
        pass "config openrouter_url set to $url"
    else
        fail "config openrouter_url set to $url"
    fi
}

# Removes everything this probe installed and deletes its scratch tree.
# shellcheck disable=SC2317 # Invoked by the EXIT trap.
cleanup() {
    bash "$INSTALLER" uninstall >/dev/null 2>&1 || true
    rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE"
    rm -rf -- "$CONFIG_DIR" "$STATE_DIR" /usr/share/perl5/PMG/AIClassifier
    rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

# Fails fast when the probe is pointed at anything other than the mounted sandbox workspace.
if [[ ! -f $INSTALLER || ! -d $REPO_ROOT/sandbox ]]; then
    printf 'FAIL installer probe must run inside the P0 sandbox with the repo at %s\n' "$REPO_ROOT"
    exit 1
fi

# Refuses to run on a real systemd host: this probe rewrites system install paths.
if [[ -d /run/systemd/system ]]; then
    printf 'FAIL installer probe must not run on a systemd host (use the P0 sandbox)\n'
    exit 1
fi

# Builds a release-shaped source tree: a clean-room stub entry plugin, the real
# Config and Evidence modules, and the shipped rules, config template and logrotate files.
mkdir -p "$SOURCE_DIR/lib/PMG/AIClassifier" "$SOURCE_DIR/etc/logrotate.d"
cp "$REPO_ROOT/lib/PMG/AIClassifier/Config.pm" "$SOURCE_DIR/lib/PMG/AIClassifier/Config.pm"
cp "$REPO_ROOT/lib/PMG/AIClassifier/Evidence.pm" "$SOURCE_DIR/lib/PMG/AIClassifier/Evidence.pm"
cat >"$SOURCE_DIR/lib/PMG/AIClassifier.pm" <<'STUB'
package PMG::AIClassifier;

# Probe stub: a minimal Mail::SpamAssassin::Plugin subclass so lint proves the
# installed module can actually be instantiated from the Perl include path.
use strict;
use warnings;

use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);
our $VERSION = '0.1.0';

sub new {
    my ($class, $mailsa) = @_;
    my $self = $class->SUPER::new($mailsa);
    bless($self, $class);
    return $self;
}

1;
STUB
cat >"$SOURCE_DIR/etc/10-pmg-ai-classifier.cf" <<'STUB'
loadplugin PMG::AIClassifier

header PMG_AI_SPAM_LOW Subject =~ /^$/
score PMG_AI_SPAM_LOW 1.0
header PMG_AI_SPAM_HIGH Subject =~ /^$/
score PMG_AI_SPAM_HIGH 4.0
STUB
cp "$REPO_ROOT/etc/config.json.example" "$SOURCE_DIR/etc/config.json.example"
cp "$REPO_ROOT/etc/logrotate.d/pmg-ai-classifier" "$SOURCE_DIR/etc/logrotate.d/pmg-ai-classifier"

printf '%s\n' "$TEST_KEY" >"$KEY_FILE"
chmod 0600 "$KEY_FILE"

cat >"$RESTART_STUB" <<STUB
#!/usr/bin/env bash
# Probe restart stub: records that the installer reached the restart step.
printf 'restart\n' >>'$RESTART_MARKER'
exit 0
STUB
chmod 0755 "$RESTART_STUB"

# Builds a Perl shim that fails only when the module gate requests one named module. This is how
# the probe proves a host without the HTTPS driver or its TLS backend is refused, even though the
# sandbox image ships both modules. Every other Perl call is passed through to the real binary.
REAL_PERL=$(command -v perl)
mkdir -p "$SHIM_DIR"
cat >"$SHIM_DIR/perl" <<SHIM
#!/usr/bin/env bash
# Probe shim: refuses the blocked module so the installer module gate must fail.
for arg in "\$@"; do
    if [[ \$arg == "-M\${PMGAI_SHIM_BLOCK_MODULE:-}" ]]; then
        exit 1
    fi
done
exec "$REAL_PERL" "\$@"
SHIM
chmod 0755 "$SHIM_DIR/perl"

# Starts from a clean container state; leftovers from earlier runs must not mask failures.
rm -f -- "$CONFIG_FILE" "$RULES_FILE" "$PLUGIN_FILE" "$LOGROTATE_FILE" "$LOG_FILE"
rm -rf -- "$CONFIG_DIR" "$STATE_DIR" /usr/share/perl5/PMG/AIClassifier

printf '== installer probe: help and dry run ==\n'
invoke bash "$INSTALLER" --help
if ((RC == 0)); then pass 'help exits 0'; else fail 'help exits 0' "rc=$RC"; fi
for word in install update uninstall status --dry-run; do
    assert_output_contains "$word"
done

invoke bash "$INSTALLER" install --dry-run --skip-deps --source-root "$SOURCE_DIR" --non-interactive
if ((RC == 0)); then pass 'dry-run install exits 0'; else fail 'dry-run install exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains '[dry-run]'
assert_output_contains 'LWP::Protocol::https'
assert_output_contains 'IO::Socket::SSL'
assert_absent "$RULES_FILE"
assert_absent "$CONFIG_FILE"
assert_absent "$PLUGIN_FILE"

printf '== installer probe: guards ==\n'
invoke bash "$INSTALLER" update --skip-deps --source-root "$SOURCE_DIR"
if ((RC == 1)); then pass 'update without install fails'; else fail 'update without install fails' "rc=$RC"; fi
assert_output_contains 'no installation found'

invoke bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --non-interactive --restart-cmd "$RESTART_STUB"
if ((RC == 1)); then pass 'install without key fails'; else fail 'install without key fails' "rc=$RC"; fi
assert_output_contains 'no API key supplied'
assert_absent "$RULES_FILE"
assert_absent "$CONFIG_FILE"

printf '== installer probe: package set names the HTTPS backend ==\n'
if grep -qE '^PACKAGES=\(.*libio-socket-ssl-perl' "$INSTALLER"; then
    pass 'installer PACKAGES names libio-socket-ssl-perl'
else
    fail 'installer PACKAGES names libio-socket-ssl-perl'
fi
assert_file_contains "$REPO_ROOT/docs/install.md" 'libio-socket-ssl-perl'

printf '== installer probe: S1 module gate refuses a missing HTTPS module ==\n'
for module in LWP::Protocol::https IO::Socket::SSL; do
    invoke env PATH="$SHIM_DIR:$PATH" PMGAI_SHIM_BLOCK_MODULE="$module" \
        bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB"
    if ((RC == 1)); then
        pass "install fails when $module is absent"
    else
        fail "install fails when $module is absent" "rc=$RC output=$OUTPUT"
    fi
    assert_output_contains 'required Perl modules are not loadable'
    assert_output_contains 'libio-socket-ssl-perl'
done
assert_absent "$RULES_FILE"
assert_absent "$CONFIG_FILE"
assert_absent "$PLUGIN_FILE"

printf '== installer probe: install ==\n'
invoke bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'install exits 0'; else fail 'install exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_lacks "$TEST_KEY"
assert_output_contains 'ownership verified'
assert_output_contains 'Perl modules load: LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes'
assert_output_contains 'lint passed'
assert_output_contains 'restart command completed'

assert_file "$PLUGIN_FILE"
assert_file '/usr/share/perl5/PMG/AIClassifier/Config.pm'
assert_file '/usr/share/perl5/PMG/AIClassifier/Evidence.pm'
assert_file "$SOURCE_DIR/etc/10-pmg-ai-classifier.cf"
assert_file "$RULES_FILE"
assert_file "$CONFIG_FILE"
assert_file "$LOG_FILE"
assert_file "$LOGROTATE_FILE"
assert_dir "$STATE_DIR"
assert_file "$RESTART_MARKER"

assert_owner_mode "$CONFIG_FILE" 'root:pmg-smtp-filter 640'
assert_owner_mode "$LOG_FILE" 'root:pmg-smtp-filter 660'
assert_owner_mode "$STATE_DIR" 'root:pmg-smtp-filter 750'
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"
assert_runtime_read "$CONFIG_FILE"

# Opens the log for append as the runtime identity; writes nothing.
# shellcheck disable=SC2016 # Perl code is intentionally literal, not shell expanded.
if runuser -u "$RUNTIME_USER" -- perl -e 'open(my $fh, q{>>}, $ARGV[0]) or exit 1; close($fh) or exit 1;' -- "$LOG_FILE"; then
    pass 'runtime can append to log'
else
    fail 'runtime can append to log'
fi

invoke spamassassin --lint --siteconfigpath=/etc/mail/spamassassin
if ((RC == 0)); then pass 'spamassassin --lint clean after install'; else fail 'spamassassin --lint clean after install' "rc=$RC"; fi

invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status all green after install'; else fail 'status all green after install' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'status: all checks passed'
assert_output_contains 'breaker'
assert_output_contains 'modules'
assert_output_contains 'LWP::Protocol::https'
assert_output_contains 'IO::Socket::SSL'
if [[ $OUTPUT != *'FAIL'* ]]; then pass 'status has no FAIL rows'; else fail 'status has no FAIL rows' "$OUTPUT"; fi

printf '== installer probe: S1 status reports a missing HTTPS module ==\n'
invoke env PATH="$SHIM_DIR:$PATH" PMGAI_SHIM_BLOCK_MODULE='LWP::Protocol::https' bash "$INSTALLER" status
if ((RC == 1)); then pass 'status fails when the HTTPS driver is absent'; else fail 'status fails when the HTTPS driver is absent' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'missing Perl modules'
assert_output_contains 'libio-socket-ssl-perl'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green again with the real HTTPS modules'; else fail 'status green again with the real HTTPS modules' "rc=$RC output=$OUTPUT"; fi

printf '== installer probe: S2 plain HTTP status WARN and update warning ==\n'
set_config_url 'http://203.0.113.10/api/v1/chat/completions'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status exits 0 with a plain HTTP endpoint'; else fail 'status exits 0 with a plain HTTP endpoint' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'transport'
assert_output_contains 'WARN'
assert_output_contains 'plain HTTP endpoint: the API key and mail evidence are sent unencrypted'
if [[ $OUTPUT != *'FAIL'* ]]; then pass 'plain HTTP status has no FAIL rows'; else fail 'plain HTTP status has no FAIL rows' "$OUTPUT"; fi

invoke bash "$INSTALLER" update --skip-deps --source-root "$SOURCE_DIR" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'update exits 0 with a plain HTTP endpoint'; else fail 'update exits 0 with a plain HTTP endpoint' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'openrouter_url uses plain HTTP: the API key and mail evidence will be sent unencrypted'
assert_output_contains 'fix: set openrouter_url to an https:// endpoint'

set_config_url 'https://openrouter.ai/api/v1/chat/completions'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after restoring the https endpoint'; else fail 'status green after restoring the https endpoint' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'https endpoint configured'

printf '== installer probe: idempotent reinstall ==\n'
invoke bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'second install exits 0'; else fail 'second install exits 0' "rc=$RC"; fi
assert_output_contains 'keeping existing configuration'
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"

printf '== installer probe: update ==\n'
printf '# probe update marker\n' >>"$SOURCE_DIR/lib/PMG/AIClassifier.pm"
invoke bash "$INSTALLER" update --skip-deps --source-root "$SOURCE_DIR" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'update exits 0'; else fail 'update exits 0' "rc=$RC output=$OUTPUT"; fi
assert_file_contains "$PLUGIN_FILE" 'probe update marker'
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"

printf '== installer probe: silent plugin load warning is fatal ==\n'
cp "$SOURCE_DIR/lib/PMG/AIClassifier.pm" "$WORK_DIR/good-plugin.pm"
cat >"$SOURCE_DIR/lib/PMG/AIClassifier.pm" <<'STUB'
package PMG::AIClassifier;

# Probe stub that is deliberately not a SpamAssassin plugin: lint exits 0 but warns.
our $VERSION = '0.1.0';

1;
STUB
invoke bash "$INSTALLER" update --skip-deps --source-root "$SOURCE_DIR" --restart-cmd "$RESTART_STUB"
if ((RC == 1)); then pass 'update fails on plugin load warning'; else fail 'update fails on plugin load warning' "rc=$RC"; fi
assert_output_contains 'did not load the plugin cleanly'
assert_file_contains "$PLUGIN_FILE" 'probe update marker'
cp "$WORK_DIR/good-plugin.pm" "$SOURCE_DIR/lib/PMG/AIClassifier.pm"
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after plugin rollback'; else fail 'status green after plugin rollback' "rc=$RC output=$OUTPUT"; fi

printf '== installer probe: lint failure rolls back ==\n'
cp "$SOURCE_DIR/etc/10-pmg-ai-classifier.cf" "$WORK_DIR/good-rules.cf"
printf 'this is not a spamassassin directive\n' >"$SOURCE_DIR/etc/10-pmg-ai-classifier.cf"
invoke bash "$INSTALLER" update --skip-deps --source-root "$SOURCE_DIR" --restart-cmd "$RESTART_STUB"
if ((RC == 1)); then pass 'update with broken rules fails'; else fail 'update with broken rules fails' "rc=$RC"; fi
assert_output_contains 'lint gate failed'
assert_file_contains "$RULES_FILE" 'PMG_AI_SPAM_LOW'
cp "$WORK_DIR/good-rules.cf" "$SOURCE_DIR/etc/10-pmg-ai-classifier.cf"
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after rollback'; else fail 'status green after rollback' "rc=$RC output=$OUTPUT"; fi

printf '== installer probe: ownership regression is detected ==\n'
chown root:root "$CONFIG_FILE"
chmod 0640 "$CONFIG_FILE"
invoke bash "$INSTALLER" status
if ((RC == 1)); then pass 'status catches unreadable config'; else fail 'status catches unreadable config' "rc=$RC"; fi
assert_output_contains 'not readable by pmg-smtp-filter'
assert_output_contains "chown root:pmg-smtp-filter"

invoke bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'reinstall repairs ownership'; else fail 'reinstall repairs ownership' "rc=$RC output=$OUTPUT"; fi
assert_owner_mode "$CONFIG_FILE" 'root:pmg-smtp-filter 640'

printf '== installer probe: S5 rules and plugin ownership regression is detected ==\n'
chmod 0664 "$RULES_FILE"
chmod 0664 "$PLUGIN_FILE"
invoke bash "$INSTALLER" status
if ((RC == 1)); then pass 'status catches writable rules and plugin files'; else fail 'status catches writable rules and plugin files' "rc=$RC output=$OUTPUT"; fi
if [[ $OUTPUT == *'plugin'*'FAIL'*'wrong ownership or mode'* ]]; then pass 'status flags plugin module ownership'; else fail 'status flags plugin module ownership' "$OUTPUT"; fi
if [[ $OUTPUT == *'rules'*'FAIL'*'wrong ownership'* ]]; then pass 'status flags rules file ownership'; else fail 'status flags rules file ownership' "$OUTPUT"; fi
assert_output_contains 'chmod 0644'

invoke bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-file "$KEY_FILE" --restart-cmd "$RESTART_STUB"
if ((RC == 0)); then pass 'reinstall repairs rules and plugin ownership'; else fail 'reinstall repairs rules and plugin ownership' "rc=$RC output=$OUTPUT"; fi
assert_owner_mode "$RULES_FILE" 'root:root 644'
assert_owner_mode "$PLUGIN_FILE" 'root:root 644'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after rules and plugin repair'; else fail 'status green after rules and plugin repair' "rc=$RC output=$OUTPUT"; fi

printf '== installer probe: dry-run uninstall changes nothing ==\n'
invoke bash "$INSTALLER" uninstall --dry-run
if ((RC == 0)); then pass 'dry-run uninstall exits 0'; else fail 'dry-run uninstall exits 0' "rc=$RC"; fi
assert_output_contains '[dry-run] remove'
assert_file "$RULES_FILE"
assert_file "$CONFIG_FILE"

printf '== installer probe: uninstall ==\n'
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'uninstall exits 0'; else fail 'uninstall exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_contains 'configuration kept'
assert_absent "$RULES_FILE"
assert_absent "$PLUGIN_FILE"
assert_absent '/usr/share/perl5/PMG/AIClassifier/Config.pm'
assert_absent '/usr/share/perl5/PMG/AIClassifier/Evidence.pm'
assert_absent '/usr/share/perl5/PMG/AIClassifier'
assert_absent "$LOGROTATE_FILE"
assert_absent "$STATE_DIR"
assert_file "$CONFIG_FILE"
assert_file "$LOG_FILE"

broken=$(find /usr/share/perl5/PMG /etc/mail/spamassassin /etc/logrotate.d -maxdepth 3 -type l -xtype l -user root 2>/dev/null)
if [[ -z $broken ]]; then pass 'no residual root-owned broken symlinks'; else fail 'no residual root-owned broken symlinks' "$broken"; fi

invoke bash "$INSTALLER" status
if ((RC == 1)); then pass 'status non-zero when not installed'; else fail 'status non-zero when not installed' "rc=$RC"; fi
if [[ $OUTPUT == *'plugin'*'absent'* ]]; then pass 'status reports plugin absent'; else fail 'status reports plugin absent' "$OUTPUT"; fi
if [[ $OUTPUT == *'rules'*'absent'* ]]; then pass 'status reports rules absent'; else fail 'status reports rules absent' "$OUTPUT"; fi
if [[ $OUTPUT == *'logrotate'*'absent'* ]]; then pass 'status reports logrotate absent'; else fail 'status reports logrotate absent' "$OUTPUT"; fi
assert_output_contains 'config'

printf '== installer probe: uninstall is idempotent ==\n'
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'second uninstall exits 0'; else fail 'second uninstall exits 0' "rc=$RC"; fi
assert_output_contains 'nothing to remove'

printf '== installer probe: API key via stdin ==\n'
rm -f -- "$CONFIG_FILE"
OUTPUT=$(printf '%s\n' "$TEST_KEY" | bash "$INSTALLER" install --skip-deps --source-root "$SOURCE_DIR" --api-key-stdin --restart-cmd "$RESTART_STUB" 2>&1)
RC=$?
if ((RC == 0)); then pass 'install with --api-key-stdin exits 0'; else fail 'install with --api-key-stdin exits 0' "rc=$RC output=$OUTPUT"; fi
assert_output_lacks "$TEST_KEY"
assert_file_contains "$CONFIG_FILE" "$TEST_KEY"
assert_owner_mode "$CONFIG_FILE" 'root:pmg-smtp-filter 640'
invoke bash "$INSTALLER" status
if ((RC == 0)); then pass 'status green after stdin install'; else fail 'status green after stdin install' "rc=$RC output=$OUTPUT"; fi
invoke bash "$INSTALLER" uninstall
if ((RC == 0)); then pass 'final uninstall exits 0'; else fail 'final uninstall exits 0' "rc=$RC"; fi

printf '== installer probe summary: %d passed, %d failed ==\n' "$PASS_COUNT" "$FAIL_COUNT"
if ((FAIL_COUNT > 0)); then
    exit 1
fi
exit 0
