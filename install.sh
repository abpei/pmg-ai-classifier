#!/usr/bin/env bash
# Installs, updates, removes and inspects the pmg-ai-classifier SpamAssassin plugin.
# Every mutating step is verified, because a silent permission mistake would make the
# classifier fail open without a single log line: verification is part of the product.
set -euo pipefail

VERSION='0.1.5'
PROGRAM='install.sh'
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-}")" >/dev/null 2>&1 && pwd -P)

# Paths verified in docs/verification.md (P0). Do not move the rules file: the 10-
# prefix is what lets PMG Spam Detector custom scores win over these defaults.
PLUGIN_LIB_DIR='/usr/share/perl5'
PLUGIN_TARGET_DIR="$PLUGIN_LIB_DIR/PMG"
RULES_DIR='/etc/mail/spamassassin'
RULES_FILE="$RULES_DIR/10-pmg-ai-classifier.cf"
CONFIG_DIR='/etc/pmg-ai-classifier'
CONFIG_FILE="$CONFIG_DIR/config.json"
LOG_FILE_DEFAULT='/var/log/pmg-ai-classifier.log'
STATE_DIR='/var/lib/pmg-ai-classifier'
MANIFEST="$STATE_DIR/installed-files.txt"
BACKUP_DIR="$STATE_DIR/backup"
LOGROTATE_FILE='/etc/logrotate.d/pmg-ai-classifier'
# Persistent copy of this installer that the bootstrap installs and update replaces atomically.
PERSISTENT_INSTALLER_DEFAULT='/usr/local/sbin/pmg-ai-classifier'
RUNTIME_USER='pmg-smtp-filter'
RUNTIME_GROUP='pmg-smtp-filter'
SERVICE_UNIT='pmg-smtp-filter'

# SpamAssassin packaging. On a Proxmox Mail Gateway node the proxmox-spamassassin package provides
# /usr/bin/spamassassin and pmg-smtp-filter is the consumer that runs it. The Debian spamassassin
# package ships that same path, so installing it there makes dpkg refuse the transaction and can
# leave both packages half-configured with no CLI at all. The host is therefore classified before
# any package is installed, and PMG's own SpamAssassin is never replaced here.
PMG_SPAMASSASSIN_PACKAGE='proxmox-spamassassin'
DEBIAN_SPAMASSASSIN_PACKAGE='spamassassin'
# Set to 1 by detect_pmg_host when the host is a PMG node; PMG_HOST_REASON names the evidence.
PMG_HOST=0
PMG_HOST_REASON=''
# Resolved host CLI and the version line it reports; filled in by spamassassin_cli_resolve.
SPAMASSASSIN_CLI=''
SPAMASSASSIN_CLI_VERSION=''

# Debian package set recorded from the P0 sandbox. Time::HiRes ships with perl, so
# libtime-hires-perl is deliberately absent; modules are verified after installation.
# liblwp-protocol-https-perl and libio-socket-ssl-perl are explicit because --no-install-recommends
# can otherwise omit the HTTPS driver and its TLS backend, leaving every production call failing open.
# Debian 'spamassassin' is deliberately not here: it is the conditional package in
# CONDITIONAL_PACKAGES, added only on a non-PMG Debian host. A PMG node already has its own
# SpamAssassin owning /usr/bin/spamassassin, and lint must run that binary, not a second one.
# PACKAGES, CONDITIONAL_PACKAGES, the module gate hint, the CLI fix hints and docs/install.md must
# name the same set.
PACKAGES=(libwww-perl liblwp-protocol-https-perl libio-socket-ssl-perl libjson-pp-perl logrotate)

# Packages installed only when no Proxmox Mail Gateway owns the SpamAssassin CLI.
CONDITIONAL_PACKAGES=("$DEBIAN_SPAMASSASSIN_PACKAGE")

# Release distribution (P2b). The release workflow publishes a node-facing zip assembled from
# the installer's explicit allowlist plus sha256sums.txt; both are fetched without any GitHub token.
GITHUB_REPO_SLUG='abpei/pmg-ai-classifier'
RELEASE_API_URL_DEFAULT="https://api.github.com/repos/$GITHUB_REPO_SLUG/releases/latest"
RELEASE_DOWNLOAD_BASE_DEFAULT="https://github.com/$GITHUB_REPO_SLUG/releases/download"
CHECKSUM_ASSET_NAME='sha256sums.txt'
# unzip is installer-only, needed to unpack the release zip; it is not a plugin runtime dep.
RELEASE_PACKAGES=(unzip)

# Defaults for command line state.
COMMAND=''
DRY_RUN=0
SKIP_DEPS=0
NON_INTERACTIVE=0
API_KEY_FILE=''
API_KEY_STDIN=0
SOURCE_ROOT=$SCRIPT_DIR
SOURCE_ROOT_SET=0
RESTART_CMD=''

# Release fetch state; RELEASE_TAG empty means "resolve the latest release".
FROM_RELEASE=0
RELEASE_TAG=''
RELEASE_API_URL=$RELEASE_API_URL_DEFAULT
RELEASE_DOWNLOAD_BASE=$RELEASE_DOWNLOAD_BASE_DEFAULT
RELEASE_URL_OVERRIDDEN=0
RELEASE_ROOT=''
RELEASE_WORK_DIR=''
RELEASE_ASSET_NAME=''
RELEASE_ASSET_SHA256=''

# Files, directories and backups touched by the current install, used for rollback.
INSTALLED=()
BACKED_UP=()
TEMP_FILES=()
TEMP_DIRS=()
# Extra manifest entries kept for files managed outside the payload, such as the persistent installer.
MANIFEST_EXTRAS=()

# Records the effective log path and other values resolved from the installed config.
EFFECTIVE_LOG_FILE=$LOG_FILE_DEFAULT

# Removes only the temporary files and directories this run created; installed components stay.
cleanup_temp_files() {
    local path
    for path in "${TEMP_FILES[@]+"${TEMP_FILES[@]}"}"; do
        [[ -n $path ]] && rm -f -- "$path"
    done
    for path in "${TEMP_DIRS[@]+"${TEMP_DIRS[@]}"}"; do
        [[ -n $path ]] && rm -rf -- "$path"
    done
}
trap cleanup_temp_files EXIT

# Reports whether this script has a real source file, as opposed to being piped to bash where
# standard input carries script text instead of data.
script_has_source_file() {
    [[ -n ${BASH_SOURCE[0]:-} && -f ${BASH_SOURCE[0]} ]]
}

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

# Prints one plain line to stdout.
say() {
    printf '%s\n' "$*"
}

# Prints an informational progress line.
info() {
    printf 'info: %s\n' "$*"
}

# Prints a successful step marker.
ok() {
    printf 'ok: %s\n' "$*"
}

# Prints a warning that does not stop the command.
warn() {
    printf 'warning: %s\n' "$*" >&2
}

# Prints an error line to stderr prefixed with the literal script name.
error() {
    printf '%s: error: %s\n' "$PROGRAM" "$*" >&2
}

# Prints an error and terminates with a non-zero status.
die() {
    error "$*"
    exit 1
}

# Prints the full usage text; every subcommand and option is documented here.
usage() {
    cat <<EOF
Usage: $PROGRAM <command> [options]

Installs the pmg-ai-classifier SpamAssassin plugin and its release assets on one
Proxmox Mail Gateway node. Configuration is per node by design; the installer
never joins or changes a cluster.

Commands:
  install      Install the plugin, rules file, template config, log, state dir
               and logrotate config; then verify ownership, lint and restart.
  update       Replace the plugin and rules files, re-verify ownership, lint and
               restart. The existing config (and API key) is preserved.
  uninstall    Remove the plugin, rules and logrotate files. The config and log
               are kept and the service is restarted. Safe to run repeatedly.
  status       Print a plain report for every component: plugin, rules, config
               readability as $RUNTIME_USER, log writability as $RUNTIME_USER,
               state dir, modules, lint and service. Breaker state is reported
               as not applicable because the breaker lives in each filter
               process. Exit 0 only when no check failed.
  help         Show this text.

Options:
  -n, --dry-run            Print every action without changing anything.
      --skip-deps          Do not run apt-get; still verify Perl modules.
      --source-root DIR    Directory that contains lib/ and etc/ (default: the
                           directory holding this script; P2b passes an
                           extracted release tree here).
      --from-release       Fetch the latest GitHub release (tokenless: no API
                           token is read or sent), verify its sha256 checksum
                           against the release's sha256sums.txt asset, extract
                           it to a temporary directory and install from there.
                           Works on a node without git. A failed fetch or a
                           checksum mismatch aborts before any file is replaced.
      --release-tag TAG    Fetch this tag instead of the latest release.
                           Requires --from-release.
      --release-api-url URL
                           Release metadata endpoint, used to resolve the latest
                           tag (default: the GitHub API releases/latest URL).
      --release-download-base URL
                           Base URL for release assets, appended as
                           URL/TAG/ASSET (default: the GitHub release download
                           base). The two URL options exist for mirrors and
                           local release simulation; the GitHub defaults are
                           https, and an http override is warned about.
      --api-key-file FILE  Read the OpenRouter API key from FILE (one line,
                           never echoed). Use this for unattended installs.
      --api-key-stdin      Read the OpenRouter API key from standard input.
      --non-interactive    Never prompt; fail if no API key source was supplied.
      --restart-cmd CMD    Use CMD instead of "systemctl restart $SERVICE_UNIT"
                           (for test hosts without systemd).
  -h, --help               Show this text.
  -V, --version            Print the installer version.

Exit status:
  0  command succeeded and, for status, every check passed
  1  command failed or status found a failed component
  2  usage error

Examples:
  sudo ./install.sh install
  sudo ./install.sh install --api-key-file /root/openrouter.key --skip-deps
  sudo ./install.sh install --from-release --api-key-file /root/openrouter.key
  sudo ./install.sh update --from-release --release-tag v0.1.1
  sudo ./install.sh status
  sudo ./install.sh update --source-root /tmp/pmg-ai-classifier
  sudo ./install.sh uninstall --dry-run
EOF
}

# Reports a command line problem and exits with the documented usage status.
usage_error() {
    error "$*"
    printf 'Try "%s --help" for usage.\n' "$PROGRAM" >&2
    exit 2
}

# Runs a command unless this is a dry run, in which case the plan is printed.
run() {
    if ((DRY_RUN)); then
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

# Fails unless the script runs as root, which every mutating step requires.
require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        die "this command must run as root (try: sudo $PROGRAM $COMMAND)"
    fi
}

# Fails unless an executable is available on PATH.
require_command() {
    local name=$1
    local hint=${2:-}
    if ! command -v "$name" >/dev/null 2>&1; then
        die "required command not found: $name${hint:+ ($hint)}"
    fi
}

# Resolves the numeric gid of the runtime group; fails loudly when it is absent.
runtime_gid() {
    local gid
    gid=$(getent group "$RUNTIME_GROUP" | cut -d: -f3 || true)
    [[ -n $gid ]] || die "runtime group '$RUNTIME_GROUP' does not exist; create it before installing (the PMG filter runs as this identity)"
    printf '%s' "$gid"
}

# Reads a JSON string field from the config file, printing nothing when unavailable.
config_string() {
    local key=$1
    [[ -f $CONFIG_FILE ]] || return 0
    perl -MJSON::PP -e '
        use strict;
        use warnings;
        local $/;
        my $raw = <STDIN>;
        my $data = eval { JSON::PP->new->decode($raw) };
        exit 0 unless $data && ref $data eq "HASH";
        my $value = $data->{$ARGV[0]};
        exit 0 unless defined $value && !ref $value;
        print $value;
    ' "$key" <"$CONFIG_FILE" 2>/dev/null || true
}

# Determines the log path the plugin will actually use, defaulting to the frozen path.
resolve_effective_log_path() {
    local configured
    configured=$(config_string 'log_path')
    if [[ -n $configured && $configured == /* && $configured != *$'\n'* ]]; then
        EFFECTIVE_LOG_FILE=$configured
    else
        EFFECTIVE_LOG_FILE=$LOG_FILE_DEFAULT
    fi
}

# Verifies that the config file is a JSON object and, when requested, carries a key.
config_json_valid() {
    [[ -f $CONFIG_FILE ]] || return 1
    perl -MJSON::PP -e '
        use strict;
        use warnings;
        local $/;
        my $raw = <STDIN>;
        my $data = eval { JSON::PP->new->decode($raw) };
        exit 1 unless $data && ref $data eq "HASH";
        exit 0;
    ' <"$CONFIG_FILE" >/dev/null 2>&1
}

# Reports why the config is unusable for the classifier, or nothing when it is usable.
config_problem() {
    local key
    if [[ ! -f $CONFIG_FILE ]]; then
        printf 'config file is missing'
        return 0
    fi
    if ! config_json_valid; then
        printf 'config file is not a valid JSON object'
        return 0
    fi
    key=$(config_string 'openrouter_api_key')
    if [[ -z $key ]]; then
        printf 'openrouter_api_key is missing or empty'
        return 0
    fi
    return 0
}

# Warns when the configured endpoint would send the API key and mail evidence over plain HTTP.
# An explicit http:// URL is accepted by the loader as an operator option, but it must never pass
# silently: the warning names the exposure and the fix.
warn_plain_http_endpoint() {
    local url
    url=$(config_string 'openrouter_url')
    [[ -n $url && $url == http://* ]] || return 0

    warn "openrouter_url uses plain HTTP: the API key and mail evidence will be sent unencrypted"
    warn "  fix: set openrouter_url to an https:// endpoint in $CONFIG_FILE"
    return 0
}

# ---------------------------------------------------------------------------
# Source discovery
# ---------------------------------------------------------------------------

# Validates that the source tree carries every file the installer ships.
resolve_sources() {
    local missing=()
    [[ -d $SOURCE_ROOT ]] || die "source root not found: $SOURCE_ROOT"
    [[ -f "$SOURCE_ROOT/lib/PMG/AIClassifier.pm" ]] || missing+=("$SOURCE_ROOT/lib/PMG/AIClassifier.pm")
    [[ -f "$SOURCE_ROOT/etc/10-pmg-ai-classifier.cf" ]] || missing+=("$SOURCE_ROOT/etc/10-pmg-ai-classifier.cf")
    [[ -f "$SOURCE_ROOT/etc/config.json.example" ]] || missing+=("$SOURCE_ROOT/etc/config.json.example")
    [[ -f "$SOURCE_ROOT/etc/logrotate.d/pmg-ai-classifier" ]] || missing+=("$SOURCE_ROOT/etc/logrotate.d/pmg-ai-classifier")
    if (( ${#missing[@]} > 0 )); then
        error "source tree is incomplete under $SOURCE_ROOT:"
        printf '  missing: %s\n' "${missing[@]}" >&2
        die "pass --source-root with a checkout or extracted release directory"
    fi
}

# Collects the plugin modules to install: the entry module plus every submodule.
collect_plugin_sources() {
    local file
    PLUGIN_SOURCES=()
    while IFS= read -r file; do
        case $file in
            "$SOURCE_ROOT/lib/PMG/AIClassifier.pm"|"$SOURCE_ROOT/lib/PMG/AIClassifier/"*.pm)
                PLUGIN_SOURCES+=("$file")
                ;;
        esac
    done < <(find "$SOURCE_ROOT/lib/PMG" -maxdepth 2 -type f -name '*.pm' 2>/dev/null | LC_ALL=C sort)
    if (( ${#PLUGIN_SOURCES[@]} == 0 )); then
        die "no plugin modules found under $SOURCE_ROOT/lib/PMG"
    fi
}

# ---------------------------------------------------------------------------
# Host SpamAssassin detection and CLI preflight
#
# The installer never puts the Debian spamassassin package on a PMG node: on PMG the
# proxmox-spamassassin package already owns /usr/bin/spamassassin, and a second package for the
# same path either breaks the dpkg transaction or leaves lint running the wrong 4.0.x binary.
# Detection and the CLI gate therefore run before any package is installed and before any file is
# modified, and a missing CLI is a loud stop rather than something to repair with a conflicting
# package. Everything here is read-only apart from setting the detection globals.
# ---------------------------------------------------------------------------

# Classifies the host as a PMG node from the proxmox-spamassassin package record or a running
# pmg-smtp-filter consumer, recording the evidence in PMG_HOST_REASON. Always returns 0.
detect_pmg_host() {
    PMG_HOST=0
    PMG_HOST_REASON=''
    if command -v dpkg >/dev/null 2>&1 && dpkg -s "$PMG_SPAMASSASSIN_PACKAGE" >/dev/null 2>&1; then
        PMG_HOST=1
        PMG_HOST_REASON="package $PMG_SPAMASSASSIN_PACKAGE is recorded by dpkg"
        return 0
    fi
    if command -v pgrep >/dev/null 2>&1 && pgrep -x "$SERVICE_UNIT" >/dev/null 2>&1; then
        PMG_HOST=1
        PMG_HOST_REASON="service $SERVICE_UNIT is running"
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_UNIT" >/dev/null 2>&1; then
        PMG_HOST=1
        PMG_HOST_REASON="service $SERVICE_UNIT is active"
        return 0
    fi
    return 0
}

# Resolves the host SpamAssassin CLI and proves it reports a version; installs nothing. The
# resolved path is what the lint gate runs, so on PMG lint uses the proxmox-spamassassin binary.
spamassassin_cli_resolve() {
    local cli version_output
    SPAMASSASSIN_CLI=''
    SPAMASSASSIN_CLI_VERSION=''
    cli=$(command -v spamassassin 2>/dev/null || true)
    [[ -n $cli ]] || return 1
    SPAMASSASSIN_CLI=$cli
    version_output=$("$cli" -V 2>&1 || true)
    grep -Eq '[0-9]+\.[0-9]+' <<<"$version_output" || return 1
    SPAMASSASSIN_CLI_VERSION=${version_output%%$'\n'*}
    return 0
}

# Prints the actionable fix for a missing or unusable SpamAssassin CLI. $1 is 1 when this run is
# about to install packages, which lets a non-PMG host be told the package route; a PMG host is
# always pointed at its own package and never at the conflicting Debian one.
spamassassin_cli_fix_hint() {
    local allow_package_install=$1
    if ((PMG_HOST)); then
        error "  this host runs Proxmox Mail Gateway ($PMG_HOST_REASON), where $PMG_SPAMASSASSIN_PACKAGE owns /usr/bin/spamassassin"
        error "  fix: dpkg --configure -a; apt-get install --reinstall $PMG_SPAMASSASSIN_PACKAGE"
        error "  the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package ships the same path and is never installed on a PMG host"
        return 0
    fi
    if ((allow_package_install)); then
        error "  fix: apt-get install -y $DEBIAN_SPAMASSASSIN_PACKAGE, or re-run without --skip-deps so the installer installs it"
        return 0
    fi
    error "  fix: install the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package and confirm 'spamassassin -V' reports a version"
    return 0
}

# Enforces the host CLI preflight. $1 is the stage: "preinstall" runs before any package is
# installed, "postdeps" runs after package installation but still before any file is modified, and
# "update" runs for update, which installs no packages. A PMG host must already provide a working
# CLI at any stage; a non-PMG host may rely on the conditional Debian package only when this run
# actually installs it.
spamassassin_cli_gate() {
    local stage=$1
    if ((DRY_RUN)); then
        say '[dry-run] verify the host SpamAssassin CLI reports a version (spamassassin -V)'
        return 0
    fi
    if spamassassin_cli_resolve; then
        ok "host SpamAssassin CLI: $SPAMASSASSIN_CLI ($SPAMASSASSIN_CLI_VERSION)"
        return 0
    fi

    if [[ $stage == preinstall && $PMG_HOST -eq 0 && $SKIP_DEPS -eq 0 ]]; then
        info "no host SpamAssassin CLI yet: the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package supplies it on this non-PMG Debian host"
        return 0
    fi

    if [[ -n $SPAMASSASSIN_CLI ]]; then
        error "SpamAssassin CLI unusable: $SPAMASSASSIN_CLI does not report a version (spamassassin -V)"
    elif [[ $stage == postdeps && $SKIP_DEPS -eq 0 ]]; then
        error "SpamAssassin CLI missing: still no 'spamassassin' command on PATH after installing the Debian packages"
    else
        error "SpamAssassin CLI missing: no 'spamassassin' command was found on PATH"
    fi
    spamassassin_cli_fix_hint "$((SKIP_DEPS == 0))"
    die "installer stopped before installing packages or modifying files (host SpamAssassin CLI gate)"
}

# ---------------------------------------------------------------------------
# Installation steps
# ---------------------------------------------------------------------------

# Installs the Debian package dependencies recorded by the P0 sandbox, plus unzip when a release
# archive will be fetched, plus the Debian spamassassin package only on a non-PMG host. Requires
# detect_pmg_host to have run, so a PMG node is never offered a second /usr/bin/spamassassin.
install_deps() {
    local -a packages=("${PACKAGES[@]}")
    if ((PMG_HOST == 0)); then
        packages+=("${CONDITIONAL_PACKAGES[@]}")
    fi
    if ((FROM_RELEASE)); then
        packages+=("${RELEASE_PACKAGES[@]}")
    fi
    if ((SKIP_DEPS)); then
        info "skipping package installation (--skip-deps); Perl modules are still verified"
        return 0
    fi
    if ((PMG_HOST)); then
        info "PMG host: keeping $PMG_SPAMASSASSIN_PACKAGE and not installing the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package"
    fi
    require_command apt-get "Debian package manager"
    info "installing Debian packages: ${packages[*]}"
    run apt-get install -y --no-install-recommends "${packages[@]}"
}

# Proves the modules the plugin needs are loadable, which package names alone cannot show. The
# HTTPS driver and the TLS backend are part of the gate: without them every https call fails open.
module_gate() {
    if ((DRY_RUN)); then
        say '[dry-run] perl -M LWP::UserAgent -M LWP::Protocol::https -M IO::Socket::SSL -M JSON::PP -M Time::HiRes -e 1'
        return 0
    fi
    if ! perl -M'LWP::UserAgent' -M'LWP::Protocol::https' -M'IO::Socket::SSL' -M'JSON::PP' -M'Time::HiRes' -e 1 >/dev/null 2>&1; then
        error "required Perl modules are not loadable (LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes)"
        error "fix: apt-get install -y libwww-perl liblwp-protocol-https-perl libio-socket-ssl-perl libjson-pp-perl"
        exit 1
    fi
    ok "Perl modules load: LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes"
}

# Creates the config, state and backup directories with safe initial permissions.
ensure_directories() {
    if ((DRY_RUN)); then
        say "[dry-run] install -d -m 0755 root:root $CONFIG_DIR"
        say "[dry-run] install -d -m 0750 root:$RUNTIME_GROUP $STATE_DIR"
        say "[dry-run] install -d -m 0700 root:root $BACKUP_DIR"
        return 0
    fi
    install -d -m 0755 -o root -g root "$CONFIG_DIR"
    install -d -m 0750 -o root -g "$RUNTIME_GROUP" "$STATE_DIR"
    install -d -m 0700 -o root -g root "$BACKUP_DIR"
}

# Creates the log file when absent; ownership and mode are enforced by the gate afterwards.
ensure_log_file() {
    resolve_effective_log_path
    if [[ -e $EFFECTIVE_LOG_FILE ]]; then
        info "log file present: $EFFECTIVE_LOG_FILE"
        return 0
    fi
    if ((DRY_RUN)); then
        say "[dry-run] create $EFFECTIVE_LOG_FILE owned root:$RUNTIME_GROUP mode 0660"
        return 0
    fi
    install -d -m 0755 -o root -g root "$(dirname -- "$EFFECTIVE_LOG_FILE")"
    (
        umask 077
        : >"$EFFECTIVE_LOG_FILE"
    )
    chown root:"$RUNTIME_GROUP" "$EFFECTIVE_LOG_FILE"
    chmod 0660 "$EFFECTIVE_LOG_FILE"
    ok "created log file $EFFECTIVE_LOG_FILE"
}

# Prompts for or reads the OpenRouter API key without echoing it.
obtain_api_key() {
    local key=''
    if [[ -n $API_KEY_FILE ]]; then
        [[ -f $API_KEY_FILE ]] || die "API key file not found: $API_KEY_FILE"
        IFS= read -r key <"$API_KEY_FILE" || true
    elif ((API_KEY_STDIN)); then
        IFS= read -r key || true
    else
        if ((NON_INTERACTIVE)); then
            die "no API key supplied; use --api-key-file FILE or --api-key-stdin with --non-interactive"
        fi
        if [[ ! -t 0 ]]; then
            die "standard input is not a terminal; use --api-key-file FILE or --api-key-stdin"
        fi
        printf 'OpenRouter API key (input hidden): ' >&2
        IFS= read -r -s key || true
        printf '\n' >&2
    fi
    key=${key%$'\r'}
    [[ -n $key ]] || die "the OpenRouter API key is empty; nothing was installed"
    if [[ $key == *[[:cntrl:]]* ]]; then
        die "the OpenRouter API key contains control characters; nothing was installed"
    fi
    printf '%s' "$key"
}

# Writes the config template with the API key, never printing the key or its length.
write_config_if_missing() {
    local api_key tmp config_example
    config_example="$SOURCE_ROOT/etc/config.json.example"

    if [[ -e $CONFIG_FILE ]]; then
        if ! config_json_valid; then
            die "existing configuration is not a valid JSON object: $CONFIG_FILE (fix or remove it, then re-run)"
        fi
        if [[ -z $(config_string 'openrouter_api_key') ]]; then
            die "existing configuration has no openrouter_api_key: edit $CONFIG_FILE (mode 0640) and re-run"
        fi
        info "keeping existing configuration at $CONFIG_FILE (API key preserved)"
        return 0
    fi

    if ((DRY_RUN)); then
        say "[dry-run] create $CONFIG_FILE from $config_example with an API key read without echo"
        return 0
    fi

    api_key=$(obtain_api_key)
    tmp=$(mktemp "$CONFIG_DIR/.config.json.XXXXXX")
    TEMP_FILES+=("$tmp")
    chmod 0600 "$tmp"

    if ! printf '%s' "$api_key" | perl -MJSON::PP -e '
        use strict;
        use warnings;
        local $/;
        my $key = <STDIN>;
        $key = q{} unless defined $key;
        $key =~ s/\r?\n\z//;
        open my $fh, q{<}, $ARGV[0] or die "cannot read config template: $!\n";
        local $/;
        my $raw = <$fh>;
        close $fh;
        my $data = JSON::PP->new->decode($raw);
        die "config template is not a JSON object\n" unless ref $data eq q{HASH};
        die "config template has no openrouter_api_key field\n" unless exists $data->{openrouter_api_key};
        $data->{openrouter_api_key} = $key;
        print JSON::PP->new->canonical->pretty->encode($data);
    ' "$config_example" >"$tmp"; then
        rm -f -- "$tmp"
        die "failed to generate $CONFIG_FILE from $config_example"
    fi

    chown root:"$RUNTIME_GROUP" "$tmp"
    chmod 0640 "$tmp"
    mv -f -- "$tmp" "$CONFIG_FILE"

    if ! config_json_valid || [[ -z $(config_string 'openrouter_api_key') ]]; then
        die "generated configuration failed validation: $CONFIG_FILE"
    fi
    ok "wrote configuration $CONFIG_FILE (API key stored, not displayed)"
}

# Decodes a candidate configuration file with JSON::PP and accepts it only as a JSON object.
merged_config_valid() {
    local path=$1
    perl -MJSON::PP -e '
        use strict;
        use warnings;
        local $/;
        my $raw = <STDIN>;
        my $data = eval { JSON::PP->new->utf8->decode($raw) };
        exit 1 unless $data && ref $data eq q{HASH};
    ' <"$path" >/dev/null 2>&1
}

# Backs up the live configuration into the payload backup tree with cp -p, preserving owner,
# group and permissions; the fixed mirror path never includes any configuration value.
backup_config_before_migration() {
    local backup="$BACKUP_DIR/${CONFIG_FILE#/}"
    install -d -m 0700 -o root -g root -- "$(dirname -- "$backup")" || return 1
    cp -p -- "$CONFIG_FILE" "$backup"
}

# Appends any missing documented config key with its documented default without altering existing
# bytes, then installs the merged temporary file as root:pmg-smtp-filter mode 0640.
migrate_config() {
    local tmp added key backup

    [[ -f $CONFIG_FILE ]] || return 0
    if ((DRY_RUN)); then
        say "[dry-run] append any missing documented keys with documented defaults to $CONFIG_FILE via a temporary file and install -m 0640 -o root -g $RUNTIME_GROUP"
        return 0
    fi

    tmp=$(mktemp "$CONFIG_DIR/.config.json.migrate.XXXXXX") || die "config migration: cannot create temporary file in $CONFIG_DIR"
    TEMP_FILES+=("$tmp")

    # The defaults here mirror Config.pm %DEFAULTS and the documented table; raw JSON literals
    # keep the documented byte forms (for example 0.10, 0.70 and false) in the merged file.
    if ! added=$(perl -MJSON::PP -e '
        use strict;
        use warnings;
        my ($src, $dst) = @ARGV;
        my @keys = qw(
            openrouter_url model timeout_seconds max_tokens clean_threshold
            low_threshold high_threshold include_body log_explanation
            max_body_chars max_header_chars log_path
        );
        my %raw = (
            openrouter_url   => q{"https://openrouter.ai/api/v1/chat/completions"},
            model            => q{"qwen/qwen4-35b-a3b"},
            timeout_seconds  => q{8},
            max_tokens       => q{400},
            clean_threshold  => q{0.10},
            low_threshold    => q{0.70},
            high_threshold   => q{0.90},
            include_body     => q{false},
            log_explanation  => q{false},
            max_body_chars   => q{3000},
            max_header_chars => q{200},
            log_path         => q{"/var/log/pmg-ai-classifier.log"},
        );
        open my $in, q{<:raw}, $src or die "config migration: cannot read existing config\n";
        local $/;
        my $bytes = <$in>;
        close $in;
        my $data = eval { JSON::PP->new->utf8->decode($bytes) };
        die "config migration: existing configuration is not a valid JSON object\n"
            unless $data && ref $data eq q{HASH};
        my @missing = grep { !exists $data->{$_} } @keys;
        exit 0 unless @missing;
        my ($doc, $trailing) = $bytes =~ /\A(.*\})([ \t\r\n]*)\z/s
            or die "config migration: existing configuration does not end with a JSON object\n";
        my ($prefix, $space) = $doc =~ /\A(.*?)([ \t\r\n]*)\}\z/s
            or die "config migration: cannot locate the end of the JSON object\n";
        my $fields = join(q{,} . "\n   ", map { qq{"$_" : $raw{$_}} } @missing);
        my $separator = keys %$data ? q{,} : q{};
        my $merged = $prefix . $separator . "\n   " . $fields . $space . "}" . $trailing;
        open my $out, q{>:raw}, $dst or die "config migration: cannot write temporary config\n";
        print {$out} $merged or die "config migration: cannot write temporary config\n";
        close $out or die "config migration: cannot write temporary config\n";
        print join(q{ }, @missing);
    ' "$CONFIG_FILE" "$tmp"); then
        rm -f -- "$tmp"
        die "config migration failed for $CONFIG_FILE; the existing configuration was left unchanged"
    fi

    if [[ -z $added ]]; then
        rm -f -- "$tmp"
        return 0
    fi

    if ! merged_config_valid "$tmp"; then
        rm -f -- "$tmp"
        die "config migration: merged configuration is not a valid JSON object; $CONFIG_FILE was left unchanged"
    fi

    backup="$BACKUP_DIR/${CONFIG_FILE#/}"
    if ! backup_config_before_migration; then
        rm -f -- "$tmp"
        die "config migration: could not back up $CONFIG_FILE to $backup; the existing configuration was left unchanged"
    fi
    info "config migration: previous configuration backed up to $backup"

    if ! install -m 0640 -o root -g "$RUNTIME_GROUP" -- "$tmp" "$CONFIG_FILE"; then
        rm -f -- "$tmp"
        die "config migration: failed to install merged configuration at $CONFIG_FILE"
    fi
    rm -f -- "$tmp"
    for key in $added; do
        info "config migration: added missing key $key"
    done
    ok "config migration: added missing config key(s) to $CONFIG_FILE: $added"
}

# Calculates the target path for a plugin module under the Perl include directory.
plugin_target_for() {
    local source=$1
    local relative=${source#"$SOURCE_ROOT/lib/"}
    printf '%s/%s' "$PLUGIN_LIB_DIR" "$relative"
}

# Backs up one file that is about to be replaced so a failed lint can restore it.
backup_file() {
    local destination=$1
    local mirror="$BACKUP_DIR/${destination#/}"
    install -D -m 0600 -o root -g root "$destination" "$mirror"
    BACKED_UP+=("$destination")
}

# Installs one payload file, backing up a previous copy and recording the target.
install_payload_file() {
    local source=$1
    local destination=$2
    if ((DRY_RUN)); then
        say "[dry-run] install -m 0644 $source -> $destination"
        return 0
    fi
    if [[ -e $destination ]]; then
        backup_file "$destination"
    fi
    install -D -m 0644 -o root -g root "$source" "$destination"
    INSTALLED+=("$destination")
}

# Installs the plugin modules, the rules file and the logrotate configuration.
install_payload() {
    local source destination
    INSTALLED=()
    BACKED_UP=()

    for source in "${PLUGIN_SOURCES[@]}"; do
        destination=$(plugin_target_for "$source")
        install_payload_file "$source" "$destination"
    done
    install_payload_file "$SOURCE_ROOT/etc/10-pmg-ai-classifier.cf" "$RULES_FILE"
    install_payload_file "$SOURCE_ROOT/etc/logrotate.d/pmg-ai-classifier" "$LOGROTATE_FILE"
}

# Restores replaced files and removes newly created payload files after a failed gate.
rollback_payload() {
    local destination mirror
    if ((DRY_RUN)); then
        return 0
    fi
    warn "rolling back the payload installed by this run"
    for destination in "${INSTALLED[@]+"${INSTALLED[@]}"}"; do
        mirror="$BACKUP_DIR/${destination#/}"
        if [[ -f $mirror ]]; then
            install -D -m 0644 -o root -g root "$mirror" "$destination"
            info "restored previous $destination"
        else
            rm -f -- "$destination"
            info "removed new $destination"
        fi
    done
    rmdir "$PLUGIN_TARGET_DIR/AIClassifier" >/dev/null 2>&1 || true
    rmdir "$PLUGIN_TARGET_DIR" >/dev/null 2>&1 || true
}

# Writes the manifest that lets uninstall remove exactly the files this installer added, keeping
# the persistent installer entry when present.
write_manifest() {
    local tmp entry existing seen
    local -a entries=()
    local from_manifest=''
    if ((DRY_RUN)); then
        say "[dry-run] write install manifest $MANIFEST"
        return 0
    fi
    entries=("${INSTALLED[@]+"${INSTALLED[@]}"}")
    from_manifest=$(persistent_installer_from_manifest "$MANIFEST" || true)
    if [[ -n $from_manifest ]]; then
        MANIFEST_EXTRAS+=("$from_manifest")
    fi
    for entry in "${MANIFEST_EXTRAS[@]+"${MANIFEST_EXTRAS[@]}"}"; do
        [[ -n $entry ]] || continue
        seen=0
        for existing in "${entries[@]+"${entries[@]}"}"; do
            [[ $existing == "$entry" ]] && seen=1
        done
        ((seen)) || entries+=("$entry")
    done
    tmp=$(mktemp "$STATE_DIR/.manifest.XXXXXX")
    TEMP_FILES+=("$tmp")
    {
        printf '# pmg-ai-classifier %s installed files\n' "$VERSION"
        printf '%s\n' "${entries[@]+"${entries[@]}"}"
    } >"$tmp"
    chown root:"$RUNTIME_GROUP" "$tmp"
    chmod 0640 "$tmp"
    mv -f -- "$tmp" "$MANIFEST"
}

# Prints the persistent installer path recorded in an install manifest, if any; it accepts only
# absolute entries named pmg-ai-classifier that are not known payload paths.
persistent_installer_from_manifest() {
    local manifest=$1 line
    [[ -f $manifest ]] || return 0
    while IFS= read -r line; do
        [[ -z $line || $line == '#'* ]] && continue
        [[ $line == /* ]] || continue
        case $line in
            "$LOGROTATE_FILE"|"$RULES_FILE"|"$PLUGIN_LIB_DIR"/*) continue ;;
        esac
        if [[ ${line##*/} == 'pmg-ai-classifier' ]]; then
            printf '%s' "$line"
            return 0
        fi
    done <"$manifest"
    return 0
}

# Resolves the persistent installer path from the manifest, or the documented default so a fresh
# install or an update can create and record the persistent copy.
resolve_persistent_installer_target() {
    local from_manifest
    from_manifest=$(persistent_installer_from_manifest "$MANIFEST" || true)
    if [[ -n $from_manifest ]]; then
        printf '%s' "$from_manifest"
        return 0
    fi
    printf '%s' "$PERSISTENT_INSTALLER_DEFAULT"
}

# Finds the newest installer script to persist: the source tree's install.sh when it exists,
# otherwise the running script, so a release update installs the new installer rather than the old.
installer_source_path() {
    local candidate="$SOURCE_ROOT/install.sh"
    if [[ -f $candidate && -r $candidate ]]; then
        printf '%s' "$candidate"
        return 0
    fi
    candidate=${BASH_SOURCE[0]:-}
    if [[ -f $candidate && -r $candidate ]]; then
        printf '%s' "$candidate"
        return 0
    fi
    return 1
}

# Atomically replaces the persistent installer copy via a temporary file in the same directory and
# mv, skipping when source and destination are the same file or already hold identical content.
replace_persistent_installer() {
    local target=$1 source=$2 source_real target_real target_dir tmp
    [[ -n $target ]] || return 0
    if [[ -z $source || ! -f $source || ! -r $source || ! -s $source ]]; then
        die "persistent installer replacement failed: installer source is unavailable: $source"
    fi
    source_real=$(readlink -f -- "$source" 2>/dev/null || printf '%s' "$source")
    target_real=$(readlink -f -- "$target" 2>/dev/null || true)
    if [[ -n $target_real && $source_real == "$target_real" ]]; then
        info "persistent installer already current: $target"
        return 0
    fi
    if [[ -f $target && -r $target ]] && cmp -s -- "$source" "$target"; then
        info "persistent installer already current: $target"
        return 0
    fi
    if ((DRY_RUN)); then
        say "[dry-run] stage $source in a temporary file beside $target and mv -f over $target"
        return 0
    fi
    target_dir=$(dirname -- "$target")
    if [[ ! -d $target_dir ]]; then
        if ! install -d -m 0755 -- "$target_dir"; then
            die "persistent installer replacement failed: cannot create directory $target_dir"
        fi
        info "created persistent installer directory $target_dir"
    fi
    tmp=$(mktemp "$target_dir/.pmg-ai-classifier.XXXXXX") \
        || die "persistent installer replacement failed: cannot create temporary file in $target_dir"
    TEMP_FILES+=("$tmp")
    if ! install -m 0755 -o root -g root -- "$source" "$tmp"; then
        rm -f -- "$tmp"
        die "persistent installer replacement failed: cannot stage temporary file for $target"
    fi
    if ! mv -f -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        die "persistent installer replacement failed: cannot atomically replace $target"
    fi
    ok "persistent installer replaced atomically: $target"
}

# Reports one ownership or mode mismatch with the exact command that fixes it.
ownership_failure() {
    local path=$1 expected=$2 found=$3 owner=${4:-root} group=${5:-$RUNTIME_GROUP}
    local mode=${expected#*:}
    error "ownership verification failed: $path"
    error "  expected $owner:$group mode $mode, found $found"
    error "  fix: chown $owner:$group '$path' && chmod $mode '$path'"
}

# Compares owner, group and mode of a path and reports whether they match.
ownership_matches() {
    local path=$1 expected_uid=$2 expected_gid=$3 expected_mode=$4
    local uid gid mode
    uid=$(stat -c '%u' -- "$path")
    gid=$(stat -c '%g' -- "$path")
    mode=$(stat -c '%a' -- "$path")
    if [[ $uid == "$expected_uid" && $gid == "$expected_gid" && $mode == "$expected_mode" ]]; then
        printf 'root:%s mode %s' "$RUNTIME_GROUP" "$mode"
        return 0
    fi
    printf 'uid=%s gid=%s mode=%s' "$uid" "$gid" "$mode"
    return 1
}

# Proves the runtime identity can open the log for append; writes nothing.
runtime_can_append() {
    local path=$1
    # shellcheck disable=SC2016 # Perl code is intentionally literal, not shell expanded.
    as_runtime perl -e 'open(my $fh, q{>>}, $ARGV[0]) or exit 1; close($fh) or exit 1;' -- "$path" >/dev/null 2>&1
}

# Runs a command as the runtime identity, returning 127 when no switch tool exists.
as_runtime() {
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$RUNTIME_USER" -- "$@"
        return $?
    fi
    if command -v su >/dev/null 2>&1; then
        local quoted='' arg
        for arg in "$@"; do
            quoted+=$(printf '%q ' "$arg")
        done
        su -s /bin/sh -c "$quoted" "$RUNTIME_USER"
        return $?
    fi
    return 127
}

# Enforces and verifies root:pmg-smtp-filter ownership on config, log and state paths, verifies the
# rules file and plugin modules are root:root 0644, then proves the runtime identity can really read
# the config and append to the log.
ownership_gate() {
    local gid failures=0 found module_state

    gid=$(runtime_gid)

    if ((DRY_RUN)); then
        say "[dry-run] chown root:$RUNTIME_GROUP $CONFIG_FILE && chmod 0640 $CONFIG_FILE"
        say "[dry-run] chown root:$RUNTIME_GROUP $EFFECTIVE_LOG_FILE && chmod 0660 $EFFECTIVE_LOG_FILE"
        say "[dry-run] chown root:$RUNTIME_GROUP $STATE_DIR && chmod 0750 $STATE_DIR"
        say "[dry-run] verify reads and an append as $RUNTIME_USER"
        return 0
    fi

    [[ -f $CONFIG_FILE ]] || die "ownership gate: config file missing: $CONFIG_FILE"
    [[ -f $EFFECTIVE_LOG_FILE ]] || die "ownership gate: log file missing: $EFFECTIVE_LOG_FILE"
    [[ -d $STATE_DIR ]] || die "ownership gate: state directory missing: $STATE_DIR"

    chown root:"$RUNTIME_GROUP" "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"
    chown root:"$RUNTIME_GROUP" "$EFFECTIVE_LOG_FILE"
    chmod 0660 "$EFFECTIVE_LOG_FILE"
    chown root:"$RUNTIME_GROUP" "$STATE_DIR"
    chmod 0750 "$STATE_DIR"

    if ! found=$(ownership_matches "$CONFIG_FILE" 0 "$gid" 640); then
        ownership_failure "$CONFIG_FILE" "0:$gid:0640" "$found"
        failures=$((failures + 1))
    fi
    if ! found=$(ownership_matches "$EFFECTIVE_LOG_FILE" 0 "$gid" 660); then
        ownership_failure "$EFFECTIVE_LOG_FILE" "0:$gid:0660" "$found"
        failures=$((failures + 1))
    fi
    if ! found=$(ownership_matches "$STATE_DIR" 0 "$gid" 750); then
        ownership_failure "$STATE_DIR" "0:$gid:0750" "$found"
        failures=$((failures + 1))
    fi

    # The rules file and plugin modules are outside the runtime-group gate: they must be root owned
    # and not group or world writable, because a writable plugin is code execution on every message.
    if ! found=$(ownership_matches "$RULES_FILE" 0 0 644); then
        ownership_failure "$RULES_FILE" "0:0:0644" "$found" root root
        failures=$((failures + 1))
    fi

    # Stat alone is not enough: prove a real read, a real append and real traversal.
    if ! as_runtime cat -- "$CONFIG_FILE" >/dev/null 2>&1; then
        error "runtime identity cannot read the config: $CONFIG_FILE"
        error "  fix: chown root:$RUNTIME_GROUP '$CONFIG_FILE' && chmod 0640 '$CONFIG_FILE'"
        failures=$((failures + 1))
    fi
    if ! runtime_can_append "$EFFECTIVE_LOG_FILE"; then
        error "runtime identity cannot append to the log: $EFFECTIVE_LOG_FILE"
        error "  fix: chown root:$RUNTIME_GROUP '$EFFECTIVE_LOG_FILE' && chmod 0660 '$EFFECTIVE_LOG_FILE'"
        failures=$((failures + 1))
    fi
    if ! as_runtime test -x "$STATE_DIR" >/dev/null 2>&1; then
        error "runtime identity cannot traverse the state directory: $STATE_DIR"
        error "  fix: chown root:$RUNTIME_GROUP '$STATE_DIR' && chmod 0750 '$STATE_DIR'"
        failures=$((failures + 1))
    fi
    if ! as_runtime test -r "$RULES_FILE" >/dev/null 2>&1; then
        error "runtime identity cannot read the rules file: $RULES_FILE"
        error "  fix: chmod 0644 '$RULES_FILE'"
        failures=$((failures + 1))
    fi
    for found in "${INSTALLED[@]+"${INSTALLED[@]}"}"; do
        case $found in
            "$PLUGIN_LIB_DIR"/*)
                if ! as_runtime test -r "$found" >/dev/null 2>&1; then
                    error "runtime identity cannot read the plugin module: $found"
                    error "  fix: chmod 0644 '$found'"
                    failures=$((failures + 1))
                fi
                if ! module_state=$(ownership_matches "$found" 0 0 644); then
                    ownership_failure "$found" "0:0:0644" "$module_state" root root
                    failures=$((failures + 1))
                fi
                ;;
        esac
    done

    if ((failures > 0)); then
        die "ownership gate failed with $failures problem(s); refusing to continue. Wrong ownership silently disables logging and fail-opens every message."
    fi
    ok "ownership verified: config 0640, log 0660, state 0750, rules and modules root:root 0644, runtime reads and append proven"
}

# Returns true when lint output shows the plugin failed to load, even if lint exited 0.
lint_output_fatal() {
    local output=$1
    grep -Eqi "failed to (create|parse)[^[:cntrl:]]*plugin|can't locate [^[:cntrl:]]*\.pm" <<<"$output"
}

# Runs the SpamAssassin lint gate with the host CLI and returns non-zero with its output on
# failure. The CLI must exist and report a version at gate time, so lint never silently validates
# the plugin against a different SpamAssassin than the one pmg-smtp-filter runs.
lint_gate() {
    local output rc
    if ((DRY_RUN)); then
        say "[dry-run] spamassassin --lint --siteconfigpath=$RULES_DIR"
        return 0
    fi
    if ! spamassassin_cli_resolve; then
        error "SpamAssassin CLI missing or unusable at lint time: no working 'spamassassin' command reports a version"
        spamassassin_cli_fix_hint 0
        return 1
    fi
    info "linting with host CLI: $SPAMASSASSIN_CLI ($SPAMASSASSIN_CLI_VERSION)"
    set +e
    output=$("$SPAMASSASSIN_CLI" --lint --siteconfigpath="$RULES_DIR" 2>&1)
    rc=$?
    set -e
    if ((rc != 0)) || lint_output_fatal "$output"; then
        error "spamassassin --lint did not load the plugin cleanly (exit $rc); output follows:"
        printf '%s\n' "$output" >&2
        return 1
    fi
    if [[ -n $output ]]; then
        info "lint output: $output"
    fi
    ok "spamassassin --lint passed"
}

# Restarts the SpamAssassin consumer, or explains why the step was skipped off PMG.
restart_service() {
    if ((DRY_RUN)); then
        if [[ -n $RESTART_CMD ]]; then
            say "[dry-run] bash -c $(printf '%q' "$RESTART_CMD")"
        else
            say "[dry-run] systemctl restart $SERVICE_UNIT"
        fi
        return 0
    fi

    if [[ -n $RESTART_CMD ]]; then
        info "restarting with --restart-cmd"
        if ! bash -c "$RESTART_CMD"; then
            die "restart command failed: $RESTART_CMD (the files are installed; fix the restart command and run '$PROGRAM status')"
        fi
        ok "restart command completed"
        return 0
    fi

    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        if ! systemctl restart "$SERVICE_UNIT"; then
            die "systemctl restart $SERVICE_UNIT failed (the files are installed; fix the service and run '$PROGRAM status')"
        fi
        ok "service $SERVICE_UNIT restarted"
        return 0
    fi

    warn "service restart skipped: systemd is not running in this environment"
    warn "on Proxmox Mail Gateway the installer runs: systemctl restart $SERVICE_UNIT"
}

# Records whether a previous installation exists, used to keep update honest.
installation_present() {
    [[ -f $RULES_FILE || -f "$PLUGIN_LIB_DIR/PMG/AIClassifier.pm" ]]
}

# ---------------------------------------------------------------------------
# Release fetching (P2b)
#
# The release workflow publishes three assets per tag: a node-facing zip assembled
# from an explicit allowlist, named pmg-ai-classifier-<tag>.zip, sha256sums.txt
# and bootstrap.sh.
# Fetching is tokenless (no auth header is sent and no token is read from the
# environment), so it works on a node without git and without a GitHub account.
# Every failure path exits before the payload is replaced, which is what keeps a
# broken download from touching a working installation.
# ---------------------------------------------------------------------------

# Accepts only tag values that cannot break out of the release URL path.
release_tag_valid() {
    [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]
}

# Accepts only plain http(s) URLs, which is all the fetch code can consume.
release_url_valid() {
    [[ $1 =~ ^https?://[^[:space:]]+$ ]]
}

# Downloads a URL to a destination with curl or wget; never sends credentials.
download_file() {
    local url=$1 dest=$2
    if ((DRY_RUN)); then
        say "[dry-run] download $url -> $dest"
        return 0
    fi
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location \
            --proto '=https,http' --connect-timeout 15 --max-time 300 \
            --retry 2 --retry-delay 2 \
            --output "$dest" "$url"
        return $?
    fi
    if command -v wget >/dev/null 2>&1; then
        wget --quiet --timeout=60 --tries=2 --output-document="$dest" "$url"
        return $?
    fi
    die "neither curl nor wget is available; install curl to fetch releases"
}

# Reads tag_name out of GitHub release metadata without any authentication.
release_api_tag() {
    perl -MJSON::PP -e '
        use strict;
        use warnings;
        local $/;
        open my $fh, q{<}, $ARGV[0] or exit 1;
        my $raw = <$fh>;
        close $fh;
        my $data = eval { JSON::PP->new->decode($raw) };
        exit 1 unless $data && ref $data eq q{HASH};
        my $tag = $data->{tag_name};
        exit 1 unless defined $tag && !ref $tag && length $tag;
        print $tag;
    ' "$1"
}

# Picks the archive entry out of sha256sums.txt and records its name and digest.
# The checksum file is remote input, so file names that could escape the temp
# directory are refused instead of trusted.
select_release_asset() {
    local checksums=$1 tag=$2
    local expected="pmg-ai-classifier-$tag.zip"
    local digest name idx best=-1
    local -a names=() digests=() archive_indexes=()

    while IFS=$'\t' read -r digest name; do
        [[ -n $digest && -n $name ]] || continue
        if [[ $name == */* || $name == .* || $name == -* ]]; then
            die "refusing unsafe file name in $CHECKSUM_ASSET_NAME: $name; the existing installation was not touched"
        fi
        names+=("$name")
        digests+=("${digest,,}")
    done < <(awk '
        { sub(/\r$/, "") }
        NF >= 2 && length($1) == 64 && $1 ~ /^[0-9A-Fa-f]+$/ {
            name = $2
            sub(/^\*/, "", name)
            if (name ~ /\.(zip|tar\.gz|tgz)$/) {
                printf "%s\t%s\n", tolower($1), name
            }
        }
    ' "$checksums")

    if (( ${#names[@]} == 0 )); then
        die "no usable archive entry found in $CHECKSUM_ASSET_NAME; the existing installation was not touched"
    fi

    # Prefer the exact asset the release workflow publishes for this tag.
    for idx in "${!names[@]}"; do
        if [[ ${names[$idx]} == "$expected" ]]; then
            best=$idx
            break
        fi
    done

    if ((best < 0)); then
        for idx in "${!names[@]}"; do
            case ${names[$idx]} in
                *.zip|*.tar.gz|*.tgz) archive_indexes+=("$idx") ;;
            esac
        done
        if (( ${#archive_indexes[@]} == 1 )); then
            best=${archive_indexes[0]}
        elif (( ${#archive_indexes[@]} > 1 )); then
            die "ambiguous release assets in $CHECKSUM_ASSET_NAME (${names[*]}); publish one archive per release or pin --release-tag"
        else
            die "no usable archive entry found in $CHECKSUM_ASSET_NAME; the existing installation was not touched"
        fi
    fi

    RELEASE_ASSET_NAME=${names[$best]}
    RELEASE_ASSET_SHA256=${digests[$best]}
}

# Makes unzip available, installing it when package installation is allowed.
ensure_unzip() {
    if command -v unzip >/dev/null 2>&1; then
        return 0
    fi
    if ((DRY_RUN)); then
        say '[dry-run] apt-get install -y --no-install-recommends unzip'
        return 0
    fi
    if ((SKIP_DEPS)); then
        die "unzip is required to extract the release archive; fix: apt-get install -y unzip"
    fi
    require_command apt-get "Debian package manager"
    info "installing unzip to extract the release archive"
    run apt-get install -y --no-install-recommends unzip
    if ! command -v unzip >/dev/null 2>&1; then
        die "unzip is still missing after installation; fix: apt-get install -y unzip"
    fi
}

# Returns the lowercase sha256 digest of a file, or fails if it cannot be computed.
sha256_of() {
    local file=$1 output
    require_command sha256sum "coreutils"
    output=$(sha256sum -- "$file") || return 1
    printf '%s' "${output%% *}"
}

# Verifies archive entries before extraction: refuses absolute or traversal paths, symlinks,
# hardlinks and special files so extraction cannot escape the target directory.
archive_entries_safe() {
    local archive=$1 names modes
    case $archive in
        *.zip)
            names=$(unzip -Z1 "$archive" 2>/dev/null) || return 1
            modes=$(unzip -Z "$archive" 2>/dev/null) || return 1
            ;;
        *.tar.gz|*.tgz)
            names=$(tar -tzf "$archive" 2>/dev/null) || return 1
            modes=$(tar -tvzf "$archive" 2>/dev/null) || return 1
            ;;
        *)
            return 1
            ;;
    esac
    if ! awk '/^\// || /(^|\/)\.\.(\/|$)/ { bad = 1 } END { exit bad }' <<<"$names"; then
        return 1
    fi
    if ! awk 'NF && $1 ~ /^[-dlhpcbs?]/ {
            ch = substr($1, 1, 1)
            if (ch != "-" && ch != "d") bad = 1
            checked++
        }
        END { exit (bad || checked == 0) }' <<<"$modes"; then
        return 1
    fi
    return 0
}

# Extracts a release archive into a destination directory by its file extension.
extract_release_archive() {
    local archive=$1 dest=$2
    case $archive in
        *.zip)
            unzip -q -o "$archive" -d "$dest"
            ;;
        *.tar.gz|*.tgz)
            tar -xzf "$archive" -C "$dest"
            ;;
        *)
            return 1
            ;;
    esac
}

# Finds the directory inside the extracted archive that holds the plugin tree.
find_release_root() {
    local extract=$1 candidate
    for candidate in "$extract" "$extract"/*/; do
        if [[ -f "$candidate/lib/PMG/AIClassifier.pm" ]]; then
            printf '%s' "${candidate%/}"
            return 0
        fi
    done
    return 1
}

# Fetches the release, verifies its checksum and extracts it; aborts before any
# install step on every failure, so an existing installation is never touched.
fetch_release() {
    local tag=$RELEASE_TAG
    local api_json checksums checksum_url archive archive_url extract actual

    RELEASE_ROOT=''

    if ((DRY_RUN)); then
        say "[dry-run] resolve the release tag without a token: ${RELEASE_TAG:-$RELEASE_API_URL}"
        say "[dry-run] download $CHECKSUM_ASSET_NAME and the release archive from $RELEASE_DOWNLOAD_BASE"
        say '[dry-run] verify the sha256 checksum, extract to a temporary directory, then install from that tree'
        return 0
    fi

    RELEASE_WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/pmg-ai-classifier-release.XXXXXX")
    TEMP_DIRS+=("$RELEASE_WORK_DIR")

    if [[ -z $tag ]]; then
        api_json="$RELEASE_WORK_DIR/release.json"
        info "resolving the latest release without a token from $RELEASE_API_URL"
        if ! download_file "$RELEASE_API_URL" "$api_json"; then
            die "failed to fetch release metadata from $RELEASE_API_URL; the existing installation was not touched"
        fi
        if ! tag=$(release_api_tag "$api_json"); then
            die "release metadata from $RELEASE_API_URL has no usable tag_name; the existing installation was not touched"
        fi
    fi
    if ! release_tag_valid "$tag"; then
        die "invalid release tag '$tag'; the existing installation was not touched"
    fi
    RELEASE_TAG=$tag

    checksums="$RELEASE_WORK_DIR/$CHECKSUM_ASSET_NAME"
    checksum_url="$RELEASE_DOWNLOAD_BASE/$tag/$CHECKSUM_ASSET_NAME"
    info "release $tag: fetching $checksum_url"
    if ! download_file "$checksum_url" "$checksums"; then
        die "failed to fetch $CHECKSUM_ASSET_NAME for release $tag; the existing installation was not touched"
    fi

    select_release_asset "$checksums" "$tag"

    case $RELEASE_ASSET_NAME in
        *.zip) ensure_unzip ;;
        *.tar.gz|*.tgz) require_command tar "tar is part of a base Debian system" ;;
    esac

    archive="$RELEASE_WORK_DIR/$RELEASE_ASSET_NAME"
    archive_url="$RELEASE_DOWNLOAD_BASE/$tag/$RELEASE_ASSET_NAME"
    info "release $tag: downloading $RELEASE_ASSET_NAME"
    if ! download_file "$archive_url" "$archive"; then
        die "failed to download $archive_url; the existing installation was not touched"
    fi

    if ! actual=$(sha256_of "$archive"); then
        die "failed to compute the sha256 of $RELEASE_ASSET_NAME; the existing installation was not touched"
    fi
    actual=${actual,,}
    if [[ $actual != "$RELEASE_ASSET_SHA256" ]]; then
        die "checksum verification failed for $RELEASE_ASSET_NAME (expected $RELEASE_ASSET_SHA256, got $actual); the existing installation was not touched"
    fi
    ok "release $tag: checksum verified (sha256 $actual)"

    if ! archive_entries_safe "$archive"; then
        die "refusing to extract $RELEASE_ASSET_NAME: archive verification failed (unsafe path, symlink, hardlink or special entry); the existing installation was not touched"
    fi

    extract="$RELEASE_WORK_DIR/extract"
    install -d -m 0700 "$extract"
    if ! extract_release_archive "$archive" "$extract"; then
        die "failed to extract $RELEASE_ASSET_NAME; the existing installation was not touched"
    fi
    if ! RELEASE_ROOT=$(find_release_root "$extract"); then
        die "the release archive carries no lib/PMG/AIClassifier.pm; the existing installation was not touched"
    fi
    ok "release $tag: extracted to a temporary directory"
}

# Resolves the payload tree, fetching and verifying a release archive first when asked.
# A dry run has no extracted tree, so it keeps the local tree and only prints the fetch plan.
prepare_sources() {
    if ((FROM_RELEASE)); then
        fetch_release
        if [[ -n $RELEASE_ROOT ]]; then
            SOURCE_ROOT=$RELEASE_ROOT
        fi
    fi
    resolve_sources
    collect_plugin_sources
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

# Implements "install": host CLI preflight, dependencies, payload, ownership gate, lint gate,
# manifest and persistent installer, then restart. PMG detection runs first so the Debian
# spamassassin package is never installed on a PMG host and the lint gate uses the host's own CLI.
cmd_install() {
    local persistent_target='' persistent_source=''
    require_root
    detect_pmg_host
    if ((PMG_HOST)); then
        info "Proxmox Mail Gateway detected ($PMG_HOST_REASON): using the host SpamAssassin CLI, not installing Debian '$DEBIAN_SPAMASSASSIN_PACKAGE'"
        if command -v dpkg >/dev/null 2>&1 && dpkg -s "$DEBIAN_SPAMASSASSIN_PACKAGE" >/dev/null 2>&1; then
            warn "the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package is also recorded on this PMG host and conflicts with $PMG_SPAMASSASSIN_PACKAGE on /usr/bin/spamassassin"
            warn "  fix: apt-get purge $DEBIAN_SPAMASSASSIN_PACKAGE && apt-get install --reinstall $PMG_SPAMASSASSIN_PACKAGE"
        fi
    else
        info "no Proxmox Mail Gateway detected: the Debian '$DEBIAN_SPAMASSASSIN_PACKAGE' package is part of the package set"
    fi
    spamassassin_cli_gate preinstall
    install_deps
    spamassassin_cli_gate postdeps
    prepare_sources
    module_gate
    ensure_directories
    write_config_if_missing
    migrate_config
    warn_plain_http_endpoint
    ensure_log_file
    install_payload
    ownership_gate
    if ! lint_gate; then
        rollback_payload
        die "lint gate failed; the payload was rolled back and the service was not restarted"
    fi
    persistent_target=$(resolve_persistent_installer_target)
    if [[ -n $persistent_target ]]; then
        MANIFEST_EXTRAS+=("$persistent_target")
    fi
    write_manifest
    restart_service
    if [[ -n $persistent_target ]]; then
        if persistent_source=$(installer_source_path); then
            replace_persistent_installer "$persistent_target" "$persistent_source"
        else
            warn "persistent installer replacement skipped: no readable installer script found"
        fi
    fi
    ok "installation complete; verify with: $PROGRAM status"
}

# Implements "update": host CLI preflight, replace payload, re-verify ownership, lint, write
# manifest, restart. Update installs no packages, so a missing CLI is fatal before any file changes.
cmd_update() {
    local persistent_target='' persistent_source=''
    require_root
    if ! installation_present; then
        die "no installation found at $RULES_FILE; run '$PROGRAM install' first"
    fi
    persistent_target=$(resolve_persistent_installer_target)
    detect_pmg_host
    spamassassin_cli_gate update
    module_gate
    prepare_sources
    ensure_directories
    if [[ -f $CONFIG_FILE ]] && ! config_json_valid; then
        die "existing configuration is not a valid JSON object: $CONFIG_FILE (fix it before updating)"
    fi
    migrate_config
    warn_plain_http_endpoint
    ensure_log_file
    install_payload
    ownership_gate
    if ! lint_gate; then
        rollback_payload
        die "lint gate failed; the payload was rolled back and the service was not restarted"
    fi
    if [[ -n $persistent_target ]]; then
        MANIFEST_EXTRAS+=("$persistent_target")
    fi
    write_manifest
    restart_service
    if [[ -n $persistent_target ]]; then
        if persistent_source=$(installer_source_path); then
            replace_persistent_installer "$persistent_target" "$persistent_source"
        else
            warn "persistent installer replacement skipped: no readable installer script found"
        fi
    fi
    ok "update complete; verify with: $PROGRAM status"
}

# Reads the manifest into UNINSTALL_TARGETS, falling back to the documented paths.
collect_uninstall_targets() {
    local line target
    UNINSTALL_TARGETS=()
    if [[ -f $MANIFEST ]]; then
        while IFS= read -r line; do
            [[ -z $line || $line == '#'* ]] && continue
            [[ $line == /* ]] || continue
            UNINSTALL_TARGETS+=("$line")
        done <"$MANIFEST"
    fi
    # Always include the known managed paths so a missing or stale manifest cannot orphan files.
    for target in "$RULES_FILE" "$LOGROTATE_FILE" "$PLUGIN_LIB_DIR/PMG/AIClassifier.pm"; do
        local present=0 existing
        for existing in "${UNINSTALL_TARGETS[@]+"${UNINSTALL_TARGETS[@]}"}"; do
            [[ $existing == "$target" ]] && present=1
        done
        ((present)) || UNINSTALL_TARGETS+=("$target")
    done
    local module
    for module in "$PLUGIN_LIB_DIR"/PMG/AIClassifier/*.pm; do
        [[ -e $module ]] || continue
        UNINSTALL_TARGETS+=("$module")
    done
}

# Implements "uninstall": remove managed files, keep config and log, restart the service.
cmd_uninstall() {
    require_root
    local target removed=0 manifest_persistent=''
    resolve_effective_log_path
    collect_uninstall_targets
    manifest_persistent=$(persistent_installer_from_manifest "$MANIFEST" || true)

    if ((DRY_RUN)); then
        for target in "${UNINSTALL_TARGETS[@]}"; do
            say "[dry-run] remove $target (if present)"
        done
        say "[dry-run] remove install manifest $MANIFEST and the backup directory"
        say "[dry-run] keep $CONFIG_FILE and $EFFECTIVE_LOG_FILE"
        say "[dry-run] systemctl restart $SERVICE_UNIT"
        return 0
    fi

    for target in "${UNINSTALL_TARGETS[@]}"; do
        if [[ -e $target || -L $target ]]; then
            rm -f -- "$target"
            removed=$((removed + 1))
            info "removed $target"
        fi
    done

    rmdir "$PLUGIN_TARGET_DIR/AIClassifier" >/dev/null 2>&1 || true
    rmdir "$PLUGIN_TARGET_DIR" >/dev/null 2>&1 || true

    rm -f -- "$MANIFEST"
    rm -rf -- "$BACKUP_DIR"
    rmdir "$STATE_DIR" >/dev/null 2>&1 || true

    if ((removed == 0)); then
        info "no managed files were present; nothing to remove"
    else
        ok "removed $removed managed file(s)"
    fi

    if [[ -f $CONFIG_FILE ]]; then
        say "notice: configuration kept at $CONFIG_FILE (it contains your API key)"
    else
        say "notice: no configuration file present at $CONFIG_FILE"
    fi
    if [[ -f $EFFECTIVE_LOG_FILE ]]; then
        say "notice: log kept at $EFFECTIVE_LOG_FILE"
    else
        say "notice: no log file present at $EFFECTIVE_LOG_FILE"
    fi
    if [[ -z $manifest_persistent && -f $PERSISTENT_INSTALLER_DEFAULT ]]; then
        say "notice: persistent installer kept at $PERSISTENT_INSTALLER_DEFAULT (not recorded in the install manifest)"
    fi
    say "notice: remove those paths by hand if you want a clean host"

    # The retained paths are what an operator will reuse on reinstall; report, do not block.
    if [[ -f $CONFIG_FILE ]] && ! as_runtime cat -- "$CONFIG_FILE" >/dev/null 2>&1; then
        warn "$RUNTIME_USER cannot read $CONFIG_FILE; a reinstall will re-apply ownership"
    fi
    if [[ -f $EFFECTIVE_LOG_FILE ]] && ! runtime_can_append "$EFFECTIVE_LOG_FILE"; then
        warn "$RUNTIME_USER cannot append to $EFFECTIVE_LOG_FILE; a reinstall will re-apply ownership"
    fi

    restart_service
    ok "uninstall complete"
}

# Prints one status row and counts failures, keeping the report plain and parseable.
status_row() {
    local name=$1 state=$2 detail=$3
    printf '%-10s %-7s %s\n' "$name" "$state" "$detail"
    if [[ $state == 'FAIL' ]]; then
        STATUS_FAILS=$((STATUS_FAILS + 1))
    fi
}

# Checks whether the plugin payload is complete, using the manifest when it exists, and verifies
# every module is root owned and not group or world writable.
status_plugin() {
    local plugin_file plugin_state plugin_detail plugin_count=0 plugin_missing=0 plugin_bad=0
    local -a plugin_targets=()
    if [[ -f $MANIFEST ]]; then
        while IFS= read -r plugin_file; do
            [[ -z $plugin_file || $plugin_file == '#'* ]] && continue
            case $plugin_file in
                "$PLUGIN_LIB_DIR"/PMG/*) plugin_targets+=("$plugin_file") ;;
            esac
        done <"$MANIFEST"
    else
        plugin_targets=("$PLUGIN_LIB_DIR/PMG/AIClassifier.pm")
        for plugin_file in "$PLUGIN_LIB_DIR"/PMG/AIClassifier/*.pm; do
            [[ -e $plugin_file ]] && plugin_targets+=("$plugin_file")
        done
    fi
    for plugin_file in "${plugin_targets[@]+"${plugin_targets[@]}"}"; do
        plugin_count=$((plugin_count + 1))
        if [[ ! -f $plugin_file ]]; then
            plugin_missing=$((plugin_missing + 1))
            continue
        fi
        if ! plugin_state=$(ownership_matches "$plugin_file" 0 0 644); then
            plugin_bad=$((plugin_bad + 1))
            plugin_detail=$plugin_state
        fi
    done
    if ((plugin_count == 0)); then
        status_row 'plugin' 'FAIL' "absent; run '$PROGRAM install'"
    elif ((plugin_missing > 0)); then
        status_row 'plugin' 'FAIL' "incomplete: $plugin_missing of $plugin_count module(s) missing"
    elif ((plugin_bad > 0)); then
        status_row 'plugin' 'FAIL' "wrong ownership or mode ($plugin_detail) on $plugin_bad of $plugin_count module(s); fix: chown root:root and chmod 0644 under $PLUGIN_LIB_DIR/PMG"
    else
        status_row 'plugin' 'PASS' "present ($plugin_count module(s)), root:root 0644"
    fi
}

# Checks the rules file exists at the verified path, declares all three symbols, and is root owned
# 0644.
status_rules() {
    local state
    if [[ ! -f $RULES_FILE ]]; then
        status_row 'rules' 'FAIL' "absent: $RULES_FILE; run '$PROGRAM install'"
        return 0
    fi
    if ! grep -q 'PMG_AI_SPAM_CLEAN' -- "$RULES_FILE" \
        || ! grep -q 'PMG_AI_SPAM_LOW' -- "$RULES_FILE" \
        || ! grep -q 'PMG_AI_SPAM_HIGH' -- "$RULES_FILE"; then
        status_row 'rules' 'FAIL' "present but missing PMG_AI_SPAM_CLEAN/PMG_AI_SPAM_LOW/PMG_AI_SPAM_HIGH: $RULES_FILE"
        return 0
    fi
    if ! state=$(ownership_matches "$RULES_FILE" 0 0 644); then
        status_row 'rules' 'FAIL' "wrong ownership ($state); fix: chown root:root '$RULES_FILE' && chmod 0644 '$RULES_FILE'"
        return 0
    fi
    status_row 'rules' 'PASS' "present at verified path $RULES_FILE, root:root 0644"
}

# Checks the config is valid JSON with a key, readable by the runtime identity, and carries the
# documented owner and mode.
status_config() {
    local gid problem state
    if [[ ! -f $CONFIG_FILE ]]; then
        status_row 'config' 'FAIL' "absent: $CONFIG_FILE; run '$PROGRAM install'"
        return 0
    fi
    problem=$(config_problem)
    if [[ -n $problem ]]; then
        status_row 'config' 'FAIL' "$problem: $CONFIG_FILE"
        return 0
    fi
    if ! as_runtime cat -- "$CONFIG_FILE" >/dev/null 2>&1; then
        status_row 'config' 'FAIL' "not readable by $RUNTIME_USER; fix: chown root:$RUNTIME_GROUP '$CONFIG_FILE' && chmod 0640 '$CONFIG_FILE'"
        return 0
    fi
    gid=$(runtime_gid)
    if ! state=$(ownership_matches "$CONFIG_FILE" 0 "$gid" 640); then
        status_row 'config' 'FAIL' "wrong ownership ($state); fix: chown root:$RUNTIME_GROUP '$CONFIG_FILE' && chmod 0640 '$CONFIG_FILE'"
        return 0
    fi
    status_row 'config' 'PASS' "present, valid, root:$RUNTIME_GROUP 0640, readable by $RUNTIME_USER"
}

# Checks the log exists, has the documented owner and mode, and the runtime identity can append.
status_log() {
    local gid state
    resolve_effective_log_path
    if [[ ! -f $EFFECTIVE_LOG_FILE ]]; then
        status_row 'log' 'FAIL' "absent: $EFFECTIVE_LOG_FILE (re-run install to create it)"
        return 0
    fi
    if ! runtime_can_append "$EFFECTIVE_LOG_FILE"; then
        status_row 'log' 'FAIL' "not writable by $RUNTIME_USER; fix: chown root:$RUNTIME_GROUP '$EFFECTIVE_LOG_FILE' && chmod 0660 '$EFFECTIVE_LOG_FILE'"
        return 0
    fi
    gid=$(runtime_gid)
    if ! state=$(ownership_matches "$EFFECTIVE_LOG_FILE" 0 "$gid" 660); then
        status_row 'log' 'FAIL' "wrong ownership ($state); fix: chown root:$RUNTIME_GROUP '$EFFECTIVE_LOG_FILE' && chmod 0660 '$EFFECTIVE_LOG_FILE'"
        return 0
    fi
    status_row 'log' 'PASS' "root:$RUNTIME_GROUP 0660, writable by $RUNTIME_USER (append verified)"
}

# Checks the state directory exists, has the documented ownership and is traversable.
status_state() {
    local gid found
    if [[ ! -d $STATE_DIR ]]; then
        status_row 'state' 'FAIL' "absent: $STATE_DIR; run '$PROGRAM install'"
        return 0
    fi
    gid=$(runtime_gid)
    if ! found=$(ownership_matches "$STATE_DIR" 0 "$gid" 750); then
        status_row 'state' 'FAIL' "wrong ownership ($found); fix: chown root:$RUNTIME_GROUP '$STATE_DIR' && chmod 0750 '$STATE_DIR'"
        return 0
    fi
    if ! as_runtime test -x "$STATE_DIR" >/dev/null 2>&1; then
        status_row 'state' 'FAIL' "not traversable by $RUNTIME_USER; fix: chmod 0750 '$STATE_DIR'"
        return 0
    fi
    status_row 'state' 'PASS' "present, root:$RUNTIME_GROUP 0750, traversable"
}

# Checks the logrotate configuration is installed.
status_logrotate() {
    if [[ ! -f $LOGROTATE_FILE ]]; then
        status_row 'logrotate' 'FAIL' "absent: $LOGROTATE_FILE; run '$PROGRAM install'"
        return 0
    fi
    status_row 'logrotate' 'PASS' "present at $LOGROTATE_FILE"
}

# Checks the Perl module gate independently of package names. The HTTPS modules are part of the
# gate because a missing driver silently turns every production call into a fail-open.
status_modules() {
    if perl -M'LWP::UserAgent' -M'LWP::Protocol::https' -M'IO::Socket::SSL' -M'JSON::PP' -M'Time::HiRes' -e 1 >/dev/null 2>&1; then
        status_row 'modules' 'PASS' "LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes load"
    else
        status_row 'modules' 'FAIL' "missing Perl modules; fix: apt-get install -y libwww-perl liblwp-protocol-https-perl libio-socket-ssl-perl libjson-pp-perl"
    fi
}

# Reports whether the configured endpoint protects the API key and mail evidence in transit.
status_transport() {
    local url
    if [[ ! -f $CONFIG_FILE ]]; then
        status_row 'transport' 'SKIP' "no configuration to inspect"
        return 0
    fi
    url=$(config_string 'openrouter_url')
    if [[ -z $url ]]; then
        status_row 'transport' 'PASS' "default https:// OpenRouter endpoint"
        return 0
    fi
    case $url in
        https://*)
            status_row 'transport' 'PASS' "https endpoint configured"
            ;;
        http://*)
            status_row 'transport' 'WARN' "plain HTTP endpoint: the API key and mail evidence are sent unencrypted"
            ;;
        *)
            status_row 'transport' 'WARN' "unrecognised openrouter_url scheme; use https://"
            ;;
    esac
    return 0
}

# Runs the lint gate for status with the resolved host CLI, or explains why it is not applicable.
status_lint() {
    local output rc
    if [[ ! -f $RULES_FILE || ! -f "$PLUGIN_LIB_DIR/PMG/AIClassifier.pm" ]]; then
        status_row 'lint' 'SKIP' "not installed"
        return 0
    fi
    if ! spamassassin_cli_resolve; then
        status_row 'lint' 'FAIL' "spamassassin CLI not found or does not report a version"
        return 0
    fi
    set +e
    output=$("$SPAMASSASSIN_CLI" --lint --siteconfigpath="$RULES_DIR" 2>&1)
    rc=$?
    set -e
    if ((rc != 0)) || lint_output_fatal "$output"; then
        status_row 'lint' 'FAIL' "spamassassin --lint exit $rc: ${output//$'\n'/ }"
        return 0
    fi
    status_row 'lint' 'PASS' "spamassassin --lint clean ($SPAMASSASSIN_CLI)"
}

# Reports whether the SpamAssassin consumer is active, or that systemd is unavailable.
status_service() {
    if [[ -n $RESTART_CMD ]]; then
        status_row 'service' 'SKIP' "restart delegated to --restart-cmd"
        return 0
    fi
    if [[ ! -d /run/systemd/system ]] || ! command -v systemctl >/dev/null 2>&1; then
        status_row 'service' 'SKIP' "systemd not running (not a PMG node)"
        return 0
    fi
    if systemctl is-active --quiet "$SERVICE_UNIT" 2>/dev/null; then
        status_row 'service' 'PASS' "$SERVICE_UNIT active"
    else
        status_row 'service' 'FAIL' "$SERVICE_UNIT not active; fix: systemctl restart $SERVICE_UNIT"
    fi
}

# Implements "status": a plain, component by component report with a non-zero exit on failure.
cmd_status() {
    require_root
    STATUS_FAILS=0
    say "pmg-ai-classifier $VERSION status"
    status_plugin
    status_rules
    status_config
    status_log
    status_state
    status_logrotate
    status_modules
    status_transport
    status_lint
    status_service
    status_row 'breaker' 'SKIP' "n/a (per-process state, not installer managed)"
    if ((STATUS_FAILS > 0)); then
        say "status: $STATUS_FAILS check(s) failed"
        exit 1
    fi
    say "status: all checks passed"
    exit 0
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

# Rejects --api-key-stdin when this script is piped to bash: standard input then carries script
# text, not the key, so the option is refused with a usage error before any state is created.
validate_api_key_stdin_source() {
    if ((API_KEY_STDIN)) && ! script_has_source_file; then
        usage_error "--api-key-stdin cannot be used when install.sh is piped to bash: standard input carries the script itself; use --api-key-file FILE, or download install.sh to a file first and run it with --api-key-stdin"
    fi
}

# Rejects release option combinations that would otherwise silently do nothing.
validate_release_options() {
    if [[ -n $RELEASE_TAG ]] && ! release_tag_valid "$RELEASE_TAG"; then
        usage_error "invalid --release-tag '$RELEASE_TAG': use letters, digits, dot, underscore or hyphen"
    fi
    if ! release_url_valid "$RELEASE_API_URL"; then
        usage_error "invalid --release-api-url '$RELEASE_API_URL': expected an http(s) URL"
    fi
    if ! release_url_valid "$RELEASE_DOWNLOAD_BASE"; then
        usage_error "invalid --release-download-base '$RELEASE_DOWNLOAD_BASE': expected an http(s) URL"
    fi
    if ((FROM_RELEASE)); then
        if ((SOURCE_ROOT_SET)); then
            usage_error "--from-release cannot be combined with --source-root"
        fi
        case $COMMAND in
            install|update) ;;
            *) usage_error "--from-release is only valid with install or update" ;;
        esac
    elif [[ -n $RELEASE_TAG ]] || ((RELEASE_URL_OVERRIDDEN)); then
        usage_error "--release-tag and the release URL options require --from-release"
    fi
    if ((RELEASE_URL_OVERRIDDEN)); then
        warn "release fetching uses an overridden URL; use this only for a mirror or a local release simulation"
        if [[ $RELEASE_API_URL == http://* || $RELEASE_DOWNLOAD_BASE == http://* ]]; then
            warn "plain http is in use for release fetching; the default GitHub endpoints are https only"
        fi
    fi
}

# Parses global options and the single subcommand, rejecting unknown arguments.
parse_args() {
    while (($# > 0)); do
        case $1 in
            install|update|uninstall|status|help)
                [[ -z $COMMAND ]] || usage_error "only one command may be given (got '$COMMAND' and '$1')"
                COMMAND=$1
                shift
                ;;
            -h|--help)
                COMMAND='help'
                shift
                ;;
            -V|--version)
                say "$PROGRAM $VERSION"
                exit 0
                ;;
            -n|--dry-run)
                DRY_RUN=1
                shift
                ;;
            --skip-deps)
                SKIP_DEPS=1
                shift
                ;;
            --non-interactive)
                NON_INTERACTIVE=1
                shift
                ;;
            --api-key-stdin)
                API_KEY_STDIN=1
                shift
                ;;
            --source-root)
                (($# >= 2)) || usage_error "--source-root requires a directory"
                SOURCE_ROOT=$2
                SOURCE_ROOT_SET=1
                shift 2
                ;;
            --source-root=*)
                SOURCE_ROOT=${1#*=}
                SOURCE_ROOT_SET=1
                shift
                ;;
            --from-release|--release)
                FROM_RELEASE=1
                shift
                ;;
            --release-tag)
                (($# >= 2)) || usage_error "--release-tag requires a tag"
                [[ -n $2 ]] || usage_error "empty --release-tag is not valid: provide a release tag"
                RELEASE_TAG=$2
                shift 2
                ;;
            --release-tag=*)
                RELEASE_TAG=${1#*=}
                [[ -n $RELEASE_TAG ]] || usage_error "empty --release-tag is not valid: provide a release tag"
                shift
                ;;
            --release-api-url)
                (($# >= 2)) || usage_error "--release-api-url requires a URL"
                RELEASE_API_URL=$2
                RELEASE_URL_OVERRIDDEN=1
                shift 2
                ;;
            --release-api-url=*)
                RELEASE_API_URL=${1#*=}
                RELEASE_URL_OVERRIDDEN=1
                shift
                ;;
            --release-download-base)
                (($# >= 2)) || usage_error "--release-download-base requires a URL"
                RELEASE_DOWNLOAD_BASE=$2
                RELEASE_URL_OVERRIDDEN=1
                shift 2
                ;;
            --release-download-base=*)
                RELEASE_DOWNLOAD_BASE=${1#*=}
                RELEASE_URL_OVERRIDDEN=1
                shift
                ;;
            --api-key-file)
                (($# >= 2)) || usage_error "--api-key-file requires a path"
                API_KEY_FILE=$2
                shift 2
                ;;
            --api-key-file=*)
                API_KEY_FILE=${1#*=}
                shift
                ;;
            --restart-cmd)
                (($# >= 2)) || usage_error "--restart-cmd requires a command"
                RESTART_CMD=$2
                shift 2
                ;;
            --restart-cmd=*)
                RESTART_CMD=${1#*=}
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                usage_error "unknown option: $1"
                ;;
            *)
                usage_error "unknown argument: $1"
                ;;
        esac
    done
    if (($# > 0)); then
        usage_error "unexpected argument: $1"
    fi
    [[ -n $COMMAND ]] || usage_error "no command given"
    validate_api_key_stdin_source
    validate_release_options
}

# Dispatches the parsed command to its implementation.
main() {
    parse_args "$@"
    case $COMMAND in
        help)
            usage
            ;;
        install)
            cmd_install
            ;;
        update)
            cmd_update
            ;;
        uninstall)
            cmd_uninstall
            ;;
        status)
            cmd_status
            ;;
        *)
            usage_error "unknown command: $COMMAND"
            ;;
    esac
}

main "$@"
