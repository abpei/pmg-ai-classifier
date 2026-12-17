#!/usr/bin/env bash
# Verified self-updating bootstrap for pmg-ai-classifier: resolves a release tag without a token,
# downloads the release zip and sha256sums.txt into temporary storage, verifies the checksum before
# extracting or executing anything from the archive, runs the extracted installer as install or
# update based on installer status, and only after success atomically persists the installer copy.
set -euo pipefail

VERSION='0.1.5'
PROGRAM='bootstrap.sh'

# Release endpoints: tokenless GitHub API and release asset download base.
GITHUB_REPO_SLUG='abpei/pmg-ai-classifier'
RELEASE_API_URL_DEFAULT="https://api.github.com/repos/$GITHUB_REPO_SLUG/releases/latest"
RELEASE_DOWNLOAD_BASE_DEFAULT="https://github.com/$GITHUB_REPO_SLUG/releases/download"
CHECKSUM_ASSET_NAME='sha256sums.txt'

# Paths used to inspect an existing installation and persist the installer copy after success.
STATE_DIR='/var/lib/pmg-ai-classifier'
MANIFEST="$STATE_DIR/installed-files.txt"
PLUGIN_LIB_DIR='/usr/share/perl5'
RULES_FILE='/etc/mail/spamassassin/10-pmg-ai-classifier.cf'
LOGROTATE_FILE='/etc/logrotate.d/pmg-ai-classifier'
PERSISTENT_INSTALLER_DEFAULT='/usr/local/sbin/pmg-ai-classifier'

# Command line state; PASS_ARGS holds installer options forwarded verbatim.
RELEASE_TAG=''
RELEASE_API_URL=$RELEASE_API_URL_DEFAULT
RELEASE_DOWNLOAD_BASE=$RELEASE_DOWNLOAD_BASE_DEFAULT
RELEASE_URL_OVERRIDDEN=0
DRY_RUN=0
SKIP_DEPS=0
PASS_ARGS=()

# Release fetch and cleanup state.
WORK_DIR=''
RELEASE_ASSET_NAME=''
RELEASE_ASSET_SHA256=''
TEMP_FILES=()
TEMP_DIRS=()

# Removes only the temporary files and directories this run created.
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

# Prints a command line problem and exits with the documented usage status.
usage_error() {
    error "$*"
    printf 'Try "%s --help" for usage.\n' "$PROGRAM" >&2
    exit 2
}

# Prints the full usage text; every option is documented here.
usage() {
    cat <<EOF
Usage: $PROGRAM [options]

Fetches a pmg-ai-classifier GitHub release without a token, verifies the release
zip against sha256sums.txt in temporary storage, extracts it, and runs the
extracted installer: install for a fresh node or update for an existing
installation. After success it atomically replaces the persistent installer
copy at $PERSISTENT_INSTALLER_DEFAULT (or the path recorded in the install
manifest) using a temporary file and mv.

Options:
      --release-tag TAG    Fetch this tag instead of resolving the latest
                           release through the GitHub API.
      --release-api-url URL
                           Release metadata endpoint, used to resolve the latest
                           tag (default: the GitHub API releases/latest URL).
      --release-download-base URL
                           Base URL for release assets, appended as
                           URL/TAG/ASSET (default: the GitHub release download
                           base). Mirrors and local release simulations only.
      --api-key-file FILE  Forwarded to install.sh: read the OpenRouter API key
                           from FILE (one line, never echoed).
      --api-key-stdin      Forwarded to install.sh: read the API key from stdin.
      --non-interactive    Forwarded to install.sh: never prompt.
      --skip-deps          Forwarded to install.sh: do not run apt-get for
                           installer dependencies (unzip is still required).
      --restart-cmd CMD    Forwarded to install.sh: use CMD instead of
                           "systemctl restart pmg-smtp-filter".
  -n, --dry-run            Print the plan without downloading or changing
                           anything.
      --                   Treat all remaining arguments as install.sh options.
  -h, --help               Show this text.
  -V, --version            Print the bootstrap version.

Exit status:
  0  bootstrap and the selected installer command succeeded
  1  failure; no installation file was modified before verification succeeded
  2  usage error
EOF
}

# Fails unless the script runs as root, which installer status and every mutating step require.
require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        die "this command must run as root (try: sudo $PROGRAM)"
    fi
}

# Fails with a hint when a required base command is missing.
require_command() {
    local name=$1 package=$2
    command -v "$name" >/dev/null 2>&1 || die "required command '$name' is missing; install the $package package"
}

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

# Selects the exact release zip entry out of sha256sums.txt and records its digest. Remote file
# names that could escape the temporary directory are refused instead of trusted.
select_release_asset() {
    local checksums=$1 tag=$2
    local expected="pmg-ai-classifier-$tag.zip"
    local digest name count=0 found_digest=''

    while IFS=$'\t' read -r digest name; do
        [[ -n $digest && -n $name ]] || continue
        if [[ $name == */* || $name == .* || $name == -* ]]; then
            die "refusing unsafe file name in $CHECKSUM_ASSET_NAME: $name; nothing from the release was executed"
        fi
        if [[ $name == "$expected" ]]; then
            count=$((count + 1))
            if ((count == 1)); then
                found_digest=$digest
            fi
        fi
    done < <(awk '
        { sub(/\r$/, "") }
        NF >= 2 && length($1) == 64 && $1 ~ /^[0-9A-Fa-f]+$/ {
            name = $2
            sub(/^\*/, "", name)
            printf "%s\t%s\n", tolower($1), name
        }
    ' "$checksums")

    if ((count == 0)); then
        die "no $expected entry found in $CHECKSUM_ASSET_NAME; nothing from the release was executed"
    fi
    if ((count > 1)); then
        die "duplicate entries for $expected in $CHECKSUM_ASSET_NAME; nothing from the release was executed"
    fi
    RELEASE_ASSET_NAME=$expected
    RELEASE_ASSET_SHA256=$found_digest
}

# Makes unzip available after the archive checksum passed; package installation is skipped when
# --skip-deps was given and the missing tool is reported instead.
ensure_unzip() {
    if command -v unzip >/dev/null 2>&1; then
        return 0
    fi
    if ((SKIP_DEPS)); then
        die "unzip is required to extract the verified release archive; fix: apt-get install -y unzip"
    fi
    require_command apt-get "Debian package manager"
    info "installing unzip to extract the verified release archive"
    if ! apt-get install -y --no-install-recommends unzip; then
        die "failed to install unzip to extract the verified release archive"
    fi
    command -v unzip >/dev/null 2>&1 || die "unzip is still missing after installation"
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

# Finds the directory inside the extracted archive that holds install.sh and the plugin tree.
find_release_root() {
    local extract=$1 candidate
    for candidate in "$extract" "$extract"/*/; do
        if [[ -f "${candidate%/}/install.sh" && -f "${candidate%/}/lib/PMG/AIClassifier.pm" ]]; then
            printf '%s' "${candidate%/}"
            return 0
        fi
    done
    return 1
}

# Prints the persistent installer path recorded in the install manifest, if any; it accepts only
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

# Records the persistent installer path in the install manifest when absent, preserving the
# manifest ownership, mode and existing entries and replacing the manifest atomically.
record_persistent_installer_in_manifest() {
    local target=$1 tmp line found=0
    [[ -n $target ]] || return 0
    if ((DRY_RUN)); then
        say "[dry-run] record $target in install manifest $MANIFEST"
        return 0
    fi
    if [[ ! -f $MANIFEST ]]; then
        warn "install manifest missing; persistent installer not recorded: $MANIFEST"
        return 0
    fi
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == "$target" ]]; then
            found=1
            break
        fi
    done <"$MANIFEST"
    ((found)) && return 0
    tmp=$(mktemp "$STATE_DIR/.manifest.XXXXXX") \
        || die "cannot create temporary manifest in $STATE_DIR"
    TEMP_FILES+=("$tmp")
    {
        while IFS= read -r line || [[ -n $line ]]; do
            printf '%s\n' "$line"
        done <"$MANIFEST"
        printf '%s\n' "$target"
    } >"$tmp"
    chown --reference="$MANIFEST" -- "$tmp" \
        || die "cannot preserve manifest ownership on $tmp"
    chmod --reference="$MANIFEST" -- "$tmp" \
        || die "cannot preserve manifest mode on $tmp"
    mv -f -- "$tmp" "$MANIFEST"
    info "recorded persistent installer in $MANIFEST: $target"
}

# Runs the extracted installer status and selects install for a fresh node or update for an
# existing installation; a failed status check with installed payload present still selects update.
choose_installer_action() {
    local installer=$1 status_file=$2
    local output status_rc=0

    info "checking installation state with install.sh status"
    if output=$("$installer" status 2>&1); then
        status_rc=0
    else
        status_rc=$?
    fi
    printf '%s\n' "$output" >"$status_file"

    if ((status_rc == 0)); then
        SELECTED_ACTION='update'
        info "existing installation detected (installer status passed): selecting install.sh update"
        return 0
    fi
    if ((status_rc != 1)); then
        printf '%s\n' "$output" >&2
        die "installer status failed unexpectedly (exit $status_rc); no files were modified"
    fi

    # A fresh node reports the rules file absent and the plugin incomplete or absent; any installed
    # rules or plugin component means the existing installation should be updated instead.
    if grep -Eq '^rules[[:space:]]+FAIL[[:space:]]+absent' <<<"$output" \
        && grep -Eq '^plugin[[:space:]]+FAIL[[:space:]]+(absent|incomplete:)' <<<"$output"; then
        SELECTED_ACTION='install'
        info "fresh node detected (installer status reports no installation): selecting install.sh install"
        return 0
    fi
    SELECTED_ACTION='update'
    info "existing installation detected (installer status reported component checks): selecting install.sh update"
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

# Prints the plan without touching the network, temporary archive storage or installed files.
print_dry_run_plan() {
    local status_output=''
    say "[dry-run] resolve the release tag without a token: ${RELEASE_TAG:-$RELEASE_API_URL}"
    say "[dry-run] download $CHECKSUM_ASSET_NAME and the release zip into mktemp storage from $RELEASE_DOWNLOAD_BASE"
    say "[dry-run] verify the zip sha256 checksum before extracting or executing anything from it"
    say "[dry-run] extract the verified zip, run install.sh status, then install.sh install or update"
    status_output=$(persistent_installer_from_manifest "$MANIFEST" || true)
    if [[ -n $status_output ]]; then
        say "[dry-run] after success atomically replace the persistent installer at $status_output using a temporary file and mv"
    else
        say "[dry-run] after success atomically replace the persistent installer at $PERSISTENT_INSTALLER_DEFAULT using a temporary file and mv"
    fi
}

# Rejects forwarded --api-key-stdin when bootstrap.sh is piped to bash: standard input then
# carries script text, so the option cannot deliver a key and is refused before any download.
validate_api_key_stdin_source() {
    local arg
    if script_has_source_file; then
        return 0
    fi
    for arg in "${PASS_ARGS[@]+"${PASS_ARGS[@]}"}"; do
        if [[ $arg == '--api-key-stdin' ]]; then
            usage_error "--api-key-stdin cannot be used when bootstrap.sh is piped to bash: standard input carries the script itself; use --api-key-file FILE, or download bootstrap.sh to a file first and run it with --api-key-stdin"
        fi
    done
}

# Rejects invalid tag and URL combinations before any network request is made.
validate_options() {
    if [[ -n $RELEASE_TAG ]] && ! release_tag_valid "$RELEASE_TAG"; then
        usage_error "invalid --release-tag '$RELEASE_TAG': use letters, digits, dot, underscore or hyphen"
    fi
    if ! release_url_valid "$RELEASE_API_URL"; then
        usage_error "invalid --release-api-url '$RELEASE_API_URL': expected an http(s) URL"
    fi
    if ! release_url_valid "$RELEASE_DOWNLOAD_BASE"; then
        usage_error "invalid --release-download-base '$RELEASE_DOWNLOAD_BASE': expected an http(s) URL"
    fi
    if ((RELEASE_URL_OVERRIDDEN)); then
        warn "release fetching uses an overridden URL; use this only for a mirror or a local release simulation"
        if [[ $RELEASE_API_URL == http://* || $RELEASE_DOWNLOAD_BASE == http://* ]]; then
            warn "plain http is in use for release fetching; the default GitHub endpoints are https only"
        fi
    fi
}

# Parses bootstrap options and collects installer options to forward to install.sh.
parse_args() {
    while (($# > 0)); do
        case $1 in
            -h|--help)
                usage
                exit 0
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
                PASS_ARGS+=("--skip-deps")
                shift
                ;;
            --non-interactive)
                PASS_ARGS+=("--non-interactive")
                shift
                ;;
            --api-key-stdin)
                PASS_ARGS+=("--api-key-stdin")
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
                PASS_ARGS+=("--api-key-file" "$2")
                shift 2
                ;;
            --api-key-file=*)
                PASS_ARGS+=("$1")
                shift
                ;;
            --restart-cmd)
                (($# >= 2)) || usage_error "--restart-cmd requires a command"
                PASS_ARGS+=("--restart-cmd" "$2")
                shift 2
                ;;
            --restart-cmd=*)
                PASS_ARGS+=("$1")
                shift
                ;;
            --)
                shift
                while (($# > 0)); do
                    PASS_ARGS+=("$1")
                    shift
                done
                break
                ;;
            -*)
                usage_error "unknown option: $1"
                ;;
            *)
                usage_error "unexpected argument: $1"
                ;;
        esac
    done
    validate_api_key_stdin_source
    validate_options
}

# Runs the complete verified bootstrap flow.
main() {
    local tag api_json checksums checksum_url archive archive_url actual extract release_root
    local installer status_file rc target

    parse_args "$@"
    require_root

    if ((DRY_RUN)); then
        print_dry_run_plan
        exit 0
    fi

    WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/pmg-ai-classifier-bootstrap.XXXXXX") \
        || die "cannot create temporary storage for the release download"
    TEMP_DIRS+=("$WORK_DIR")

    tag=$RELEASE_TAG
    if [[ -z $tag ]]; then
        info "resolving the latest release without a token from $RELEASE_API_URL"
        api_json="$WORK_DIR/release.json"
        if ! download_file "$RELEASE_API_URL" "$api_json"; then
            die "failed to fetch release metadata from $RELEASE_API_URL; no installation files were modified"
        fi
        if ! tag=$(release_api_tag "$api_json"); then
            die "release metadata from $RELEASE_API_URL has no usable tag_name; no installation files were modified"
        fi
    fi
    if ! release_tag_valid "$tag"; then
        die "invalid release tag '$tag'; no installation files were modified"
    fi
    RELEASE_TAG=$tag

    checksums="$WORK_DIR/$CHECKSUM_ASSET_NAME"
    checksum_url="$RELEASE_DOWNLOAD_BASE/$tag/$CHECKSUM_ASSET_NAME"
    info "release $tag: fetching $checksum_url"
    if ! download_file "$checksum_url" "$checksums"; then
        die "failed to fetch $CHECKSUM_ASSET_NAME for release $tag; no installation files were modified"
    fi
    select_release_asset "$checksums" "$tag"

    archive="$WORK_DIR/$RELEASE_ASSET_NAME"
    archive_url="$RELEASE_DOWNLOAD_BASE/$tag/$RELEASE_ASSET_NAME"
    info "release $tag: downloading $RELEASE_ASSET_NAME"
    if ! download_file "$archive_url" "$archive"; then
        die "failed to download $archive_url; no installation files were modified"
    fi

    if ! actual=$(sha256_of "$archive"); then
        die "failed to compute the sha256 of $RELEASE_ASSET_NAME; no installation files were modified"
    fi
    actual=${actual,,}
    if [[ $actual != "$RELEASE_ASSET_SHA256" ]]; then
        die "checksum verification failed for $RELEASE_ASSET_NAME (expected $RELEASE_ASSET_SHA256, got $actual); nothing from the release was extracted or executed and no installation files were modified"
    fi
    ok "release $tag: checksum verified (sha256 $actual)"

    ensure_unzip
    if ! archive_entries_safe "$archive"; then
        die "refusing to extract $RELEASE_ASSET_NAME: archive verification failed (unsafe path, symlink, hardlink or special entry); no installation files were modified"
    fi

    extract="$WORK_DIR/extract"
    install -d -m 0700 "$extract"
    if ! unzip -q "$archive" -d "$extract"; then
        die "failed to extract $RELEASE_ASSET_NAME; no installation files were modified"
    fi
    if ! release_root=$(find_release_root "$extract"); then
        die "the verified release archive carries no install.sh and lib/PMG/AIClassifier.pm; no installation files were modified"
    fi
    installer="$release_root/install.sh"
    if [[ ! -x $installer ]]; then
        die "the verified release archive carries a non-executable install.sh; no installation files were modified"
    fi
    ok "release $tag: extracted verified archive to temporary storage"

    status_file="$WORK_DIR/status.txt"
    SELECTED_ACTION=''
    choose_installer_action "$installer" "$status_file"
    info "release $tag: running install.sh $SELECTED_ACTION --source-root $release_root"
    set +e
    "$installer" "$SELECTED_ACTION" --source-root "$release_root" "${PASS_ARGS[@]+"${PASS_ARGS[@]}"}"
    rc=$?
    set -e
    if ((rc != 0)); then
        error "install.sh $SELECTED_ACTION failed (exit $rc); the persistent installer was not replaced"
        exit "$rc"
    fi

    target=$(resolve_persistent_installer_target)
    replace_persistent_installer "$target" "$release_root/install.sh"
    record_persistent_installer_in_manifest "$target"
    ok "bootstrap complete for release $tag"
}

main "$@"
