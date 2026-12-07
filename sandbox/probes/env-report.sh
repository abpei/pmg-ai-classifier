#!/bin/bash
# Reports the sandbox environment facts the installer and docs depend on:
# versions, module provenance (core vs package) and the Debian package set.
set -u -o pipefail

# Prints the dpkg package that owns a Perl module file, or "core/unknown".
module_owner() {
  local module="$1" path resolved
  path=$(perl -M"$module" -e 'print $INC{ ( my $p = $ARGV[0] ) =~ s{::}{/}gr . ".pm" }' "$module" 2>/dev/null)
  if [ -z "$path" ]; then
    echo "$module UNAVAILABLE"
    return
  fi
  # Resolve the compat symlink directory so dpkg search matches the packaged path.
  resolved=$(readlink -f "$path")
  dpkg -S "$resolved" 2>/dev/null | cut -d: -f1 || echo "$module unowned($resolved)"
}

# Reads a single field out of os-release without sourcing it.
os_field() {
  sed -n "s/^$1=//p" /etc/os-release | tr -d '"'
}

echo "== operating system =="
echo "pretty_name=$(os_field PRETTY_NAME) id=$(os_field ID) version=$(os_field VERSION_ID)"
echo "kernel=$(uname -r)"

echo
echo "== interpreter and libraries =="
perl -e 'printf "perl=%vd\n", $^V'
perl -MConfig -e 'print "perl_archlib=$Config{archlibexp}\n"'
spamassassin -V | sed 's/^/sa: /'
for module in LWP::UserAgent HTTP::Message JSON::PP JSON::XS Time::HiRes MIME::Base64 Encode; do
  echo "module $module -> package $(module_owner "$module")"
done

echo
echo "== runtime identity =="
id pmg-smtp-filter

echo
echo "== spamassassin package dependencies =="
dpkg-query -W -f='spamassassin=${Version}\n' spamassassin
apt-cache depends --no-recommends --no-suggests spamassassin 2>/dev/null | sed -n '1,40p'

echo
echo "== relevant installed packages =="
# Reports each package version, flagging names that are absent or only virtual in this release.
for pkg in spamassassin libwww-perl libjson-pp-perl libjson-xs-perl libtime-hires-perl logrotate; do
  version=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null)
  if [ -n "$version" ]; then
    printf '%s=%s\n' "$pkg" "$version"
  else
    printf '%s=ABSENT_OR_VIRTUAL\n' "$pkg"
  fi
done

echo
echo "== module load gate (what the installer should verify) =="
# Confirms each Perl module the plugin needs actually loads on this system.
for module in LWP::UserAgent JSON::PP JSON::XS Time::HiRes; do
  if perl -M"$module" -e 1 2>/dev/null; then
    printf '%s=LOADS\n' "$module"
  else
    printf '%s=MISSING\n' "$module"
  fi
done

echo
echo "== audit tooling =="
for tool in shellcheck prove bash logrotate; do
  printf '%s=%s\n' "$tool" "$(command -v "$tool" || echo MISSING)"
done

echo
echo "== spamassassin resolved config dirs =="
printf 'From: probe@example.org\nTo: probe@example.net\nSubject: env probe\nDate: Mon, 07 Dec 2026 00:00:00 +0000\n\nBody.\n' |
  spamassassin -L -D --debug=config 2>&1 |
  grep -E 'for (default|site) rules dir|DEF_RULES_DIR' | sed 's/^.*dbg: //'
