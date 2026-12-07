#!/bin/bash
# Verifies the ownership trap: root:pmg-smtp-filter with 0640/0644 is usable by the runtime
# identity while a 0600 root-only file is not, for both config reads and log appends.
set -u -o pipefail

RUNTIME_USER=pmg-smtp-filter
FAILURES=0
WORK_DIR=$(mktemp -d /var/tmp/identity-probe.XXXXXX)
# mktemp creates the directory mode 0700 root-only; the runtime identity must be able to reach the probe files.
chmod 0755 "$WORK_DIR"

# Removes the scratch directory.
# shellcheck disable=SC2317  # invoked indirectly via the EXIT trap
cleanup() {
  find "$WORK_DIR" -mindepth 1 -delete
}
trap cleanup EXIT

# Creates a file with explicit owner, group and mode: $1=path $2=owner $3=group $4=mode.
make_file() {
  install -o "$2" -g "$3" -m "$4" /dev/null "$1"
  printf 'probe payload\n' > "$1"
  chown "$2:$3" "$1"
  chmod "$4" "$1"
}

# Reports whether the runtime identity can read the given path.
can_read_as_runtime() {
  runuser -u "$RUNTIME_USER" -- cat "$1" >/dev/null 2>&1
}

# Reports whether the runtime identity can append to the given path.
can_append_as_runtime() {
  runuser -u "$RUNTIME_USER" -- /bin/sh -c "printf 'line\n' >> '$1'" >/dev/null 2>&1
}

# Compares an observed permission outcome against the expectation and records it.
check() {
  local name="$1" expected="$2" observed="$3"
  if [ "$observed" = "$expected" ]; then
    printf 'PASS %-58s %s\n' "$name" "$observed"
  else
    printf 'FAIL %-58s expected=%s observed=%s\n' "$name" "$expected" "$observed"
    FAILURES=$((FAILURES + 1))
  fi
}

echo "== runtime identity =="
id "$RUNTIME_USER"

echo
echo "== config file readability =="
make_file "$WORK_DIR/config-root-0640.json" root "$RUNTIME_USER" 0640
make_file "$WORK_DIR/config-root-0644.json" root "$RUNTIME_USER" 0644
make_file "$WORK_DIR/config-root-0600.json" root root 0600
make_file "$WORK_DIR/config-root-groupother-0640.json" root root 0640
find "$WORK_DIR" -maxdepth 1 -type f -printf '   %M %u %g %f\n' | sort

if can_read_as_runtime "$WORK_DIR/config-root-0640.json"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0640 config readable" yes "$r"
if can_read_as_runtime "$WORK_DIR/config-root-0644.json"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0644 config readable" yes "$r"
if can_read_as_runtime "$WORK_DIR/config-root-0600.json"; then r=yes; else r=no; fi
check "root:root mode 0600 config NOT readable (silent fail-open)" no "$r"
if can_read_as_runtime "$WORK_DIR/config-root-groupother-0640.json"; then r=yes; else r=no; fi
check "root:root mode 0640 config NOT readable without group" no "$r"

echo
echo "== log file writability (ownership alone is not enough: the mode must grant group write) =="
make_file "$WORK_DIR/log-root-0660.log" root "$RUNTIME_USER" 0660
make_file "$WORK_DIR/log-root-0664.log" root "$RUNTIME_USER" 0664
make_file "$WORK_DIR/log-root-0640.log" root "$RUNTIME_USER" 0640
make_file "$WORK_DIR/log-root-0644.log" root "$RUNTIME_USER" 0644
make_file "$WORK_DIR/log-root-0600.log" root root 0600
find "$WORK_DIR" -maxdepth 1 -name '*.log' -printf '   %M %u %g %f\n' | sort
if can_append_as_runtime "$WORK_DIR/log-root-0660.log"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0660 log appendable" yes "$r"
if can_append_as_runtime "$WORK_DIR/log-root-0664.log"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0664 log appendable" yes "$r"
if can_append_as_runtime "$WORK_DIR/log-root-0640.log"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0640 log NOT appendable (read-only)" no "$r"
if can_append_as_runtime "$WORK_DIR/log-root-0644.log"; then r=yes; else r=no; fi
check "root:pmg-smtp-filter mode 0644 log NOT appendable (read-only)" no "$r"
if can_append_as_runtime "$WORK_DIR/log-root-0600.log"; then r=yes; else r=no; fi
check "root:root mode 0600 log NOT appendable (logging silently lost)" no "$r"

echo
echo "== directory traversal requirement =="
mkdir -p "$WORK_DIR/state-root-0750"
chown root:"$RUNTIME_USER" "$WORK_DIR/state-root-0750"
chmod 0750 "$WORK_DIR/state-root-0750"
if runuser -u "$RUNTIME_USER" -- ls "$WORK_DIR/state-root-0750" >/dev/null 2>&1; then r=yes; else r=no; fi
check "state dir root:pmg-smtp-filter 0750 traversable" yes "$r"

mkdir -p "$WORK_DIR/state-root-0700"
chown root:root "$WORK_DIR/state-root-0700"
chmod 0700 "$WORK_DIR/state-root-0700"
if runuser -u "$RUNTIME_USER" -- ls "$WORK_DIR/state-root-0700" >/dev/null 2>&1; then r=yes; else r=no; fi
check "state dir root:root 0700 NOT traversable" no "$r"

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: ownership trap reproduced as specified"
  exit 0
fi
echo "RESULT: $FAILURES ownership scenario(s) failed"
exit 1
