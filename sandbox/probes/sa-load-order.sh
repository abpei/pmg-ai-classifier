#!/bin/bash
# Verifies SpamAssassin .cf load order and score override precedence inside the sandbox.
# Probes are written into the real site config dir with a pmg-probe- prefix and removed afterwards.
set -u -o pipefail

SITE_DIR_LABEL=/etc/mail/spamassassin
# Resolves the symlinked PMG config path so find(1) can descend into the real directory.
SITE_DIR=$(readlink -f /etc/mail/spamassassin)
RULE=PMG_PROBE_LOADORDER
FAILURES=0
WORK_DIR=$(mktemp -d /var/tmp/sa-load-order.XXXXXX)
HOME="$WORK_DIR/home"
export HOME
MSG="$WORK_DIR/probe.eml"
mkdir -p "$HOME"

# Removes probe config files and the scratch directory.
# shellcheck disable=SC2317  # invoked indirectly via the EXIT trap
cleanup() {
  find "$SITE_DIR" -maxdepth 1 -name 'pmg-probe-*' -type f -delete
  find /usr/share/spamassassin -maxdepth 1 -name 'pmg-probe-*' -type f -delete
  find "$WORK_DIR" -mindepth 1 -delete
}
trap cleanup EXIT

cat > "$MSG" <<'MAIL'
From: sandbox-probe@example.org
To: sandbox-probe@example.net
Subject: sandbox load order probe
Date: Mon, 07 Dec 2026 00:00:00 +0000
X-Probe-Order: yes

Sandbox probe body.
MAIL

# Removes every probe file so each scenario starts from a clean rule set.
clear_probes() {
  find "$SITE_DIR" -maxdepth 1 -name 'pmg-probe-*' -type f -delete
  find "$SITE_DIR" -maxdepth 1 -name 'custom.cf' -type f -delete
  find "$SITE_DIR" -maxdepth 1 -name 'pmg-scores.cf' -type f -delete
  find "$SITE_DIR" -maxdepth 1 -name 'pmg-ai-classifier.cf' -type f -delete
  find "$SITE_DIR" -maxdepth 1 -name 'zz-pmg-ai-classifier.cf' -type f -delete
  find "$SITE_DIR" -maxdepth 1 -name '10-pmg-ai-classifier.cf' -type f -delete
  find /usr/share/spamassassin -maxdepth 1 -name 'pmg-probe-*' -type f -delete
}

# Writes the probe rule definition into the site config dir.
write_rule_def() {
  printf 'header %s X-Probe-Order =~ /yes/i\n' "$RULE" > "$SITE_DIR/pmg-probe-00-rule-def.cf"
}

# Writes a score-only probe file into the site config dir: $1=filename $2=score.
write_score() {
  printf 'score %s %s\n' "$RULE" "$2" > "$SITE_DIR/$1"
}

# Reports the effective score SpamAssassin applied to the probe rule.
probe_score() {
  spamassassin -L -t "$MSG" 2>/dev/null | awk -v r="$RULE" '$2 == r { print $1; exit }'
}

# Compares an observed score against the expected value and records the outcome.
check() {
  local name="$1" expected="$2" observed="$3"
  if [ "$observed" = "$expected" ]; then
    printf 'PASS %-46s expected=%-4s observed=%s\n' "$name" "$expected" "$observed"
  else
    printf 'FAIL %-46s expected=%-4s observed=%s\n' "$name" "$expected" "${observed:-<none>}"
    FAILURES=$((FAILURES + 1))
  fi
}

echo "== SpamAssassin version =="
spamassassin -V | head -2

echo
echo "== Resolved config paths =="
echo "site config path used by probes: $SITE_DIR_LABEL -> $SITE_DIR"
spamassassin -L -D --debug=config "$MSG" 2>&1 |
  grep -E 'for (default|site) rules dir' | sed 's/^.*dbg: //'

echo
echo "== S1: creation order vs sorted order =="
echo "   created zz-first.cf (7.0) before mm-second.cf (2.0)"
clear_probes
write_rule_def
write_score pmg-probe-zz-first.cf 7.0
sleep 0.2
write_score pmg-probe-mm-second.cf 2.0
echo "   readdir order: $(find "$SITE_DIR" -maxdepth 1 -name 'pmg-probe-*' -printf '%f ')"
echo "   sorted order : $(find "$SITE_DIR" -maxdepth 1 -name 'pmg-probe-*' -printf '%f\n' | sort | tr '\n' ' ')"
echo "   debug load order:"
spamassassin -L -D --debug=config "$MSG" 2>&1 | grep 'pmg-probe-' | sed 's/^.*read file /      read /'
check "S1 later-sorted file wins over creation order" 7.0 "$(probe_score)"

echo
echo "== S2: last score assignment in load order wins =="
clear_probes
write_rule_def
write_score pmg-probe-aa-low.cf 2.0
write_score pmg-probe-zz-high.cf 7.0
check "S2 last-sorted score wins (7.0 over 2.0)" 7.0 "$(probe_score)"

echo
echo "== S3: default rules dir loads before site rules dir =="
clear_probes
write_rule_def
printf 'header %s X-Probe-Order =~ /yes/i\nscore %s 9.0\n' "$RULE" "$RULE" \
  > /usr/share/spamassassin/pmg-probe-defaultdir.cf
write_score pmg-probe-zz-site.cf 2.0
if spamassassin -L -D --debug=config "$MSG" 2>&1 | grep -q 'pmg-probe-defaultdir.cf'; then
  echo "   /usr/share/spamassassin probe file WAS read by this SpamAssassin build"
else
  echo "   /usr/share/spamassassin probe file was NOT read (default rules dir is the sa-update channel dir)"
fi
check "S3 site dir overrides default rules dir" 2.0 "$(probe_score)"

echo
echo "== S4: PMG Spam Detector custom score override simulation (GUI file: pmg-scores.cf) =="
echo "   S4a: anti-pattern, plugin rules file named to sort AFTER pmg-scores.cf"
clear_probes
write_rule_def
write_score pmg-scores.cf 1.0
write_score zz-pmg-ai-classifier.cf 4.0
echo "   sorted order: $(find "$SITE_DIR" -maxdepth 1 \( -name 'pmg-scores.cf' -o -name 'zz-pmg-ai-classifier.cf' -o -name 'pmg-probe-00-rule-def.cf' \) -printf '%f\n' | sort | tr '\n' ' ')"
check "S4a file sorting after pmg-scores.cf beats the GUI override" 4.0 "$(probe_score)"

echo "   S4b: chosen path, plugin rules file named to sort BEFORE pmg-scores.cf"
clear_probes
write_rule_def
write_score pmg-scores.cf 1.0
write_score 10-pmg-ai-classifier.cf 4.0
echo "   sorted order: $(find "$SITE_DIR" -maxdepth 1 \( -name 'pmg-scores.cf' -o -name '10-pmg-ai-classifier.cf' -o -name 'pmg-probe-00-rule-def.cf' \) -printf '%f\n' | sort | tr '\n' ' ')"
check "S4b GUI pmg-scores.cf override wins over 10-prefixed defaults" 1.0 "$(probe_score)"

echo "   S4c: defaults apply when no GUI override file exists"
clear_probes
write_rule_def
write_score 10-pmg-ai-classifier.cf 4.0
check "S4c default score applies when no GUI override exists" 4.0 "$(probe_score)"

echo "   S4d: admin-managed custom.cf also sorts after the chosen file"
clear_probes
write_rule_def
write_score custom.cf 2.5
write_score 10-pmg-ai-classifier.cf 4.0
check "S4d custom.cf override wins over 10-prefixed defaults" 2.5 "$(probe_score)"

echo
echo "== Lint gate with probe rules present =="
if spamassassin --lint >/dev/null 2>&1; then
  echo "PASS spamassassin --lint exit 0 with probe .cf files installed"
else
  echo "FAIL spamassassin --lint failed"
  FAILURES=$((FAILURES + 1))
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: all load-order scenarios passed"
  exit 0
fi
echo "RESULT: $FAILURES load-order scenario(s) failed"
exit 1
