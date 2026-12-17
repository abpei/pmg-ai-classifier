# pmg-ai-classifier

AI spam probability classification for Proxmox Mail Gateway, delivered as a
SpamAssassin plugin with a bash installer.

The plugin sends a bounded evidence extract of each message to an OpenRouter
chat completions endpoint, reads the spam probability the model states on its
final line, and maps that probability to one of three SpamAssassin symbols (or
none). Mail delivery never depends on the classifier: every failure mode fails
open.

Status: production implementation, distributed through GitHub releases. Each
tagged release is published after review and separate approval.

- Repository: <https://github.com/abpei/pmg-ai-classifier>
- License: MIT
- Runtime: one Proxmox Mail Gateway node or generic Debian host, installed per
  node

## Contents

- [What it does](#what-it-does)
- [Symbols and thresholds](#symbols-and-thresholds)
- [Fail-open philosophy](#fail-open-philosophy)
- [How one message is classified](#how-one-message-is-classified)
- [Requirements](#requirements)
- [Release assets](#release-assets)
- [Install, update, uninstall, status](#install-update-uninstall-status)
- [Configuration reference](#configuration-reference)
- [Log format](#log-format)
- [Privacy: what leaves the host](#privacy-what-leaves-the-host)
- [Troubleshooting](#troubleshooting)
- [Scope and limitations](#scope-and-limitations)
- [Development and tests](#development-and-tests)
- [License](#license)

## What it does

For each message that SpamAssassin scans, the plugin:

1. Builds a bounded evidence payload: a fixed set of headers, the domains of
   the URLs it finds, attachment hints (names, types and sizes, never content)
   and a body excerpt.
2. Sends that payload to the configured OpenRouter chat completions endpoint
   and asks the model to end its reply with one line, `SPAM_PROBABILITY:`
   followed by a number from 0 to 1. The model may reason freely before that
   line. There is no JSON response mode and no `response_format` or reasoning
   parameter.
3. Parses the last sentinel in the reply (a legacy JSON `probability` field is
   accepted only when no sentinel appears at all).
4. Adds `PMG_AI_SPAM_HIGH`, `PMG_AI_SPAM_LOW`, `PMG_AI_SPAM_CLEAN` or nothing,
   according to the probability and the configured thresholds.
5. Appends one line to the classifier log.

One message costs at most one API call and produces at most one log line. The
remaining symbol eval tests reuse the cached outcome of the first.

The plugin is a SpamAssassin plugin, not a daemon or a sidecar. SpamAssassin's
existing rule evaluation, scoring and PMG handling do the rest.

## Symbols and thresholds

| Symbol | Default score | Fires when |
|---|---|---|
| `PMG_AI_SPAM_HIGH` | 5.0 | probability at or above `high_threshold` |
| `PMG_AI_SPAM_LOW` | 2.0 | probability at or above `low_threshold` and below `high_threshold` |
| `PMG_AI_SPAM_CLEAN` | -2.0 | probability strictly below `clean_threshold` on a genuine API result |
| none | n/a | probability at or above `clean_threshold` and below `low_threshold`, or any failure |

The three symbol bands are mutually exclusive and at most one symbol can fire
for a message. The clean band is the probability strictly below `clean_threshold`
(default `0.10`) on a genuine API result. In the gap from `clean_threshold` up
to `low_threshold` the log still reports `verdict=clean`, but no symbol is
added. Every fail-open path adds no symbol at all.

The clean counter-score explicitly reverses the v0.1 planning decision to have
no HAM/boost symbol. v0.1.5 deliberately adds one negative clean cost symbol;
there is still no MED band and no other reputation boost rule.

All three scores are SpamAssassin scores and can be overridden. The rules file
`10-pmg-ai-classifier.cf` sets the defaults; PMG's Spam Detector custom scores
are written to a file that loads later, so a score set in the PMG web
interface wins, including an override of the `-2.0` default for
`PMG_AI_SPAM_CLEAN`. A negative custom score entered in the GUI requires one
manual verification at rollout: set the score in the web interface, then run
`spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam` on the node and confirm the
effective score is the negative value you set. Changing scores across a PMG
cluster and rolling out nodes remain operator steps. See
[docs/configuration.md](docs/configuration.md).

## Fail-open philosophy

The classifier is an extra opinion, never a gate. Nothing it does can stop or
delay mail beyond the configured network timeout, and every failure returns
cleanly with no symbol:

| Failure | Result |
|---|---|
| config file missing, unreadable, invalid JSON or invalid values | no symbol, `fail_open` log line with the config error category |
| message has no extractable evidence (empty, or only non-policy headers) | no symbol, category `no_evidence`, no API call |
| API unreachable, DNS failure, 5xx | no symbol, category `unavailable` |
| request times out | no symbol, category `timeout` |
| HTTP 429 | no symbol, category `rate_limited` |
| HTTP 401 or 403, or an unusable credential | no symbol, category `auth_error` |
| reply has no sentinel and no legacy JSON field, or the value is out of range | no symbol, category `unusable_response` |
| circuit breaker open | no symbol, category `circuit_open`, no HTTP traffic |
| any unexpected exception inside the plugin | no symbol, category `plugin_error` |

The plugin never dies and never reports a rule error to the mail log. An
unwritable log file does not stop classification; it only loses that log line.

## How one message is classified

```
message
  -> evidence payload (headers, URL domains, attachments, body excerpt)
  -> circuit breaker (refuse without traffic while open)
  -> OpenRouter chat completion (configured model, max_tokens, timeout)
  -> sentinel parse: last spam probability, percent normalized, 0..1
  -> threshold compare: HIGH, LOW, CLEAN, or nothing
  -> one log line
```

During `spamassassin --lint` the plugin recognises the synthetic lint message
and abstains without any API call and without a log line. That is why the
installer's lint gate works on a host that has no credentials and no
reachable endpoint.

### Reply parsing and known limitations

The authoritative pattern is frozen:

```
spam[\s_]*probability[\s_:]*([0-9]+(?:\.[0-9]+)?)
```

It is matched case insensitively and the **last** match in the reply wins,
because the contract puts the verdict at the end. Space, tab, newline,
underscore and colon may separate the label from the number. One documented
alias is accepted: an equals sign separator, for example
`SPAM_PROBABILITY = 0.9`, and it competes on the same last-match rule. A bare
`probability` or prose such as "spam probability across 12 features" never
matches.

A value in `0..1` is used as written. A value above `1` and at most `100` is
treated as a percentage and divided by 100 (`85` becomes `0.85`, `1.5` becomes
`0.015`); a value above `100` is rejected as unusable. When no sentinel appears
at all, a quoted legacy JSON `"probability"` field is accepted as a fallback.

Known limitation: the frozen pattern reads only a dot decimal. A reply that
writes `SPAM_PROBABILITY: 0,95` captures the leading `0`, which is a valid
probability, so the message is logged as clean rather than failing open. The
model contract requires a dot decimal; this behavior is pinned by a regression
test so a future pattern change is a deliberate decision.

## Requirements

- A Proxmox Mail Gateway node (Debian based) or a generic Debian host, with
  root access.
- A working SpamAssassin CLI on `PATH` whose `spamassassin -V` reports a
  version. On a PMG node `proxmox-spamassassin` already provides it and the
  installer never installs the Debian `spamassassin` package, because both own
  `/usr/bin/spamassassin`; lint runs the host binary. On a generic Debian host
  the Debian `spamassassin` package is part of the installed package set and
  the CLI is re-checked after installation. A missing or unusable CLI stops
  the installer before files are modified. On a PMG node it is never repaired
  by installing the conflicting Debian package; on a generic Debian host the
  conditional Debian package is the only automatic supply, and a CLI that is
  still missing or unusable after it stops the run before files are modified.
- Debian packages: `libwww-perl`, `liblwp-protocol-https-perl`,
  `libio-socket-ssl-perl`, `libjson-pp-perl`, `logrotate`, plus the Debian
  `spamassassin` package only on a generic Debian host. The installer
  installs them with `apt-get` unless `--skip-deps` is given, then verifies
  that `LWP::UserAgent`, `LWP::Protocol::https`, `IO::Socket::SSL`, `JSON::PP`
  and `Time::HiRes` actually load. The HTTPS driver and TLS backend are part of
  the gate because without them every production call fails open.
- Outbound HTTPS access from the node to the OpenRouter endpoint, and to
  GitHub when installing or updating from a release.
- An OpenRouter API key.

`unzip` is installed automatically when `--from-release` is used.

## Release assets

Each tag publishes `pmg-ai-classifier-<tag>.zip`, `sha256sums.txt` and
`bootstrap.sh`. The checksum of the zip is verified by the installer before
extracting; the archive also carries `bootstrap.sh`, and the documented
bootstrap one-liner fetches that script directly from the release download URL.

The zip is built from an explicit node-facing allowlist, not from the whole
tagged tree. Under the `pmg-ai-classifier/` top-level directory it carries
exactly these files:

- `install.sh` and `bootstrap.sh`
- the complete Perl payload: `lib/PMG/AIClassifier.pm` plus the six modules
  under `lib/PMG/AIClassifier/` (`Breaker.pm`, `Client.pm`, `Config.pm`,
  `Evidence.pm`, `Logger.pm`, `Sentinel.pm`)
- `etc/10-pmg-ai-classifier.cf`, `etc/config.json.example` and
  `etc/logrotate.d/pmg-ai-classifier`
- `docs/configuration.md`, `docs/install.md` and `docs/operations.md`
- `LICENSE` and `README.md`

Developer and repository material is deliberately absent: the Perl unit suites
in `t/`, the integration suite and fixtures in `tests/`, the sandbox in
`sandbox/`, the workflow and other repository metadata in `.github/`, and the
internal planning and verification notes in `docs/` all stay in the repository
and its source archive. The installer needs only `install.sh`, `lib/` and
`etc/` from the extracted tree; the bundled operator docs, licence and readme
are there for the person installing.

## Install, update, uninstall, status

The installer is a single bash script with four subcommands. Installation is
per node by design: it never joins, changes or syncs a PMG cluster.

On a node with outbound HTTPS access, the bootstrap script can install or
self-update directly from the latest release. Run it as root:

```bash
wget -qO- https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh | bash
```

Pin a release tag with `--release-tag`:

```bash
wget -qO- https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh | bash -s -- --release-tag vX.Y.Z
```

The bootstrap resolves the latest tag without a token, downloads the release
zip and `sha256sums.txt` into temporary storage, verifies the zip checksum
before extracting or executing anything from the archive, runs the extracted
installer as `install` on a fresh node or `update` on an existing installation,
and after success atomically replaces the persistent installer copy using a
temporary file and `mv`. Its trust model is TLS to GitHub plus repository
integrity and a checksum-verified zip, with no independent signature. A failed
download, a missing or ambiguous checksum entry, or a checksum mismatch stops
before any installation file is modified.

The underlying installer commands are:

```bash
# Install the latest GitHub release (tokenless: no GitHub account or token)
sudo ./install.sh install --from-release --api-key-file /root/openrouter.key

# Install from a local checkout instead
sudo ./install.sh install --api-key-file /root/openrouter.key

# Update the payload from the latest release, or pin a tag
sudo ./install.sh update --from-release
sudo ./install.sh update --from-release --release-tag vX.Y.Z

# Inspect every component; exits non-zero when a check fails
sudo ./install.sh status

# Remove the plugin, rules and logrotate files; config and log are kept
sudo ./install.sh uninstall
```

Without `--api-key-file` or `--api-key-stdin`, `install` prompts for the key
with input hidden. `--non-interactive` forbids prompting and fails when no key
source is supplied. The key is written only to the config file, is never
echoed, and appears in no log line.

What `install` does, in order:

1. Classifies the host and runs the host CLI preflight before installing
   anything: `spamassassin -V` must report a version. A PMG node must already
   have a working CLI; a generic Debian host without one may continue only
   because the next step installs the Debian `spamassassin` package.
2. Installs the Debian packages (unless `--skip-deps`): the base set plus
   `spamassassin` only on a generic Debian host, then re-checks the CLI and
   runs the Perl module gate.
3. Creates `/etc/pmg-ai-classifier`, the state directory and the log file.
4. Writes `/etc/pmg-ai-classifier/config.json` from the shipped template with
   the API key, only when no valid config exists. An existing config keeps every
   existing byte and value; any missing documented keys are appended with their
   documented defaults (including `clean_threshold` `0.10`), and the merged file
   is installed `root:pmg-smtp-filter` mode 0640.
5. Installs the plugin modules under `/usr/share/perl5/PMG/` and the rules
   file at `/etc/mail/spamassassin/10-pmg-ai-classifier.cf`.
6. Runs the ownership gate: config `root:pmg-smtp-filter` mode 0640, log
   `root:pmg-smtp-filter` mode 0660, state directory
   `root:pmg-smtp-filter` mode 0750, then proves a real read, a real append
   and traversal as `pmg-smtp-filter`. The rules file and every plugin module
   must also be `root:root` 0644. A failure aborts loudly with the exact fix
   command.
7. Resolves the host SpamAssassin CLI and runs
   `<host CLI> --lint --siteconfigpath=/etc/mail/spamassassin`, naming the
   resolved path and version. A lint failure, or a CLI that is missing or
   cannot report a version, rolls the payload back and leaves the service
   untouched.
8. Restarts `pmg-smtp-filter` (or the command given with `--restart-cmd`).

`update` replaces only the payload, keeps the existing config values and API
key while appending any missing documented config keys with their defaults,
re-checks the host CLI before replacing any file, runs the same ownership and
lint gates, and rolls back on a lint failure. It installs no packages, so a
missing CLI is a hard stop rather than something the update repairs. After a
successful update it also replaces the persistent installer copy recorded in
the manifest or at `/usr/local/sbin/pmg-ai-classifier` when that path resolves,
atomically through a temporary file and `mv`.
`uninstall` removes the plugin, rules and logrotate files, keeps the config
(the key) and the log, and restarts the service. It is safe to run repeatedly.

`--dry-run` prints every action for any subcommand without changing anything.
`--help` lists every option. Exit status: 0 success (for `status`, every check
passed), 1 failure, 2 usage error.

For a step by step walkthrough, including the expected `status` output, see
[docs/install.md](docs/install.md).

## Configuration reference

The configuration is one plain JSON file per node at
`/etc/pmg-ai-classifier/config.json`. There is no setup wizard and no
environment variable interface. Edits take effect without a restart.

`openrouter_api_key` is the only required key. Every other key is optional and
falls back to the default in the table.

| Key | Default | Meaning |
|---|---|---|
| `openrouter_api_key` | none, required | OpenRouter API key. Non-empty string. Never logged and never returned by the redacted config renderer. |
| `openrouter_url` | `https://openrouter.ai/api/v1/chat/completions` | Chat completions endpoint. Must be an `http` or `https` URL. A plain `http` URL is accepted but sends the API key and mail evidence unencrypted; `install` warns and `status` reports a `transport` WARN row. |
| `model` | `qwen/qwen4-35b-a3b` | Model identifier sent to OpenRouter. |
| `timeout_seconds` | `8` | LWP inactivity timeout for one call, in seconds. Positive number. The default is defined once in `Config.pm` and the client reads it from `Config->defaults`, so there is a single Perl source for the value. This is not a wall clock cap; see [Troubleshooting](#troubleshooting). |
| `max_tokens` | `400` | Reply token budget. Positive integer. The sentinel line is short, so a small budget is enough. |
| `clean_threshold` | `0.10` | Probability strictly below which `PMG_AI_SPAM_CLEAN` fires on a genuine API result. Number from 0 to 1 and strictly less than `low_threshold`. |
| `low_threshold` | `0.70` | Probability at or above which `PMG_AI_SPAM_LOW` fires. Number from 0 to 1. Must not exceed `high_threshold` and must be greater than `clean_threshold`. |
| `high_threshold` | `0.90` | Probability at or above which `PMG_AI_SPAM_HIGH` fires instead. Number from 0 to 1. |
| `include_body` | `false` | When `true`, the full message body is included in the payload (up to the payload cap) instead of the excerpt. This sends the full body off the host. Boolean. |
| `max_body_chars` | `3000` | Body excerpt length in characters when `include_body` is false. Positive integer. |
| `max_header_chars` | `200` | Per header value cap in characters. Positive integer. |
| `log_path` | `/var/log/pmg-ai-classifier.log` | Classification log file. The installer creates it and enforces its ownership. |
| `log_explanation` | `false` | When `true`, append the model's one or two sentence explanation to each classification log line, sanitized and capped at 350 characters. Boolean. |

Rules the loader applies:

- A missing file, an unreadable file, invalid JSON, a non-object document, a
  non-regular file or a file larger than 1048576 bytes puts the classifier in
  the unavailable state, which fails open.
- Explicit `null` means "use the default". Unknown keys are ignored so a newer
  config file stays readable by an older install.
- `include_body` accepts JSON `true`/`false` and `0`/`1` only.
- A validation failure names the offending keys in the log detail but never
  echoes their values, so a malformed file cannot leak the API key.
- Failed loads are retried on the next message, so fixing the file applies
  immediately.

A template with every key and the default values is shipped as
`etc/config.json.example`.

How to edit safely, and how to override the three scores in PMG Spam Detector,
is documented in [docs/configuration.md](docs/configuration.md).

## Log format

One human readable line per classification is appended to `log_path`:

```
<ISO 8601 UTC timestamp> message_id=<id> verdict=<verdict> [probability=<p>] latency_ms=<n> [error=<category>]
```

- `timestamp` is ISO 8601 in UTC, for example `2026-12-07T15:04:05Z`.
- `message_id` is the Message-ID header with angle brackets removed, printable
  ASCII only, truncated to 24 characters. It is a prefix that can be matched
  against the PMG tracking centre.
- `verdict` is `high`, `low`, `clean` (a probability below the low threshold)
  or `fail_open`. A `clean` verdict adds `PMG_AI_SPAM_CLEAN` only when the
  probability is strictly below `clean_threshold`; in the gap from
  `clean_threshold` to `low_threshold` it adds no symbol.
- `probability` appears only when a probability is known, with four decimals.
- `latency_ms` is always present: the measured wall clock duration of the API
  call, not the configured timeout.
- `error` appears only on a `fail_open` line and carries one of the categories
  listed under [Fail-open philosophy](#fail-open-philosophy), or `unknown`.

Example lines:

```
2026-12-07T15:04:05Z message_id=a1b2c3d4e5f6g7h8i9j0k1l2 verdict=high probability=0.9400 latency_ms=812
2026-12-07T15:04:09Z message_id=z9y8x7w6v5u4t3s2r1q0p9o8 verdict=clean probability=0.0500 latency_ms=644
2026-12-07T15:04:12Z message_id=m0n1o2p3q4r5s6t7u8v9w0x1 verdict=fail_open latency_ms=5003 error=timeout
```

The log never contains a message body, a header value, the model reply or the
API key. Lines are capped at 512 bytes, and the writer opens the file per line,
so concurrent SpamAssassin children and `copytruncate` rotation are safe.

Rotation is installed by the installer at
`/etc/logrotate.d/pmg-ai-classifier`: weekly, 8 rotations kept, compressed,
`copytruncate`. Details and diagnosis steps are in
[docs/operations.md](docs/operations.md).

## Privacy: what leaves the host

By default the payload contains:

- These headers only, first occurrence, unfolded, RFC 2047 decoded and capped:
  `From`, `Reply-To`, `Subject`, `Date`, `Return-Path`, `Content-Type`,
  `Precedence`, `List-Id`, `List-Unsubscribe`, `X-Mailer`.
- The domains of URLs found in the message, with counts and any
  display text to link domain mismatch.
- Attachment hints: count, types, and each shown attachment's sanitized file
  name, type and size. Never attachment content.
- A body excerpt of at most `max_body_chars` characters. When there is no plain
  text part, text is derived from the HTML part.

`To`, `Cc`, `Bcc`, `Received`, `Authentication-Results` and every other `X-`
header are deliberately excluded: the recipient list and internal relaying
information never reach the third party API.

Because the evidence extract leaves the host for every classified message,
and mail content is sensitive, prefer a local LLM served behind an
OpenAI-compatible endpoint, or a provider contractually committed to zero
data retention and no-training terms. The `openrouter_url` key accepts any
compatible base URL, so a local server such as llama.cpp or vLLM works
unchanged. This is a recommendation, not a requirement: the plugin is
endpoint-agnostic by design.

With `include_body` set to `true`, the **full message body leaves the host**
(up to the hard 12000 character payload cap). Enable it only for mail whose
body you are willing to send to the model provider, for example
form-submission junk that passes header checks. The setting is per node.

Prompt-injection hardening: header values and body text are flattened and
control characters are removed, and any sentinel-looking text inside the
message is rewritten to a neutral form, so a message cannot inject a
`SPAM_PROBABILITY:` line that the model might echo back as a verdict. A quoted
legacy `"probability"` key is defused the same way, by dropping the quotes, so
message content cannot plant the JSON fallback shape either.

## Troubleshooting

### The installer or `status` reports an ownership failure

This is the most important failure class. The classifier runs as
`pmg-smtp-filter`. If the config is not readable, or the log is not writable,
by that user, the plugin fails open for every message and you see either no
log lines or no verdicts, with no other visible error. `install.sh status`
checks each path with a real read and a real append as that user, not just a
stat.

```bash
sudo ./install.sh status
sudo chown root:pmg-smtp-filter /etc/pmg-ai-classifier/config.json
sudo chmod 0640 /etc/pmg-ai-classifier/config.json
sudo chown root:pmg-smtp-filter /var/log/pmg-ai-classifier.log
sudo chmod 0660 /var/log/pmg-ai-classifier.log
sudo chown root:pmg-smtp-filter /var/lib/pmg-ai-classifier
sudo chmod 0750 /var/lib/pmg-ai-classifier
```

`root:pmg-smtp-filter` mode 0640 on the log is readable but not appendable, so
the log looks present and stays empty; 0660 is required.

### No symbols fire at all

Check `sudo ./install.sh status` first, then the log. A `fail_open` line names
the reason. Common categories: `missing_file` or `unreadable_file` (config
path or permissions), `missing_api_key`, `invalid_json`, `auth_error` (bad or
expired key), `rate_limited`, `timeout` and `unavailable` (network).

### `fail_open ... error=circuit_open`

The circuit breaker is per SpamAssassin process and needs no action. After 5
consecutive transport or HTTP failures it refuses calls for 300 seconds
without any network traffic, then allows one probe. A success closes it and
resets the counter; a failed probe starts a fresh cooldown. This keeps an
outage from making every message wait for a full timeout. Failures before any
traffic (unusable config, unsafe credential, a request that could not be built)
do not count against it, and neither does an internal client fault that never
reached the transport.

### Latency looks higher than `timeout_seconds`

`timeout_seconds` is an LWP inactivity limit, not a wall clock cap. A server
that trickles bytes can keep a request alive past the configured limit, which
is why every log line carries the measured `latency_ms`. A request that stalls
after the response headers can also surface as `unusable_response` rather than
`timeout`, because the HTTP status alone still reads as success; the parsed
sentinel, not the status, decides the verdict.

### The classifier is too aggressive or too quiet

Tune the scores in PMG Spam Detector custom scores for all three symbols, or
change `clean_threshold`, `low_threshold` and `high_threshold` in the config
file. Score overrides do not need a reinstall; threshold edits take effect on
the next message. If you set a negative custom score for `PMG_AI_SPAM_CLEAN`
in the GUI, verify the effective score once on the node with
`spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam`. See
[docs/configuration.md](docs/configuration.md).

### Mail flow

If you need to stop classifying immediately, `sudo ./install.sh uninstall`
removes the plugin and rules and restarts the filter. Even without that, an
unreachable or failing classifier only adds log lines and no score.

## Scope and limitations

- Per-node installation. PMG cluster sync does not carry plugin files, so every
  node in a cluster needs its own install. Score tuning in Spam Detector custom
  scores is the part that follows cluster sync. Cluster score changes (including
  the `PMG_AI_SPAM_CLEAN` score) and node rollout remain operator steps.
- Uninstalling or migrating any previously installed AI filter plugin is a
  manual operator step and out of scope. Remove it before installing this one
  so the two do not both score messages.
- No GUI, dashboard, database or statistics file. The log is the record.
- Live PMG specifics (where the web interface renders custom scores, how the
  tracking centre displays Message-IDs, the service unit name) are version
  dependent; confirm them on your node during rollout.
- Repository changes are committed, pushed and tagged only with separate
  approval. This README describes the implemented behavior of the staged tree.

## Development and tests

- `t/` holds the Perl unit suites. `prove -I lib -I t t/` runs them.
- `tests/` holds the integration suite: message and model reply
  fixtures, a loopback OpenRouter stub, SpamAssassin CLI cases and the lint
  gate. `tests/run-tests.sh --unit-only` runs the static and unit stages on any
  host; the full suite needs the disposable sandbox because it writes real
  install paths:

```bash
docker compose -f sandbox/docker-compose.yml up -d --build
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/tests/run-tests.sh
```

`tests/README.md` documents the fixture manifest and the seeded-fault harness.
CI runs the suite on push and pull request; the release workflow publishes a
zip assembled from the explicit node-facing allowlist described in
[Release assets](#release-assets), plus `sha256sums.txt`, which is what the
installer verifies.

## License

This project is MIT licensed; see [LICENSE](LICENSE). Distribution is through
GitHub releases, with the installer verifying the published `sha256sums.txt`
for every release fetch.
