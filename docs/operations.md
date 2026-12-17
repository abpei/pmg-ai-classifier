# Operating and troubleshooting pmg-ai-classifier

This guide covers the day two view: the log, its rotation, the circuit
breaker, the timeout caveat and what to do when the classifier behaves
unexpectedly. Installation steps live in [install.md](install.md) and config
editing in [configuration.md](configuration.md).

## The two daily checks

```bash
# 1. Every component healthy, exit code 0 when it is
sudo ./install.sh status

# 2. What the classifier has been deciding
sudo tail -n 20 /var/log/pmg-ai-classifier.log
```

`status` exits non-zero when a check fails, so it can be wired into monitoring
as a plain command check. The `breaker` row is always `SKIP`: the breaker
lives in each filter process and has no on disk state to inspect.

## Reading a log line

The line shape and field rules are specified in the
[README log format section](../README.md#log-format). In practice:

```
2026-12-07T15:04:05Z message_id=a1b2c3d4e5f6g7h8i9j0k1l2 verdict=high probability=0.9400 latency_ms=812
2026-12-07T15:04:09Z message_id=z9y8x7w6v5u4t3s2r1q0p9o8 verdict=clean probability=0.0500 latency_ms=644
2026-12-07T15:04:12Z message_id=m0n1o2p3q4r5s6t7u8v9w0x1 verdict=fail_open latency_ms=5003 error=timeout
```

- `verdict=high` added `PMG_AI_SPAM_HIGH`.
- `verdict=low` added `PMG_AI_SPAM_LOW`.
- `verdict=clean` means a usable probability came back below the low
  threshold. It added `PMG_AI_SPAM_CLEAN` only when the probability was
  strictly below `clean_threshold`; in the gap from `clean_threshold` to
  `low_threshold` it added no symbol. This is a successful classification,
  not a failure.
- `verdict=fail_open` means no symbol was added and the classifier did not get
  a usable answer. The `error=` field says why.

The example `verdict=clean probability=0.0500` line is in the clean band and
added `PMG_AI_SPAM_CLEAN`; a `verdict=clean` line with a probability at or
above the default `0.10` clean threshold added nothing.

`message_id` is a sanitized, truncated prefix of the Message-ID header.
Search the PMG tracking centre for that prefix to find the message. The id is
shortened because a log line must stay bounded and must never let a header
value forge a second line; it is a prefix, not a hash, so a search for it
matches.

By default the log never contains bodies, header values, the model reply or the
API key. It is safe to hand to someone else for diagnosis, and the file is
capped at 512 bytes per line.

### Logging the model explanation

`log_explanation` is off by default. When set to `true`, each classification
line gains one trailing `explanation=` field with the model's reply text before
the sentinel line, which is typically around 300 characters for one or two
sentences. Because that text describes attacker-controlled mail, newlines,
carriage returns, control characters and other non-printable characters are
replaced with single spaces and the result is capped at 350 characters, so it
cannot forge a second log line. The separate `reasoning` field is never read or
logged. The explanation is already part of every reply, so enabling it adds no
API cost.

## The clean band

v0.1.5 defines three mutually exclusive symbols: `PMG_AI_SPAM_CLEAN` with
default score `-2.0`, `PMG_AI_SPAM_LOW` with `2.0` and `PMG_AI_SPAM_HIGH` with
`5.0`. On a genuine API result:

- probability strictly below `clean_threshold` (default `0.10`): adds
  `PMG_AI_SPAM_CLEAN` only,
- probability at or above `clean_threshold` and below `low_threshold` (default
  `0.70`): logs `verdict=clean` but adds no symbol,
- probability at or above `low_threshold` and below `high_threshold` (default
  `0.90`): adds `PMG_AI_SPAM_LOW` only,
- probability at or above `high_threshold`: adds `PMG_AI_SPAM_HIGH` only,
- any failure or non-genuine result: adds no symbol.

The clean counter-score explicitly reverses the v0.1 planning decision to have
no HAM/boost symbol. There is still no MED band and no other reputation boost
rule. The `clean_threshold` key accepts numbers from 0 to 1 and must be
strictly less than `low_threshold`; an invalid value fails open like any other
config error. A value of `0` is accepted and means no message can be below the
clean threshold, so the clean symbol never fires.

The default `-2.0` is an ordinary SpamAssassin rule score. PMG Spam Detector
custom scores load after the shipped `10-pmg-ai-classifier.cf` and can override
it. A negative custom score entered in the GUI requires one manual verification
at rollout: set the score in the web interface, then run
`spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam` on the node and confirm the
effective score is the negative value you set. Changing scores across a cluster
and rolling out nodes remain operator steps.

## Log rotation

The installer ships `/etc/logrotate.d/pmg-ai-classifier`:

```
/var/log/pmg-ai-classifier.log {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

`copytruncate` is deliberate. The log is appended by short lived SpamAssassin
children with one open per line, so there is no daemon to signal and no
writer that keeps a stale offset. Do not replace this with `create` plus a
postrotate signal, and do not delete and recreate the file by hand: a
recreated file is owned by the user that created it, which breaks the append
for `pmg-smtp-filter` and silently loses every subsequent line. If you must
reset it manually, truncate in place:

```bash
sudo truncate -s 0 /var/log/pmg-ai-classifier.log
```

Rotation keeps the file's inode and therefore its ownership. If you move the
log with `log_path`, update the logrotate stanza to match.

## The circuit breaker

The breaker protects mail latency during an API outage. It is per process,
meaning per SpamAssassin child, and holds no on disk state:

- Closed: calls proceed. Every transport or HTTP failure increments a
  consecutive failure counter. Any success resets the counter.
- Open: after 5 consecutive failures. Calls are refused with no HTTP traffic
  and the log records `error=circuit_open`. The refusal lasts 300 seconds from
  the failure that opened it.
- Half open: after the cooldown. Exactly one probe call is allowed. A success
  closes the circuit and resets the counter; a failure opens it again for a
  fresh cooldown.

Failures that never reached the network (unavailable config, an unusable
credential, a request that could not be built) do not count toward the five.
They cannot be fixed by waiting, and they fail open on their own. The same is
true for an internal client fault that never sent a request: it is logged with
its own category and cannot open the circuit.

Operationally this means a burst of `circuit_open` lines is expected during an
outage and the classifier recovers by itself within about a cooldown after the
endpoint does. Because each child has its own breaker, recovery is staggered
across workers rather than all at once. There is nothing to reset and no file
to remove. If `circuit_open` lines never stop, the underlying category is
still failing; look for `auth_error` or `unavailable` lines around them.

## The timeout caveat

`timeout_seconds` is an LWP inactivity limit, not a wall clock cap. The built-in
default is 8 seconds; it was raised from 5 after live latency evidence, where
one of twelve calls with `qwen/qwen4-35b-a3b` reached 5102 ms against the 5
second limit. The default is defined once in `Config.pm` and the client reads
it from `Config->defaults`, so there is a single Perl source for this value. A
server that trickles bytes can keep a request alive longer than the configured
value, and a server that stalls after sending response headers can produce a
response that still reports HTTP 200 with a truncated body. For that reason:

- Every log line carries `latency_ms`, the measured wall clock duration of the
  call. That number, not the configured timeout, is the truth about how long
  classification took.
- The verdict is decided by the parsed sentinel, not by the HTTP status. A
  mid body stall can legitimately appear as `unusable_response` rather than
  `timeout`.
- A model that spends its token budget reasoning and never writes the sentinel
  also appears as `unusable_response`. Raise the reply budget or choose a
  model that follows the contract.

## Failure categories and what to do

| Category | Meaning | First action |
|---|---|---|
| `missing_file` | config path does not exist | run `install.sh status`, then `install` if the node is not installed |
| `unreadable_file` | config exists but the runtime identity cannot read it | fix ownership and mode as printed by `status` |
| `invalid_json` | config is not valid JSON | fix the JSON, then `install.sh status` |
| `missing_api_key` | key absent, null or empty | put the key in the config file, check ownership |
| `invalid_config` | a value is the wrong type or out of range, or the file is oversized | the log detail names the offending keys |
| `no_evidence` | the message has nothing to classify (empty, or only headers outside the policy) | no API call was made; usually a null or malformed message, not an action item |
| `unavailable` | connect, DNS or server error | check outbound HTTPS from the node to the endpoint |
| `timeout` | the request hit the inactivity limit | check endpoint health and network latency |
| `rate_limited` | HTTP 429 | lower volume or raise your OpenRouter limits |
| `auth_error` | HTTP 401 or 403, or an unusable credential | rotate the API key |
| `unusable_response` | no sentinel, no legacy JSON field, or a value out of range | check the model choice and reply budget |
| `circuit_open` | breaker refused the call, no traffic sent | expect it during an outage; see the breaker section |
| `plugin_error` | an unexpected exception was caught and contained | report it with the log line; mail flow is unaffected |

The full mapping of failure modes to output is in the
[README fail-open table](../README.md#fail-open-philosophy).

## Diagnosing common symptoms

### The log has no new lines, but mail flows

This is the silent ownership trap. The classifier is running, failing open,
and unable to write its log, so there is no evidence in the log itself. Run
`sudo ./install.sh status`; the `log` row performs a real append as
`pmg-smtp-filter`. The fix is:

```bash
sudo chown root:pmg-smtp-filter /var/log/pmg-ai-classifier.log
sudo chmod 0660 /var/log/pmg-ai-classifier.log
```

Mode 0640 on the log is readable but not appendable, so the file looks healthy
and stays empty.

### Lines appear but every one is `fail_open`

Read the `error=` field and use the category table above. If the category is
`unreadable_file` or `missing_api_key`, no message will ever score until the
config is fixed. If it is `unavailable` or `timeout`, the node cannot reach
the endpoint; the classifier will recover on its own once it can.

### `clean` lines for obvious spam

The model returned a low probability, or the thresholds are too high for your
mail. Look at the probability values on `clean` lines to see how close they
sit to the clean and low thresholds, then tune thresholds or the symbol scores
as described in [configuration.md](configuration.md). Remember that a `clean`
line only adds `PMG_AI_SPAM_CLEAN` below `clean_threshold`; in the gap to
`low_threshold` it adds nothing.

### Unexpected scores on legitimate mail

Find the message in the log by Message-ID prefix, read its probability, then
either raise the low threshold or lower the `PMG_AI_SPAM_LOW` score in PMG
Spam Detector. Remember that all three symbols are ordinary SpamAssassin
scores, so they combine with every other rule's score. If legitimate mail is
being over-rewarded by the clean counter-score, lower `clean_threshold`, or
override the `PMG_AI_SPAM_CLEAN` score in the web interface and verify the
negative GUI value once at rollout as described above.

### Turning it off quickly

```bash
sudo ./install.sh uninstall
```

This removes the plugin and rules and restarts the filter. The config and log
are kept, so re-enabling is a normal install. Removing the rules file alone
also stops the symbols, but leaves the plugin loaded for `--lint`; uninstall
is the supported off switch.

## What the classifier does not do

- It does not quarantine, reject or rewrite mail. It only adds SpamAssassin
  scores, and PMG's existing rules decide the outcome.
- It does not retry a failed call within the same message. One attempt, then
  fail open; the breaker decides when the next message may try again.
- It does not keep statistics, a database or per sender reputation. The log is
  the record.
- It does not sync between cluster nodes. Configuration and plugin files are
  per node; only Spam Detector score overrides follow cluster sync. Changing
  those scores (including the clean symbol score) and rolling out nodes remain
  operator steps.
