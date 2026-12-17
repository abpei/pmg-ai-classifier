# Configuring pmg-ai-classifier

The classifier reads one plain JSON file per node:

```
/etc/pmg-ai-classifier/config.json
```

There is no setup wizard and no environment variable interface. The file is
owned `root:pmg-smtp-filter` mode 0640 so the runtime identity can read it and
no other user can. The installer writes it on first install from
`etc/config.json.example`; after that the file belongs to the operator. On
install and update the installer appends any missing documented keys with their
documented defaults while preserving every existing byte and value.

The complete list of keys, with the built-in default for each, is the
configuration reference table in the [top level README](../README.md#configuration-reference).
That table is normative. This guide covers how to edit the file, what happens
when a value is wrong, and the two operational decisions that need more than a
table row: score overrides and `include_body`.

## Editing without a restart

The config is re-read automatically. The plugin caches the parsed file keyed
on the file's identity (mtime, device, inode, size and mode), so:

- Save the file and the next message uses the new values. No
  `systemctl restart pmg-smtp-filter` and no reinstall is needed.
- An atomic replace (`mv` a new file over the old one) and an in-place edit
  are both picked up.
- A load that failed is retried on the next message rather than cached, so
  fixing a typo or a permission applies immediately.

Edit as root, keep the ownership and mode, and validate the JSON before you
walk away:

```bash
sudoedit /etc/pmg-ai-classifier/config.json
sudo chown root:pmg-smtp-filter /etc/pmg-ai-classifier/config.json
sudo chmod 0640 /etc/pmg-ai-classifier/config.json
sudo ./install.sh status
```

`status` re-parses the file, checks the API key is present, and proves that
`pmg-smtp-filter` can read it. That is the fastest way to confirm an edit is
usable without waiting for the next message.

## What happens when a value is wrong

The loader never crashes the mail filter. A missing file, an unreadable file
(usually an ownership or mode mistake), invalid JSON, a document that is not a
JSON object, a path that is not a regular file, or a file larger than
1048576 bytes all put the classifier into the unavailable state. The plugin
then fails open: no symbol, and one `fail_open` log line carrying the category
(`missing_file`, `unreadable_file`, `invalid_json`, `missing_api_key` or
`invalid_config`).

Validation rules worth knowing:

- The API key is the only required key. An absent, null or empty key is its
  own category (`missing_api_key`), so it is easy to tell apart from a broken
  file.
- Thresholds accept numbers from 0 to 1. `clean_threshold` must be strictly
  less than `low_threshold`, and the low threshold must not exceed the high
  threshold. A violation is rejected rather than silently inverted.
- `max_tokens`, `max_body_chars` and `max_header_chars` must be positive whole
  numbers; the timeout must be a positive number.
- `include_body` accepts JSON `true`/`false` and `0`/`1` only.
- Explicit `null` means "use the default". Unknown keys are ignored, so a
  config file written for a newer version still loads on an older one.
- Errors name the offending keys but never echo their values, so a malformed
  document cannot write the API key into the log.

An example edit below uses illustrative values, not the shipped defaults:

```json
{
  "openrouter_api_key": "YOUR_KEY_HERE",
  "model": "your-provider/your-model",
  "low_threshold": 0.80,
  "high_threshold": 0.95,
  "max_body_chars": 8000
}
```

Keys you leave out keep their defaults from the README table. In this example
`include_body` is omitted, so messages are classified with a body excerpt; set
it explicitly when you want the full body behavior described below.

## Tuning the probability bands

Three thresholds define four probability zones:

- strictly below the clean threshold (default `0.10`): `PMG_AI_SPAM_CLEAN`
  only,
- at or above the clean threshold and below the low threshold: no symbol (the
  log still records `verdict=clean`),
- at or above the low threshold and below the high threshold:
  `PMG_AI_SPAM_LOW` only,
- at or above the high threshold: `PMG_AI_SPAM_HIGH` only,
- any failure or non-genuine result: no symbol.

Exactly one symbol can fire for a message. The clean band adds one negative
counter-score, `PMG_AI_SPAM_CLEAN` at `-2.0`. This explicitly reverses the v0.1
planning decision to have no HAM or reputation boost symbol; it fires only on a
genuine API result strictly below `clean_threshold` and never on a fail-open
path. There is still no MED band and no other boost rule. A `clean_threshold`
of `0` is valid and means nothing can fall below it, so the clean symbol never
fires.

Practical tuning:

1. Watch the log for a few days. `verdict=high`, `verdict=low` and `verdict=clean`
   lines carry the probability, so you can see how far a message sat from a
   boundary.
2. Prefer score changes in PMG Spam Detector when you only want a message to
   weigh more or less; prefer threshold changes when the boundary itself is in
   the wrong place.
3. Raise the clean threshold if you want more legitimate mail to receive the
   negative clean score; lower it if legitimate mail is being over-rewarded.
   Raise the low threshold if legitimate mail is being scored as spam. Raise
   the high threshold if only the strong signal should reach the high score.
4. Keep `clean_threshold` strictly below `low_threshold`; equal or higher is
   rejected. Keep some distance between the low and high thresholds. Setting
   them equal collapses the low band, which is allowed, but then only the high
   symbol can ever fire.

Threshold edits take effect on the next message. No restart is required.

## Overriding the scores in PMG Spam Detector

The shipped rules file declares all three symbols and their default scores. It
is installed at:

```
/etc/mail/spamassassin/10-pmg-ai-classifier.cf
```

The `10-` prefix is load bearing. SpamAssassin reads each configuration
directory in sorted byte order, reads the site directory after the default
rules directory, and lets a later `score` directive replace an earlier one.
PMG's Spam Detector custom rule scores are written to
`/etc/mail/spamassassin/pmg-scores.cf`, and an administrator's `custom.cf`
also sorts after the digit prefixed file. Both therefore override the shipped
defaults. A rules file named so that it sorts after `pmg-scores.cf` would
silently defeat every interface override.

To override a score:

1. In the PMG web interface, open the Spam Detector custom scores section (the
   section that writes `pmg-scores.cf`; the exact menu location depends on the
   PMG version) and set a score for `PMG_AI_SPAM_CLEAN`, `PMG_AI_SPAM_LOW` or
   `PMG_AI_SPAM_HIGH`.
2. Run `spamassassin --lint` on the node and confirm it stays clean.
3. Send a test message or run `spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam`
   and confirm the effective score is the one you set.
4. Confirm the same behaviour on the other cluster nodes if the custom scores
   propagate through cluster sync on your version.

The shipped default for `PMG_AI_SPAM_CLEAN` is `-2.0`. Setting a negative
custom score in the GUI requires one manual verification at rollout: after
entering the score, run `spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam` on
the node and confirm the effective score is the negative value you set.
Changing scores across the cluster and rolling out nodes remain operator steps.

Updates do not touch the custom score file, so your overrides survive
`install.sh update`. Do not rename the shipped rules file and do not install
rules under `/usr/share/spamassassin`; the load order was verified in the
project sandbox.

## The `include_body` privacy decision

By default the classifier sends a body excerpt. With `include_body` set to
`true`, the **full message body leaves the host** and is sent to the model
provider, up to the hard 12000 character payload cap.

What changes when it is enabled:

- The body section of the payload stops being an excerpt. The whole extracted
  body text is included as far as the payload cap allows, and the payload's
  `chars:` line reports the full length and the included length.
- Message content that would otherwise stay on the node is now sent to a third
  party API. Headers, URL domains and attachment hints are sent either way;
  `To`, `Cc`, `Bcc`, `Received` and `Authentication-Results` are never sent.
- Nothing else changes. The symbol logic, thresholds, log fields and fail-open
  behavior are identical.

Enable it only for mail whose body you are willing to send to the provider,
for example form-submission junk that passes header checks but carries spam
text in the body. It is a per node setting; set it on each node where you want
it. Revert to `false` when you no longer need it, and the next message uses an
excerpt again.

Full details of what is extracted are in the privacy section of the
[README](../README.md#privacy-what-leaves-the-host).

## Changing the model or the endpoint

`model` and `openrouter_url` exist so you can point the classifier at a
different model or a compatible chat completions endpoint. Because each
classified message sends an evidence extract off the host, prefer a local
OpenAI-compatible endpoint or a provider contractually committed to zero data
retention and no-training terms, as recommended in the
[privacy section](../README.md#privacy-what-leaves-the-host), while the plugin
stays endpoint-agnostic either way. Two constraints:

- The endpoint must accept the OpenRouter style chat completions request the
  plugin sends. No `response_format`, no reasoning parameters and no JSON mode
  are ever sent; the verdict contract is the sentinel line.
- Prefer an `https` endpoint. The loader also accepts a plain `http` URL, but
  that sends the API key and mail evidence in clear text; `install` prints a
  warning and `status` shows a `transport` WARN row for it.
- The model must end its reply with the sentinel line. A model that ignores
  the instruction produces `unusable_response` and fails open, which is safe
  but useless. Try the model change on one node and watch the log before
  rolling it out.

The sentinel contract accepts `SPAM_PROBABILITY: 0.9` and the documented equals
alias `SPAM_PROBABILITY = 0.9`, and the percent form `SPAM_PROBABILITY: 90`.
It requires a dot decimal: `SPAM_PROBABILITY: 0,95` is read as `0` because the
frozen pattern stops at the comma. See the reply parsing section in the
[top level README](../README.md#reply-parsing-and-known-limitations).

The reply budget is bounded by `max_tokens` because the sentinel is one short
line; a reasoning style model that spends the budget before writing the
sentinel will fail open. Increase the budget if you deliberately choose such a
model, and watch `latency_ms` in the log for the cost.

## Moving the log

`log_path` moves the classification log. If you point it at a new location,
create the file and give it the same ownership the installer uses:

```bash
sudo install -m 0660 -o root -g pmg-smtp-filter /dev/null /var/log/your-path.log
```

Then run `sudo ./install.sh status`; the log check resolves the path from the
config and proves a real append as `pmg-smtp-filter`. The shipped logrotate
stanza still names the default path, so update
`/etc/logrotate.d/pmg-ai-classifier` when you move the log. A log the runtime
identity cannot append to is the silent failure this project is built to
avoid: classification continues and every line is lost.
