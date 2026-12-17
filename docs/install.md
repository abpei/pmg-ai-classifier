# Installing pmg-ai-classifier on a PMG node or a generic Debian host

This guide is the per-node install walkthrough for a Proxmox Mail Gateway
node and for a generic Debian host. The installer is a single bash script,
`install.sh`, with four subcommands: `install`, `update`, `uninstall` and
`status`.

Installation is per node by design. PMG cluster sync does not carry plugin
files, so every node that should classify mail needs its own install. Score
tuning done in PMG Spam Detector custom scores is the part that follows
cluster sync; see [configuration.md](configuration.md).

## Before you start

- Root access on the node (the installer refuses to run as a normal user).
- A working SpamAssassin CLI on `PATH`. On a PMG node `proxmox-spamassassin`
  already provides it; on a generic Debian host the installer installs the
  Debian `spamassassin` package as part of its package set and re-checks the
  CLI afterwards. In both cases `spamassassin -V` must report a version. On a
  PMG node a missing or unusable CLI is a loud stop before files are modified
  and is never repaired with the conflicting Debian package.
- The Debian packages the installer manages: `libwww-perl`,
  `liblwp-protocol-https-perl`, `libio-socket-ssl-perl`, `libjson-pp-perl` and
  `logrotate`, plus the Debian `spamassassin` package only on a generic Debian
  host, plus `unzip` when fetching a release.
- Outbound HTTPS to the OpenRouter endpoint and, for `--from-release`, to
  GitHub.
- An OpenRouter API key.
- A maintenance moment for the `pmg-smtp-filter` restart. The restart is
  quick, but a restart during install is normal and expected.

Run `./install.sh --help` for the full option list and
`./install.sh <command> --dry-run` to see exactly what a command would do.

## PMG hosts and generic Debian hosts

The installer classifies the host before it installs any package or writes any
file. A PMG node is detected from a `dpkg` record for `proxmox-spamassassin` or
from a running or active `pmg-smtp-filter`. The two host types differ in one
place: who provides the SpamAssassin CLI that lint runs.

| Host | SpamAssassin CLI | Debian `spamassassin` package |
|---|---|---|
| Proxmox Mail Gateway | must already be provided by `proxmox-spamassassin`; lint runs that host binary | never installed, because it ships the same `/usr/bin/spamassassin` path |
| Generic Debian | provided by the Debian `spamassassin` package the installer installs, then re-checked | installed as a conditional package unless `--skip-deps` is given |

On a PMG node the installer prints `Proxmox Mail Gateway detected (...)` and
keeps the Debian `spamassassin` package out of the `apt-get` transaction. If the
host CLI is missing or does not answer `spamassassin -V` with a version, the
installer exits 1 before `apt-get` and before writing any file. The fix hint
names `dpkg --configure -a` and `apt-get install --reinstall
proxmox-spamassassin`; the Debian package is explicitly not the fix there. A
PMG node that also carries the Debian package gets a warning, because both
packages own the same path.

A PMG node with no usable CLI stops like this, before any package or file
change:

```
error: SpamAssassin CLI missing: no 'spamassassin' command was found on PATH
error:   this host runs Proxmox Mail Gateway (package proxmox-spamassassin is recorded by dpkg), where proxmox-spamassassin owns /usr/bin/spamassassin
error:   fix: dpkg --configure -a; apt-get install --reinstall proxmox-spamassassin
error:   the Debian 'spamassassin' package ships the same path and is never installed on a PMG host
error: installer stopped before installing packages or modifying files (host SpamAssassin CLI gate)
```

On a generic Debian host with no CLI, the installer is allowed to install the
Debian `spamassassin` package, then re-checks the CLI before it touches any
file. If the CLI is still missing or unusable after that, the same loud failure
applies and no file is written. With `--skip-deps` there is no package step to
supply the CLI, so an install or update without a working host CLI stops
immediately.

Lint, in `install`, `update` and `status`, resolves `spamassassin` through
`PATH` and runs that binary with `--lint`, printing
`linting with host CLI: <path> (<version line>)`. A binary that exists but
cannot report a version is treated as unusable.

## Step 1: get the installer onto the node

Three supported routes:

```bash
# Option A: from the repository
git clone https://github.com/abpei/pmg-ai-classifier.git
cd pmg-ai-classifier

# Option B: from a release download on a node without git
# download the release zip from the GitHub releases page, extract it, cd into
# the extracted directory

# Option C: bootstrap directly from the latest release as root
wget -qO- https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh | bash
```

Pin a release tag by passing `--release-tag` to the piped shell:

```bash
wget -qO- https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh | bash -s -- --release-tag vX.Y.Z
```

The bootstrap resolves the latest tag without a token (or uses the tag given
with `--release-tag`), downloads the release zip and `sha256sums.txt` into a
`mktemp` directory, verifies the zip checksum before extracting or executing
anything from the archive, and runs the extracted installer as `install` on a
fresh node or `update` on an existing installation. After success it records
the persistent installer path in the install manifest when absent and
atomically replaces that copy, at the manifest path or
`/usr/local/sbin/pmg-ai-classifier`, using a temporary file and `mv`. It also
forwards installer options such as `--api-key-file`, `--non-interactive`,
`--skip-deps` and `--restart-cmd`, and takes `--dry-run` and `--help` itself.

The trust model is TLS plus GitHub repository integrity and a checksum-verified
zip, with no independent signature (no GPG or minisign). A failed download, a
missing or ambiguous checksum entry, or a checksum mismatch stops before any
installation file is modified.

When `bootstrap.sh` is piped to `bash`, standard input carries the script
itself, so the one-liner cannot read the API key from stdin or prompt for it.
A forwarded `--api-key-stdin` is refused with a usage error and exit status 2
before any network request, temporary directory or installed file is created.
The error names the supported alternatives: pass `--api-key-file FILE` to the
piped one-liner, or download the script (`bootstrap.sh` or `install.sh`) to a
file first and run it with `--api-key-stdin`. A piped `install.sh` enforces the
same refusal.

A successful `install` creates a copy of the installer at the manifest path,
defaulting to `/usr/local/sbin/pmg-ai-classifier` (`root:root`, mode 0755),
and records that path in the install manifest. `update` and the bootstrap
refresh that copy and keep it recorded. You can still run `install.sh` from the
checkout or from the extracted release tree. It finds the payload relative to
its own location, so keep `install.sh`, `lib/` and `etc/` together. The
extracted release tree also carries `bootstrap.sh`, `docs/`, `LICENSE` and
`README.md`, and the exact file list is in
[Release assets](../README.md#release-assets). It does not carry `t/`, `tests/`,
`sandbox/` or repository metadata: those exist only in the source repository.

## Step 2: give the installer the API key

Pick one of these. The key is never echoed by the installer and is written
only to the config file.

Before configuring the key and endpoint, note that every classified message
sends an evidence extract off the host, so prefer a local OpenAI-compatible
endpoint or a provider contractually committed to zero data retention and
no-training terms; see the
[privacy section](../README.md#privacy-what-leaves-the-host).

```bash
# Write the key to a root-only file first, then point the installer at it
install -m 0600 /dev/null /root/openrouter.key
printf '%s\n' 'YOUR_KEY_HERE' > /root/openrouter.key

sudo ./install.sh install --from-release --api-key-file /root/openrouter.key

# Or pipe it in
printf '%s\n' 'YOUR_KEY_HERE' | sudo ./install.sh install --from-release --api-key-stdin

# Or let the installer prompt with hidden input (interactive installs only)
sudo ./install.sh install --from-release
```

`--api-key-stdin` above works because `./install.sh` is a real script file. It
is refused when the script is piped to `bash`; use `--api-key-file` with the
piped bootstrap one-liner:

```bash
wget -qO- https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh | bash -s -- --api-key-file /root/openrouter.key
```

To use `--api-key-stdin` with the bootstrap, download `bootstrap.sh` to a file
first and run it from there:

```bash
wget -qO bootstrap.sh https://github.com/abpei/pmg-ai-classifier/releases/latest/download/bootstrap.sh
printf '%s\n' 'YOUR_KEY_HERE' | sudo bash ./bootstrap.sh --api-key-stdin
```

A piped script cannot prompt for the key either, because standard input carries
the script text. A fresh-node piped install therefore needs
`--api-key-file FILE`; an update with an existing configuration needs no key.

`--non-interactive` is for unattended runs: it refuses to prompt and fails
when neither `--api-key-file` nor `--api-key-stdin` was given. Remove the key
file after the install if you do not want to keep it on the node.

An existing `/etc/pmg-ai-classifier/config.json` is never overwritten. If it
already contains a key, the installer keeps its values, appends any missing
documented keys, and refreshes the payload. If the existing file is not a valid
JSON object, `install` aborts instead of retaining it and continuing: fix or
remove the file and rerun.

## Step 3: install

With a GitHub release:

```bash
sudo ./install.sh install --from-release
```

This is tokenless: no GitHub account, token or auth header is used. The
installer resolves the latest release tag, downloads the release zip and its
`sha256sums.txt`, verifies the checksum, extracts the tree to a temporary
directory and installs from there. The zip is the node-facing asset described
in [Release assets](../README.md#release-assets): it carries the installer, the
complete Perl payload, the three `etc` files, the configuration, install and
operations docs, `LICENSE` and `README.md`, and no developer material. A failed
download, a missing or ambiguous checksum entry or a checksum mismatch aborts
before any installed file is replaced, so a broken fetch cannot damage a
working node. Pin a tag with `--release-tag <tag>`.

### Symbols and default scores

The installed rules file declares three mutually exclusive symbols:

| Symbol | Default score | Fires when |
|---|---|---|
| `PMG_AI_SPAM_HIGH` | 5.0 | probability at or above `high_threshold` |
| `PMG_AI_SPAM_LOW` | 2.0 | probability at or above `low_threshold` and below `high_threshold` |
| `PMG_AI_SPAM_CLEAN` | -2.0 | probability strictly below `clean_threshold` on a genuine API result |

`clean_threshold` defaults to `0.10`. In the gap from `clean_threshold` to
`low_threshold` the log reports `verdict=clean` but no symbol is added, and
every fail-open path adds no symbol. The clean counter-score explicitly
reverses the v0.1 planning decision to have no HAM/boost symbol; there is still
no MED band and no other reputation boost rule.

All three are ordinary SpamAssassin scores. PMG Spam Detector custom scores load
after the shipped `10-pmg-ai-classifier.cf` and can override the defaults,
including the `-2.0` score for `PMG_AI_SPAM_CLEAN`. A negative custom score
entered in the GUI requires one manual verification at rollout: set the score
in the web interface, then run
`spamassassin --lint -D 2>&1 | grep -i pmg_ai_spam` on the node and confirm the
effective score is the negative value you set. Changing scores across a PMG
cluster and rolling out nodes remain operator steps.

From a local checkout, drop `--from-release`:

```bash
sudo ./install.sh install
```

What the command does, in order:

1. Classifies the host before installing anything, as described above. On a
   PMG node it reports the detection and leaves the Debian `spamassassin`
   package out of the transaction; on a generic Debian host it reports that
   the Debian package is part of the package set.
2. Runs the host CLI preflight: `spamassassin -V` must report a version. A PMG
   node must already satisfy this. A generic Debian host without a CLI may
   continue only because the next step will install the Debian `spamassassin`
   package; `--skip-deps` removes that allowance and stops here.
3. Installs the Debian packages, unless `--skip-deps` was given:
   `libwww-perl`, `liblwp-protocol-https-perl`, `libio-socket-ssl-perl`,
   `libjson-pp-perl`, `logrotate`, plus `spamassassin` only on a generic
   Debian host, plus `unzip` when fetching a release. It then re-checks the
   host CLI before touching any file.
4. Runs the module gate: `LWP::UserAgent`, `LWP::Protocol::https`,
   `IO::Socket::SSL`, `JSON::PP` and `Time::HiRes` must actually load, because
   package names alone do not prove that. Without the HTTPS driver every
   production call fails open, so the gate refuses to continue.
5. Creates `/etc/pmg-ai-classifier`, `/var/lib/pmg-ai-classifier` and the log
   file.
6. Writes the configuration from `etc/config.json.example` with your API key,
   only when no usable config exists yet. An existing config keeps every
   existing byte and value; missing documented keys are appended with their
   documented defaults (including `clean_threshold` `0.10`) and the merged file
   is installed `root:pmg-smtp-filter` mode 0640. If an existing
   `/etc/pmg-ai-classifier/config.json` is not a valid JSON object, `install`
   aborts before installing the payload rather than retaining it and continuing;
   fix or remove the config file and rerun.
7. Installs the plugin modules and the rules file at the load-order safe path.
8. Runs the ownership gate: sets `root:pmg-smtp-filter` ownership and the
   documented modes on config, log and state directory, then proves a real
   read, a real append and traversal as `pmg-smtp-filter`. It also verifies the
   rules file and every plugin module are `root:root` 0644, so a writable
   plugin cannot persist. Any failure aborts with the exact `chown`/`chmod`
   fix printed. This gate exists because a permission mistake fails open
   silently: mail keeps flowing, no log line is written, and nothing else
   complains.
9. Resolves the host SpamAssassin CLI and runs
   `<host CLI> --lint --siteconfigpath=/etc/mail/spamassassin`, printing the
   resolved path and version. A lint failure, or a CLI that is missing or
   cannot report a version at this point, rolls the payload back and does not
   restart the service.
10. Writes the install manifest, including the persistent installer path.
11. Restarts `pmg-smtp-filter`.
12. Stages the persistent installer at the manifest path or
    `/usr/local/sbin/pmg-ai-classifier` as `root:root` mode 0755 in a temporary
    file and replaces the target atomically with `mv`.

The detection and host CLI preflight print before the excerpt below; this
capture starts at the package step.

A successful run looks like this (captured on the disposable test sandbox,
where the restart was delegated with `--restart-cmd true` because that
container has no systemd):

```
info: skipping package installation (--skip-deps); Perl modules are still verified
ok: Perl modules load: LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes
ok: wrote configuration /etc/pmg-ai-classifier/config.json (API key stored, not displayed)
ok: created log file /var/log/pmg-ai-classifier.log
ok: ownership verified: config 0640, log 0660, state 0750, rules and modules root:root 0644, runtime reads and append proven
ok: spamassassin --lint passed
info: restarting with --restart-cmd
ok: restart command completed
ok: persistent installer replaced atomically: /usr/local/sbin/pmg-ai-classifier
ok: installation complete; verify with: install.sh status
```

On a PMG node the restart lines name `systemctl restart pmg-smtp-filter`
instead. `--restart-cmd CMD` exists for test hosts without systemd; use it
only there.

## Step 4: verify with status

```bash
sudo ./install.sh status
```

`status` inspects every component and exits non-zero when any check fails. It
is the operator's tool against the silent-failure class:

```
pmg-ai-classifier 0.1.5 status
plugin     PASS    present (7 module(s)), root:root 0644
rules      PASS    present at verified path /etc/mail/spamassassin/10-pmg-ai-classifier.cf, root:root 0644
config     PASS    present, valid, root:pmg-smtp-filter 0640, readable by pmg-smtp-filter
log        PASS    root:pmg-smtp-filter 0660, writable by pmg-smtp-filter (append verified)
state      PASS    present, root:pmg-smtp-filter 0750, traversable
logrotate  PASS    present at /etc/logrotate.d/pmg-ai-classifier
modules    PASS    LWP::UserAgent, LWP::Protocol::https, IO::Socket::SSL, JSON::PP, Time::HiRes load
transport  PASS    default https:// OpenRouter endpoint
lint       PASS    spamassassin --lint clean (/usr/bin/spamassassin)
service    SKIP    systemd not running (not a PMG node)
breaker    SKIP    n/a (per-process state, not installer managed)
status: all checks passed
```

On a PMG node the service row reads `PASS pmg-smtp-filter active`. The `lint`
row runs the resolved host CLI and names it in the detail, and it fails when
that CLI is missing or does not report a version. The two `SKIP` rows are
expected in the sandbox: `service` because the container has no systemd, and
`breaker` because the circuit breaker lives in each filter process and is not
installer managed. The `transport` row reads `WARN` instead
of `PASS` when the configured `openrouter_url` is a plain `http` URL; it does
not fail the run, but it names the unencrypted credential and evidence risk.

Each failed row prints the command that fixes it. Because `status` performs a
real read and a real append as `pmg-smtp-filter`, it catches the case where a
file is present but unusable by the runtime identity.

## Step 5: confirm a real message

Send a message through the node and read the log:

```bash
sudo tail -n 5 /var/log/pmg-ai-classifier.log
```

One line per classification appears within about the configured timeout. If
the line says `verdict=high` or `verdict=low`, the corresponding symbol was
added to SpamAssassin's score. A `verdict=clean` line adds
`PMG_AI_SPAM_CLEAN` only when the probability is strictly below
`clean_threshold`; in the gap up to `low_threshold` no symbol is added, but the
line is still a successful classification. If it says `fail_open`, the
`error=` field names the reason; see the troubleshooting section of the top
level README and [operations.md](operations.md).

To confirm the symbols are visible to SpamAssassin:

```bash
spamassassin --lint -D 2>&1 | grep -i 'pmg_ai_spam'
```

## Updating

```bash
# Latest release
sudo ./install.sh update --from-release

# A specific tag
sudo ./install.sh update --from-release --release-tag vX.Y.Z

# From a local checkout
sudo ./install.sh update
```

`update` replaces the plugin modules and rules file, re-runs the ownership
gate, runs the lint gate and restarts the service. `install` and `update` both
abort when an existing `/etc/pmg-ai-classifier/config.json` is not a valid JSON
object, rather than retaining it and continuing. `update` stops before replacing
the payload, so the installed files and the existing config are left unchanged;
fix or remove the file and rerun. Before `update` replaces any
payload file it resolves the host CLI and requires it to report a version, so a
host whose SpamAssassin package is broken fails before modification. `update`
installs no packages, so there is no automatic repair path: a missing CLI is a
hard stop, not something the update supplies. The configuration file and the
API key are preserved, so no key is needed for an update: existing values stay
byte-for-byte and any missing documented keys are appended with their
documented defaults (including `clean_threshold` `0.10`), then installed
`root:pmg-smtp-filter` mode 0640. A lint failure rolls the payload back, so a
broken update leaves the previous working files in place. After success,
`update` refreshes the persistent installer copy recorded in the manifest, or
the existing copy at `/usr/local/sbin/pmg-ai-classifier`, atomically through a
temporary file and `mv`, and keeps that path recorded in the manifest. `update`
refuses to run when no installation is present; run `install` first.

## Uninstalling

```bash
sudo ./install.sh uninstall
```

This removes the plugin modules, the rules file, the logrotate configuration,
the persistent installer copy recorded in the manifest, the install manifest
and the state directory, then restarts the service. Current `install`, `update`
and bootstrap runs record the persistent installer path, so their uninstalls
remove it. A legacy install whose manifest has no persistent installer entry
keeps `/usr/local/sbin/pmg-ai-classifier` and prints a notice that it was not
recorded in the install manifest
(`notice: persistent installer kept at /usr/local/sbin/pmg-ai-classifier (not recorded in the install manifest)`);
remove that file by hand if you want a clean host. The configuration file is
kept (it holds your API key) and the log is kept, with a printed notice. Remove
both by hand for a clean host:

```bash
sudo rm -f /etc/pmg-ai-classifier/config.json /var/log/pmg-ai-classifier.log
sudo rmdir /etc/pmg-ai-classifier
```

The configuration file is kept by design, so if that kept
`/etc/pmg-ai-classifier/config.json` is not a valid JSON object, the next
`install` or `update` aborts rather than retaining it and continuing. Fix or
remove the file before reinstalling.

On a legacy install, also remove the kept persistent installer by hand:

```bash
sudo rm -f /usr/local/sbin/pmg-ai-classifier
```

`uninstall` is safe to run repeatedly. After it, `status` exits non-zero and
reports the removed components, with `config` and `log` still passing because
they are intentionally kept.

If another AI filter plugin is still installed on the node, removing or
migrating it is a manual step outside this project. Remove it before
installing this plugin so the two do not both score messages.

## Installing on every node of a cluster

PMG cluster sync does not distribute plugin files. Repeat the install on each
node:

1. Run `install` on the node.
2. Run `status` and confirm all rows pass.
3. Send a test message through that node and confirm a log line.

Do this one node at a time so mail always has unmodified nodes available.
Score changes made in PMG Spam Detector custom scores are the only part that
propagates through cluster sync, which is why score tuning belongs there
rather than in the shipped rules file. Cluster score changes, including the
negative `PMG_AI_SPAM_CLEAN` score, and node rollout remain operator steps.

## Files the installer manages

| Path | Purpose | Mode and owner |
|---|---|---|
| `/usr/share/perl5/PMG/AIClassifier.pm` and `/usr/share/perl5/PMG/AIClassifier/*.pm` | plugin modules | `root:root` 0644, readable by the runtime identity |
| `/etc/mail/spamassassin/10-pmg-ai-classifier.cf` | rules file, declares all three symbols and their default scores | `root:root` 0644, readable by the runtime identity |
| `/usr/local/sbin/pmg-ai-classifier` | persistent installer copy at the manifest path, created by `install` and refreshed by `update` and bootstrap | `root:root` 0755 |
| `/etc/pmg-ai-classifier/config.json` | per node configuration, contains the API key | `root:pmg-smtp-filter` 0640 |
| `/var/log/pmg-ai-classifier.log` | classification log | `root:pmg-smtp-filter` 0660 |
| `/var/lib/pmg-ai-classifier/` | install manifest and pre-update backups | `root:pmg-smtp-filter` 0750 |
| `/etc/logrotate.d/pmg-ai-classifier` | rotation policy for the log | root owned, logrotate reads it |

The rules file name is load bearing. The `10-` prefix is what lets PMG Spam
Detector custom scores, which are written to a later loading file, override
the shipped defaults. Do not rename it and do not move rules under
`/usr/share/spamassassin`.

## Install time failure reference

| Symptom | Cause and fix |
|---|---|
| `SpamAssassin CLI missing: no 'spamassassin' command was found on PATH` | on a PMG node the CLI must come from `proxmox-spamassassin`; run `dpkg --configure -a` and `apt-get install --reinstall proxmox-spamassassin`. Do not install the Debian `spamassassin` package there: both packages own `/usr/bin/spamassassin`. On a generic Debian host, install the Debian `spamassassin` package or re-run without `--skip-deps` |
| `SpamAssassin CLI unusable: ... does not report a version` | `spamassassin -V` printed no version line; repair the package that owns the binary (`proxmox-spamassassin` on a PMG node, `spamassassin` on a generic Debian host). The installer stopped before modifying any file |
| `warning: the Debian 'spamassassin' package is also recorded on this PMG host` | two packages own `/usr/bin/spamassassin`; run `apt-get purge spamassassin`, then `apt-get install --reinstall proxmox-spamassassin`. The warning does not replace the CLI gate |
| `required Perl modules are not loadable` | run `apt-get install -y libwww-perl liblwp-protocol-https-perl libio-socket-ssl-perl libjson-pp-perl`, or drop `--skip-deps` |
| `ownership gate failed` | the printed `chown`/`chmod` commands show each path; the gate verifies a real read and append, so a stat-only fix is not enough |
| `spamassassin --lint did not load the plugin cleanly` | the payload was rolled back; read the printed lint output, fix the file named there, rerun |
| `existing configuration is not a valid JSON object` | `install` and `update` abort before changing the payload or the configuration file, rather than retaining it and continuing. Fix or remove `/etc/pmg-ai-classifier/config.json`, then rerun |
| `--api-key-stdin cannot be used when bootstrap.sh is piped to bash: ...` (or the `install.sh` equivalent) | stdin carries the piped script, so no key can be read from it; use `--api-key-file FILE` with the piped one-liner, or download `bootstrap.sh` or `install.sh` to a file first and run it with `--api-key-stdin`. Exit status is 2 and no state is created |
| `no installation found ... run 'install' first` | `update` requires an existing install |
| restart message about systemd | the node has no running systemd; on a real PMG node this does not happen, in a test container use `--restart-cmd` |

Exit status is 0 on success, 1 on failure, and 2 for a usage error. For
`status`, 1 also means at least one component check failed.

## Rollout checks that need the live node

The disposable sandbox cannot answer everything. Confirm these on your PMG
version during rollout:

- That Spam Detector custom scores are written to a file that loads after
  `10-pmg-ai-classifier.cf`. Set a custom score for `PMG_AI_SPAM_LOW` and,
  when overriding the clean band, a negative custom score for
  `PMG_AI_SPAM_CLEAN` in the web interface, then run `spamassassin --lint -D`
  and confirm the effective scores changed. A negative GUI value requires this
  one manual verification at rollout. Changing scores across the cluster and
  rolling out nodes remain operator steps.
- How the PMG tracking centre displays Message-IDs, so the truncated id in a
  log line can be matched to its tracking centre entry.
- The service unit name used for the SpamAssassin consumer. The installer
  defaults to `pmg-smtp-filter`.

## License

This project is MIT licensed; see [LICENSE](../LICENSE). The behavior was
implemented from this project's own written specification. Distribution is
through GitHub releases, with the installer verifying the published
`sha256sums.txt` for every release fetch.
