# Sandbox

Local verification environment for the SpamAssassin plugin and the installer.
It mirrors the PMG runtime identity (`pmg-smtp-filter`) on Debian 13 (trixie)
with SpamAssassin, LWP, JSON and Time::HiRes available. This sandbox is the only
test environment for this project; workers never touch a live PMG node.

## Bring it up

```
docker compose -f sandbox/docker-compose.yml up -d --build
```

The container is named `pmg-ai-classifier-sandbox` and stays up (`sleep infinity`).
The repo is mounted at `/workspace` inside the container.

## Run the probes

```
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/env-report.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/sa-load-order.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/identity-probe.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/lwp-timeout-probe.pl drip
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/lwp-timeout-probe.pl stall
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/installer-probe.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/client-probe.pl
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/breaker-probe.pl
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/logger-probe.pl
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/plugin-probe.pl
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/release-probe.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/bootstrap-probe.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox bash /workspace/sandbox/probes/docs-content-probe.sh
docker compose -f sandbox/docker-compose.yml exec -T sandbox perl /workspace/sandbox/probes/defaults-sync-probe.pl
```

The docs-content and defaults-sync probes are host-safe (no root or sandbox paths), so
`tests/run-tests.sh` also runs both in its static stage on unit, integration and full runs.

The plugin probe installs the real entry module, every `PMG::AIClassifier::*`
module and the shipped rules file into the production paths inside the
container. It drives the real `spamassassin` CLI against clean-room fixtures with
a loopback OpenRouter stub and proves: `spamassassin --lint` passes and makes no
API call or log line, the spam fixture fires only `PMG_AI_SPAM_HIGH` at 5.0, the
low fixture fires only `PMG_AI_SPAM_LOW` at 2.0, the ham and malformed-reply
fixtures fire nothing, one message costs exactly one API call, a missing config
fails open as `missing_file` with zero traffic, a `pmg-scores.cf` override wins
because the shipped file loads first, an open circuit refuses the sixth message
without a call, and the log holds one privacy-safe line per classification. It
restores every file it replaced and refuses to run on a systemd host.

The installer probe exercises install, update, uninstall and status against the
real install paths inside this disposable container, using a clean-room stub
plugin for the not-yet-implemented entry module. It asserts the HTTPS module
gate fails closed when `LWP::Protocol::https` or `IO::Socket::SSL` is hidden,
that a plain HTTP `openrouter_url` produces a `transport` WARN row on `status`
(exit 0) and a warning on `update`, and that `status` detects wrong ownership on
the rules file and plugin modules while a reinstall repairs them. It removes
everything it installs and refuses to run on a host with systemd.

The release probe builds two release-shaped assets (a zip like the release
workflow publishes, plus a tar.gz for the fallback extraction path) with real
`sha256sums.txt` files and serves them from a loopback HTTP mirror. It proves
tokenless fetch of the latest tag through the release API and of a pinned tag
without any API call, checksum verification, extraction and the handoff to the
normal install steps. It also proves that a wrong checksum, missing metadata, an
unreachable mirror, a checksum file with no archive, a path-like checksum entry,
a corrupt archive and an archive without the plugin tree all abort before any
file is replaced, and that a failed first install creates nothing. The mirror
logs every request and asserts that no auth header is ever sent. The probe also
checks the archive shape itself: every node-facing file and the complete Perl
payload must sit under `pmg-ai-classifier/`, and `t/`, `tests/`, `sandbox/`,
`.github/` and `.gitignore` must be absent, with tampered archives proving an
extra or missing file is rejected. Set `RELEASE_ASSET_ZIP` to a built asset to
run the same checks against real packaging output. The node-facing allowlist is
fixed at 17 files including `bootstrap.sh`, and both scripts must be executable.

The bootstrap probe serves the same release-shaped archive from a loopback
mirror and drives `bootstrap.sh` end to end. It proves tokenless latest-tag
resolution and pinned-tag fetching, checksum verification before extraction or
execution, fresh-node selection of `install.sh install` versus existing-install
selection of `install.sh update` through installer status, and atomic creation
or replacement of the persistent installer copy, including running from that
path itself. A checksum mismatch archive carries a trapping installer and the
probe proves it is never executed and leaves the installation and persistent
copy byte-for-byte unchanged.

The client probe runs a loopback HTTP server inside the container and drives the
real `LWP::UserAgent` path, so it verifies the request shape, the sentinel
verdict and the timeout category without any external network.

The breaker probe uses the same technique with a server that counts every
connection, so "no traffic while the circuit is open" is observed server side.
It covers the five failure threshold, the 300 second cooldown driven by an
injected clock, one half-open probe, reopen on a failed probe, per-process
isolation and the pre-flight failure policy.

The logger probe appends as the real `pmg-smtp-filter` identity. It proves a
`root:pmg-smtp-filter` mode 0660 log accepts a line, that mode 0640, mode 0600
and a wrong group fail silently without dying, and that the frozen line format,
Message-ID sanitization and truncation, and secret redaction hold in real files.

Every probe exits non-zero when an expectation fails, so they are usable as
gates.

## Layout

- `Dockerfile`: image definition, package set, runtime identity.
- `docker-compose.yml`: one-command bring-up, repo mount, named container.
- `bin/sa`: SpamAssassin wrapper pinned to the PMG site config directory.
- `probes/`: environment report, load-order probe, ownership probe, LWP timeout
  probe, installer probe, client probe, breaker probe, logger probe, plugin
  entry probe, release fetch probe, bootstrap probe, docs content probe,
  defaults sync probe.

## Notes

- `/etc/mail/spamassassin` is a symlink to `/etc/spamassassin` in the Debian
  package. The PMG-facing path is the one to use.
- Probes write temporary `.cf` files into the site config dir with a `pmg-probe-`
  prefix and remove them on exit. Each probe run is self-contained.
- `libtime-hires-perl` does not exist in trixie; Time::HiRes is core (libperl5.40).
  The installer verifies modules with `perl -M`, not by package name alone.
- `unzip` and `zip` are in the image for the release path: the release workflow
  publishes a zip, the installer needs `unzip` to extract it, and the release
  probe needs `zip` to build a faithful fixture. `unzip` is an installer-only
  dependency; it is not a plugin runtime dependency.
