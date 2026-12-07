# Sandbox image for the PMG AI Classifier test environment.
# Mirrors the PMG runtime: Debian 13 (trixie), SpamAssassin, LWP/JSON/Time::HiRes
# and the pmg-smtp-filter runtime identity, plus the audit tooling the plan requires.
FROM debian:trixie

ENV DEBIAN_FRONTEND=noninteractive

# Install SpamAssassin, the Perl modules the plugin depends on, and audit tooling.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      spamassassin \
      libwww-perl \
      liblwp-protocol-https-perl \
      libio-socket-ssl-perl \
      libjson-pp-perl \
      libjson-xs-perl \
      libtime-hires-perl \
      logrotate \
      shellcheck \
      procps \
      ca-certificates \
      curl \
      unzip \
      zip \
 && rm -rf /var/lib/apt/lists/*

# Create the PMG runtime identity so ownership and readability rules can be exercised locally.
RUN groupadd --system pmg-smtp-filter \
 && useradd --system \
      --gid pmg-smtp-filter \
      --home-dir /var/spool/pmg-ai-classifier \
      --no-create-home \
      --shell /usr/sbin/nologin \
      pmg-smtp-filter

# Mirror PMG's SpamAssassin site configuration directory and the log directory.
RUN mkdir -p /etc/mail/spamassassin /var/log

# Install the SpamAssassin wrapper that pins the PMG site config directory.
COPY bin/sa /usr/local/bin/sa
RUN chmod 0755 /usr/local/bin/sa

WORKDIR /workspace

# Keep the sandbox alive as a named, long-lived container.
CMD ["sleep", "infinity"]
