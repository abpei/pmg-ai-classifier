package PMG::AIClassifier::Logger;

# Writes the single human-readable classification log. One line per message: ISO 8601 UTC
# timestamp, sanitized and truncated Message-ID, verdict, probability when known, latency in
# milliseconds and an error category when the classification failed open.
# The writer is best effort: a log that cannot be opened never stops a classification and never
# dies, because mail flow must not depend on the log file.

use strict;
use warnings;

use Time::HiRes ();
use Scalar::Util qw(looks_like_number);

use PMG::AIClassifier::Config ();

our $VERSION = '0.1.5';

# Frozen production path and score thresholds, read from the single documented defaults source in
# the config module so this file does not carry a second copy of the frozen values.
my $CONFIG_DEFAULTS = PMG::AIClassifier::Config->defaults;

our $DEFAULT_PATH = $CONFIG_DEFAULTS->{'log_path'};

# The Message-ID is cut to this many characters; short enough to keep a line readable and long
# enough to stay matchable against a tracking centre entry.
our $DEFAULT_MAX_MESSAGE_ID_CHARS = 24;

# Hard cap on one log line, so no field can flood the log even if a caller passes something odd.
our $DEFAULT_MAX_LINE_BYTES = 512;

# Hard cap on the opt-in explanation field after sanitization, so model output cannot flood a line.
our $DEFAULT_MAX_EXPLANATION_CHARS = 350;

# Documented defaults for the two score thresholds, used when no configuration object is supplied.
our $DEFAULT_LOW_THRESHOLD  = $CONFIG_DEFAULTS->{'low_threshold'};
our $DEFAULT_HIGH_THRESHOLD = $CONFIG_DEFAULTS->{'high_threshold'};

# The four verdict words the log may carry. Anything else is recorded as fail_open.
my %VERDICTS = map { $_ => 1 } qw(low high clean fail_open);

# Every error category the codebase documents, including the configuration categories. A caller
# value outside this set is rendered as "unknown", which also keeps an accidentally passed
# credential from ever reaching the log.
my %CATEGORIES = map { $_ => 1 } qw(
    unavailable timeout rate_limited unusable_response auth_error circuit_open plugin_error
    missing_file unreadable_file invalid_json missing_api_key invalid_config no_evidence
);

# String interpolation renders the safe state summary, never a captured line.
use overload '""' => sub { $_[0]->to_string }, fallback => 1;

# Creates a logger for one log file. path wins; otherwise the configuration's log_path is used,
# then the frozen default. config also supplies thresholds and the secret to redact.
sub new {
    my ($class, %args) = @_;

    my $config = $args{'config'};

    # The log path may come from the JSON config, which is tainted under SpamAssassin's perl -T.
    # Every candidate goes through the whitelist below so the open() is never an insecure one.
    my $path = _untainted_path($args{'path'});
    $path = _untainted_path(_config_log_path($config)) if !defined $path;
    $path = $DEFAULT_PATH if !defined $path;

    my $max_id = _bounded_int($args{'max_message_id_chars'}, 1, 200) // $DEFAULT_MAX_MESSAGE_ID_CHARS;
    my $max_line = _bounded_int($args{'max_line_bytes'}, 64, 65536) // $DEFAULT_MAX_LINE_BYTES;

    return bless {
        'path'                  => $path,
        'config'                => $config,
        'clock'                 => $args{'clock'},
        'max_message_id_chars'  => $max_id,
        'max_line_bytes'        => $max_line,
        'writes'                => 0,
        'failures'              => 0,
        'last_error'            => undef,
        'last_line'             => undef,
    }, $class;
}

# Returns an absolute path built from plain filesystem characters, or undef when the value is not
# one. The capture is the documented untaint idiom: it yields an untainted copy under perl -T, so
# a path read from the JSON config can be used in open() without an insecure dependency.
sub _untainted_path {
    my ($path) = @_;

    return undef if !defined $path || ref $path || !length $path;
    return undef unless $path =~ m{\A(/[A-Za-z0-9 ._/\-]+)\z};

    return $1;
}

# Returns the built-in production log path without instantiating a logger.
sub default_path {
    return $DEFAULT_PATH;
}

# The log file this writer appends to.
sub path {
    my ($self) = @_;
    return $self->{path};
}

# Number of write attempts, successful or not.
sub write_count {
    my ($self) = @_;
    return $self->{writes};
}

# Number of attempts that could not be written.
sub failure_count {
    my ($self) = @_;
    return $self->{failures};
}

# The last write error, flattened and safe, or undef after a successful write.
sub last_error {
    my ($self) = @_;
    return $self->{last_error};
}

# The most recently formatted line, including the trailing newline.
sub last_line {
    my ($self) = @_;
    return $self->{last_line};
}

# Renders a log line without writing it. This is the single formatting path, so tests and the
# writer cannot drift. Arguments: message_id, verdict, probability, latency_ms, error,
# timestamp (epoch seconds), secret, explanation, log_explanation, config.
sub format_line {
    my ($self, %args) = @_;

    my $timestamp = _iso8601_utc(
        defined $args{'timestamp'} ? $args{'timestamp'} : $self->_now
    );

    my $verdict = _normalize_verdict($args{'verdict'});
    my $id      = sanitize_message_id($args{'message_id'}, $self->{'max_message_id_chars'});
    my $latency = _normalize_latency($args{'latency_ms'});

    my $config = defined $args{'config'} ? $args{'config'} : $self->{'config'};
    my $show_explanation = defined $args{'log_explanation'}
        ? ((!ref $args{'log_explanation'} && $args{'log_explanation'}) ? 1 : 0)
        : _config_log_explanation($config);

    my @parts = (
        $timestamp,
        'message_id=' . $id,
        'verdict=' . $verdict,
    );

    # Probability is recorded only when the verdict carries one; a fail-open line has none.
    if ($verdict ne 'fail_open') {
        my $probability = _normalize_probability($args{'probability'});
        push @parts, 'probability=' . sprintf('%.4f', $probability) if defined $probability;
    }

    push @parts, 'latency_ms=' . $latency;

    # The error category is meaningful only on a fail-open line.
    if ($verdict eq 'fail_open') {
        push @parts, 'error=' . _normalize_category($args{'error'});
    }

    # The explanation field is appended only when the operator opted in; otherwise the line shape
    # is byte-identical to the frozen default. An empty or missing explanation becomes a dash.
    if ($show_explanation) {
        push @parts, 'explanation=' . sanitize_explanation($args{'explanation'});
    }

    my $line = join(' ', @parts);
    $line = _redact($line, $args{'secret'});

    # Every field is already bounded; this is the final guard against an unforeseen flood.
    my $limit = $self->{'max_line_bytes'} - 1;
    $line = substr($line, 0, $limit) if length($line) > $limit;

    return $line . "\n";
}

# Formats and appends one classification line. Returns 1 when the line reached the file and 0
# when it did not. It never dies and never warns: a lost log line must not affect mail flow.
sub log_classification {
    my ($self, %args) = @_;

    my $line = eval { $self->format_line(%args) };
    if (!defined $line) {
        $self->{writes}++;
        $self->{failures}++;
        $self->{last_error} = 'line could not be formatted: ' . _flatten($@ || 'unknown error');
        return 0;
    }

    return $self->_write($line);
}

# Derives the verdict for a probability: high at or above high_threshold, low at or above
# low_threshold, clean below, and fail_open when no usable probability was supplied.
sub verdict_for {
    my ($self, %args) = @_;

    my $probability = _normalize_probability($args{'probability'});
    return 'fail_open' unless defined $probability;

    my ($low, $high) = _thresholds($args{'config'});
    my $low_override  = _threshold_value($args{'low_threshold'});
    my $high_override = _threshold_value($args{'high_threshold'});
    $low  = $low_override  if defined $low_override;
    $high = $high_override if defined $high_override;

    # Keep the interval sane if a caller supplies an inverted pair; the tested config cannot.
    ($low, $high) = ($high, $low) if $low > $high;

    return 'high' if $probability >= $high;
    return 'low'  if $probability >= $low;
    return 'clean';
}

# Records one completed classification from a client or breaker result object. The result is
# treated as a duck-typed object; a missing result means the classification failed before a call.
# Arguments: message_id, result (optional), config (optional), verdict (optional override),
# probability, latency_ms, error, timestamp.
sub record {
    my ($self, %args) = @_;

    my $result = $args{'result'};
    my $config = defined $args{'config'} ? $args{'config'} : $self->{'config'};

    my $secret = $args{'secret'};
    $secret = _config_api_key($config) if !defined $secret;

    my $log_explanation = _config_log_explanation($config);
    my $explanation;
    if ($log_explanation) {
        # Only the explanation accessor is read; the separate reasoning field is never touched.
        $explanation = eval {
            defined $result && ref $result && $result->can('explanation') ? $result->explanation : undef
        };
    }

    my ($low, $high) = _thresholds($config);

    my $verdict     = defined $args{'verdict'} ? _normalize_verdict($args{'verdict'}) : undef;
    my $probability;
    my $error;
    my $latency;

    if (defined $result && ref $result) {
        $latency = eval { $result->can('latency_ms') ? $result->latency_ms : undef };
    }
    $latency = $args{'latency_ms'} if defined $args{'latency_ms'};

    if (!defined $verdict) {
        my $ok = eval { defined $result && ref $result && $result->can('ok') ? $result->ok : 0 };
        my $raw_probability = eval {
            defined $result && ref $result && $result->can('probability') ? $result->probability : undef
        };
        my $normalized = _normalize_probability($raw_probability);

        if ($ok && defined $normalized) {
            $probability = $normalized;
            $verdict = $self->verdict_for(
                'probability'    => $probability,
                'low_threshold'  => $low,
                'high_threshold' => $high,
            );
        }
        else {
            $verdict = 'fail_open';
            $error = eval {
                defined $result && ref $result && $result->can('error') ? $result->error : undef
            };
        }
    }

    if ($verdict eq 'fail_open') {
        $error = $args{'error'} if defined $args{'error'};
        $error = eval {
            defined $result && ref $result && $result->can('error') ? $result->error : undef
        } if !defined $error;
    }
    else {
        $probability = $args{'probability'} if defined $args{'probability'};
        $probability = eval {
            defined $result && ref $result && $result->can('probability') ? $result->probability : undef
        } if !defined $probability;
    }

    return $self->log_classification(
        'message_id'       => $args{'message_id'},
        'verdict'          => $verdict,
        'probability'      => $probability,
        'latency_ms'       => $latency,
        'error'            => $error,
        'timestamp'        => $args{'timestamp'},
        'secret'           => $secret,
        'explanation'      => $explanation,
        'log_explanation'  => $log_explanation,
    );
}

# Returns a Message-ID that is safe to place in one key=value field: printable ASCII only, no
# spaces or control characters, surrounding angle brackets removed, and cut to the configured
# length. It is a plain function, called as PMG::AIClassifier::Logger::sanitize_message_id($id).
sub sanitize_message_id {
    my ($raw, $max) = @_;

    $max = _bounded_int($max, 1, 200) // $DEFAULT_MAX_MESSAGE_ID_CHARS;

    return '-' unless defined $raw && !ref $raw;

    my $text = "$raw";

    # Strip everything outside printable ASCII without a space. This removes CR, LF, tab, NUL,
    # ESC, DEL and any non-ASCII bytes, so a header value cannot forge a second log line.
    $text =~ s/[^\x21-\x7e]+//g;

    # The angle brackets are structural, not part of the identifier an operator searches for.
    $text =~ s/\A<+//;
    $text =~ s/>+\z//;

    $text = substr($text, 0, $max) if length($text) > $max;

    return length($text) ? $text : '-';
}

# Sanitizes attacker-influenced explanation text for one log field: newlines, carriage returns,
# controls and other non-printable characters become single spaces, surrounding whitespace is
# trimmed, the result is capped at 350 characters, and an empty result becomes a dash.
sub sanitize_explanation {
    my ($raw, $max) = @_;

    $max = _bounded_int($max, 1, 10000) // $DEFAULT_MAX_EXPLANATION_CHARS;

    return '-' unless defined $raw && !ref $raw;

    my $text = "$raw";

    # Replace C0, C1 and DEL controls (including CR, LF and tab), line separators and every other
    # Unicode non-printable character with a single space per run.
    $text =~ s/[\x00-\x1f\x7f-\x9f]+/ /g;
    $text =~ s/[\x{2028}\x{2029}]+/ /g;
    $text =~ s/\p{C}+/ /g;

    # Collapse all remaining whitespace runs and trim both ends so the field stays tidy.
    $text =~ s/\s+/ /g;
    $text =~ s/\A //;
    $text =~ s/ \z//;

    # Cap after sanitization so a hostile reply cannot flood the log line.
    if (length($text) > $max) {
        $text = substr($text, 0, $max);
        $text =~ s/\s+\z//;
    }

    return length($text) ? $text : '-';
}

# Renders the writer state as one safe summary line.
sub to_string {
    my ($self) = @_;

    my @parts = (
        'PMG::AIClassifier::Logger',
        'path=' . _flatten($self->{path}),
        'writes=' . $self->{writes},
        'failures=' . $self->{failures},
    );
    push @parts, 'last_error=' . _flatten($self->{last_error}) if defined $self->{last_error};

    return join(' ', @parts);
}

# Alias kept for callers that spell the summary as a rendering.
sub summary {
    my ($self) = @_;
    return $self->to_string;
}

# Appends one prepared line, treating every filesystem problem as a best-effort failure.
sub _write {
    my ($self, $line) = @_;

    $self->{writes}++;
    $self->{last_line} = $line;

    my $fh;
    my $opened = eval { open($fh, '>>', $self->{path}) };
    if (!$opened) {
        $self->{failures}++;
        $self->{last_error} = _flatten('cannot open the log file: ' . $!);
        return 0;
    }

    my $ok = 0;
    my $error;

    binmode($fh);
    my $printed = eval { print {$fh} $line };
    my $print_error = $@;

    if (!$printed) {
        $error = 'cannot write a log line: ' . ($print_error || $!);
    }
    else {
        my $closed = eval { close($fh) };
        $error = 'cannot close the log file: ' . $! if !$closed;
        $ok = 1 if $closed;
    }

    eval { close($fh) } if !$ok;

    if (!$ok) {
        $self->{failures}++;
        $self->{last_error} = _flatten($error);
        return 0;
    }

    $self->{last_error} = undef;
    return 1;
}

# Current epoch seconds, with an injectable clock for deterministic tests.
sub _now {
    my ($self) = @_;

    my $clock = $self->{'clock'};
    if (defined $clock && ref $clock eq 'CODE') {
        my $value = eval { $clock->() };
        return $value if _is_epoch($value);
    }

    return Time::HiRes::time();
}

# Formats epoch seconds as an ISO 8601 UTC timestamp with second precision.
sub _iso8601_utc {
    my ($epoch) = @_;

    $epoch = Time::HiRes::time() unless _is_epoch($epoch);
    my @t = gmtime(int($epoch));

    return sprintf(
        '%04d-%02d-%02dT%02d:%02d:%02dZ',
        $t[5] + 1900,
        $t[4] + 1,
        $t[3],
        $t[2],
        $t[1],
        $t[0],
    );
}

# True when a value is a finite numeric epoch we can feed to gmtime.
sub _is_epoch {
    my ($value) = @_;

    return 0 if !defined $value || ref $value;
    return 0 unless looks_like_number($value);
    return 0 if $value != $value;

    # Keep gmtime inside the four digit year range; anything outside falls back to real time.
    return 0 if $value < 0 || $value > 253_402_300_799;
    return 1;
}

# Normalizes a verdict word, treating anything unexpected as fail_open.
sub _normalize_verdict {
    my ($raw) = @_;

    return 'fail_open' unless defined $raw && !ref $raw;
    my $text = lc "$raw";
    $text =~ s/\A\s+//;
    $text =~ s/\s+\z//;
    return $VERDICTS{$text} ? $text : 'fail_open';
}

# Normalizes an error category against the documented set; an unknown value becomes "unknown".
sub _normalize_category {
    my ($raw) = @_;

    return 'unknown' unless defined $raw && !ref $raw;

    my $text = lc "$raw";
    $text =~ s/\A\s+//;
    $text =~ s/\s+\z//;
    return $text if $CATEGORIES{$text};

    # Accept a category followed by free text, for example "unavailable (HTTP 503)".
    $text =~ s/[\s:;,].*\z//s;
    return $text if $CATEGORIES{$text};

    return 'unknown';
}

# Returns a valid probability in [0, 1], or undef when the value is not one.
sub _normalize_probability {
    my ($value) = @_;

    return undef if !defined $value || ref $value;
    return undef unless looks_like_number($value);
    return undef if $value != $value;
    return undef if $value < 0 || $value > 1;
    return 0 + $value;
}

# Returns a non-negative whole millisecond count; a missing or nonsense value becomes zero.
sub _normalize_latency {
    my ($value) = @_;

    return 0 if !defined $value || ref $value;
    return 0 unless looks_like_number($value);
    return 0 if $value != $value;
    return 0 if $value <= 0;
    return int($value + 0.5);
}

# Extracts the thresholds from an optional config object, falling back to the frozen defaults.
sub _thresholds {
    my ($config) = @_;

    my $low  = $DEFAULT_LOW_THRESHOLD;
    my $high = $DEFAULT_HIGH_THRESHOLD;

    if (defined $config && ref $config) {
        my $config_low  = eval { $config->can('low_threshold')  ? $config->low_threshold  : undef };
        my $config_high = eval { $config->can('high_threshold') ? $config->high_threshold : undef };
        $low  = _threshold_value($config_low)  // $low;
        $high = _threshold_value($config_high) // $high;
    }

    ($low, $high) = ($high, $low) if $low > $high;

    return ($low, $high);
}

# Returns a probability threshold in [0, 1], or undef when the value is not one.
sub _threshold_value {
    my ($value) = @_;

    return undef if !defined $value || ref $value;
    return undef unless looks_like_number($value);
    return undef if $value != $value;
    return undef if $value < 0 || $value > 1;
    return 0 + $value;
}

# Reads log_path from a config object without letting a broken object interfere.
sub _config_log_path {
    my ($config) = @_;

    return undef unless defined $config && ref $config;

    my $path = eval { $config->can('log_path') ? $config->log_path : undef };
    return undef unless defined $path && !ref $path && length $path;
    return $path;
}

# Reads the API key from a config object purely so it can be redacted; it is never logged.
sub _config_api_key {
    my ($config) = @_;

    return undef unless defined $config && ref $config;

    my $key = eval { $config->can('api_key') ? $config->api_key : undef };
    return undef unless defined $key && !ref $key && length $key;
    return $key;
}

# Returns true only when the config object explicitly enables explanation logging; an absent
# option or a missing accessor is treated as false so the default line shape is preserved.
sub _config_log_explanation {
    my ($config) = @_;

    return 0 unless defined $config && ref $config;

    my $value = eval { $config->can('log_explanation') ? $config->log_explanation : undef };
    return 0 unless defined $value && !ref $value;

    return $value ? 1 : 0;
}

# Redacts the configured secret and anything shaped like a bearer credential from a line.
sub _redact {
    my ($text, $secret) = @_;

    return $text unless defined $text;

    if (defined $secret && !ref $secret && length($secret) >= 8) {
        my $quoted = quotemeta($secret);
        $text =~ s/$quoted/[redacted]/g;
    }

    # Defence in depth for a hostile or malformed Message-ID or category.
    $text =~ s/\b(?:sk|pk|rk)-[A-Za-z0-9_.-]{8,}/[redacted]/g;
    $text =~ s/\bBearer\s+[^\s]+/Bearer [redacted]/gi;

    return $text;
}

# Coerces a value to an integer inside an inclusive range, or undef when it is not one.
sub _bounded_int {
    my ($value, $min, $max) = @_;

    return undef if !defined $value || ref $value;
    return undef unless $value =~ m{\A\s*\d+\s*\z};
    $value = int($value);
    return undef if $value < $min || $value > $max;
    return $value;
}

# Collapses control characters so an error string cannot forge a log line.
sub _flatten {
    my ($text) = @_;

    return '' unless defined $text;
    $text = "$text";
    $text =~ s/[\x00-\x1f\x7f]+/ /g;
    $text =~ s/\s+/ /g;
    $text =~ s/\A\s+//;
    $text =~ s/\s+\z//;
    return $text;
}

1;

__END__

=head1 NAME

PMG::AIClassifier::Logger - write the single classification log line

=head1 SYNOPSIS

    use PMG::AIClassifier::Config;
    use PMG::AIClassifier::Logger;

    my $config = PMG::AIClassifier::Config->new;
    my $logger = PMG::AIClassifier::Logger->new(config => $config);

    # After one classification, with a client or breaker result object:
    $logger->record(
        message_id => $message_id,
        result     => $result,
    );

    # Or with explicit fields, for a failure detected before any call:
    $logger->log_classification(
        message_id => $message_id,
        verdict    => 'fail_open',
        error      => 'missing_file',
        latency_ms => 0,
    );

=head1 DESCRIPTION

Appends exactly one human-readable line per classification to C<log_path>, default
F</var/log/pmg-ai-classifier.log>. The line format is frozen:

    <ISO 8601 UTC> message_id=<id> verdict=<v> [probability=<p>] latency_ms=<n> [error=<cat>]

C<verdict> is one of C<low>, C<high>, C<clean> or C<fail_open>. C<probability> is present only
when a probability is known and is rendered with four decimals. C<latency_ms> is always present
and is the measured wall clock duration of the API call, which matters because the LWP timeout is
an inactivity limit rather than a wall clock cap. C<error> is present only on a C<fail_open> line
and is one of the documented categories, or C<unknown> for an unexpected value.

When the operator opts in with C<log_explanation>, one trailing field is appended:

    [explanation=<text>]

The text is the model reply with the sentinel line removed and trailing whitespace trimmed. It is
sanitized before writing: newlines, carriage returns, C0/C1 controls, DEL and other non-printable
characters are replaced by single spaces, surrounding whitespace is trimmed, and the result is
capped at 350 characters. An empty or missing explanation is rendered as C<->. When the option is
absent or false, the field is not written and the line shape is unchanged from the frozen default.
The separate reasoning field is never read or logged.

The Message-ID is sanitized and truncated to about 24 characters. Sanitization keeps printable
ASCII only, so CR, LF, tab, NUL, ESC, DEL and any non-ASCII byte are removed and a header value
cannot forge a second log line; the surrounding angle brackets are removed and the remaining text
is cut to the configured length. The result is a prefix of the Message-ID that an operator can
match against the PMG tracking centre.

=head2 Privacy

By default the logger accepts no payload, header or reply field at all. It records only the fields
listed above, never a message body, never a header, never the full model reply and never the API
key. When a config object is supplied, its API key is read solely so an exact occurrence can be
replaced with C<[redacted]>; anything shaped like a provider credential is redacted as well.
Error categories outside the documented set become C<unknown>, which keeps an accidentally passed
credential from being written. The only reply-derived value is the opt-in C<explanation> field,
which is sanitized and capped as described above; the separate reasoning field is never read.

=head2 Best-effort writing

Every write is wrapped. If the file cannot be opened, cannot be written or cannot be closed, the
call returns false, records C<last_error> and the classification continues. The plugin must never
die and mail must keep flowing when logging is broken. The usual real cause is ownership: the log
must be writable by C<pmg-smtp-filter>, for example C<root:pmg-smtp-filter> mode 0660. The
installer verifies that with a real append; the logger itself stays silent on failure by design.

The file is opened for each line and closed immediately. That keeps concurrent SpamAssassin
children safe with C<O_APPEND> writes and makes the installer's C<copytruncate> log rotation
correct, because no writer can keep appending at a stale offset after the file is truncated.

=head1 METHODS

=over 4

=item C<< new(%args) >>

C<path> is the log file, defaulting to the configuration's C<log_path> and then to
F</var/log/pmg-ai-classifier.log>. C<config> is used for the path, the score thresholds and the
secret to redact. C<clock> is a code reference returning epoch seconds, for tests.
C<max_message_id_chars> defaults to 24 and C<max_line_bytes> to 512.

=item C<format_line(%args)>

Formats one line without writing it. Arguments: C<message_id>, C<verdict>, C<probability>,
C<latency_ms>, C<error>, C<timestamp>, C<secret>, C<explanation>, C<log_explanation> and
C<config>. C<log_explanation> overrides the configuration option for this call. Always ends with
exactly one newline.

=item C<log_classification(%args)>

Formats and appends one line. Returns 1 on success and 0 when the write failed. Never dies.

=item C<record(%args)>

Derives the fields from a client or breaker result object and writes the line. A successful
result becomes C<high>, C<low> or C<clean> using the thresholds from C<config> (defaults 0.70 and
0.90); a failed result becomes C<fail_open> with its error category. C<verdict>, C<probability>,
C<latency_ms> and C<error> may be passed to override derivation. A missing result means the
classification failed before any call. When the configuration enables C<log_explanation>, the
result's C<explanation> accessor is read and appended after sanitization; no other reply field is
consulted.

=item C<verdict_for(probability =E<gt> ...)>

Returns C<high>, C<low>, C<clean>, or C<fail_open> when no usable probability was supplied.
C<low_threshold> and C<high_threshold> may be passed to override the defaults.

=item C<path()>, C<write_count()>, C<failure_count()>, C<last_error()>, C<last_line()>,
C<to_string()>/C<summary()>

Diagnostics. The counters and the last error let a status check or a test see silent log loss.

=back

=head1 FUNCTIONS

=over 4

=item C<PMG::AIClassifier::Logger::sanitize_message_id($raw, $max_chars)>

The sanitization and truncation rule as a plain function, exposed for tests and callers that want
the identifier before writing.

=item C<PMG::AIClassifier::Logger::sanitize_explanation($raw, $max_chars)>

The explanation sanitization and truncation rule as a plain function. Control and non-printable
characters become single spaces, surrounding whitespace is trimmed, the default cap is 350
characters, and an empty or non-scalar value becomes C<->.

=back

=head1 LICENSE

MIT. Original implementation.
