package PMG::AIClassifier::Config;

# Loads, validates and mtime-caches the per-node JSON configuration of the classifier.
# The module is written for a fail-open caller: it never dies and never exposes the
# API key through a stringification or logging helper.

use strict;
use warnings;

use Errno qw(ENOENT ENOTDIR);
use Fcntl qw(:mode);
use JSON::PP ();
use Scalar::Util qw(looks_like_number);

our $VERSION = '0.1.5';

# Stringifying the object always yields the redacted summary, so accidental interpolation cannot leak the key.
use overload '""' => sub { $_[0]->to_string }, fallback => 1;

# Absolute on-disk location of the plain per-node configuration file.
our $DEFAULT_PATH = '/etc/pmg-ai-classifier/config.json';

# Refuse to slurp an absurd config file; keeps a runaway write from exhausting a mail filter process.
our $MAX_FILE_BYTES = 1_048_576;

# Documented defaults applied to every optional key that is missing or explicitly null.
my %DEFAULTS = (
    'openrouter_url'    => 'https://openrouter.ai/api/v1/chat/completions',
    'model'             => 'qwen/qwen4-35b-a3b',
    'timeout_seconds'   => 8,
    'max_tokens'        => 400,
    'clean_threshold'   => 0.10,
    'low_threshold'     => 0.70,
    'high_threshold'    => 0.90,
    'include_body'      => 0,
    'log_explanation'   => 0,
    'max_body_chars'    => 3000,
    'max_header_chars'  => 200,
    'log_path'          => '/var/log/pmg-ai-classifier.log',
);

# Keys whose values are numbers that must be positive integers (whole counts and budgets).
my %INTEGER_KEYS = map { $_ => 1 } qw(max_tokens max_body_chars max_header_chars);

# Keys whose values are probabilities in the closed unit interval.
my %THRESHOLD_KEYS = map { $_ => 1 } qw(clean_threshold low_threshold high_threshold);

# Keys whose values are JSON booleans or the numbers 0 and 1 only.
my %BOOLEAN_KEYS = map { $_ => 1 } qw(include_body log_explanation);

# Creates a config reader for one file, defaulting to the frozen production path.
sub new {
    my ($class, %args) = @_;

    my $path = _untainted_path($args{path});
    $path = $DEFAULT_PATH if !defined $path;

    my $self = bless {
        path           => $path,
        _signature     => undef,
        _available     => 0,
        _error         => undef,
        _error_detail  => undef,
        _values        => undef,
    }, $class;

    $self->_refresh;
    return $self;
}

# Returns an absolute path built from plain filesystem characters, or undef. The capture untaints
# the value, so a caller-supplied path is safe to stat() and open() under SpamAssassin's perl -T.
sub _untainted_path {
    my ($path) = @_;

    return undef if !defined $path || ref $path || !length $path;
    return undef unless $path =~ m{\A(/[A-Za-z0-9 ._/\-]+)\z};

    return $1;
}

# Returns the configuration file path this reader watches.
sub path {
    my $self = shift;
    return $self->{path};
}

# Returns the built-in production config path without instantiating a reader.
sub default_path {
    return $DEFAULT_PATH;
}

# Returns a copy of every documented default value. Other modules and tests read this instead of
# copying literals, so there is one source for the frozen defaults.
sub defaults {
    return { %DEFAULTS };
}

# Forces a re-read on the next access, even when mtime is unchanged (used by tests and by status checks).
sub reload {
    my $self = shift;
    $self->{_signature} = undef;
    $self->_refresh;
    return $self;
}

# True when the file was readable, parsed and validated on the last refresh.
sub is_available {
    my $self = shift;
    $self->_refresh;
    return $self->{_available} ? 1 : 0;
}

# True when the config cannot be used; the caller must fail open on this state.
sub is_unavailable {
    my $self = shift;
    return $self->is_available ? 0 : 1;
}

# Returns the stable error category for an unavailable config, or undef when usable.
sub error {
    my $self = shift;
    $self->_refresh;
    return $self->{_error};
}

# Returns human readable context for an unavailable config; never includes the API key.
sub error_detail {
    my $self = shift;
    $self->_refresh;
    return $self->{_error_detail};
}

# Returns a validated, default-filled value, or undef when unavailable or unknown.
# The API key is deliberately not reachable through this method; use api_key() for that.
sub get {
    my ($self, $key) = @_;

    return undef unless defined $key && !ref $key;
    $self->_refresh;
    return undef unless $self->{_available};
    return undef if $key eq 'openrouter_api_key';

    return $self->{_values}{$key};
}

# Returns the OpenRouter API key for outbound calls, or undef when the config is unusable.
sub api_key {
    my $self = shift;
    $self->_refresh;
    return undef unless $self->{_available};
    return $self->{_values}{'openrouter_api_key'};
}

# Tells a status command whether a key is configured without revealing it.
sub has_api_key {
    my $self = shift;
    my $key = $self->api_key;
    return defined $key && length $key ? 1 : 0;
}

# Returns a copy of the effective config without the API key, for callers that log settings.
sub public_config {
    my $self = shift;
    $self->_refresh;
    return {} unless $self->{_available};

    my %copy = %{ $self->{_values} };
    delete $copy{'openrouter_api_key'};
    return \%copy;
}

# Renders a single safe log line: status, redacted settings, or the error category and detail.
sub to_string {
    my $self = shift;
    $self->_refresh;

    my @parts = ('PMG::AIClassifier::Config', 'path=' . $self->{path});

    if (!$self->{_available}) {
        push @parts, 'status=unavailable';
        push @parts, 'error=' . (defined $self->{_error} ? $self->{_error} : 'unknown');
        push @parts, 'detail=' . _flatten($self->{_error_detail}) if defined $self->{_error_detail};
        return join(' ', @parts);
    }

    my $v = $self->{_values};
    push @parts, 'status=available';
    push @parts, 'api_key=' . ($self->has_api_key ? 'set' : 'unset');
    push @parts, 'model=' . $v->{'model'};
    push @parts, 'openrouter_url=' . $v->{'openrouter_url'};
    push @parts, 'timeout_seconds=' . $v->{'timeout_seconds'};
    push @parts, 'max_tokens=' . $v->{'max_tokens'};
    push @parts, 'clean_threshold=' . $v->{'clean_threshold'};
    push @parts, 'low_threshold=' . $v->{'low_threshold'};
    push @parts, 'high_threshold=' . $v->{'high_threshold'};
    push @parts, 'include_body=' . ($v->{'include_body'} ? 1 : 0);
    push @parts, 'log_explanation=' . ($v->{'log_explanation'} ? 1 : 0);
    push @parts, 'max_body_chars=' . $v->{'max_body_chars'};
    push @parts, 'max_header_chars=' . $v->{'max_header_chars'};
    push @parts, 'log_path=' . $v->{'log_path'};

    return join(' ', @parts);
}

# Alias kept for callers that spell the redacted renderer as a log helper.
sub summary {
    my $self = shift;
    return $self->to_string;
}

# Convenience accessors for the hot path; each one is undef when the config is unavailable.
sub openrouter_url    { return $_[0]->get('openrouter_url') }
sub model             { return $_[0]->get('model') }
sub timeout_seconds   { return $_[0]->get('timeout_seconds') }
sub max_tokens        { return $_[0]->get('max_tokens') }
sub clean_threshold   { return $_[0]->get('clean_threshold') }
sub low_threshold     { return $_[0]->get('low_threshold') }
sub high_threshold    { return $_[0]->get('high_threshold') }
sub max_body_chars    { return $_[0]->get('max_body_chars') }
sub max_header_chars  { return $_[0]->get('max_header_chars') }
sub log_path          { return $_[0]->get('log_path') }

# Returns 1 only when the operator asked for the full body to leave the host.
sub include_body {
    my $self = shift;

    my $value = $self->get('include_body');
    return undef unless defined $value;
    return $value ? 1 : 0;
}

# Returns 1 only when the operator opted in to logging the sanitized model explanation.
sub log_explanation {
    my $self = shift;

    my $value = $self->get('log_explanation');
    return undef unless defined $value;
    return $value ? 1 : 0;
}

# Re-reads the file when its identity (device, inode, mtime, size, mode) changed since the last load.
sub _refresh {
    my $self = shift;

    my @st = stat($self->{path});
    if (!@st) {
        my $errno = 0 + $!;
        $self->_set_unavailable(
            ($errno == ENOENT || $errno == ENOTDIR) ? 'missing_file' : 'unreadable_file',
            'config file cannot be stat()ed: ' . "$!"
        );
        return;
    }

    # mtime is the cache key; device, inode, size and mode guard against replacement, in-place
    # rewrites inside one timestamp second, truncation and chmod surprises.
    my $signature = join(':', @st[0, 1, 9, 7, 2]);
    return if defined $self->{_signature} && $self->{_signature} eq $signature;

    # Only regular files are read: opening a FIFO or a device here could block the mail filter.
    if (!S_ISREG($st[2])) {
        $self->_set_unavailable('invalid_config', 'config file is not a regular file');
        return;
    }

    if ($st[7] > $MAX_FILE_BYTES) {
        $self->_set_unavailable('invalid_config', "config file is larger than $MAX_FILE_BYTES bytes");
        return;
    }

    my $raw = $self->_slurp($self->{path});
    return unless defined $raw;

    my $parsed = $self->_decode($raw);
    return unless defined $parsed;

    $self->_validate($parsed);

    # Only a usable config is cached; failures are retried on the next call so a fix applies at once.
    $self->{_signature} = $signature if $self->{_available};
    return;
}

# Reads the file into a scalar, reporting an unreadable file instead of re-raising errno.
sub _slurp {
    my ($self, $path) = @_;

    my $fh;
    if (!open($fh, '<', $path)) {
        $self->_set_unavailable('unreadable_file', 'config file cannot be opened: ' . "$!");
        return undef;
    }
    binmode($fh);
    local $/;
    my $raw = <$fh>;
    close($fh);

    if (!defined $raw) {
        $self->_set_unavailable('unreadable_file', 'config file cannot be read');
        return undef;
    }
    return $raw;
}

# Decodes the JSON text, keeping parser diagnostics free of any document fragment.
sub _decode {
    my ($self, $raw) = @_;

    my $data = eval { JSON::PP->new->utf8->decode($raw) };
    if (my $error = $@) {
        $self->_set_unavailable('invalid_json', _json_error_detail($error));
        return undef;
    }
    if (ref $data ne 'HASH') {
        $self->_set_unavailable('invalid_config', 'config file must contain a JSON object');
        return undef;
    }
    return $data;
}

# Validates the decoded hash, fills defaults and stores either the values or an error category.
sub _validate {
    my ($self, $data) = @_;

    my %values;
    my @problems;

    # The API key is the one required key; its absence is its own category for clearer logs.
    my ($key_ok, $key_value) = _check_api_key($data->{'openrouter_api_key'});
    if (!$key_ok) {
        $self->_set_unavailable(
            _api_key_error_category($data->{'openrouter_api_key'}),
            'openrouter_api_key is required and must be a non-empty string'
        );
        return;
    }

    for my $key (sort keys %DEFAULTS) {
        my $raw = $data->{$key};
        if (!defined $raw) {
            $values{$key} = $DEFAULTS{$key};
            next;
        }

        my ($ok, $normalized) = _validate_value($key, $raw);
        if ($ok) {
            $values{$key} = $normalized;
        }
        else {
            push @problems, "$key has an invalid value";
        }
    }

    if (!@problems && $values{'low_threshold'} > $values{'high_threshold'}) {
        push @problems, 'low_threshold must not exceed high_threshold';
    }

    if (!@problems && $values{'clean_threshold'} >= $values{'low_threshold'}) {
        push @problems, 'clean_threshold must be less than low_threshold';
    }

    if (@problems) {
        $self->_set_unavailable('invalid_config', join('; ', @problems));
        return;
    }

    $values{'openrouter_api_key'} = $key_value;

    $self->{_values}        = \%values;
    $self->{_available}     = 1;
    $self->{_error}         = undef;
    $self->{_error_detail}  = undef;
    return;
}

# Records the unavailable state; failures are never cached, so a corrected file is picked up next call.
sub _set_unavailable {
    my ($self, $category, $detail) = @_;

    $self->{_available}    = 0;
    $self->{_error}        = $category;
    $self->{_error_detail} = _flatten($detail);
    $self->{_values}       = undef;
    $self->{_signature}    = undef;
    return;
}

# Checks the required API key: present, scalar and non-empty after trimming.
sub _check_api_key {
    my ($raw) = @_;

    return (0) unless defined $raw;
    return (0) if ref $raw;

    my $value = _trim($raw);
    return (0) unless length $value;
    return (1, $value);
}

# Picks between the absent-key category and the malformed-key category.
sub _api_key_error_category {
    my ($raw) = @_;

    return 'missing_api_key' unless defined $raw;
    return 'invalid_config' if ref $raw;
    return 'missing_api_key' unless length _trim($raw);
    return 'invalid_config';
}

# Validates one optional key and returns (ok, normalized value).
sub _validate_value {
    my ($key, $value) = @_;

    return (0) unless defined $value;

    # Boolean keys accept JSON booleans and 0/1 numbers only.
    if ($BOOLEAN_KEYS{$key}) {
        my $bool = _normalize_bool($value);
        return (0) unless defined $bool;
        return (1, $bool);
    }

    return (0) if ref $value;

    if ($key eq 'openrouter_url') {
        my $url = _trim($value);
        return (0) unless length $url && $url =~ m{\Ahttps?://\S+\z};
        return (1, $url);
    }

    if ($key eq 'timeout_seconds') {
        return (0) unless _is_number($value) && $value > 0;
        return (1, 0 + $value);
    }

    if ($INTEGER_KEYS{$key}) {
        return (0) unless _is_number($value) && $value > 0 && $value == int($value);
        return (1, int($value));
    }

    if ($THRESHOLD_KEYS{$key}) {
        return (0) unless _is_number($value) && $value >= 0 && $value <= 1;
        return (1, 0 + $value);
    }

    my $text = _trim($value);
    return (0) unless length $text;
    return (1, $text);
}

# Returns 1/0 for a boolean-ish value, or undef when the value is not a boolean.
sub _normalize_bool {
    my ($value) = @_;

    return undef unless defined $value;

    if (ref $value) {
        return undef unless eval { $value->isa('JSON::PP::Boolean') };
        return $value ? 1 : 0;
    }
    return undef unless _is_number($value);
    return 1 if $value == 1;
    return 0 if $value == 0;

    return undef;
}

# True when the scalar is a plain finite number.
sub _is_number {
    my ($value) = @_;

    return 0 if !defined $value || ref $value;
    return 0 unless looks_like_number($value);
    return 0 if $value != $value;
    return 1;
}

# Strips leading and trailing whitespace from a scalar.
sub _trim {
    my ($text) = @_;

    return '' unless defined $text;
    $text =~ s/\A\s+//;
    $text =~ s/\s+\z//;
    return $text;
}

# Collapses control characters and newlines so a detail string cannot forge a log line.
sub _flatten {
    my ($text) = @_;

    return undef unless defined $text;
    $text = "$text";
    $text =~ s/[\x00-\x1f\x7f]+/ /g;
    $text =~ s/\s+/ /g;
    $text = _trim($text);
    return $text;
}

# Extracts only the position from a JSON::PP error, because the parser quotes document fragments.
sub _json_error_detail {
    my ($error) = @_;

    my $detail = 'config file is not valid JSON';
    if (defined $error) {
        my ($offset) = $error =~ /at character offset (\d+)/;
        my ($line)   = $error =~ /at line (\d+)/;
        if (defined $offset) {
            $detail .= " (character offset $offset)";
        }
        elsif (defined $line) {
            $detail .= " (line $line)";
        }
    }
    return $detail;
}

1;

__END__

=head1 NAME

PMG::AIClassifier::Config - load, validate and cache the classifier configuration

=head1 SYNOPSIS

    use PMG::AIClassifier::Config;

    my $config = PMG::AIClassifier::Config->new;
    if (!$config->is_available) {
        # Fail open: no symbol, log the category, return cleanly.
        warn $config->to_string;
        return;
    }

    my $model   = $config->model;
    my $timeout = $config->timeout_seconds;
    my $key     = $config->api_key;

=head1 DESCRIPTION

Reads the plain per-node JSON file (default F</etc/pmg-ai-classifier/config.json>),
fills documented defaults, validates types and ranges, and caches the parsed
result keyed on the file's mtime, so an edit takes effect without restarting the
SpamAssassin consumer.

The reader never dies. A missing file, an unreadable file, invalid JSON or an
invalid value put the object into the C<unavailable> state: C<is_available>
returns false, C<error> returns a category, and every value accessor returns
undef. That state is what the plugin turns into fail-open behaviour.

=head2 Error categories

=over 4

=item C<missing_file>

The path does not exist (or a path component is not a directory).

=item C<unreadable_file>

The file exists but cannot be stat()ed, opened or read by the current identity.
The usual cause is ownership or mode, for example F<root:root> mode 0600 instead
of F<root:pmg-smtp-filter> mode 0640.

=item C<invalid_json>

The content is not valid JSON. The detail carries a character offset only, never
a document fragment, so a malformed key cannot leak into a log line.

=item C<missing_api_key>

C<openrouter_api_key> is absent, null or empty.

=item C<invalid_config>

Any other validation failure: a non-object document, a wrong type, an
out-of-range number, C<low_threshold> greater than C<high_threshold>,
C<clean_threshold> greater than or equal to C<low_threshold>, a file
larger than 1048576 bytes, or a path that is not a regular file. The detail
names the offending keys but never echoes their values.

=back

=head2 Configuration keys

Required:

=over 4

=item C<openrouter_api_key>

Non-empty string. Never returned by C<get>, C<public_config>, C<to_string> or
string overload; use C<api_key> when building the outbound request.

=back

Optional, with the default shown:

=over 4

=item C<openrouter_url> - F<https://openrouter.ai/api/v1/chat/completions>

=item C<model> - F<qwen/qwen4-35b-a3b>

=item C<timeout_seconds> - 8 (LWP inactivity limit, not a wall clock cap)

=item C<max_tokens> - 400

=item C<clean_threshold> - 0.10

=item C<low_threshold> - 0.70

=item C<high_threshold> - 0.90

=item C<include_body> - false (C<true> sends the full message body off the host)

=item C<log_explanation> - false (C<true> appends the sanitized model explanation to each classification log line)

=item C<max_body_chars> - 3000

=item C<max_header_chars> - 200

=item C<log_path> - F</var/log/pmg-ai-classifier.log>

=back

Unknown keys are ignored so a newer config file stays loadable on an older
install. Explicit null means "use the default". Thresholds accept 0 to 1,
C<clean_threshold> must be less than C<low_threshold>, and
C<low_threshold> must not exceed C<high_threshold>. A file larger than 1048576
bytes is refused as C<invalid_config> instead of being slurped into a mail
filter process.

=head1 METHODS

=over 4

=item C<new(%args)>

Optional C<path> overrides the default config path (tests and status commands).

=item C<path>, C<default_path>

The watched path and the built-in production path.

=item C<reload>

Forces a re-read on the next access.

=item C<is_available>, C<is_unavailable>

Usability of the loaded configuration.

=item C<error>, C<error_detail>

Category and safe context for an unavailable configuration.

=item C<get($key)>

Validated value, or undef. Never returns the API key.

=item C<api_key>, C<has_api_key>

The outbound credential and a redacted presence check.

=item C<public_config>

Hashref copy of the effective settings without the API key.

=item C<to_string>, C<summary>

One-line redacted rendering, also used by the string overload.

=item C<openrouter_url>, C<model>, C<timeout_seconds>, C<max_tokens>,
C<clean_threshold>, C<low_threshold>, C<high_threshold>, C<include_body>,
C<log_explanation>, C<max_body_chars>, C<max_header_chars>, C<log_path>

Named accessors for the validated values.

=back

=head1 CACHING

The cache key is mtime plus device, inode, size and mode. A changed mtime
re-reads the file on the next call, so operators edit the file and the next
message uses it; the remaining fields also catch an atomic replace (new inode),
a truncated rewrite inside one timestamp second (new size) and a chmod (new
mode). Successful loads are cached; failed loads are retried on every call so
that fixing permissions or syntax applies immediately.

=head1 LICENSE

MIT. Original implementation.
