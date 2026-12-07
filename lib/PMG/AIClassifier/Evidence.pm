package PMG::AIClassifier::Evidence;

# Builds the bounded, deterministic text payload that the classifier sends to the model:
# selected headers, URL domains, attachment hints and a body excerpt (or the full body).
# The builder is fail-open by contract: it never dies and always exposes a usable payload
# string, so a malformed message cannot stop mail flow.

use strict;
use warnings;

use Encode ();
use MIME::Base64 ();
use Scalar::Util qw(blessed);

use PMG::AIClassifier::Config ();

our $VERSION = '0.1.0';

# Stringifying the object yields the payload, which is the only thing callers need.
use overload '""' => sub { $_[0]->payload }, fallback => 1;

# Defaults for every tunable budget. The three config-backed values come from the single documented
# defaults source in the config module; the rest are extraction budgets that have no config key.
my $CONFIG_DEFAULTS = PMG::AIClassifier::Config->defaults;

my %DEFAULTS = (
    'include_body'       => $CONFIG_DEFAULTS->{'include_body'},
    'max_body_chars'     => $CONFIG_DEFAULTS->{'max_body_chars'},
    'max_header_chars'   => $CONFIG_DEFAULTS->{'max_header_chars'},
    'max_payload_chars'  => 12000,
    'max_urls'           => 20,
    'max_url_mismatches' => 5,
    'max_attachments'    => 8,
);

# The frozen header set: exactly these headers may leave the host, in this order.
# To, Cc, Bcc, Received, Authentication-Results and every X- header are deliberately absent.
my @HEADER_POLICY = qw(
    from reply-to subject date return-path content-type precedence list-id list-unsubscribe x-mailer
);

# Hard input bound: a mail filter must never slurp a multi-megabyte message into a payload.
my $MAX_INPUT_BYTES = 1_048_576;

# Bound on the text collected for analysis and on a single part handed to a decoder.
my $MAX_ANALYSIS_CHARS = 262_144;

# Bounds that keep pathological MIME trees from costing latency.
my $MAX_PARTS = 200;
my $MAX_DEPTH = 8;
my $MAX_ANCHORS = 200;
my $MAX_URL_LENGTH = 2048;

# File extension lookalikes that the bare-domain scan must not report as URL domains.
my %NOT_A_TLD = map { $_ => 1 } qw(
    txt pdf doc docx xls xlsx ppt pptx jpg jpeg png gif bmp svg webp tif tiff
    zip rar gz tgz bz2 tar exe dll so dylib js css json xml yml yaml toml ini
    log tmp bak csv eml msg ics vcf md rst py rb pl pm sh bash c h cpp hpp java
    go rs php html htm asp aspx jsp mp3 mp4 avi mov mkv wmv wav ogg flac iso img
    bin dat sql db conf cfg key pem crt cer gpg asc sig diff patch
);

# Creates the builder; every argument is optional and a broken input becomes an error state.
# Accepted: message (string, scalar ref, SpamAssassin message object), config (Config object or
# hashref of overrides), and explicit budget overrides that win over the config values.
sub new {
    my ($class, %args) = @_;

    my $self = bless {
        _error              => undef,
        _error_detail       => undef,
        _config_error       => undef,
        _headers            => [],
        _urls               => [],
        _urls_omitted       => 0,
        _mismatches         => [],
        _attachments        => [],
        _attachment_count   => 0,
        _attachment_types   => {},
        _attachments_omitted => 0,
        _body_text          => '',
        _body_excerpt       => '',
        _body_chars_total   => 0,
        _body_truncated     => 0,
        _payload            => '',
        _payload_truncated  => 0,
        _input_chars        => 0,
    }, $class;

    # Any internal failure degrades to an error state with a minimal payload instead of dying.
    my $ok = eval { $self->_init(\%args); 1 };
    if (!$ok) {
        my $detail = $@ || 'unknown error';
        $self->_reset_data;
        $self->{_error}        = 'evidence_error';
        $self->{_error_detail} = _flatten($detail);
        $self->_render;
    }

    return $self;
}

# Returns the documented defaults for the tunable budgets.
sub defaults {
    my %copy = %DEFAULTS;
    return \%copy;
}

# Returns the frozen header set as a list, so documentation and tests share one source.
sub header_policy {
    return @HEADER_POLICY;
}

# Returns the stable error category, or undef when the payload was built without a problem.
sub error { return $_[0]->{_error} }

# Returns short, control-character-free context for the error; never contains message content.
sub error_detail { return $_[0]->{_error_detail} }

# Returns the payload text that is sent to the model; always defined, possibly empty sections.
sub payload { return defined $_[0]->{_payload} ? $_[0]->{_payload} : '' }

# Alias for callers that spell the rendered payload as a log-style helper.
sub to_string { return $_[0]->payload }

# Returns the payload length in characters.
sub payload_chars { return length $_[0]->payload }

# True when the hard payload cap forced content to be cut.
sub payload_truncated { return $_[0]->{_payload_truncated} ? 1 : 0 }

# Returns the selected header values as a plain name => value hash.
sub headers {
    my ($self) = @_;
    my %copy = map { $_->{name} => $_->{value} } @{ $self->{_headers} };
    return \%copy;
}

# Returns the selected headers in policy order, as a list of {name, value} hashrefs.
sub header_lines {
    my ($self) = @_;
    return [ map { { name => $_->{name}, value => $_->{value} } } @{ $self->{_headers} } ];
}

# Returns the URL domains in payload order, each as {host, count}.
sub url_domains {
    my ($self) = @_;
    return [ map { { host => $_->{host}, count => $_->{count} } } @{ $self->{_urls} } ];
}

# Returns just the URL host strings, which is what most callers compare against.
sub url_hosts {
    my ($self) = @_;
    return [ map { $_->{host} } @{ $self->{_urls} } ];
}

# Returns display-to-href host mismatches (phishing signal), each as {display, host}.
sub url_mismatches {
    my ($self) = @_;
    return [ map { { display => $_->{display}, host => $_->{host} } } @{ $self->{_mismatches} } ];
}

# Returns the listed attachment hints, each as {name, type, size}; content is never read.
sub attachments {
    my ($self) = @_;
    return [ map { { %{$_} } } @{ $self->{_attachments} } ];
}

# Returns the total number of attachment parts found, including ones not listed.
sub attachment_count { return $_[0]->{_attachment_count} }

# Returns the count per attachment media type.
sub attachment_type_counts {
    my ($self) = @_;
    my %copy = %{ $self->{_attachment_types} };
    return \%copy;
}

# Returns the body text that actually went into the payload.
sub body_excerpt { return defined $_[0]->{_body_excerpt} ? $_[0]->{_body_excerpt} : '' }

# Returns the normalized body length before the excerpt cap was applied.
sub body_chars_total { return $_[0]->{_body_chars_total} }

# True when the body in the payload is shorter than the normalized body.
sub body_truncated { return $_[0]->{_body_truncated} ? 1 : 0 }

# Returns the effective include_body setting used for this payload.
sub include_body { return $_[0]->{_include_body} ? 1 : 0 }

# Returns the effective per-header character budget.
sub max_header_chars { return $_[0]->{_max_header_chars} }

# Returns the effective body character budget.
sub max_body_chars { return $_[0]->{_max_body_chars} }

# Returns the effective hard cap on the whole payload.
sub max_payload_chars { return $_[0]->{_max_payload_chars} }

# Returns the normalized input length in characters, before any extraction.
sub input_chars { return $_[0]->{_input_chars} }

# True when no header, URL, attachment or body content could be extracted.
sub is_empty {
    my ($self) = @_;
    return 0 if @{ $self->{_headers} };
    return 0 if @{ $self->{_urls} };
    return 0 if $self->{_attachment_count};
    return 0 if length $self->{_body_text};
    return 1;
}

# Resolves settings, coerces the message source, extracts evidence and renders the payload.
sub _init {
    my ($self, $args) = @_;

    $self->_resolve_settings($args);

    my $raw = _coerce_message($args->{'message'});
    if (!defined $raw || $raw !~ m{\S}) {
        $self->{_error}        = 'empty_message';
        $self->{_error_detail} = 'no message text was supplied';
        $self->_render;
        return;
    }

    $self->_build($raw);

    # A config problem is reported, but the payload is still built from the documented defaults
    # so the caller can decide whether to fail open (it normally does, before using the payload).
    if (defined $self->{_config_error} && !defined $self->{_error}) {
        $self->{_error}        = $self->{_config_error};
        $self->{_error_detail} = 'config error: ' . $self->{_config_error};
    }

    $self->_render;
    return;
}

# Reads the three config-backed budgets from a Config object, then applies explicit overrides.
sub _resolve_settings {
    my ($self, $args) = @_;

    my %settings = %DEFAULTS;

    my $config = $args->{'config'};
    if (defined $config && ref $config) {
        if (eval { $config->can('is_available') }) {
            if (eval { $config->is_available }) {
                $settings{'include_body'}     = _flag(eval { $config->include_body });
                $settings{'max_body_chars'}   = _positive_int(eval { $config->max_body_chars })
                    // $settings{'max_body_chars'};
                $settings{'max_header_chars'} = _positive_int(eval { $config->max_header_chars })
                    // $settings{'max_header_chars'};
            }
            else {
                my $category = eval { $config->error };
                $self->{_config_error} = defined $category && length $category ? $category : 'invalid_config';
            }
        }
        elsif (ref $config eq 'HASH') {
            for my $key (sort keys %settings) {
                next unless exists $config->{$key};
                $settings{$key} = $config->{$key};
            }
        }
    }

    # Explicit arguments win over both the config file and the built-in defaults.
    for my $key (sort keys %settings) {
        $settings{$key} = $args->{$key} if exists $args->{$key};
    }

    $self->{_include_body}       = _flag($settings{'include_body'});
    $self->{_max_body_chars}     = _positive_int($settings{'max_body_chars'})     // $DEFAULTS{'max_body_chars'};
    $self->{_max_header_chars}   = _positive_int($settings{'max_header_chars'})   // $DEFAULTS{'max_header_chars'};
    $self->{_max_payload_chars}  = _positive_int($settings{'max_payload_chars'})  // $DEFAULTS{'max_payload_chars'};
    $self->{_max_urls}           = _positive_int($settings{'max_urls'})           // $DEFAULTS{'max_urls'};
    $self->{_max_url_mismatches} = _positive_int($settings{'max_url_mismatches'}) // $DEFAULTS{'max_url_mismatches'};
    $self->{_max_attachments}    = _positive_int($settings{'max_attachments'})    // $DEFAULTS{'max_attachments'};
    return;
}

# Accepts a raw string, a scalar reference, or an object that can render itself as a message.
sub _coerce_message {
    my ($input) = @_;

    return undef unless defined $input;

    if (ref $input eq 'SCALAR') {
        return $$input;
    }

    if (blessed($input) || ref $input) {
        # SpamAssassin's Mail::SpamAssassin::Message exposes get_pristine; other objects may
        # expose a plain string renderer. The builder only needs raw text, never object internals.
        for my $method (qw(get_pristine as_string as_text)) {
            next unless eval { $input->can($method) };
            my $text = eval { $input->$method() };
            return $text if defined $text && !ref $text;
        }
        my $stringify = eval { overload::Method($input, q{""}) };
        if ($stringify) {
            my $text = eval { "$input" };
            return $text if defined $text;
        }
        return undef;
    }

    return $input;
}

# Normalizes the raw message, splits headers from body and extracts every evidence category.
sub _build {
    my ($self, $raw) = @_;

    my $text = $raw;
    $text = substr($text, 0, $MAX_INPUT_BYTES) if length($text) > $MAX_INPUT_BYTES;
    $text =~ s/\r\n/\n/g;
    $text =~ s/\r/\n/g;
    $text =~ s/\AFrom [^\n]*\n//;    # mbox separator, harmless if absent

    $self->{_input_chars} = length $text;

    my ($head, $body) = _split_headers_body($text);
    my $parsed = _parse_headers($head);

    $self->_select_headers($parsed);

    my %state = (
        plain           => [],
        html            => [],
        anchors         => [],
        collected       => 0,
        attachment_seen => 0,
        parts           => 0,
    );

    $self->_walk_entity($parsed, $body, 0, \%state);

    $self->_assemble_body(\%state);
    $self->_collect_urls(\%state);
    return;
}

# Applies the frozen header policy: first value of each policy header, decoded and truncated.
sub _select_headers {
    my ($self, $parsed) = @_;

    my $multi = $parsed->{multi};
    my @selected;

    for my $name (@HEADER_POLICY) {
        my $list = $multi->{$name};
        next unless defined $list && @$list;

        my $value = _decode_rfc2047($list->[0]{value});
        $value = _normalize_text($value, 1);
        next unless length $value;

        push @selected, { name => $name, value => _clip($value, $self->{_max_header_chars}) };
    }

    $self->{_headers} = \@selected;
    return;
}

# Walks the MIME tree, collecting text parts, HTML anchors and attachment hints.
sub _walk_entity {
    my ($self, $headers, $body, $depth, $state) = @_;

    return if $depth > $MAX_DEPTH;
    return if $state->{parts}++ >= $MAX_PARTS;

    my ($type, $params) = _content_type($headers);

    if ($type =~ m{\Amultipart/}) {
        my $boundary = $params->{'boundary'};
        return unless defined $boundary && length $boundary;
        my @parts = _split_multipart($body, $boundary);
        for my $part (@parts) {
            my ($part_head, $part_body) = _split_headers_body($part);
            $self->_walk_entity(_parse_headers($part_head), $part_body, $depth + 1, $state);
        }
        return;
    }

    my $disposition = _content_disposition($headers);
    my $filename    = _filename($params, $disposition->{params});

    # message/rfc822 is recorded as a hint only: descending into it can double the work.
    if ($type eq 'message/rfc822' || $type eq 'message/global') {
        $self->_add_attachment($filename, $type, length $body, $state);
        return;
    }

    my $is_attachment = $disposition->{type} eq 'attachment'
        || defined $filename
        || ($type !~ m{\Atext/(?:plain|html)\z});

    if ($is_attachment) {
        $self->_add_attachment($filename, $type, length $body, $state);
        return;
    }

    my $encoded = length($body) > $MAX_ANALYSIS_CHARS ? substr($body, 0, $MAX_ANALYSIS_CHARS) : $body;
    my $decoded = _decode_transfer($encoded, _header_first($headers, 'content-transfer-encoding'));
    my $charset = $params->{'charset'};

    if ($type eq 'text/html') {
        _push_part($state, 'html', _html_to_text($decoded, $charset, $state));
    }
    else {
        _push_part($state, 'plain', _decode_text($decoded, $charset));
    }
    return;
}

# Appends one decoded text part while the shared analysis budget lasts.
sub _push_part {
    my ($state, $kind, $text) = @_;

    return unless defined $text && length $text;
    my $remaining = $MAX_ANALYSIS_CHARS - $state->{collected};
    return if $remaining <= 0;

    $text = substr($text, 0, $remaining) if length($text) > $remaining;
    $state->{collected} += length $text;
    push @{ $state->{$kind} }, $text;
    return;
}

# Records one attachment hint, honoring the listing cap while counting every part.
sub _add_attachment {
    my ($self, $filename, $type, $size, $state) = @_;

    $state->{attachment_seen}++;
    $self->{_attachment_count} = $state->{attachment_seen};

    my $media = lc $type;
    $media = 'application/octet-stream' unless length $media;
    $self->{_attachment_types}{$media}++;

    if (@{ $self->{_attachments} } >= $self->{_max_attachments}) {
        $self->{_attachments_omitted}++;
        return;
    }

    push @{ $self->{_attachments} }, {
        name => _sanitize_filename($filename),
        type => $media,
        size => int($size),
    };
    return;
}

# Picks plain text when available, otherwise HTML text, then normalizes and caps it.
sub _assemble_body {
    my ($self, $state) = @_;

    my @plain = grep { defined $_ && length $_ } @{ $state->{plain} };
    my @html  = grep { defined $_ && length $_ } @{ $state->{html} };

    my $text;
    if (@plain) {
        $text = join("\n\n", @plain);
    }
    elsif (@html) {
        $text = join("\n\n", @html);
    }
    else {
        $text = '';
    }

    $text = substr($text, 0, $MAX_ANALYSIS_CHARS) if length($text) > $MAX_ANALYSIS_CHARS;
    $text = _normalize_text($text);

    $self->{_body_text}        = $text;
    $self->{_body_chars_total} = length $text;
    return;
}

# Extracts URL domains from the body text and every anchor target, then sorts and caps them.
sub _collect_urls {
    my ($self, $state) = @_;

    my @sources = ($self->{_body_text});
    for my $anchor (@{ $state->{anchors} }) {
        push @sources, $anchor->{href} if defined $anchor->{href};
    }

    my $counts = _scan_urls(join("\n", @sources));

    my @ordered = sort { $b->{count} <=> $a->{count} or $a->{host} cmp $b->{host} }
        map { { host => $_, count => $counts->{$_} } } keys %{$counts};

    if (@ordered > $self->{_max_urls}) {
        $self->{_urls_omitted} = @ordered - $self->{_max_urls};
        @ordered = @ordered[0 .. $self->{_max_urls} - 1];
    }

    $self->{_urls}       = \@ordered;
    $self->{_mismatches} = _find_mismatches($state->{anchors}, $self->{_max_url_mismatches});
    return;
}

# Renders the payload with the body budget derived from the remaining hard-cap space.
sub _render {
    my ($self) = @_;

    my @lines = ('== evidence ==');
    push @lines, map { $_->{name} . ': ' . $_->{value} } @{ $self->{_headers} };

    if (@{ $self->{_urls} }) {
        push @lines, '== urls ==';
        push @lines, map { _render_url($_) } @{ $self->{_urls} };
        push @lines, '+ ' . $self->{_urls_omitted} . ' more domains not shown' if $self->{_urls_omitted};
    }

    if (@{ $self->{_mismatches} }) {
        push @lines, '== url-mismatch ==';
        push @lines, map { $_->{display} . ' -> ' . $_->{host} } @{ $self->{_mismatches} };
    }

    if ($self->{_attachment_count}) {
        push @lines, '== attachments ==';
        push @lines, 'count: ' . $self->{_attachment_count};
        my $types = $self->{_attachment_types};
        if (%{$types}) {
            push @lines, 'types: ' . join('; ', map { $_ . '=' . $types->{$_} } sort keys %{$types});
        }
        push @lines, map { '- ' . _render_attachment($_) } @{ $self->{_attachments} };
        push @lines, '- ' . $self->{_attachments_omitted} . ' more not listed' if $self->{_attachments_omitted};
    }

    push @lines, '== body ==';

    my $fixed  = join("\n", @lines);
    my $total  = $self->{_body_text};
    my $cap    = $self->{_include_body} ? length($total) : $self->{_max_body_chars};
    my $limit  = $self->{_max_payload_chars};

    # Two fixpoint passes: the meta line length depends on the included count.
    my ($included, $meta) = (0, _body_meta(length $total, 0));
    for (1 .. 2) {
        my $available = $limit - length($fixed) - length($meta) - 2;
        my $budget    = $available > 0 ? $available : 0;
        $budget = $cap if $cap < $budget;
        my $take = length($total) < $budget ? length($total) : $budget;
        ($included, $meta) = ($take, _body_meta(length $total, $take));
    }

    my $payload = $fixed . "\n" . $meta;
    $payload .= "\n" . substr($total, 0, $included) if $included > 0;

    $self->{_body_excerpt}    = substr($total, 0, $included);
    $self->{_body_truncated}  = $included < length($total) ? 1 : 0;

    # Last-resort chop: only reachable when the fixed sections alone exceed the hard cap.
    if (length($payload) > $limit) {
        $payload = substr($payload, 0, $limit);
        $self->{_payload_truncated} = 1;
    }

    $self->{_payload} = $payload;
    return;
}

# Clears extracted data so an internal failure can still render a minimal payload.
sub _reset_data {
    my ($self) = @_;

    $self->{_headers}      = [];
    $self->{_urls}         = [];
    $self->{_mismatches}   = [];
    $self->{_attachments}  = [];
    $self->{_attachment_types} = {};
    $self->{_attachment_count} = 0;
    $self->{_body_text}    = '';
    $self->{_body_excerpt} = '';
    return;
}

# Truncates a text scalar to an exact character budget, marking the cut with an ellipsis.
sub _clip {
    my ($text, $limit) = @_;

    return '' unless defined $text;
    $limit = _positive_int($limit) // $DEFAULTS{'max_header_chars'};
    return $text if length($text) <= $limit;
    return '...' if $limit <= 3;
    return substr($text, 0, $limit - 3) . '...';
}

# Splits a message into its header block and body at the first blank line.
sub _split_headers_body {
    my ($text) = @_;

    $text = '' unless defined $text;

    my ($head, $body) = split(/\n\n/, $text, 2);
    if (!defined $body) {
        # No blank line at all: a header-looking first line means an empty body.
        return ($text, '') if $text =~ m{\A[^\s:]+:};
        return ('', $text);
    }
    return (defined $head ? $head : '', $body);
}

# Parses a header block into an ordered list plus a case-insensitive multi-value map.
sub _parse_headers {
    my ($head) = @_;

    my @order;
    my %multi;
    my $current;

    for my $line (split(/\n/, defined $head ? $head : '', -1)) {
        if ($line =~ m{\A[ \t]} && defined $current) {
            $current->{value} .= "\n" . $line;
            next;
        }
        next if $line =~ m{\A\s*\z};

        if ($line =~ m{\A([^\s:]+)\s*:\s*(.*)\z}s) {
            my $name = lc $1;
            my $header = { name => $name, value => $2 };
            push @order, $header;
            push @{ $multi{$name} }, $header;
            $current = $header;
            next;
        }

        # A continuation line without a preceding header is ignored rather than guessed at.
        $current->{value} .= "\n" . $line if defined $current;
    }

    # Unfolding keeps the whitespace that followed the line break, as RFC 5322 describes.
    for my $header (@order) {
        $header->{value} =~ s/\n[ \t]+/ /g;
        $header->{value} = _trim($header->{value});
    }

    return { order => \@order, multi => \%multi };
}

# Returns the first raw value for a header name, or undef.
sub _header_first {
    my ($parsed, $name) = @_;

    return undef unless defined $parsed && ref $parsed eq 'HASH';
    my $multi = $parsed->{multi};
    return undef unless defined $multi;

    my $list = $multi->{lc $name};
    return undef unless defined $list && @$list;
    return $list->[0]{value};
}

# Parses Content-Type into a lowercased media type and its parameters.
sub _content_type {
    my ($parsed) = @_;

    my $raw = _header_first($parsed, 'content-type');
    return ('text/plain', {}) unless defined $raw && length $raw;

    my ($type, $params) = _parse_parameterized($raw);
    $type = lc $type;
    $type = 'text/plain' unless length $type;
    return ($type, $params);
}

# Parses Content-Disposition into its type and parameters.
sub _content_disposition {
    my ($parsed) = @_;

    my $raw = _header_first($parsed, 'content-disposition');
    return { type => '', params => {} } unless defined $raw && length $raw;

    my ($type, $params) = _parse_parameterized($raw);
    return { type => lc $type, params => $params };
}

# Splits "value; a=b; c=\"d; e\"" into the leading token and a lowercase parameter map.
sub _parse_parameterized {
    my ($raw) = @_;

    my @segments = _split_semicolons($raw);
    my $token = _trim(shift @segments);
    my %params;

    for my $segment (@segments) {
        my ($name, $value) = $segment =~ m{\A\s*([^=]+?)\s*=\s*(.*?)\s*\z}s;
        next unless defined $name;
        $name = lc $name;
        $value = _unquote($value);
        next if exists $params{$name};
        $params{$name} = $value;
    }

    return ($token, \%params);
}

# Splits a header value on semicolons while honoring quoted strings and escapes.
sub _split_semicolons {
    my ($value) = @_;

    my @out;
    my $current = '';
    my ($quote, $escape) = (0, 0);

    for my $char (split(//, defined $value ? $value : '')) {
        if ($escape) {
            $current .= $char;
            $escape = 0;
            next;
        }
        if ($quote && $char eq '\\') {
            # Keep the escape in place; _unquote performs the single unescaping pass.
            $current .= $char;
            $escape = 1;
            next;
        }
        if ($char eq '"') {
            $quote = !$quote;
            $current .= $char;
            next;
        }
        if (!$quote && $char eq ';') {
            push @out, $current;
            $current = '';
            next;
        }
        $current .= $char;
    }

    push @out, $current;
    return @out;
}

# Removes one layer of double quotes from a parameter value.
sub _unquote {
    my ($value) = @_;

    return '' unless defined $value;
    $value = _trim($value);
    if ($value =~ m{\A"(.*)"\z}s) {
        $value = $1;
        $value =~ s/\\(.)/$1/g;
    }
    return $value;
}

# Resolves the attachment filename from Content-Disposition then Content-Type parameters.
sub _filename {
    my ($type_params, $disposition_params) = @_;

    for my $candidate (
        (defined $disposition_params ? $disposition_params->{'filename'} : undef),
        (defined $disposition_params ? $disposition_params->{'filename*'} : undef),
        (defined $type_params ? $type_params->{'name'} : undef),
        (defined $type_params ? $type_params->{'name*'} : undef),
    ) {
        next unless defined $candidate && length $candidate;
        my $decoded = _decode_parameter_value($candidate);
        return $decoded if defined $decoded && length $decoded;
    }

    return undef;
}

# Decodes an RFC 2231 extended parameter (charset'language'percent-encoded) or an encoded word.
sub _decode_parameter_value {
    my ($value) = @_;

    return '' unless defined $value;

    if ($value =~ m{\A([A-Za-z0-9._\-]+)'[^']*'(.*)\z}s) {
        my ($charset, $rest) = ($1, $2);
        $rest =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        return _decode_text_quiet($rest, $charset);
    }

    return _decode_rfc2047($value);
}

# Splits a multipart body on its boundary delimiters, ignoring preamble and epilogue.
sub _split_multipart {
    my ($body, $boundary) = @_;

    return () unless defined $body && defined $boundary && length $boundary;

    my @parts;
    my $current;
    my $closed = 0;

    for my $line (split(/\n/, $body, -1)) {
        next if $closed;
        if ($line =~ m{\A--\Q$boundary\E--\s*\z}) {
            push @parts, join("\n", @{$current}) if defined $current;
            undef $current;
            $closed = 1;
            next;
        }
        if ($line =~ m{\A--\Q$boundary\E\s*\z}) {
            push @parts, join("\n", @{$current}) if defined $current;
            $current = [];
            next;
        }
        push @{ $current }, $line if defined $current;
    }

    push @parts, join("\n", @{$current}) if defined $current && !$closed;
    return @parts;
}

# Decodes base64 and quoted-printable bodies; unknown encodings are returned untouched.
sub _decode_transfer {
    my ($body, $encoding) = @_;

    $body = '' unless defined $body;
    my $enc = lc _trim(defined $encoding ? $encoding : '');

    if ($enc eq 'base64') {
        my $clean = $body;
        $clean =~ s/[^A-Za-z0-9+\/=]//g;
        my $decoded = eval { MIME::Base64::decode_base64($clean) };
        return defined $decoded ? $decoded : $body;
    }

    if ($enc eq 'quoted-printable') {
        my $out = $body;
        $out =~ s/=\n//g;
        $out =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        return $out;
    }

    return $body;
}

# Decodes a text part to a character string, substituting invalid sequences instead of dying.
sub _decode_text {
    my ($bytes, $charset) = @_;

    my $text = _decode_text_quiet($bytes, $charset);
    return _normalize_text($text);
}

# Charset decoding without normalization, shared by body text, filenames and parameters.
sub _decode_text_quiet {
    my ($bytes, $charset) = @_;

    return '' unless defined $bytes;

    my $name = _normalize_charset($charset);
    if (defined $name) {
        my $decoded = eval { Encode::decode($name, $bytes, Encode::FB_DEFAULT()) };
        return $decoded if defined $decoded;
    }

    # No declared charset: strict UTF-8 first, then Latin-1, which cannot fail.
    my $decoded = eval { Encode::decode('UTF-8', $bytes, Encode::FB_CROAK()) };
    return $decoded if defined $decoded;

    return Encode::decode('ISO-8859-1', $bytes);
}

# Maps a declared charset to a name Encode knows, or undef when it is unusable.
sub _normalize_charset {
    my ($charset) = @_;

    return undef unless defined $charset && length $charset;
    my $name = lc _trim($charset);
    $name =~ s/^["']|["']$//g;
    $name =~ s/\s+//g;
    return undef unless length $name;

    # Unknown-8bit and friends are explicitly not real charsets.
    return undef if $name =~ m{\A(?:unknown|x-unknown|default|binary|8bit|7bit)\z};

    return $name if Encode::find_encoding($name);
    return undef;
}

# Normalizes text for the payload: control characters out, whitespace sane, sentinel defanged.
sub _normalize_text {
    my ($text, $single_line) = @_;

    return '' unless defined $text;

    $text =~ s/\r\n/\n/g;
    $text =~ s/\r/\n/g;

    # C0/C1 controls and NULs would either forge log lines or confuse a text model.
    $text =~ s/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ /g;
    $text =~ s/[\x{80}-\x{9f}]/ /g;
    $text =~ s/[\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}\x{feff}]//g;

    # Untrusted text must not carry a verbatim sentinel line into the model's input.
    $text =~ s{(spam[\s_]*probability)}{spam-probability}gi;

    # The legacy JSON fallback accepts a quoted "probability" key, so a sender could try to plant
    # one for the model to echo back. Dropping the quotes around that key removes the shape without
    # removing the word, and a bare probability token never matches the sentinel or the fallback.
    $text =~ s{["']\s*probability\s*["']}{probability}gi;

    # Credentials embedded in a URL are never useful evidence and must not leave the host.
    $text =~ s{\b([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]*\@}{$1}gi;

    $text =~ s/[ \t]+/ /g;

    if ($single_line) {
        $text =~ s/\n+/ /g;
    }
    else {
        $text =~ s/ *\n */\n/g;
        $text =~ s/\n{3,}/\n\n/g;
    }

    return _trim($text);
}

# Converts an HTML part to text and records its anchors for URL extraction.
sub _html_to_text {
    my ($bytes, $charset, $state) = @_;

    my $html = _decode_text($bytes, $charset);

    # Anchors are read before tags are stripped, so href and display text stay paired.
    while ($html =~ m{<a\b([^>]*)>(.*?)</a>}gsi) {
        last if @{ $state->{anchors} } >= $MAX_ANCHORS;
        my ($attrs, $inner) = ($1, $2);
        my $href = _attribute_value($attrs, 'href');
        next unless defined $href && length $href;
        my $display = _html_unescape(_strip_tags($inner));
        $display =~ s/\s+/ /g;
        push @{ $state->{anchors} }, {
            href    => _clip(_trim($href), $MAX_URL_LENGTH),
            display => _clip(_trim($display), $MAX_URL_LENGTH),
        };
    }

    # Remote images and form targets are URL evidence too: tracking pixels and posting URLs.
    while ($html =~ m{<(?:img|form)\b([^>]*)>}gsi) {
        last if @{ $state->{anchors} } >= $MAX_ANCHORS;
        my $attrs = $1;
        for my $name (qw(src action)) {
            my $target = _attribute_value($attrs, $name);
            next unless defined $target && length $target;
            next unless $target =~ m{\A(?:https?:|ftp:|www\.|[a-z0-9.-]+\.[a-z]{2,24})}i;
            push @{ $state->{anchors} }, {
                href    => _clip(_trim($target), $MAX_URL_LENGTH),
                display => '',
            };
        }
    }

    my $text = $html;
    $text =~ s{<!--.*?-->}{ }gs;
    $text =~ s{<script\b[^>]*>.*?</script>}{ }gsi;
    $text =~ s{<style\b[^>]*>.*?</style>}{ }gsi;
    $text =~ s{<(?:br|/p|/div|/tr|/li|/h[1-6]|/table|/blockquote|/pre)\b[^>]*>}{\n}gsi;
    $text =~ s{<[^>]*>}{ }gs;
    $text = _html_unescape($text);

    return _normalize_text($text);
}

# Removes every tag from a fragment without touching the enclosed text.
sub _strip_tags {
    my ($fragment) = @_;

    return '' unless defined $fragment;
    $fragment =~ s{<[^>]*>}{ }gs;
    $fragment =~ s/\s+/ /g;
    return $fragment;
}

# Returns a decoded attribute value from a raw tag attribute string, or undef.
sub _attribute_value {
    my ($attrs, $name) = @_;

    return undef unless defined $attrs && defined $name;
    if ($attrs =~ m{\b\Q$name\E\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))}i) {
        my $value = defined $1 ? $1 : defined $2 ? $2 : $3;
        return $value;
    }
    return undef;
}

# Decodes the HTML entities that matter for reading a URL or a display string.
sub _html_unescape {
    my ($text) = @_;

    return '' unless defined $text;

    $text =~ s/&(?:nbsp|#160);/ /gi;
    $text =~ s/&(?:amp|#38);/&/gi;
    $text =~ s/&(?:lt|#60);/</gi;
    $text =~ s/&(?:gt|#62);/>/gi;
    $text =~ s/&(?:quot|#34);/"/gi;
    $text =~ s/&(?:apos|#39);/'/gi;
    $text =~ s/&#x([0-9A-Fa-f]{1,6});/_entity_char(hex($1))/ge;
    $text =~ s/&#(\d{1,7});/_entity_char($1)/ge;

    return $text;
}

# Converts a numeric entity to one character, dropping codepoints that are unsafe or invalid.
sub _entity_char {
    my ($codepoint) = @_;

    return '' unless defined $codepoint && $codepoint =~ m{\A\d+\z};
    $codepoint = int($codepoint);
    return '' if $codepoint < 0x20;
    return '' if $codepoint > 0x10FFFF;
    return '' if $codepoint >= 0xD800 && $codepoint <= 0xDFFF;

    return chr($codepoint);
}

# Decodes RFC 2047 encoded words in a header value, tolerating broken encodings.
sub _decode_rfc2047 {
    my ($text) = @_;

    return '' unless defined $text;
    return $text unless $text =~ m{=\?};

    $text =~ s{=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=}{
        do {
            my ($charset, $encoding, $data) = ($1, lc $2, $3);
            my $bytes = $encoding eq 'b' ? _base64_soft($data) : _q_decode($data);
            _decode_text_quiet($bytes, $charset);
        }
    }ge;

    return $text;
}

# Decodes base64 leniently: invalid characters are dropped and failures yield an empty string.
sub _base64_soft {
    my ($data) = @_;

    return '' unless defined $data;
    my $clean = $data;
    $clean =~ s/[^A-Za-z0-9+\/=]//g;
    my $decoded = eval { MIME::Base64::decode_base64($clean) };
    return defined $decoded ? $decoded : '';
}

# Decodes RFC 2047 Q encoding: underscores are spaces and =XX are bytes.
sub _q_decode {
    my ($data) = @_;

    return '' unless defined $data;
    my $out = $data;
    $out =~ tr/_/ /;
    $out =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    return $out;
}

# Rewrites common deobfuscation tricks so an obfuscated link still yields its domain.
sub _deobfuscate {
    my ($text) = @_;

    return '' unless defined $text;

    my $out = $text;
    $out =~ s/\bhxxp(s?)(?=:)/http$1/gi;
    $out =~ s/\bhxxps?(?=\s*\[?\s*:)/https/gi;
    $out =~ s/(?<=\w)\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*(?=\w)/./gi;
    $out =~ s/(?<=\w)\s+dot\s+(?=[a-z]{2,24}\b)/./gi;
    $out =~ s/\[\s*:\s*\]\s*\/\s*\/\s*/:\/\//g;
    $out =~ s/\s*:\s*\/\s*\/\s*/:\/\//g;
    $out =~ s/(?<=\w)\s*\[\s*\.\s*\]\s*(?=\w)/./g;

    return $out;
}

# Counts URL host occurrences across the supplied text and returns a host => count map.
sub _scan_urls {
    my ($text) = @_;

    my %count;
    return \%count unless defined $text && length $text;

    my $scan = _deobfuscate($text);

    # Scheme URLs are consumed first so the bare-domain scan cannot count them twice.
    $scan =~ s{(?i)\b((?:https?|ftp)://[^\s<>"'`]+)}{ _note_host($1, \%count) }ge;
    $scan =~ s{(?i)\b(www\.[^\s<>"'`]+)}{ _note_host($1, \%count) }ge;
    $scan =~ s{(?i)(?<![\w.%@-])((?:[a-z0-9](?:[a-z0-9-]{0,62})\.)+[a-z]{2,24})(?![\w@-])}{
        _note_bare_host($1, \%count)
    }ge;

    return \%count;
}

# Records a host for an explicit URL token and blanks the token out of the scan text.
sub _note_host {
    my ($token, $counts) = @_;

    my $host = _host_from_token($token);
    $counts->{$host}++ if defined $host;
    return ' ';
}

# Records a host for a bare domain token, rejecting file-extension lookalikes.
sub _note_bare_host {
    my ($token, $counts) = @_;

    my $host = _host_from_token($token);
    if (defined $host) {
        my ($tld) = $host =~ m{\.([^.]*)\z};
        $counts->{$host}++ if defined $tld && !$NOT_A_TLD{$tld};
    }
    return ' ';
}

# Extracts the host from a URL or bare domain token, or undef when it is not a host.
sub _host_from_token {
    my ($token) = @_;

    return undef unless defined $token;
    my $rest = _trim($token);
    return undef unless length $rest;

    $rest =~ s{[\s"'`<>\[\]]+}{ }g;
    $rest = _trim($rest);
    $rest =~ s{\A[a-z][a-z0-9+.\-]*://}{}i;
    $rest =~ s{[.,;:!?\)\]\}>'"\\]+\z}{};

    my ($authority) = split(m{[/?#]}, $rest);
    return undef unless defined $authority && length $authority;

    $authority =~ s{\A[^@]*@}{};
    $authority =~ s{:\d+\z}{};
    $authority =~ s{\A\[([0-9A-Fa-f:.]+)\]\z}{$1};
    $authority =~ s{\.+\z}{};
    $authority = lc $authority;

    return undef unless length $authority;
    return $authority if $authority =~ m{\A\d{1,3}(?:\.\d{1,3}){3}\z};
    return $authority if $authority =~ m{\A[0-9a-f:]*:[0-9a-f:]+\z};
    return undef unless $authority =~ m{\A(?:[a-z0-9_](?:[a-z0-9_\-]{0,62})\.)+[a-z0-9_\-]{2,63}\z};

    return $authority;
}

# Finds anchors whose visible text names one domain while the link points at another.
sub _find_mismatches {
    my ($anchors, $limit) = @_;

    my (@found, %seen);

    for my $anchor (@{ defined $anchors ? $anchors : [] }) {
        my $display = $anchor->{display};
        next unless defined $display && length $display;

        my $display_host = _host_from_display($display);
        next unless defined $display_host;

        my $href_host = _host_from_token($anchor->{href});
        next unless defined $href_host;

        next if $display_host eq $href_host;
        next if _same_site($display_host, $href_host);

        my $key = $display_host . "\0" . $href_host;
        next if $seen{$key}++;
        push @found, { display => $display_host, host => $href_host };
    }

    @found = sort { $a->{display} cmp $b->{display} or $a->{host} cmp $b->{host} } @found;
    $limit = _positive_int($limit) // $DEFAULTS{'max_url_mismatches'};
    @found = @found[0 .. $limit - 1] if @found > $limit;

    return \@found;
}

# Interprets a display string as a host only when the whole string looks like one.
sub _host_from_display {
    my ($display) = @_;

    my $text = _deobfuscate(_trim($display));
    return undef unless length $text;
    return undef if $text =~ m{\s};
    return _host_from_token($text);
}

# True when two hosts belong to the same site (identical or one is a subdomain of the other).
sub _same_site {
    my ($left, $right) = @_;

    my $a = $left;
    my $b = $right;
    $a =~ s{\Awww\.}{}i;
    $b =~ s{\Awww\.}{}i;

    return 1 if $a eq $b;
    return 1 if $b =~ m{\.\Q$a\E\z};
    return 1 if $a =~ m{\.\Q$b\E\z};
    return 0;
}

# Renders one URL domain line, with a count when the domain appeared more than once.
sub _render_url {
    my ($entry) = @_;

    return $entry->{host} if $entry->{count} <= 1;
    return $entry->{host} . ' (' . $entry->{count} . ')';
}

# Renders one attachment hint line.
sub _render_attachment {
    my ($attachment) = @_;

    my $name = length $attachment->{name} ? $attachment->{name} : '(unnamed)';
    return $name . ' (' . $attachment->{type} . ', ' . $attachment->{size} . ' bytes)';
}

# Renders the informational line that precedes the body text.
sub _body_meta {
    my ($total, $included) = @_;

    return 'chars: ' . $total . ', included: ' . $included;
}

# Reduces a filename to a safe basename for the payload.
sub _sanitize_filename {
    my ($filename) = @_;

    return '' unless defined $filename && length $filename;

    my $name = _flatten($filename);
    $name =~ s{\A.*[\\/]}{};
    $name =~ s{\A[A-Za-z]:}{};
    $name =~ s{[\\/:*?"<>|]}{_}g;
    $name =~ s{\A\.+}{};
    $name = _trim($name);
    return _clip($name, 120);
}

# Coerces a boolean-ish value to 0 or 1.
sub _flag {
    my ($value) = @_;

    return 0 unless defined $value;
    return 0 if ref $value;
    return $value ? 1 : 0;
}

# Coerces a value to a positive integer, or undef when it is not one.
sub _positive_int {
    my ($value) = @_;

    return undef unless defined $value;
    return undef if ref $value;
    return undef unless $value =~ m{\A\s*\d+\s*\z};
    $value = int($value);
    return undef unless $value > 0;
    return $value > 10_000_000 ? 10_000_000 : $value;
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
    return _trim($text);
}

1;

__END__

=head1 NAME

PMG::AIClassifier::Evidence - build the bounded evidence payload sent to the model

=head1 SYNOPSIS

    use PMG::AIClassifier::Config;
    use PMG::AIClassifier::Evidence;

    my $config = PMG::AIClassifier::Config->new;
    return unless $config->is_available;    # fail open, as the plugin does

    my $evidence = PMG::AIClassifier::Evidence->new(
        message => $pms->{msg}->get_pristine,   # raw text, scalar ref or message object
        config  => $config,
    );

    my $payload = $evidence->payload;   # bounded, deterministic text

=head1 DESCRIPTION

Turns one mail message into the text the classifier sends to the model. The payload
contains the selected headers, URL domains, attachment hints and the message body,
and it is bounded twice: once per section, and once as a whole, so it cannot balloon
and cannot eat into the reply budget or the latency budget.

Extraction is deliberately dependency free. The module uses only core Perl
(C<Encode>, C<MIME::Base64>) plus its own small MIME walker, so the installer does
not need a MIME toolkit to make the plugin load.

The builder never dies. A missing, empty, truncated, binary or hostile message
produces an error category and a minimal payload rather than an exception, because
mail delivery must never depend on this code.

=head2 Header set policy

The frozen header set, in payload order, is:

=over 4

=item C<From>, C<Reply-To>, C<Subject>, C<Date>, C<Return-Path>

=item C<Content-Type>, C<Precedence>

=item C<List-Id>, C<List-Unsubscribe>, C<X-Mailer>

=back

Only the first occurrence of each is sent, unfolded, RFC 2047 decoded and truncated
to C<max_header_chars> characters (default 200) with a trailing C<...>.

C<To>, C<Cc> and C<Bcc> are intentionally excluded: the classifier does not need the
recipient list, and an evidence payload must not carry one. C<Received> and
C<Authentication-Results> are excluded because they expose internal relaying hosts,
private addresses and local policy to a third party API. Every other C<X-> header is
excluded for the same reason. Callers that need the full message locally can still
read it, but it never reaches the model.

=head2 Payload format

    == evidence ==
    from: Support Desk <support@example.invalid>
    subject: Your invoice is ready
    == urls ==
    example.invalid (2)
    paypal.example.invalid
    == url-mismatch ==
    paypal.example.invalid -> tracking.example.invalid
    == attachments ==
    count: 2
    types: application/pdf=1; image/jpeg=1
    - invoice.pdf (application/pdf, 24512 bytes)
    - photo.jpg (image/jpeg, 8192 bytes)
    == body ==
    chars: 250000, included: 6000
    <body text>

Ordering is fixed and content independent of the clock, so the same message always
produces the same payload. Header lines follow the policy order, URL domains are
sorted by occurrence count then name, mismatches by display domain then link domain,
attachment types alphabetically, and attachment hints in MIME order.

=head2 Body handling

The plain text parts of a message are joined and used; when there is no plain part the
text is derived from the HTML part (tags removed, entities decoded, anchor targets kept
for URL extraction). Control characters, overlong whitespace runs and bidirectional
override characters are removed.

With C<include_body> false, the body in the payload is capped at C<max_body_chars>
characters (default 6000) exactly, with no marker inside the text; the C<chars:> line
before it reports the full length and the included length. With C<include_body> true the
whole body is included as far as the hard payload cap allows. Operators must understand
that enabling it sends the full body off the host.

=head2 Bounds

=over 4

=item C<max_header_chars> (default 200) - per header value, exactly.

=item C<max_body_chars> (default 6000) - the body cap when C<include_body> is false.

=item C<max_payload_chars> (default 12000) - hard cap on the whole payload. The body
budget is computed from what the other sections leave, so a long header block or a URL
flood cannot push the total past the cap. If even the fixed sections exceed the cap,
the payload is chopped and C<payload_truncated> is set.

=item C<max_urls> (default 20), C<max_url_mismatches> (default 5), C<max_attachments>
(default 8 shown) - per-section caps; omitted counts are reported in the payload.

=back

Further internal guards keep a hostile message cheap: a raw input ceiling of 1 MiB, a
262144 character analysis ceiling, at most 200 MIME parts, at most 8 nesting levels,
and base64 or quoted-printable decoding only for text parts that are actually read.

=head2 Untrusted content

Everything in a message is attacker controlled. Header values and body text are
flattened and control characters are removed, so a CR/LF in a header cannot forge a
log line. Sentinel-looking text is rewritten to the neutral form C<spam-probability>,
so a message cannot inject a verbatim C<SPAM_PROBABILITY:> line into the model's input
and have it echoed back as a verdict. Filenames are reduced to a sanitized basename.

=head1 METHODS

=over 4

=item C<new(%args)>

Optional keys: C<message> (raw text, scalar reference, or an object with
C<get_pristine> or C<as_string> such as a SpamAssassin message), C<config> (a
C<PMG::AIClassifier::Config> object, or a hashref of the same budget keys), and
explicit overrides C<include_body>, C<max_body_chars>, C<max_header_chars>,
C<max_payload_chars>, C<max_urls>, C<max_url_mismatches>, C<max_attachments>.
Explicit arguments win over the config file. A broken message never causes an
exception.

=item C<error>, C<error_detail>

Category and safe context. The categories are C<empty_message> (nothing to work with),
C<evidence_error> (an internal exception was contained), and, when a config object was
supplied but unusable, that config's category: C<missing_file>, C<unreadable_file>,
C<invalid_json>, C<missing_api_key> or C<invalid_config>. In the config case the
payload is still built from the documented defaults, and the caller is expected to
fail open on the config state before using it.

=item C<payload>, C<to_string>, C<payload_chars>, C<payload_truncated>

The rendered text, its length, and whether the hard cap chopped it.

=item C<headers>, C<header_lines>

The selected headers as a hashref, or as a list of C<{name, value}> in policy order.

=item C<url_domains>, C<url_hosts>, C<url_mismatches>

URL domains as C<{host, count}> in payload order, the plain host list, and
display-to-link host mismatches as C<{display, host}>.

=item C<attachments>, C<attachment_count>, C<attachment_type_counts>

Listed attachment hints as C<{name, type, size}> (on-wire part size, content is never
decoded), the total part count, and the count per media type.

=item C<body_excerpt>, C<body_chars_total>, C<body_truncated>

The body text that went into the payload, the normalized body length before the cap,
and whether the body was cut.

=item C<include_body>, C<max_header_chars>, C<max_body_chars>, C<max_payload_chars>,
C<input_chars>, C<is_empty>

The effective settings and simple state introspection.

=item C<header_policy>, C<defaults>

Class methods returning the frozen header list and a copy of the default budgets, so
documentation, tests and callers share one source of truth.

=back

=head1 SEE ALSO

F<PMG::AIClassifier::Config> for the configuration file, C<PMG::AIClassifier::Client>
for the outbound call that consumes C<payload>.

=head1 LICENSE

MIT. Original implementation.

=cut
