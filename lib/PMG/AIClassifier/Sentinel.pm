package PMG::AIClassifier::Sentinel;

# Parses one model reply into a spam probability: the frozen SPAM_PROBABILITY sentinel first,
# a quoted legacy JSON "probability" field as the secondary fallback, and a fail-open error
# state when neither yields a usable number. The parser never dies.

use strict;
use warnings;

use Scalar::Util qw(looks_like_number);

our $VERSION = '0.1.0';

# Frozen label pattern. The capture is the number as the model wrote it; normalization happens later.
our $PATTERN_SOURCE = 'spam[\s_]*probability[\s_:]*([0-9]+(?:\.[0-9]+)?)';

# Accepted alias: the same label with an equals sign separator. A model that writes
# "SPAM_PROBABILITY = 0.9" still answers the question, so the separator class is widened by
# exactly one character. Nothing else about the frozen pattern is relaxed.
our $ALIAS_PATTERN_SOURCE = 'spam[\s_]*probability[\s_:]*=[\s_:]*([0-9]+(?:\.[0-9]+)?)';

# Legacy fallback: a quoted "probability" key with a numeric value anywhere in the reply.
# The key must be quoted, which is what a JSON object contains, so prose that merely uses the
# word probability is not mistaken for a machine-readable verdict.
our $JSON_PATTERN_SOURCE = '(?:"|\x27)probability(?:"|\x27)\s*[:=]\s*(?:"|\x27)?(-?[0-9]+(?:\.[0-9]+)?)';

# Every parse failure is one unusable response as far as logging is concerned; the finer code
# stays on the object for tests and for the error detail.
our $ERROR_CATEGORY = 'unusable_response';

# Stringifying the object yields the one-line rendering, so accidental interpolation stays safe.
use overload '""' => sub { $_[0]->to_string }, fallback => 1;

# Parses a reply string and returns a result object; undef or a non-scalar input is empty text.
sub parse {
    my ($class, $text) = @_;

    my $self = bless {
        _probability    => undef,
        _source         => undef,
        _matched_text   => undef,
        _raw_value      => undef,
        _explanation    => undef,
        _error          => undef,
        _error_detail   => undef,
        _text_chars     => 0,
    }, $class;

    my $ok = eval { $self->_parse($text); 1 };
    if (!$ok) {
        # A hostile overload or an internal exception still yields a fail-open result.
        $self->_fail('empty_response', 'reply could not be read: ' . _flatten($@));
    }

    return $self;
}

# Returns the frozen label pattern source, so documentation and tests share one definition.
sub pattern {
    return $PATTERN_SOURCE;
}

# Returns the accepted equals-sign alias pattern source.
sub alias_pattern {
    return $ALIAS_PATTERN_SOURCE;
}

# Returns the legacy JSON fallback pattern source.
sub json_pattern {
    return $JSON_PATTERN_SOURCE;
}

# The stable logging category for any parse failure.
sub error_category {
    return $ERROR_CATEGORY;
}

# True when a usable probability in the closed unit interval was recovered.
sub is_ok {
    return defined $_[0]->{_probability} ? 1 : 0;
}

# The recovered probability, or undef.
sub probability {
    return $_[0]->{_probability};
}

# Where the number came from: "sentinel" or "json"; undef on failure.
sub source {
    return $_[0]->{_source};
}

# True when the sentinel was used, which is the authoritative path.
sub from_sentinel {
    return defined $_[0]->{_source} && $_[0]->{_source} eq 'sentinel' ? 1 : 0;
}

# True when the legacy JSON fallback was used.
sub from_json {
    return defined $_[0]->{_source} && $_[0]->{_source} eq 'json' ? 1 : 0;
}

# The matched label line with whitespace collapsed, for diagnostics; never the full reply.
sub matched_text {
    return $_[0]->{_matched_text};
}

# The reply text with the winning sentinel line removed and trailing whitespace trimmed; undef
# on failure. The logger sanitizes and caps this before writing it.
sub explanation {
    return $_[0]->{_explanation};
}

# The number exactly as the model wrote it, before percent normalization.
sub raw_value {
    return $_[0]->{_raw_value};
}

# The fine grained parse failure: empty_response, no_probability or out_of_range.
sub error {
    return $_[0]->{_error};
}

# Short, control-character-free context for the failure; never echoes the reply body.
sub error_detail {
    return $_[0]->{_error_detail};
}

# Number of characters inspected, which tells an operator whether a reply was empty or long.
sub text_chars {
    return $_[0]->{_text_chars};
}

# Renders one safe log line for the parse outcome.
sub to_string {
    my ($self) = @_;

    my @parts = ('PMG::AIClassifier::Sentinel');

    if ($self->is_ok) {
        push @parts, 'status=ok';
        push @parts, 'probability=' . $self->{_probability};
        push @parts, 'source=' . $self->{_source};
        push @parts, 'raw=' . $self->{_raw_value} if defined $self->{_raw_value};
        return join(' ', @parts);
    }

    push @parts, 'status=error';
    push @parts, 'error=' . (defined $self->{_error} ? $self->{_error} : 'unknown');
    push @parts, 'chars=' . $self->{_text_chars};
    return join(' ', @parts);
}

# Alias kept for callers that spell the rendering as a summary.
sub summary {
    my ($self) = @_;
    return $self->to_string;
}

# Runs the sentinel scan, then the JSON fallback when the label does not appear at all.
sub _parse {
    my ($self, $text) = @_;

    my $reply = _coerce_text($text);
    $self->{_text_chars} = length $reply;

    if (!length $reply || $reply !~ m{\S}) {
        $self->_fail('empty_response', 'the reply is empty');
        return;
    }

    my $match = _last_label_match($reply);

    # A sentinel match is authoritative even when its value is out of range: the model answered
    # with the sentinel contract, so a range failure is a failure, not a reason to guess elsewhere.
    if (defined $match) {
        $self->_accept('sentinel', $match, $reply);
        return;
    }

    my $json = _last_json_match($reply);
    if (defined $json) {
        $self->_accept('json', $json, $reply);
        return;
    }

    $self->_fail('no_probability', 'no SPAM_PROBABILITY line and no quoted probability field');
    return;
}

# Normalizes a matched number and records either the probability or a range failure.
sub _accept {
    my ($self, $source, $match, $reply) = @_;

    my ($ok, $value, $detail) = _normalize_value($match->{value});

    if (!$ok) {
        $self->_fail('out_of_range', $detail);
        return;
    }

    $self->{_probability}  = $value;
    $self->{_source}       = $source;
    $self->{_raw_value}    = $match->{value};
    $self->{_matched_text} = _flatten($match->{text});
    $self->{_explanation}  = _extract_explanation($reply, $match, $source);
    $self->{_error}        = undef;
    $self->{_error_detail} = undef;
    return;
}

# Records a parse failure with a flattened detail string.
sub _fail {
    my ($self, $code, $detail) = @_;

    $self->{_probability}  = undef;
    $self->{_source}       = undef;
    $self->{_raw_value}    = undef;
    $self->{_matched_text} = undef;
    $self->{_explanation}  = undef;
    $self->{_error}        = $code;
    $self->{_error_detail} = _flatten($detail);
    return;
}

# Derives the explanation from the reply content: on the sentinel path the winning sentinel line
# is removed, then trailing whitespace is trimmed. The legacy JSON path has no sentinel line, so
# only trailing whitespace is trimmed. Without changing any verdict or parse rule.
sub _extract_explanation {
    my ($reply, $match, $source) = @_;

    return undef unless defined $reply;
    return undef if ref $reply;

    my $text = "$reply";

    if (defined $source && $source eq 'sentinel' && defined $match) {
        my $start = $match->{start};
        my $end   = $start + length($match->{text});

        my $before = substr($text, 0, $start);
        my $line_start = ($before =~ m{.*\n}s) ? length($&) : 0;

        my $after = substr($text, $end);
        my $newline = index($after, "\n");
        my $suffix = $newline >= 0 ? substr($after, 0, $newline) : $after;
        my $prefix = substr($text, $line_start, $start - $line_start);

        # A dedicated sentinel line disappears entirely, including its newline; an inline sentinel
        # removes only the matched label and number so surrounding prose is kept.
        if ($prefix =~ m{\A\s*\z} && $suffix =~ m{\A\s*\z}) {
            my $remove_end = $end + ($newline >= 0 ? $newline + 1 : length($after));
            $text = substr($text, 0, $line_start) . substr($text, $remove_end);
        }
        else {
            $text = $before . $after;
        }
    }

    $text =~ s/\s+\z//;
    return $text;
}

# Scans every sentinel occurrence and keeps the last one, which is the model's final answer.
sub _last_label_match {
    my ($reply) = @_;

    my $best;

    while ($reply =~ m{$PATTERN_SOURCE}gi) {
        my $candidate = { value => $1, start => $-[0], text => substr($reply, $-[0], $+[0] - $-[0]) };
        $best = $candidate if !defined $best || $candidate->{start} >= $best->{start};
    }

    # The equals-sign alias is a second scan rather than a relaxed primary pattern, so the frozen
    # label stays the authority and only the separator class gains one character.
    while ($reply =~ m{$ALIAS_PATTERN_SOURCE}gi) {
        my $candidate = { value => $1, start => $-[0], text => substr($reply, $-[0], $+[0] - $-[0]) };
        $best = $candidate if !defined $best || $candidate->{start} > $best->{start};
    }

    return $best;
}

# Scans for a quoted legacy probability field and keeps the last occurrence.
sub _last_json_match {
    my ($reply) = @_;

    my $best;

    while ($reply =~ m{$JSON_PATTERN_SOURCE}gi) {
        my $candidate = { value => $1, start => $-[0], text => substr($reply, $-[0], $+[0] - $-[0]) };
        $best = $candidate if !defined $best || $candidate->{start} >= $best->{start};
    }

    return $best;
}

# Converts a written number to the unit interval, applying the frozen percent rule.
# Returns (ok, value, detail).
sub _normalize_value {
    my ($raw) = @_;

    return (0, undef, 'the matched value is not a number') unless defined $raw;
    return (0, undef, 'the matched value is not a number') unless looks_like_number($raw);

    my $number = 0 + $raw;

    return (0, undef, 'the matched value is below zero') if $number < 0;
    return (0, undef, 'the matched value is above 100') if $number > 100;

    # Values above one and at most one hundred are percentages.
    $number = $number / 100 if $number > 1;

    # Floating point guard for the percent boundary: 100 / 100 must be exactly 1.
    $number = 1 if $number > 1;

    return (1, 0 + $number, undef);
}

# Coerces the reply to a character string without ever dying on an overloaded value.
sub _coerce_text {
    my ($text) = @_;

    return '' unless defined $text;
    return $text if !ref $text;

    my $stringified = eval { "$text" };
    return defined $stringified ? $stringified : '';
}

# Collapses control characters and whitespace so a detail string or match excerpt cannot forge a log line.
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

PMG::AIClassifier::Sentinel - parse a model reply into a spam probability

=head1 SYNOPSIS

    use PMG::AIClassifier::Sentinel;

    my $verdict = PMG::AIClassifier::Sentinel->parse($reply_text);

    if ($verdict->is_ok) {
        my $p = $verdict->probability;    # 0 .. 1
    }
    else {
        # Fail open: no symbol; log $verdict->error_category and $verdict->error.
    }

=head1 DESCRIPTION

The classifier asks the model to end its reply with one line, C<SPAM_PROBABILITY:> followed
by a number from 0 to 1. This module turns that reply into a probability, and it is the only
place where a verdict is decided: the client calls it, and nothing downstream reinterprets
the reply text.

=head2 Sentinel scan

The authoritative pattern is the frozen one:

    spam[\s_]*probability[\s_:]*([0-9]+(?:\.[0-9]+)?)

matched case insensitively. Every occurrence is considered and the B<last> one wins, because
the contract puts the verdict at the end of the reply. The label is required: the bare word
C<probability> and prose such as C<spam probability across 12 features> never match. A space,
tab, newline, underscore or colon may separate the label from the number.

One alias is accepted on top of the frozen pattern: an equals sign separator, for example
C<SPAM_PROBABILITY = 0.9>. It is implemented as a second scan that only widens the separator
class, so it cannot weaken any other rule; when both forms appear the later one still wins.

=head2 Comma decimals

The frozen expression captures an integer, then an optional dot and more digits. A reply that
writes a comma decimal such as C<SPAM_PROBABILITY: 0,95> therefore matches only the C<0> before
the comma. Zero is a valid probability, so that reply parses successfully as clean rather than
failing open. This is a known limitation of the frozen expression, not a bug to work around: the
model contract requires a dot decimal, and the installer's model choice is expected to follow it.
The behavior is pinned by a regression test in F<t/11-sentinel.t>.

=head2 Value normalization

=over 4

=item * A value in C<0 .. 1> is used as it stands.

=item * A value above C<1> and at most C<100> is treated as a percentage and divided by 100,
so C<85> becomes C<0.85>, C<100> becomes C<1.0> and, by the same rule, C<1.5> becomes C<0.015>.

=item * A value above C<100> is rejected as C<out_of_range>.

=back

=head2 Legacy JSON fallback

When no sentinel label appears at all, the parser looks for a quoted C<"probability"> key with
a numeric value anywhere in the reply, which is the shape of an older JSON reply:

    {"probability": 0.82}

The key must be quoted, so prose that merely mentions a probability is not mistaken for a
verdict. The same normalization applies, and the last occurrence wins. A sentinel match is
authoritative: if the sentinel is present but out of range, the result is a failure and the
JSON fallback is B<not> consulted, because the model did answer with the contracted form.

=head1 METHODS

=over 4

=item C<< PMG::AIClassifier::Sentinel->parse($text) >>

Returns a result object. Undef, an empty reply or a non-scalar input never throws.

=item C<is_ok>, C<probability>

Whether a usable probability was recovered, and its value in C<0 .. 1>.

=item C<source>, C<from_sentinel>, C<from_json>

C<sentinel> or C<json>, and convenience predicates.

=item C<raw_value>, C<matched_text>, C<text_chars>, C<explanation>

The number as written, the matched excerpt with whitespace collapsed, the reply length, and the
reply text with the sentinel line removed and trailing whitespace trimmed. C<explanation> is
retained for the opt-in log field and is undef on a parse failure.

=item C<error>, C<error_detail>, C<error_category>

The fine grained failure (C<empty_response>, C<no_probability>, C<out_of_range>), safe context,
and the single logging category C<unusable_response> that every failure maps to.

=item C<pattern>, C<alias_pattern>, C<json_pattern>

Class methods returning the pattern sources used above.

=item C<to_string>, C<summary>

One safe log line describing the outcome.

=back

=head1 LICENSE

MIT. Original implementation.
