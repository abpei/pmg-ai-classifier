package PMG::AIClassifier::Breaker;

# Per-process circuit breaker for the OpenRouter call path. It protects the API and the mail
# filter from a sustained outage: after a fixed number of consecutive failures it stops sending
# traffic for a cooldown, then allows exactly one probe to decide whether to close again.
# The breaker never dies and never changes a verdict; every blocked call is a fail-open result.

use strict;
use warnings;

use Time::HiRes ();
use Scalar::Util ();

our $VERSION = '0.1.5';

# Frozen decisions: open after five consecutive failures, stay open for 300 seconds.
our $DEFAULT_FAILURE_THRESHOLD = 5;
our $DEFAULT_COOLDOWN_SECONDS  = 300;

# The three documented states.
our $STATE_CLOSED    = 'closed';
our $STATE_OPEN      = 'open';
our $STATE_HALF_OPEN = 'half_open';

# Categories that describe local conditions rather than a failed API attempt. They never move
# the counter: a local error must not hide the real category behind circuit_open for 300 seconds.
my %NON_COUNTING = map { $_ => 1 } qw(circuit_open plugin_error);

# Result of a call the breaker itself refused, or of a guarded call that raised an exception.
# It exposes the same accessors as PMG::AIClassifier::Client::Result, so callers can treat every
# outcome uniformly: ok, probability, error, error_detail, latency_ms and the log line rendering.
package PMG::AIClassifier::Breaker::Result;

# A breaker result is never a success: no probability was produced.
sub ok { return 0 }

# No probability is available on a refused or locally failed call.
sub probability { return undef }

# No verdict source exists without a parsed reply.
sub source { return undef }

# The logging category: circuit_open or plugin_error for results built here.
sub error { return $_[0]->{error} }

# Safe context for the failure; flattened and clipped so it cannot forge a log line.
sub error_detail { return $_[0]->{error_detail} }

# Zero for a refused call: no HTTP call was made and no clock was started.
sub latency_ms { return $_[0]->{latency_ms} }

# No HTTP response exists for a refused call.
sub http_status { return undef }

# No HTTP status message exists for a refused call.
sub http_message { return undef }

# No provider finish reason exists for a refused call.
sub finish_reason { return undef }

# No response body was inspected for a refused call.
sub response_chars { return 0 }

# No sentinel excerpt exists for a refused call.
sub matched_text { return undef }

# No explanation exists for a refused call; the reasoning field is never read.
sub explanation { return undef }

# A breaker result never represents a transport attempt, so it can never count as a failed call.
sub transport_attempted { return 0 }

# Whole seconds until the next permitted probe, zero when the breaker is not cooling down.
sub retry_after_seconds { return $_[0]->{retry_after_seconds} }

# The breaker state at the moment the result was built.
sub breaker_state { return $_[0]->{breaker_state} }

# The consecutive failure count that produced the result.
sub consecutive_failures { return $_[0]->{consecutive_failures} }

# True only for a call the breaker refused because the circuit was open.
sub is_circuit_open {
    my ($self) = @_;
    return defined $self->{error} && $self->{error} eq 'circuit_open' ? 1 : 0;
}

# The single line rendering used by string interpolation and by log callers.
sub to_string {
    my ($self) = @_;

    my @parts = (
        'PMG::AIClassifier::Breaker::Result',
        'status=error',
        'error=' . (defined $self->{error} ? $self->{error} : 'unknown'),
        'latency_ms=' . (defined $self->{latency_ms} ? $self->{latency_ms} : 0),
    );

    push @parts, 'breaker_state=' . $self->{breaker_state} if defined $self->{breaker_state};
    push @parts, 'retry_after_s=' . $self->{retry_after_seconds} if defined $self->{retry_after_seconds};
    push @parts, 'detail=' . $self->{error_detail} if defined $self->{error_detail};

    return join(' ', @parts);
}

# Alias kept for callers that spell the rendering as a summary.
sub summary {
    my ($self) = @_;
    return $self->to_string;
}

# String interpolation always yields the safe rendering.
use overload '""' => sub { $_[0]->to_string }, fallback => 1;

package PMG::AIClassifier::Breaker;

# Creates one breaker. The threshold and the cooldown default to the frozen decisions; both are
# overridable so a test can run the same state machine without waiting five minutes. A clock code
# reference may be injected; production reads a monotonic clock.
sub new {
    my ($class, %args) = @_;

    my $self = bless {
        'state'                => $STATE_CLOSED,
        'consecutive_failures' => 0,
        'failure_threshold'    => _positive_int($args{'failure_threshold'}) // $DEFAULT_FAILURE_THRESHOLD,
        'cooldown_seconds'     => _positive_number($args{'cooldown_seconds'}) // $DEFAULT_COOLDOWN_SECONDS,
        'clock'                => $args{'clock'},
        'pid'                  => $$,
        'opened_at'            => undef,
        'open_until'           => undef,
        'probe_pending'        => 0,
        'last_error'           => undef,
    }, $class;

    return $self;
}

# The process wide instance the plugin uses. State is in memory only, never on disk, so each
# SpamAssassin child keeps its own counter. A forked child that inherited the object gets a fresh
# breaker instead of the parent's snapshot, which is the "per process" contract.
my $INSTANCE;

# Returns the process wide breaker, creating it on first use. Later arguments are ignored.
sub instance {
    my ($class, %args) = @_;

    if (!defined $INSTANCE || !ref $INSTANCE || $INSTANCE->{'pid'} != $$) {
        $INSTANCE = $class->new(%args);
    }

    return $INSTANCE;
}

# Drops the process wide instance so the next instance() call builds a fresh one. Tests only.
sub reset_instance {
    undef $INSTANCE;
    return 1;
}

# The configured number of consecutive failures that opens the circuit.
sub failure_threshold { return $_[0]->{'failure_threshold'} }

# The configured cooldown in seconds.
sub cooldown_seconds { return $_[0]->{'cooldown_seconds'} }

# The current consecutive failure count; any success resets it to zero.
sub consecutive_failures { return $_[0]->{'consecutive_failures'} }

# The category of the last counted failure, or undef after a success.
sub last_error { return $_[0]->{'last_error'} }

# Clock reading when the circuit last opened; meaningless outside this process.
sub opened_at { return $_[0]->{'opened_at'} }

# Clock reading when the cooldown ends; undef while closed.
sub open_until { return $_[0]->{'open_until'} }

# The current state, computed against the clock: an expired cooldown reads as half open even
# before the probe is granted, so callers never see a stale open state.
sub state {
    my ($self) = @_;

    my $state = $self->{'state'};
    return $STATE_CLOSED if $state eq $STATE_CLOSED;
    return $STATE_HALF_OPEN if $state eq $STATE_HALF_OPEN;
    return $self->_cooldown_elapsed ? $STATE_HALF_OPEN : $STATE_OPEN;
}

# True while calls are refused.
sub is_open {
    my ($self) = @_;
    return $self->state eq $STATE_OPEN ? 1 : 0;
}

# True while calls are permitted without restriction.
sub is_closed {
    my ($self) = @_;
    return $self->state eq $STATE_CLOSED ? 1 : 0;
}

# True once the cooldown has elapsed and exactly one probe may be attempted.
sub is_half_open {
    my ($self) = @_;
    return $self->state eq $STATE_HALF_OPEN ? 1 : 0;
}

# Decides whether one call may proceed. While open this refuses; once the cooldown has elapsed it
# grants exactly one probe and refuses further grants until that probe is recorded.
sub allow {
    my ($self) = @_;

    my $state = $self->state;

    return 1 if $state eq $STATE_CLOSED;
    return 0 if $state eq $STATE_OPEN;

    return 0 if $self->{'probe_pending'};

    $self->{'probe_pending'} = 1;
    $self->{'state'} = $STATE_HALF_OPEN;

    return 1;
}

# Whole seconds until the next permitted probe. Zero when closed or already half open.
sub retry_after_seconds {
    my ($self) = @_;

    my $until = $self->{'open_until'};
    return 0 unless defined $until;

    my $remaining = $until - $self->_now;
    return 0 if $remaining <= 0;

    my $whole = int($remaining);
    return $whole < $remaining ? $whole + 1 : $whole;
}

# True when a non-success result represents an API attempt that failed. The client marks every
# result with transport_attempted and that flag is authoritative: an explicit false covers a
# pre-flight refusal and the client's internal last-resort failure, which carries latency 0 but
# never reached the transport. Results that do not expose the flag fall back to the older evidence
# rule: a real HTTP status or a measured latency marks a genuine attempt.
sub counts_as_failure {
    my ($self, $result) = @_;

    return 0 unless defined $result && ref $result;

    my $ok = eval { $result->can('ok') ? $result->ok : 0 };
    return 0 if $ok;

    my $category = eval { $result->can('error') ? $result->error : undef };
    return 0 if defined $category && $NON_COUNTING{$category};

    my $attempted = eval {
        $result->can('transport_attempted') ? $result->transport_attempted : undef
    };
    return $attempted ? 1 : 0 if defined $attempted;

    my $status = eval { $result->can('http_status') ? $result->http_status : undef };
    return 1 if defined $status;

    my $latency = eval { $result->can('latency_ms') ? $result->latency_ms : undef };
    return 1 if defined $latency;

    return 0;
}

# Records one successful attempt: any success closes the circuit and resets the counter.
sub record_success {
    my ($self) = @_;

    $self->{'state'}                = $STATE_CLOSED;
    $self->{'consecutive_failures'} = 0;
    $self->{'opened_at'}            = undef;
    $self->{'open_until'}           = undef;
    $self->{'probe_pending'}        = 0;
    $self->{'last_error'}           = undef;

    return $STATE_CLOSED;
}

# Records one failure: increments the counter and opens the circuit at the threshold. A failure
# while half open reopens immediately with a fresh cooldown; a straggler failure while already
# open does not extend the cooldown.
sub record_failure {
    my ($self, %args) = @_;

    my $category = $args{'category'};

    $self->{'consecutive_failures'}++;
    $self->{'last_error'} = defined $category && length $category ? _clip_detail($category) : 'unknown_error';

    my $state = $self->{'state'};
    my $now   = $self->_now;

    my $reopen = 0;
    $reopen = 1 if $state eq $STATE_HALF_OPEN;
    $reopen = 1 if $state eq $STATE_OPEN && $self->_cooldown_elapsed;
    $reopen = 1 if $state eq $STATE_CLOSED && $self->{'consecutive_failures'} >= $self->{'failure_threshold'};

    if ($reopen) {
        $self->{'state'}         = $STATE_OPEN;
        $self->{'opened_at'}     = $now;
        $self->{'open_until'}    = $now + $self->{'cooldown_seconds'};
        $self->{'probe_pending'} = 0;
    }

    return $self->state;
}

# Records the outcome of one attempt from a result object. Successes reset; countable failures
# count; everything else leaves the counter alone but releases a pending half-open probe, so a
# local error cannot wedge the breaker in the half-open state forever.
sub record {
    my ($self, $result) = @_;

    return $self->state unless defined $result && ref $result;

    my $ok = eval { $result->can('ok') ? $result->ok : 0 };
    return $self->record_success if $ok;

    return $self->release_probe unless $self->counts_as_failure($result);

    my $category = eval { $result->can('error') ? $result->error : undef };

    return $self->record_failure('category' => $category);
}

# Releases a reserved half-open probe that produced no countable outcome. The circuit returns to
# the open state with whatever cooldown remains, so the next call may probe again.
sub release_probe {
    my ($self) = @_;

    return $self->state unless $self->{'probe_pending'};

    $self->{'probe_pending'} = 0;
    $self->{'state'} = defined $self->{'open_until'} ? $STATE_OPEN : $STATE_CLOSED;

    return $self->state;
}

# Runs one guarded attempt. Refuses without calling the code while open; records exactly one
# outcome otherwise. A code reference that dies or returns nothing becomes a plugin_error, which
# is a local failure and does not move the counter.
sub guard {
    my ($self, $code) = @_;

    return $self->_result('plugin_error', 'no callable was supplied to the breaker')
        if !defined $code || ref $code ne 'CODE';

    return $self->circuit_result unless $self->allow;

    my $result = eval { $code->() };
    my $error  = $@;

    if (!defined $result || !ref $result) {
        my $detail = 'the guarded call returned no result';
        $detail .= ': ' . _flatten($error) if defined $error && length $error;

        my $failure = $self->_result('plugin_error', $detail);
        $self->record($failure);

        return $failure;
    }

    $self->record($result);

    return $result;
}

# Convenience wrapper for the normal path: guard exactly one client classification.
sub classify {
    my ($self, %args) = @_;

    my $client = $args{'client'};
    if (!defined $client || !ref $client || !$client->can('classify')) {
        return $self->_result('plugin_error', 'no classifier client was supplied to the breaker');
    }

    my $payload = $args{'payload'};

    return $self->guard(sub { $client->classify('payload' => $payload) });
}

# Builds the fail-open result for a refused call, naming the cooldown that remains.
sub circuit_result {
    my ($self) = @_;

    my $retry  = $self->retry_after_seconds;
    my $detail = 'the circuit is open after ' . $self->{'consecutive_failures'} . ' consecutive failures';
    $detail .= '; next probe in ' . $retry . 's' if $retry > 0;

    return $self->_result(
        'circuit_open',
        $detail,
        {
            'retry_after_seconds' => $retry,
            'breaker_state'       => $self->state,
            'consecutive_failures' => $self->{'consecutive_failures'},
        },
    );
}

# Renders the breaker state as one loggable line.
sub to_string {
    my ($self) = @_;

    return join(
        ' ',
        'PMG::AIClassifier::Breaker',
        'state=' . $self->state,
        'consecutive_failures=' . $self->{'consecutive_failures'},
        'threshold=' . $self->{'failure_threshold'},
        'cooldown_s=' . $self->{'cooldown_seconds'},
        'retry_after_s=' . $self->retry_after_seconds,
    );
}

# Alias kept for callers that spell the rendering as a summary.
sub summary {
    my ($self) = @_;
    return $self->to_string;
}

# String interpolation yields the state line, never any message content.
use overload '""' => sub { $_[0]->to_string }, fallback => 1;

# Current monotonic time in seconds.
sub _now {
    my ($self) = @_;

    my $clock = $self->{'clock'};
    if (defined $clock && ref $clock eq 'CODE') {
        my $value = eval { $clock->() };
        return $value if defined $value && Scalar::Util::looks_like_number($value);
    }

    return Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC());
}

# True when a cooldown is recorded and the clock has reached its end.
sub _cooldown_elapsed {
    my ($self) = @_;

    my $until = $self->{'open_until'};
    return 0 unless defined $until;

    return $self->_now >= $until ? 1 : 0;
}

# Builds a breaker result with a category, a safe detail and optional extra fields.
sub _result {
    my ($self, $category, $detail, $extra) = @_;

    $extra = {} unless ref $extra eq 'HASH';

    return bless {
        %{$extra},
        'error'        => $category,
        'error_detail' => _clip_detail($detail),
        'latency_ms'   => defined $extra->{'latency_ms'} ? $extra->{'latency_ms'} : 0,
    }, 'PMG::AIClassifier::Breaker::Result';
}

# True when the scalar is a finite number greater than zero.
sub _positive_number {
    my ($value) = @_;

    return undef if !defined $value || ref $value;
    return undef unless Scalar::Util::looks_like_number($value);
    return $value > 0 ? $value : undef;
}

# Coerces a value to a positive integer, or undef when it is not one.
sub _positive_int {
    my ($value) = @_;

    return undef if !defined $value || ref $value;
    return undef unless $value =~ m{\A\s*\d+\s*\z};
    $value = int($value);
    return $value > 0 ? $value : undef;
}

# Collapses control characters so a detail string cannot forge a log line.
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

# Flattens and truncates an error detail to a bounded length.
sub _clip_detail {
    my ($detail) = @_;

    my $text = _flatten($detail);
    return 'unknown error' unless length $text;
    return $text if length($text) <= 200;
    return substr($text, 0, 197) . '...';
}

1;

__END__

=head1 NAME

PMG::AIClassifier::Breaker - per-process circuit breaker for the classifier API call

=head1 SYNOPSIS

    use PMG::AIClassifier::Breaker;

    my $breaker = PMG::AIClassifier::Breaker->instance;

    my $result = $breaker->classify(client => $client, payload => $evidence->payload);
    if ($result->ok) {
        # use $result->probability
    }
    else {
        # $result->error is a logging category; circuit_open means no traffic was sent
    }

=head1 DESCRIPTION

Wraps the one outbound API attempt with a circuit breaker so a sustained outage cannot make
every message wait for a full timeout. The state is held in memory in the current process and
nothing is written to disk: each SpamAssassin child keeps its own counter, which is the frozen
per-process decision.

=head2 State machine

=over 4

=item closed

Calls proceed. Every failure increments the consecutive failure counter. Any success resets the
counter to zero and keeps the breaker closed.

=item open

Entered after C<failure_threshold> (default 5) consecutive failures. Calls are refused without
any HTTP traffic and the category C<circuit_open> is returned. The refusal lasts
C<cooldown_seconds> (default 300) from the failure that opened the circuit.

=item half_open

Entered when the cooldown has elapsed. Exactly one probe call is permitted; further calls are
refused until the probe is recorded. A success closes the circuit and resets the counter. A
failure reopens the circuit with a fresh full cooldown.

=back

Every transition is fail open: a refused call produces no probability and no symbol, and normal
mail flow continues.

=head2 Which failures count

Only attempts that actually reached the transport, plus HTTP failures, count. The client marks
every result with C<transport_attempted>; the breaker treats that flag as authoritative. A result
that reports false is never counted, which covers a pre-flight refusal (an unusable configuration,
an unsafe credential, a request that could not be built) and the client's internal last-resort
failure (a caught exception in the client itself, which carries C<latency_ms> 0 but never sent a
request). A result that does not expose the flag falls back to the older evidence rule: an HTTP
status or a measured latency marks a genuine attempt.

The categories C<circuit_open> and C<plugin_error> never count, because they describe the breaker
or a local plugin fault rather than a failed API attempt. In particular, a broken configuration
must keep logging its real category instead of being masked by C<circuit_open> for five minutes.

=head1 METHODS

=over 4

=item C<< new(%args) >>

Builds a breaker. C<failure_threshold> and C<cooldown_seconds> default to 5 and 300; C<clock> is a
code reference returning seconds and exists for tests. The production clock is monotonic.

=item C<instance()>, C<reset_instance()>

The process wide breaker used by the plugin, created on first use and rebuilt after a fork, so a
child never inherits the parent's counter. C<reset_instance> is for tests.

=item C<allow()>

Returns true when one call may proceed. While open it returns false. Once the cooldown has
elapsed it grants exactly one probe and returns false for any further call until the probe is
recorded.

=item C<record_success()>, C<record_failure(category =E<gt> ...)>, C<record($result)>

Advance the state from an outcome. C<record> is the normal entry point: it resets on success,
counts countable failures, and ignores everything else. A non-countable outcome that arrives
while a half-open probe is reserved releases that probe, so a local error can never wedge the
breaker in the half-open state.

=item C<release_probe()>

Releases a reserved half-open probe that produced no countable outcome, returning the circuit to
C<open> with whatever cooldown remains. C<record> calls it automatically.

=item C<counts_as_failure($result)>

The documented policy above, exposed so callers and tests can see the decision.

=item C<guard($code)>, C<classify(client =E<gt> ..., payload =E<gt> ...)>

Run one attempt under the breaker. While open the code is not called at all and a C<circuit_open>
result is returned. C<classify> is the convenience wrapper for the normal client call.

=item C<state()>, C<is_closed()>, C<is_open()>, C<is_half_open()>

The current state, computed against the clock. An expired cooldown reads as C<half_open> even
before the probe is granted.

=item C<consecutive_failures()>, C<failure_threshold()>, C<cooldown_seconds()>, C<last_error()>,
C<retry_after_seconds()>, C<opened_at()>, C<open_until()>, C<to_string()>/C<summary()>

Read-only state for logging and tests. The string overload renders the one line state summary.

=back

=head1 RESULTS

A refused or locally failed call returns a L<PMG::AIClassifier::Breaker::Result>. It carries the
same accessors as L<PMG::AIClassifier::Client::Result> (C<ok>, C<probability>, C<error>,
C<error_detail>, C<latency_ms>, C<http_status>, C<matched_text>, C<explanation>,
C<transport_attempted>, C<to_string>), so a caller
can handle every outcome the same way. C<is_circuit_open> is true only for a refused call, and
C<transport_attempted> is always false because no request was sent.

=head1 LICENSE

MIT. Original implementation.
