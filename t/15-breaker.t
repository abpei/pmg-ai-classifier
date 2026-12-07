#!/usr/bin/perl
# Circuit breaker state machine: the five failure threshold, the 300 second cooldown, the single
# half open probe, per-process isolation, the failure counting policy and the fail-open results.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use POSIX ();

use PMG::AIClassifier::Breaker;

# Minimal stand-in for a client result, so the counting policy is tested without any HTTP code.
package BreakerTest::Result;

# Stores the fields the breaker inspects or passes through.
sub new {
    my ($class, %args) = @_;
    return bless { %args }, $class;
}

# True only when the test marked the call successful.
sub ok { return $_[0]->{'ok'} ? 1 : 0 }

# The logging category of the simulated failure.
sub error { return $_[0]->{'error'} }

# Free text detail, as the client would produce it.
sub error_detail { return $_[0]->{'error_detail'} }

# Undef models a result that never reached the transport.
sub latency_ms { return $_[0]->{'latency_ms'} }

# Undef models a result with no HTTP response.
sub http_status { return $_[0]->{'http_status'} }

# Undef lets the breaker fall back to the latency/status rule; 0 and 1 are explicit decisions.
sub transport_attempted { return $_[0]->{'transport_attempted'} }

# The probability of a simulated success.
sub probability { return $_[0]->{'probability'} }

package main;

# A controllable clock, so the 300 second cooldown runs in milliseconds of test time.
my $NOW   = 1_000;
my $clock = sub { return $NOW };

# Builds one attempted API failure: the client recorded latency and an HTTP status.
sub attempt_failure {
    my ($category) = @_;
    return BreakerTest::Result->new(
        'ok'           => 0,
        'error'        => defined $category ? $category : 'unavailable',
        'error_detail' => 'simulated transport failure',
        'latency_ms'   => 25,
        'http_status'  => 503,
    );
}

# Builds a failure that happened before any traffic: no latency and no HTTP status.
sub preflight_failure {
    my ($category) = @_;
    return BreakerTest::Result->new(
        'ok'           => 0,
        'error'        => defined $category ? $category : 'unavailable',
        'error_detail' => 'configuration unavailable: missing_file',
        'latency_ms'   => undef,
        'http_status'  => undef,
    );
}

# Builds a successful attempt.
sub success {
    my ($probability) = @_;
    return BreakerTest::Result->new(
        'ok'          => 1,
        'probability' => defined $probability ? $probability : 0.42,
        'latency_ms'  => 30,
        'http_status' => 200,
    );
}

# Records N attempted failures against a breaker.
sub fail_times {
    my ($breaker, $count, $category) = @_;
    $breaker->record_failure('category' => $category) for 1 .. $count;
}

# The frozen defaults are the production configuration.
my $breaker = PMG::AIClassifier::Breaker->new('clock' => $clock);

is($breaker->failure_threshold, 5, 'the failure threshold defaults to five');
is($breaker->cooldown_seconds, 300, 'the cooldown defaults to 300 seconds');
is($breaker->consecutive_failures, 0, 'a new breaker starts with a zero counter');
is($breaker->state, 'closed', 'a new breaker starts closed');
ok($breaker->is_closed, 'is_closed agrees with state');
ok(!$breaker->is_open, 'a new breaker is not open');
ok(!$breaker->is_half_open, 'a new breaker is not half open');
ok($breaker->allow, 'a closed breaker permits a call');
is($breaker->retry_after_seconds, 0, 'a closed breaker has no retry delay');
is($breaker->last_error, undef, 'a fresh breaker has no last error');

# Four consecutive failures leave the circuit closed and still trying.
$breaker->record(attempt_failure('timeout')) for 1 .. 4;
is($breaker->consecutive_failures, 4, 'four failures are counted');
is($breaker->state, 'closed', 'four failures leave the circuit closed');
ok($breaker->allow, 'four failures still permit a call');
is($breaker->retry_after_seconds, 0, 'a closed breaker reports no retry delay');

# The fifth consecutive failure opens the circuit for the full cooldown.
my $state = $breaker->record(attempt_failure('unavailable'));
is($state, 'open', 'the fifth failure opens the circuit');
is($breaker->state, 'open', 'state reports open after the fifth failure');
ok($breaker->is_open, 'is_open agrees after the fifth failure');
ok(!$breaker->allow, 'an open breaker refuses the next call');
is($breaker->consecutive_failures, 5, 'the counter stays at the threshold');
is($breaker->last_error, 'unavailable', 'the last counted category is kept');
is($breaker->opened_at, $NOW, 'the open time is recorded from the injected clock');
is($breaker->open_until, $NOW + 300, 'the cooldown ends 300 seconds later');
is($breaker->retry_after_seconds, 300, 'the full cooldown remains at the moment of opening');

# Repeated refusals while open never grant a call and never shift the cooldown.
for my $attempt (1 .. 5) {
    ok(!$breaker->allow, "attempt $attempt is refused while open");
}
is($breaker->open_until, $NOW + 300, 'refused calls do not move the cooldown');

# One second before the cooldown ends the circuit is still open.
$NOW = 1_000 + 299;
is($breaker->state, 'open', 'one second before the cooldown the circuit is still open');
ok(!$breaker->allow, 'a call one second before the cooldown is refused');
is($breaker->retry_after_seconds, 1, 'one second remains');

# At exactly 300 seconds the circuit is half open and grants exactly one probe.
$NOW = 1_300;
is($breaker->state, 'half_open', 'the state becomes half open at the cooldown boundary');
ok($breaker->is_half_open, 'is_half_open agrees at the cooldown boundary');
ok(!$breaker->is_open, 'an expired cooldown is no longer reported as open');
is($breaker->retry_after_seconds, 0, 'no retry delay remains once half open');
ok($breaker->allow, 'the first call after the cooldown is permitted');
ok(!$breaker->allow, 'a second call is refused while the probe is pending');
ok(!$breaker->allow, 'further calls are refused while the probe is pending');
is($breaker->state, 'half_open', 'the breaker stays half open during the probe');

# One success closes the circuit and resets the counter.
is($breaker->record(success(0.8)), 'closed', 'a successful probe closes the circuit');
is($breaker->state, 'closed', 'state reports closed after the successful probe');
is($breaker->consecutive_failures, 0, 'a success resets the counter to zero');
is($breaker->last_error, undef, 'a success clears the last error');
is($breaker->open_until, undef, 'a success clears the cooldown end');
ok($breaker->allow, 'calls are permitted freely after the circuit closes');

# The reset is real: four more failures stay closed, and only the fifth reopens.
fail_times($breaker, 4, 'rate_limited');
is($breaker->state, 'closed', 'four failures after a reset stay closed');
is($breaker->consecutive_failures, 4, 'the counter restarted from zero');
is($breaker->record_failure('category' => 'timeout'), 'open', 'the fifth failure after a reset reopens');

# A failure while half open reopens immediately with a fresh cooldown.
$NOW = 1_700;
is($breaker->state, 'half_open', 'the second cooldown also ends after 300 seconds');
ok($breaker->allow, 'the half-open probe is permitted');
$NOW = 1_701;
is($breaker->record(attempt_failure('timeout')), 'open', 'a failed probe reopens the circuit');
is($breaker->state, 'open', 'the circuit is open after a failed probe');
is($breaker->opened_at, 1_701, 'the reopen time is recorded');
is($breaker->open_until, 2_001, 'a failed probe restarts the full cooldown');
ok(!$breaker->allow, 'calls are refused again after a failed probe');
is($breaker->consecutive_failures, 6, 'the failed probe counts as one more failure');

# The counting policy: only genuine attempts count.
my $policy = PMG::AIClassifier::Breaker->new('clock' => $clock);

$policy->record(preflight_failure('unavailable')) for 1 .. 10;
is($policy->consecutive_failures, 0, 'ten pre-flight failures never move the counter');
is($policy->state, 'closed', 'a broken configuration never opens the circuit');
ok($policy->counts_as_failure(attempt_failure('timeout')), 'a timeout with latency counts');
ok($policy->counts_as_failure(attempt_failure('unusable_response')), 'an unusable response counts');
ok(!$policy->counts_as_failure(preflight_failure('unavailable')), 'a pre-flight failure does not count');
ok(!$policy->counts_as_failure(success()), 'a success is not a failure');

# A refusal and a local plugin error are not API failures either.
my $refusal = $policy->circuit_result;
ok(!$policy->counts_as_failure($refusal), 'a circuit_open result never counts');
ok(!$policy->counts_as_failure(BreakerTest::Result->new('ok' => 0, 'error' => 'plugin_error', 'latency_ms' => 5)), 'a plugin_error result never counts');

# A status without latency still marks a genuine attempt.
my $status_only = BreakerTest::Result->new('ok' => 0, 'error' => 'auth_error', 'http_status' => 401);
ok($policy->counts_as_failure($status_only), 'an HTTP status alone marks a genuine attempt');
$policy->record($status_only);
is($policy->consecutive_failures, 1, 'the status-only failure is counted');

# An explicit transport_attempted flag is authoritative, so the client's internal last-resort
# failure (latency 0 but no request sent) cannot move the counter.
my $internal = BreakerTest::Result->new(
    'ok'                  => 0,
    'error'               => 'unavailable',
    'latency_ms'          => 0,
    'transport_attempted' => 0,
);
ok(!$policy->counts_as_failure($internal), 'a result that never reached the transport does not count');
$policy->record($internal) for 1 .. 10;
is($policy->consecutive_failures, 1, 'ten internal failures leave the counter unchanged');

my $attempted = BreakerTest::Result->new(
    'ok'                  => 0,
    'error'               => 'unavailable',
    'latency_ms'          => undef,
    'transport_attempted' => 1,
);
ok($policy->counts_as_failure($attempted), 'an explicit attempt flag counts even without latency');

# Every documented API failure category is capable of tripping the breaker.
my $categories = PMG::AIClassifier::Breaker->new('clock' => $clock);
$categories->record(attempt_failure($_)) for qw(timeout unavailable rate_limited auth_error unusable_response);
is($categories->state, 'open', 'five different API failure categories open the circuit');
is($categories->consecutive_failures, 5, 'all five categories were counted');

# Garbage input never dies and never changes the state.
my $robust = PMG::AIClassifier::Breaker->new('clock' => $clock);
eval { $robust->record(undef); $robust->record('not a result'); $robust->record([]); $robust->record(bless {}, 'BreakerTest::NoAccessors'); };
is($@, '', 'recording garbage does not raise an exception');
is($robust->state, 'closed', 'garbage input leaves the breaker closed');
is($robust->consecutive_failures, 0, 'garbage input does not move the counter');

# guard() runs the code once, records the outcome, and refuses without calling it while open.
my $guarded = PMG::AIClassifier::Breaker->new('clock' => $clock, 'failure_threshold' => 2);
my $runs     = 0;
my $outcome  = $guarded->guard(sub { $runs++; return success(0.5) });
ok($outcome->ok, 'a guarded success is returned unchanged');
is($runs, 1, 'the guarded code ran exactly once');
is($guarded->state, 'closed', 'a guarded success leaves the circuit closed');

$guarded->guard(sub { $runs++; return attempt_failure('timeout') });
$guarded->guard(sub { $runs++; return attempt_failure('unavailable') });
is($guarded->state, 'open', 'two guarded failures open a threshold-two breaker');
is($runs, 3, 'the guarded code ran on both failing calls');

my $refused = $guarded->guard(sub { $runs++; return success(0.9) });
isa_ok($refused, 'PMG::AIClassifier::Breaker::Result');
ok(!$refused->ok, 'a refused guarded call is not a success');
is($refused->error, 'circuit_open', 'the refused call reports circuit_open');
ok($refused->is_circuit_open, 'is_circuit_open is true for a refused call');
is($refused->latency_ms, 0, 'a refused call records no latency');
is($refused->probability, undef, 'a refused call yields no probability');
is($runs, 3, 'the guarded code did not run while the circuit was open');
like($refused->error_detail, qr/open after 2 consecutive failures/, 'the refusal names the failure count');
like($refused->to_string, qr/error=circuit_open/, 'the refusal renders a safe log line');
is('' . $refused, $refused->to_string, 'the refusal string overload matches to_string');

# A guarded call that dies, or returns nothing, is a local plugin error and does not count.
my $dying = PMG::AIClassifier::Breaker->new('clock' => $clock);
my $died  = $dying->guard(sub { die "simulated local failure\n" });
ok(!$died->ok, 'a dying guarded call is not a success');
is($died->error, 'plugin_error', 'a dying guarded call is a plugin_error');
like($died->error_detail, qr/simulated local failure/, 'the death reason is kept safely');
is($dying->consecutive_failures, 0, 'a local death does not move the counter');
my $nothing = $dying->guard(sub { return undef });
is($nothing->error, 'plugin_error', 'a guarded call with no result is a plugin_error');
is($dying->consecutive_failures, 0, 'a missing result does not move the counter');
my $no_code = $dying->guard('not code');
is($no_code->error, 'plugin_error', 'guard without a code reference is a plugin_error');
is($dying->state, 'closed', 'local plugin errors leave the circuit closed');

# classify() needs a usable client and never dies without one.
my $no_client = $dying->classify('payload' => 'test');
is($no_client->error, 'plugin_error', 'classify without a client is a plugin_error');
is($dying->state, 'closed', 'a missing client does not open the circuit');

# A local error during a half-open probe must not wedge the breaker: the probe is released and
# the next call may probe again.
{
    my $local_now = $NOW;
    my $recovering = PMG::AIClassifier::Breaker->new('clock' => $clock, 'failure_threshold' => 1);

    $recovering->record_failure('category' => 'timeout');
    is($recovering->state, 'open', 'a one-failure threshold opens the circuit');

    $NOW = $local_now + 300;
    is($recovering->state, 'half_open', 'the cooldown makes the circuit half open');

    my $local = $recovering->guard(sub { die "local plugin fault\n" });
    is($local->error, 'plugin_error', 'the probe ends in a local plugin error');
    is($recovering->consecutive_failures, 1, 'a local plugin error does not add a failure');
    is($recovering->state, 'half_open', 'the released probe leaves the breaker able to probe again');

    my $recovery = $recovering->guard(sub { return success(0.6) });
    ok($recovery->ok, 'the released probe lets the retried call succeed');
    is($recovering->state, 'closed', 'the retried probe closes the circuit');
    is($recovering->consecutive_failures, 0, 'the retried probe resets the counter');
}

# A stub client proves classify() skips the call entirely while the circuit is open.
{
    package BreakerTest::Client;

    # Counts calls and returns whatever outcome the test configured.
    sub new {
        my ($class, $outcome) = @_;
        return bless { 'outcome' => $outcome, 'calls' => 0 }, $class;
    }

    # Records one call, as the real client would.
    sub classify {
        my ($self) = @_;
        $self->{'calls'}++;
        return $self->{'outcome'};
    }

    # Number of classify calls made through this stub.
    sub calls { return $_[0]->{'calls'} }
}

package main;

my $stub_breaker = PMG::AIClassifier::Breaker->new('clock' => $clock, 'failure_threshold' => 2);
my $stub_client  = BreakerTest::Client->new(attempt_failure('unavailable'));

$stub_breaker->classify('client' => $stub_client, 'payload' => 'one');
$stub_breaker->classify('client' => $stub_client, 'payload' => 'two');
is($stub_client->calls, 2, 'the stub client was called for both failing attempts');
is($stub_breaker->state, 'open', 'the stub path opens the breaker');

my $skipped = $stub_breaker->classify('client' => $stub_client, 'payload' => 'three');
is($skipped->error, 'circuit_open', 'classify returns circuit_open while open');
is($stub_client->calls, 2, 'classify makes zero further client calls while open');

# Threshold and cooldown overrides work independently of the frozen defaults.
my $custom = PMG::AIClassifier::Breaker->new('clock' => $clock, 'failure_threshold' => 2, 'cooldown_seconds' => 10);
fail_times($custom, 2, 'timeout');
is($custom->state, 'open', 'a threshold override opens after two failures');
$NOW += 9;
is($custom->state, 'open', 'the custom cooldown is honoured at nine seconds');
$NOW += 1;
is($custom->state, 'half_open', 'the custom cooldown ends at ten seconds');
is($custom->cooldown_seconds, 10, 'the override is reported');

# The process wide instance is stable until reset, and a fork starts from a fresh breaker.
PMG::AIClassifier::Breaker->reset_instance();
my $first = PMG::AIClassifier::Breaker->instance;
isa_ok($first, 'PMG::AIClassifier::Breaker');
is(PMG::AIClassifier::Breaker->instance, $first, 'instance returns the same object');
fail_times($first, 5, 'timeout');
is($first->state, 'open', 'the process wide instance can be opened');

my $fork_pid = fork();
die "cannot fork: $!\n" unless defined $fork_pid;
if ($fork_pid == 0) {
    # The child must not flush the parent's TAP buffer and must report through its exit code.
    my $child = PMG::AIClassifier::Breaker->instance;
    my $ok = $child->is_closed && $child->consecutive_failures == 0 ? 1 : 0;
    $child->record_failure('category' => 'timeout') for 1 .. 3;
    POSIX::_exit($ok ? 0 : 1);
}
waitpid($fork_pid, 0);
is($? >> 8, 0, 'a forked child starts from a fresh closed breaker');
is($first->state, 'open', 'the parent breaker stays open after the fork');
is($first->consecutive_failures, 5, 'a child cannot change the parent counter');

PMG::AIClassifier::Breaker->reset_instance();
my $second = PMG::AIClassifier::Breaker->instance;
isnt($second, $first, 'reset_instance builds a new object');
is($second->state, 'closed', 'the new instance starts closed');
PMG::AIClassifier::Breaker->reset_instance();

# The state line is safe and complete enough for operator logs.
like($custom->to_string, qr/^PMG::AIClassifier::Breaker state=half_open/, 'the state line starts with the class and state');
like($custom->to_string, qr/threshold=2/, 'the state line names the threshold');
like($custom->to_string, qr/cooldown_s=10/, 'the state line names the cooldown');
is($custom->summary, $custom->to_string, 'summary matches to_string');
is('' . $custom, $custom->to_string, 'the breaker string overload matches to_string');

done_testing();
