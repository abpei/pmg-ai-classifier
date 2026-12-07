#!/usr/bin/perl
# Circuit breaker integration with the real client: mock user agent request counts, the frozen
# request path while open, half-open recovery, reopened failures and the pre-flight policy.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();

use ClientMock;
use PMG::AIClassifier::Breaker;
use PMG::AIClassifier::Client;
use PMG::AIClassifier::Config;
use TestHelper qw(make_temp_dir write_config read_response_fixture);

# A client whose internal classification step dies, so classify() builds its last-resort
# unavailable result. This models a defect inside the client, not a failed API attempt.
{
    package DyingClient;

    our @ISA = ('PMG::AIClassifier::Client');

    sub _classify {
        die "internal classifier failure\n";
    }
}

package main;

my $json = JSON::PP->new->canonical;

# Builds a real Config object over a temporary file. Overrides are merged over the API key.
sub build_config {
    my (%overrides) = @_;

    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        'openrouter_api_key' => 'test-key-abc123',
        %overrides,
    }));

    return PMG::AIClassifier::Config->new(path => $path);
}

# A controllable clock shared by the client (latency measurement) and the breaker (cooldown).
my $NOW   = 5_000;
my $clock = sub { return $NOW };

# The mock reply mode: fail answers 503, ok answers a sentinel success, deny answers 401.
my $mode = 'fail';

my $agent = ClientMock->new(responder => sub {
    return ClientMock->response(503, 'Service Unavailable', read_response_fixture('server-error.txt'))
        if $mode eq 'fail';
    return ClientMock->response(401, 'Unauthorized', read_response_fixture('auth-error.json'))
        if $mode eq 'deny';
    return ClientMock->response(200, 'OK', read_response_fixture('success-sentinel.json'));
});

# Builds one client over the shared mock agent and clock.
sub build_client {
    my (%args) = @_;

    my $config = defined $args{'config'} ? $args{'config'} : build_config();

    return PMG::AIClassifier::Client->new(
        'config'     => $config,
        'user_agent' => $agent,
        'clock'      => $clock,
    );
}

# One classification through the breaker, with a fixed payload.
sub classify_once {
    my ($breaker, $client) = @_;
    return $breaker->classify('client' => $client, 'payload' => "== evidence ==\nsubject: integration probe");
}

# Runs N failing classifications through a breaker and returns the last result.
sub fail_times {
    my ($breaker, $client, $count) = @_;

    my $result;
    $result = classify_once($breaker, $client) for 1 .. $count;
    return $result;
}

# Builds a fresh breaker with the frozen defaults over the shared clock.
sub build_breaker {
    return PMG::AIClassifier::Breaker->new('clock' => $clock);
}

my $client  = build_client();
my $breaker = build_breaker();

# Four failing calls keep the circuit closed and keep sending traffic.
$mode = 'fail';
my $first_failure = classify_once($breaker, $client);
isa_ok($first_failure, 'PMG::AIClassifier::Client::Result');
ok(!$first_failure->ok, 'a 503 reply is not a success');
is($first_failure->error, 'unavailable', 'the 503 reply is classified as unavailable');
ok(defined $first_failure->latency_ms, 'a genuine attempt records latency');
is($first_failure->transport_attempted, 1, 'a real HTTP attempt is marked as transport attempted');

fail_times($breaker, $client, 3);
is($agent->call_count, 4, 'four failing calls reached the HTTP layer');
is($breaker->state, 'closed', 'four failures leave the breaker closed');
is($breaker->consecutive_failures, 4, 'four failures are counted');

# The fifth failure opens the circuit.
my $fifth = classify_once($breaker, $client);
is($fifth->error, 'unavailable', 'the fifth call still returns the real category');
is($agent->call_count, 5, 'the fifth call reached the HTTP layer');
is($breaker->state, 'open', 'the fifth failure opens the breaker');
is($breaker->last_error, 'unavailable', 'the breaker keeps the last category');

# Every call during the cooldown is refused without touching the client or the network.
for my $attempt (1 .. 3) {
    my $refused = classify_once($breaker, $client);
    isa_ok($refused, 'PMG::AIClassifier::Breaker::Result');
    is($refused->error, 'circuit_open', "refused call $attempt reports circuit_open");
    ok($refused->is_circuit_open, "refused call $attempt is marked as a circuit refusal");
    is($refused->latency_ms, 0, "refused call $attempt records no latency");
    is($refused->probability, undef, "refused call $attempt carries no probability");
    like($refused->error_detail, qr/5 consecutive failures/, "refused call $attempt names the failure count");
    is($refused->retry_after_seconds, 300, "refused call $attempt reports the full cooldown");
    is($refused->http_status, undef, "refused call $attempt has no HTTP status");
}
is($agent->call_count, 5, 'zero HTTP calls were made during the cooldown');

# One second before the cooldown ends the refusal still holds.
$NOW += 299;
my $late = classify_once($breaker, $client);
is($late->error, 'circuit_open', 'a call 299 seconds into the cooldown is refused');
is($late->retry_after_seconds, 1, 'one second of cooldown remains');
is($agent->call_count, 5, 'the late refusal sent no traffic');

# At 300 seconds exactly one probe is allowed, and its success closes the circuit.
$NOW += 1;
is($breaker->state, 'half_open', 'the breaker is half open at the cooldown boundary');
$mode = 'ok';
my $probe = classify_once($breaker, $client);
ok($probe->ok, 'the half-open probe succeeds');
isa_ok($probe, 'PMG::AIClassifier::Client::Result');
is($probe->probability, 0.94, 'the probe returns the parsed probability');
is($agent->call_count, 6, 'the probe made exactly one HTTP call');
is($breaker->state, 'closed', 'a successful probe closes the circuit');
is($breaker->consecutive_failures, 0, 'a successful probe resets the counter');

# After closing, calls flow normally again.
my $after = classify_once($breaker, $client);
ok($after->ok, 'calls succeed after the circuit closes');
is($agent->call_count, 7, 'the call after recovery reached the HTTP layer');

# Reopen, then a failed probe must reopen with a fresh cooldown.
$mode = 'fail';
fail_times($breaker, $client, 5);
is($breaker->state, 'open', 'five more failures reopen the circuit');
is($agent->call_count, 12, 'the reopen took five more HTTP calls');

$NOW += 300;
is($breaker->state, 'half_open', 'the second cooldown ends after 300 seconds');
my $failed_probe = classify_once($breaker, $client);
is($failed_probe->error, 'unavailable', 'the failed probe returns the real category');
is($breaker->state, 'open', 'a failed probe reopens the circuit');
is($agent->call_count, 13, 'the failed probe made exactly one HTTP call');

my $blocked = classify_once($breaker, $client);
is($blocked->error, 'circuit_open', 'the circuit is refused again after a failed probe');
is($blocked->retry_after_seconds, 300, 'the failed probe restarted the full cooldown');
is($agent->call_count, 13, 'the refusal after a failed probe sent no traffic');

# A mid-stream success resets the counter: four failures, one success, four failures stay closed.
my $resetting = build_breaker();
$mode = 'fail';
fail_times($resetting, $client, 4);
$mode = 'ok';
my $reset_call = classify_once($resetting, $client);
ok($reset_call->ok, 'the mid-stream success is parsed');
is($resetting->consecutive_failures, 0, 'the mid-stream success resets the counter');

$mode = 'fail';
fail_times($resetting, $client, 4);
is($resetting->state, 'closed', 'four failures after a reset stay closed');
is($resetting->consecutive_failures, 4, 'the counter restarted from zero');
classify_once($resetting, $client);
is($resetting->state, 'open', 'the fifth failure after a reset opens the breaker');

# An HTTP 401 is a genuine attempt with an HTTP status, so it counts.
my $denied = build_breaker();
$mode = 'deny';
my $denied_result = fail_times($denied, $client, 5);
is($denied_result->error, 'auth_error', 'a 401 reply is classified as auth_error');
is($denied->state, 'open', 'five authentication failures open the breaker');

# An unusable configuration fails before any traffic and never opens the circuit.
{
    my $missing_dir = make_temp_dir();
    my $missing     = PMG::AIClassifier::Config->new(path => "$missing_dir/absent.json");
    ok($missing->is_unavailable, 'the missing config is unavailable');

    my $preflight_client  = build_client('config' => $missing);
    my $preflight_breaker = build_breaker();
    my $calls_before      = $agent->call_count;

    my $last;
    $last = classify_once($preflight_breaker, $preflight_client) for 1 .. 6;

    ok(!$last->ok, 'a call with an unavailable config fails');
    is($last->error, 'unavailable', 'the category is unavailable');
    like($last->error_detail, qr/configuration unavailable: missing_file/, 'the config category is preserved in the detail');
    is($preflight_breaker->consecutive_failures, 0, 'six pre-flight failures leave the counter at zero');
    is($preflight_breaker->state, 'closed', 'a broken configuration never opens the circuit');
    is($agent->call_count, $calls_before, 'no HTTP traffic was sent for an unusable configuration');
}

# A credential containing whitespace is refused before traffic and never counts either.
{
    my $unsafe_key        = build_config('openrouter_api_key' => 'key with spaces');
    my $unsafe_client     = build_client('config' => $unsafe_key);
    my $unsafe_breaker    = build_breaker();
    my $calls_before      = $agent->call_count;

    my $last;
    $last = classify_once($unsafe_breaker, $unsafe_client) for 1 .. 6;

    ok(!$last->ok, 'a whitespace credential fails before traffic');
    is($last->error, 'auth_error', 'the unsafe credential is an auth_error');
    is($unsafe_breaker->consecutive_failures, 0, 'unsafe credential failures do not count');
    is($unsafe_breaker->state, 'closed', 'an unsafe credential never opens the circuit');
    is($agent->call_count, $calls_before, 'no HTTP traffic was sent with an unsafe credential');
}

# An internal client failure builds a last-resort unavailable result with transport_attempted false,
# so it must not open the circuit even though it carries latency 0.
{
    my $dying_client      = DyingClient->new('config' => build_config(), 'user_agent' => $agent, 'clock' => $clock);
    my $internal_breaker  = build_breaker();
    my $calls_before      = $agent->call_count;

    my $last;
    $last = classify_once($internal_breaker, $dying_client) for 1 .. 6;

    ok(!$last->ok, 'an internal client failure is not a success');
    is($last->error, 'unavailable', 'the internal failure uses the unavailable category');
    like($last->error_detail, qr/classifier error: internal classifier failure/, 'the internal detail is preserved');
    is($last->latency_ms, 0, 'the internal failure records no latency');
    is($last->transport_attempted, 0, 'the internal failure never reached the transport');
    is($internal_breaker->consecutive_failures, 0, 'six internal failures leave the counter at zero');
    is($internal_breaker->state, 'closed', 'an internal client failure never opens the circuit');
    is($agent->call_count, $calls_before, 'no HTTP traffic was sent for an internal client failure');
}

# The refusal result is safe to log and never carries the credential or a reply body.
my $safe_line = $blocked->to_string;
is("" . $blocked, $safe_line, 'the refusal string overload matches to_string');
unlike($safe_line, qr/test-key-abc123/, 'the refusal line carries no credential');
unlike($safe_line, qr/SPAM_PROBABILITY/, 'the refusal line carries no reply text');

done_testing();
