#!/usr/bin/perl
# HTTP failure taxonomy and containment: every documented error category, unusable reply shapes,
# configuration failure before any traffic, and proof that neither the API key nor the reply body
# ever reaches a result, a log line or a string rendering.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();

use ClientMock;
use PMG::AIClassifier::Client;
use PMG::AIClassifier::Config;
use TestHelper qw(make_temp_dir write_config read_response_fixture);

my $json   = JSON::PP->new->canonical;
my $secret = 'test-key-abc123';

# Builds a real Config object over a temporary file, with the option to override any key.
sub build_config {
    my (%overrides) = @_;

    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        'openrouter_api_key' => $secret,
        %overrides,
    }));

    return PMG::AIClassifier::Config->new(path => $path);
}

# Runs one classification against a canned response body and status, with a deterministic clock.
sub run_case {
    my ($fixture, $code, $message, %opts) = @_;

    my $body  = read_response_fixture($fixture);
    my $agent = ClientMock->new(responder => sub {
        return ClientMock->response($code, $message, $body);
    });

    my @ticks = (500.000, 500.400);
    my %args = (
        'config'     => exists $opts{'config'} ? $opts{'config'} : build_config(),
        'user_agent' => $agent,
        'clock'      => sub { return shift @ticks; },
    );
    $args{'max_response_bytes'} = $opts{'max_response_bytes'} if exists $opts{'max_response_bytes'};

    my $client = PMG::AIClassifier::Client->new(%args);

    return ($client->classify('payload' => '== evidence =='."\n".'subject: test'), $agent);
}

# Every non-success category: one row per documented failure mode.
my @cases = (
    ['rate limited',        'rate-limited.json',      429, 'Too Many Requests',       'rate_limited'],
    ['unauthorized',        'auth-error.json',        401, 'Unauthorized',            'auth_error'],
    ['forbidden',           'empty-body.txt',         403, 'Forbidden',               'auth_error'],
    ['server error',        'server-error.txt',       500, 'Internal Server Error',   'unavailable'],
    ['service unavailable', 'not-json.txt',           503, 'Service Unavailable',     'unavailable'],
    ['bad gateway',         'not-json.txt',           502, 'Bad Gateway',             'unavailable'],
    ['redirect not followed', 'empty-body.txt',       302, 'Found',                   'unavailable'],
    ['read timeout',        'timeout.txt',            500, 'Internal Server Error',   'timeout'],
    ['request timeout',     'empty-body.txt',         408, 'Request Timeout',         'timeout'],
    ['garbage reply',       'garbage.txt',            200, 'OK',                      'unusable_response'],
    ['empty reply',         'empty-body.txt',         200, 'OK',                      'unusable_response'],
    ['html error page',     'not-json.txt',           200, 'OK',                      'unusable_response'],
    ['no choices',          'no-choices.json',        200, 'OK',                      'unusable_response'],
    ['null content',        'null-content.json',      200, 'OK',                      'unusable_response'],
    ['array content',       'success-array-content.json', 200, 'OK',                  'unusable_response'],
    ['truncated json',      'truncated.json',         200, 'OK',                      'unusable_response'],
    ['cut off before verdict', 'cutoff-length.json',  200, 'OK',                      'unusable_response'],
    ['out of range percent', 'success-json-range.json', 200, 'OK',                    'unusable_response'],
);

for my $case (@cases) {
    my ($label, $fixture, $code, $message, $expected) = @{$case};
    my ($result, $agent) = run_case($fixture, $code, $message);

    ok(!$result->ok, "$label is a failure");
    is($result->error, $expected, "$label is categorised as $expected");
    is($result->http_status, $code, "$label records the HTTP status");
    is($result->probability, undef, "$label exposes no probability");
    is($result->source, undef, "$label exposes no verdict source");
    is($result->latency_ms, 400, "$label still records the measured latency");
    is($agent->call_count, 1, "$label made exactly one HTTP call");
    unlike($result->error_detail, qr/\Q$secret\E/, "$label detail never contains the API key");
    unlike($result->to_string, qr/\Q$secret\E/, "$label rendering never contains the API key");
    like($result->to_string, qr/status=error/, "$label rendering reports the error state");
    unlike($result->to_string, qr/\n/, "$label rendering is a single line");
    like($result->to_string, qr/latency_ms=\d+/, "$label rendering carries the latency");
}

# The unavailable category keeps the status visible for an operator.
my ($server) = run_case('server-error.txt', 500, 'Internal Server Error');
like($server->error_detail, qr/HTTP 500/, 'an unavailable detail names the status');
unlike($server->error_detail, qr/upstream connect error/, 'an unavailable detail never echoes the error page');
is($server->http_message, 'Internal Server Error', 'the status message is available for diagnostics');

# A mid-body stall looks like a success to LWP (P0 finding): the truncated body must fail as
# unusable, and the finish reason explains why the verdict never arrived.
my ($stall) = run_case('truncated.json', 200, 'OK');
is($stall->error, 'unusable_response', 'a mid-body stall is unusable, not a timeout');
is($stall->http_status, 200, 'the stall still carries the original 200 status');
my ($cutoff) = run_case('cutoff-length.json', 200, 'OK');
is($cutoff->finish_reason, 'length', 'a token limited reply records its finish reason');
like($cutoff->error_detail, qr/no usable probability/i, 'the cutoff detail explains the missing verdict');

# A reply body over the size cap is refused instead of parsed.
my ($capped) = run_case('success-sentinel.json', 200, 'OK', 'max_response_bytes' => 64);
is($capped->error, 'unusable_response', 'a body over the cap is unusable');
like($capped->error_detail, qr/byte cap/, 'the cap detail explains the size limit');

# A 2xx status outside 200 is still a success when the reply parses.
my ($created) = run_case('success-sentinel.json', 201, 'Created');
ok($created->ok, 'any 2xx status is accepted');
is($created->probability, 0.94, 'a 201 reply parses normally');

# A transport that dies must be contained, and must not leave an exception behind.
my $dying = ClientMock->new('die' => "connection reset by peer\nwhile reading\n");
my @dying_ticks = (700, 700.050);
my $dying_client = PMG::AIClassifier::Client->new(
    'config'     => build_config(),
    'user_agent' => $dying,
    'clock'      => sub { return shift @dying_ticks; },
);
my ($dying_result, $dying_error);
{
    local $@;
    my $ok = eval { $dying_result = $dying_client->classify('payload' => 'x'); 1 };
    $dying_error = $@;
}
ok($dying_error eq '', 'a dying transport raises no exception');
isa_ok($dying_result, 'PMG::AIClassifier::Client::Result');
is($dying_result->error, 'unavailable', 'a dying transport is unavailable');
like($dying_result->error_detail, qr/connection reset by peer/, 'the transport detail is kept');
unlike($dying_result->error_detail, qr/\n/, 'the transport detail is flattened');
is($dying_result->latency_ms, 50, 'the latency is measured even when the transport dies');
is($dying->call_count, 1, 'the dying transport was called once');

# A transport that returns something that is not a response is also contained.
my $not_a_response = ClientMock->new('value' => 'this is not a response');
my $odd_client = PMG::AIClassifier::Client->new('config' => build_config(), 'user_agent' => $not_a_response);
my $odd_result = $odd_client->classify('payload' => 'x');
is($odd_result->error, 'unavailable', 'a non-response return value is unavailable');
like($odd_result->error_detail, qr/HTTP response object/, 'the detail explains the non-response');
is($odd_result->http_status, undef, 'no status is invented for a non-response');

my $undef_agent = ClientMock->new();
my $undef_client = PMG::AIClassifier::Client->new('config' => build_config(), 'user_agent' => $undef_agent);
is($undef_client->classify('payload' => 'x')->error, 'unavailable', 'an undef response is unavailable');

# No configuration at all, and an unusable configuration file: both fail open before any traffic.
my $no_config_agent = ClientMock->new('value' => undef);
my $no_config = PMG::AIClassifier::Client->new('user_agent' => $no_config_agent);
my $no_config_result = $no_config->classify('payload' => 'x');
is($no_config_result->error, 'unavailable', 'a missing configuration object is unavailable');
like($no_config_result->error_detail, qr/no configuration object/, 'the detail names the missing configuration');
is($no_config_agent->call_count, 0, 'no HTTP call is made without a configuration');

my $absent = PMG::AIClassifier::Config->new(path => '/nonexistent/pmg-ai-classifier/config.json');
my ($absent_result, $absent_agent) = run_case('success-sentinel.json', 200, 'OK', 'config' => $absent);
is($absent_result->error, 'unavailable', 'an unusable configuration file is unavailable');
like($absent_result->error_detail, qr/missing_file/, 'the config error category is carried into the detail');
unlike($absent_result->error_detail, qr/\Q$secret\E/, 'the configuration detail never contains a key');
is($absent_agent->call_count, 0, 'no HTTP call is made with an unusable configuration');

# A credential containing whitespace cannot be sent safely and is refused before the call.
my $spacey = build_config('openrouter_api_key' => 'key with space');
my ($spacey_result, $spacey_agent) = run_case('success-sentinel.json', 200, 'OK', 'config' => $spacey);
is($spacey_result->error, 'auth_error', 'a credential with whitespace is an auth error');
like($spacey_result->error_detail, qr/whitespace/, 'the detail explains the credential rule');
unlike($spacey_result->error_detail, qr/key with space/, 'the refused credential is never echoed');
is($spacey_agent->call_count, 0, 'a refused credential makes no HTTP call');

# The result object exposes no reply body content on any failure path.
for my $fixture ('garbage.txt', 'server-error.txt', 'timeout.txt', 'not-json.txt') {
    my ($result) = run_case($fixture, 500, 'Internal Server Error');
    for my $method (qw(error_detail matched_text)) {
        my $value = $result->$method;
        next unless defined $value;
        unlike($value, qr/Bad Gateway|upstream connect|read timeout|I cannot help/, "$method never echoes $fixture");
    }
}

done_testing();
