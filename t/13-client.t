#!/usr/bin/perl
# OpenRouter client success paths: request shape, configuration and evidence integration, the
# sentinel contract in the system prompt, user agent construction and measured latency.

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
use PMG::AIClassifier::Evidence;
use TestHelper qw(make_temp_dir write_config read_fixture read_response_fixture);

my $json = JSON::PP->new->canonical;

# Builds a real Config object over a temporary file, so the client integrates with P1a as it will
# in production. Overrides are merged over the required API key.
sub build_config {
    my (%overrides) = @_;

    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        'openrouter_api_key' => 'test-key-abc123',
        %overrides,
    }));

    return PMG::AIClassifier::Config->new(path => $path);
}

# Builds a mock user agent that answers with one fixture body and a fixed status.
sub fixture_agent {
    my ($fixture, $code, $message) = @_;

    my $body = read_response_fixture($fixture);

    return ClientMock->new(responder => sub {
        return ClientMock->response(
            defined $code ? $code : 200,
            defined $message ? $message : 'OK',
            $body,
        );
    });
}

# Returns decoded JSON from a request body.
sub request_json {
    my ($request) = @_;
    return JSON::PP->new->utf8->decode($request->content);
}

# One classification through the client with a fixture reply and an injected clock, so the
# measured latency is deterministic.
sub classify_fixture {
    my ($fixture, %args) = @_;

    my $config = defined $args{'config'} ? $args{'config'} : build_config();
    my $agent  = fixture_agent($fixture);

    my @ticks = (1000.000, 1000.250);
    my $client = PMG::AIClassifier::Client->new(
        'config'     => $config,
        'user_agent' => $agent,
        'clock'      => sub { return shift @ticks; },
    );

    my $payload = exists $args{'payload'} ? $args{'payload'} : '== evidence =='."\n".'subject: test';

    my $result = $client->classify('payload' => $payload);

    return ($result, $agent, $config);
}

# The sentinel fixture: an ordinary classification that ends with the contracted line.
my ($result, $agent, $config) = classify_fixture('success-sentinel.json');

ok($result->ok, 'sentinel reply is a success');
is($result->probability, 0.94, 'sentinel probability is parsed');
is($result->source, 'sentinel', 'sentinel is the verdict source');
like($result->matched_text, qr/0\.94/, 'the matched excerpt is kept for diagnostics');
is(
    $result->explanation,
    'The message asks the reader to confirm a password on a lookalike domain, and the link target does not match the display text.',
    'the reply text before the sentinel line is retained as the explanation',
);
unlike($result->explanation, qr/SPAM_PROBABILITY/, 'the sentinel line is removed from the explanation');
is($result->error, undef, 'a success carries no error category');
is($result->error_detail, undef, 'a success carries no error detail');
is($result->http_status, 200, 'the HTTP status is recorded');
is($result->http_message, 'OK', 'the HTTP status message is recorded');
is($result->finish_reason, 'stop', 'the provider finish reason is recorded');
is($result->latency_ms, 250, 'the measured latency is the injected clock difference');
is($result->model, 'qwen/qwen4-35b-a3b', 'the model is echoed from the configuration');
is($result->response_chars, length(read_response_fixture('success-sentinel.json')), 'the inspected body length is recorded');
is($agent->call_count, 1, 'exactly one HTTP call was made');
isa_ok($result, 'PMG::AIClassifier::Client::Result');
like($result->to_string, qr/^PMG::AIClassifier::Client::Result status=ok probability=0\.94 source=sentinel/, 'the result renders one safe line');
is("" . $result, $result->to_string, 'the string overload renders the same line');

# Bounded probabilities at both ends of the interval.
is((classify_fixture('success-clean.json'))[0]->probability, 0.12, 'a low probability is parsed as written');
is((classify_fixture('success-low.json'))[0]->probability, 0.71, 'a mid probability is parsed as written');
is((classify_fixture('success-percent.json'))[0]->probability, 0.85, 'percent normalization survives the client path');

# The legacy JSON fallback reaches the client too, and still records its own source.
my ($legacy) = classify_fixture('success-json-only.json');
ok($legacy->ok, 'a JSON only reply is a success');
is($legacy->probability, 0.88, 'the JSON probability is parsed');
is($legacy->source, 'json', 'the JSON source is recorded');
is($legacy->explanation, '{"probability": 0.88}', 'the legacy JSON explanation is the reply text');

# A separate reasoning field in the provider message is never read or surfaced.
{
    my $reasoning_marker = 'REASONING-MARKER-2135';
    my $body = $json->encode({
        'id'      => 'gen-synthetic-reasoning',
        'object'  => 'chat.completion',
        'choices' => [{
            'index' => 0,
            'message' => {
                'role'      => 'assistant',
                'content'   => "The message is a routine note.\nSPAM_PROBABILITY: 0.94",
                'reasoning' => "$reasoning_marker chain of thought that must stay hidden",
            },
            'finish_reason' => 'stop',
        }],
    });
    my $reasoning_agent = ClientMock->new(responder => sub {
        return ClientMock->response(200, 'OK', $body);
    });
    my @reasoning_ticks = (1000.000, 1000.250);
    my $reasoning_client = PMG::AIClassifier::Client->new(
        'config'     => build_config(),
        'user_agent' => $reasoning_agent,
        'clock'      => sub { return shift @reasoning_ticks; },
    );
    my $reasoning_result = $reasoning_client->classify('payload' => '== evidence ==');
    ok($reasoning_result->ok, 'a reply carrying a reasoning field still parses');
    is($reasoning_result->probability, 0.94, 'the probability comes from content only');
    is($reasoning_result->explanation, 'The message is a routine note.', 'the explanation comes from content only');
    unlike($reasoning_result->explanation, qr/\Q$reasoning_marker\E/, 'the reasoning field is not part of the explanation');
    unlike($reasoning_result->to_string, qr/\Q$reasoning_marker\E/, 'the reasoning field is never rendered');
}

# The request shape is frozen: endpoint, headers, model, max_tokens and two messages, nothing else.
my $request = $agent->last_request;
isa_ok($request, 'HTTP::Request');
is($request->method, 'POST', 'the request is a POST');
is($request->uri->as_string, 'https://openrouter.ai/api/v1/chat/completions', 'the request targets the configured endpoint');
is($request->header('Content-Type'), 'application/json', 'the request declares JSON');
is($request->header('Accept'), 'application/json', 'the request accepts JSON');
is($request->header('Authorization'), 'Bearer test-key-abc123', 'the key travels in the Authorization header only');

my $body = request_json($request);
is_deeply(
    [sort keys %{$body}],
    ['max_tokens', 'messages', 'model'],
    'the request body carries exactly the frozen three keys',
);
ok(!exists $body->{'response_format'}, 'no response_format parameter is ever sent');
unlike($request->content, qr/response_format/i, 'the encoded body never mentions response_format');
unlike($request->content, qr/"reasoning/i, 'the encoded body never carries a reasoning parameter');
is($body->{'model'}, 'qwen/qwen4-35b-a3b', 'the default model is sent');
is($body->{'max_tokens'}, 400, 'the default max_tokens is sent');
is(scalar @{ $body->{'messages'} }, 2, 'the request carries a system and a user message');
is($body->{'messages'}[0]{'role'}, 'system', 'the first message is the system prompt');
is($body->{'messages'}[1]{'role'}, 'user', 'the second message is the evidence payload');
is($body->{'messages'}[1]{'content'}, '== evidence =='."\n".'subject: test', 'the user message is the evidence payload verbatim');

# The system prompt must end with the sentinel contract and must not ask for JSON mode.
my $prompt = $body->{'messages'}[0]{'content'};
is($prompt, PMG::AIClassifier::Client->system_prompt, 'the system prompt is available as a class method');
like($prompt, qr/SPAM_PROBABILITY: <number between 0 and 1>\s*\z/, 'the system prompt ends with the sentinel line');
like($prompt, qr/untrusted/i, 'the system prompt tells the model the payload is untrusted');
unlike($prompt, qr/response_format|json mode|reasoning effort/i, 'the system prompt asks for no JSON mode or reasoning setting');

# Configuration integration: a custom model, token budget, endpoint and timeout all reach the call.
my $custom = build_config(
    'model'            => 'test/custom-model',
    'max_tokens'       => 128,
    'timeout_seconds'  => 2,
    'openrouter_url'   => 'https://api.example.invalid/v1/chat/completions',
);
my ($custom_result, $custom_agent) = classify_fixture('success-sentinel.json', 'config' => $custom);
ok($custom_result->ok, 'a custom configuration still classifies');
is($custom_result->model, 'test/custom-model', 'the custom model is echoed');

my $custom_body = request_json($custom_agent->last_request);
is($custom_body->{'model'}, 'test/custom-model', 'the custom model is sent');
is($custom_body->{'max_tokens'}, 128, 'the custom max_tokens is sent');
is($custom_agent->last_request->uri->as_string, 'https://api.example.invalid/v1/chat/completions', 'the custom endpoint is used');

# Evidence integration: the payload built by P1b is what the model receives, byte for byte.
my $evidence = PMG::AIClassifier::Evidence->new(
    'message' => read_fixture('plain-simple.eml'),
    'config'  => $custom,
);
my ($evidence_result, $evidence_agent) = classify_fixture('success-sentinel.json', 'config' => $custom, 'payload' => $evidence->payload);
ok($evidence_result->ok, 'an evidence payload classifies');
is(
    request_json($evidence_agent->last_request)->{'messages'}[1]{'content'},
    $evidence->payload,
    'the evidence payload is sent unchanged',
);
like($evidence->payload, qr/subject: Invoice 4711 is ready/, 'the fixture subject reached the payload');
unlike($evidence->payload, qr/alice\@corp\.example\.invalid/, 'the recipient list never reaches the payload');

# A payload full of characters that need JSON escaping survives the round trip.
my $awkward = "quotes \" and \\ backslash\nnewline\ttab and \x{00e9} accent";
my ($awkward_result, $awkward_agent) = classify_fixture('success-sentinel.json', 'payload' => $awkward);
ok($awkward_result->ok, 'an awkward payload still classifies');
is(request_json($awkward_agent->last_request)->{'messages'}[1]{'content'}, $awkward, 'the awkward payload survives encoding');

# An undef payload is still a well formed request.
my ($undef_result, $undef_agent) = classify_fixture('success-sentinel.json', 'payload' => undef);
ok($undef_result->ok, 'an undef payload does not break the call');
is(request_json($undef_agent->last_request)->{'messages'}[1]{'content'}, '', 'an undef payload becomes an empty message');

# The user agent built from the configuration carries the timeout, the agent string and the cap.
my $client = PMG::AIClassifier::Client->new('config' => $custom);
my $default_ua = $client->build_user_agent();
is($default_ua->timeout, 8, 'the default inactivity timeout is eight seconds');
like($default_ua->agent, qr{^pmg-ai-classifier/0\.1}, 'the client identifies itself');
is($default_ua->max_size, 262144, 'the response body cap is applied');

my $custom_ua = $client->build_user_agent(2);
is($custom_ua->timeout, 2, 'the configured timeout reaches the user agent');
is($custom_ua->proxy('http'), undef, 'environment proxy settings are ignored');

# Two calls reuse the client but build a fresh request each time.
my $reuse_agent = fixture_agent('success-sentinel.json');
my @reuse_ticks = (10, 10.010, 20, 20.010);
my $reuse = PMG::AIClassifier::Client->new(
    'config'     => build_config(),
    'user_agent' => $reuse_agent,
    'clock'      => sub { return shift @reuse_ticks; },
);
is($reuse->classify('payload' => 'first')->latency_ms, 10, 'the first call latency is measured');
is($reuse->classify('payload' => 'second')->latency_ms, 10, 'the second call latency is measured');
is($reuse_agent->call_count, 2, 'two calls made two requests');
isnt(
    $reuse_agent->requests()->[0],
    $reuse_agent->requests()->[1],
    'each call builds its own request object',
);

done_testing();
