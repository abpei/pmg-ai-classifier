#!/usr/bin/perl
# Defaults, overrides and type handling for a usable config file.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();
use TestHelper qw(make_temp_dir write_config);

use PMG::AIClassifier::Config;

my $json = JSON::PP->new->canonical;

# A partial config holding only the required key must load and fill every documented default.
my $dir  = make_temp_dir();
my $path = write_config($dir, $json->encode({ openrouter_api_key => 'test-key-partial' }));

my $config = PMG::AIClassifier::Config->new(path => $path);
ok($config->is_available, 'partial config is usable');
is($config->error, undef, 'no error category for a usable config');
ok($config->has_api_key, 'api key present');

is($config->model, 'qwen/qwen4-35b-a3b', 'default model');
is($config->openrouter_url, 'https://openrouter.ai/api/v1/chat/completions', 'default OpenRouter chat completions endpoint');
is($config->timeout_seconds, 8, 'default timeout_seconds is 8');
is($config->max_tokens, 400, 'default max_tokens is 400');
is($config->clean_threshold, 0.10, 'default clean_threshold is 0.10');
is($config->low_threshold, 0.70, 'default low_threshold is 0.70');
is($config->high_threshold, 0.90, 'default high_threshold is 0.90');
is($config->max_body_chars, 3000, 'default max_body_chars is 3000');
is($config->max_header_chars, 200, 'default max_header_chars is 200');
is($config->log_path, '/var/log/pmg-ai-classifier.log', 'default log path matches the frozen decision');
is($config->include_body, 0, 'include_body defaults to false');
is($config->log_explanation, 0, 'log_explanation defaults to false when the key is missing');

# to_string must carry the redacted view of the same values.
like($config->to_string, qr/status=available/, 'available summary line');
like($config->to_string, qr/api_key=set/, 'summary reports the key as set without printing it');
like($config->to_string, qr/clean_threshold=0\.1\b/, 'summary reports the clean threshold');
like("$config", qr/model=qwen\/qwen4-35b-a3b/, 'string overload uses the summary');

# public_config exposes the effective settings and never the credential.
my $public = $config->public_config;
is_deeply(
    [sort keys %{$public}],
    [sort qw(
        openrouter_url model timeout_seconds max_tokens clean_threshold low_threshold high_threshold
        include_body log_explanation max_body_chars max_header_chars log_path
    )],
    'public_config lists exactly the non-secret keys',
);

# A complete config must win over every default and keep its own types.
my $full_dir  = make_temp_dir();
my $full_path = write_config($full_dir, $json->encode({
    openrouter_api_key => 'test-key-full',
    openrouter_url     => 'https://example.invalid/api/v1/chat/completions',
    model              => 'test/model-name',
    timeout_seconds    => 9.5,
    max_tokens         => 1000,
    clean_threshold    => 0.05,
    low_threshold      => 0.55,
    high_threshold     => 0.95,
    include_body       => JSON::PP::true,
    log_explanation    => JSON::PP::true,
    max_body_chars     => 12000,
    max_header_chars   => 512,
    log_path           => '/tmp/pmg-ai-classifier-test.log',
}));

my $full = PMG::AIClassifier::Config->new(path => $full_path);
ok($full->is_available, 'complete config is usable');
is($full->openrouter_url, 'https://example.invalid/api/v1/chat/completions', 'override url');
is($full->model, 'test/model-name', 'override model');
is($full->timeout_seconds, 9.5, 'override timeout_seconds keeps fractional value');
is($full->max_tokens, 1000, 'override max_tokens');
is($full->clean_threshold, 0.05, 'override clean_threshold');
is($full->low_threshold, 0.55, 'override low_threshold');
is($full->high_threshold, 0.95, 'override high_threshold');
is($full->include_body, 1, 'include_body true is normalized to 1');
is($full->log_explanation, 1, 'log_explanation true is normalized to 1');
is($full->max_body_chars, 12000, 'override max_body_chars');
is($full->max_header_chars, 512, 'override max_header_chars');
is($full->log_path, '/tmp/pmg-ai-classifier-test.log', 'override log path');

# Explicit null means "use the default" rather than an error.
my $null_dir  = make_temp_dir();
my $null_path = write_config($null_dir, $json->encode({
    openrouter_api_key => 'test-key-null',
    model              => undef,
    timeout_seconds    => undef,
    clean_threshold    => undef,
    include_body       => undef,
    log_explanation    => undef,
}));

my $null = PMG::AIClassifier::Config->new(path => $null_path);
ok($null->is_available, 'null optional keys fall back to defaults');
is($null->model, 'qwen/qwen4-35b-a3b', 'null model falls back to default');
is($null->timeout_seconds, 8, 'null timeout falls back to default');
is($null->clean_threshold, 0.10, 'null clean_threshold falls back to 0.10');
is($null->include_body, 0, 'null include_body falls back to false');
is($null->log_explanation, 0, 'null log_explanation falls back to false');

# Unknown keys are ignored so an older install can read a newer file.
my $extra_dir  = make_temp_dir();
my $extra_path = write_config($extra_dir, $json->encode({
    openrouter_api_key  => 'test-key-extra',
    something_from_future => { nested => [1, 2, 3] },
}));

my $extra = PMG::AIClassifier::Config->new(path => $extra_path);
ok($extra->is_available, 'unknown keys do not make the config unusable');
is($extra->get('something_from_future'), undef, 'unknown keys are not surfaced');

# String values are trimmed, and boolean 0/1 numbers are accepted for include_body.
my $trim_dir  = make_temp_dir();
my $trim_path = write_config($trim_dir, $json->encode({
    openrouter_api_key => '  test-key-trimmed  ',
    model              => "  test/trimmed-model  ",
    log_path           => "  /tmp/trimmed.log  ",
    include_body       => 1,
    log_explanation    => 1,
}));

my $trimmed = PMG::AIClassifier::Config->new(path => $trim_path);
is($trimmed->model, 'test/trimmed-model', 'model is trimmed');
is($trimmed->log_path, '/tmp/trimmed.log', 'log_path is trimmed');
is($trimmed->api_key, 'test-key-trimmed', 'api key is trimmed');
is($trimmed->include_body, 1, 'numeric 1 enables include_body');
is($trimmed->log_explanation, 1, 'numeric 1 enables log_explanation');

# log_explanation is opt-in: false and true are both accepted, and only true enables it.
my $bool_dir = make_temp_dir();
my $false_path = write_config($bool_dir, $json->encode({
    openrouter_api_key => 'test-key-bool-false',
    log_explanation    => JSON::PP::false,
}));
my $true_path = write_config(make_temp_dir(), $json->encode({
    openrouter_api_key => 'test-key-bool-true',
    log_explanation    => JSON::PP::true,
}));
my $false_config = PMG::AIClassifier::Config->new(path => $false_path);
my $true_config  = PMG::AIClassifier::Config->new(path => $true_path);
ok($false_config->is_available, 'explicit false log_explanation is usable');
is($false_config->log_explanation, 0, 'explicit false log_explanation stays off');
ok($true_config->is_available, 'explicit true log_explanation is usable');
is($true_config->log_explanation, 1, 'explicit true log_explanation turns on');

# Threshold boundaries are inclusive, and an explicit clean_threshold of 0.10 is accepted.
my $edge_dir  = make_temp_dir();
my $edge_path = write_config($edge_dir, $json->encode({
    openrouter_api_key => 'test-key-edge',
    clean_threshold    => 0.10,
    low_threshold      => 0.70,
    high_threshold     => 1,
}));

my $edge = PMG::AIClassifier::Config->new(path => $edge_path);
ok($edge->is_available, 'threshold boundaries and explicit 0.10 clean_threshold are accepted');
is($edge->clean_threshold, 0.10, 'explicit clean_threshold 0.10 accepted');
is($edge->low_threshold, 0.70, 'low_threshold 0.70 accepted');
is($edge->high_threshold, 1, 'high_threshold 1 accepted');

# A zero clean_threshold is a valid probability: nothing can be below it, so no clean symbol fires.
my $zero_dir  = make_temp_dir();
my $zero_path = write_config($zero_dir, $json->encode({
    openrouter_api_key => 'test-key-zero-clean',
    clean_threshold    => 0,
    low_threshold      => 0.70,
    high_threshold     => 1,
}));
my $zero = PMG::AIClassifier::Config->new(path => $zero_path);
ok($zero->is_available, 'clean_threshold 0 is accepted as a probability');
is($zero->clean_threshold, 0, 'clean_threshold 0 is preserved');

done_testing();
