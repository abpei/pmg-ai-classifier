#!/usr/bin/perl
# Failure paths: every bad input must yield a caller-visible unavailable state, never a die.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();
use POSIX ();
use TestHelper qw(
    make_temp_dir write_config read_denied availability_as_runtime
);

use PMG::AIClassifier::Config;

my $json = JSON::PP->new->canonical;

# Missing file: the classic fail-open gate, reported by category.
my $empty_dir = make_temp_dir();
my $missing   = PMG::AIClassifier::Config->new(path => "$empty_dir/config.json");
ok(!$missing->is_available, 'missing file is unavailable');
is($missing->error, 'missing_file', 'missing file category');
is($missing->model, undef, 'missing file yields no model');
is($missing->api_key, undef, 'missing file yields no api key');
like($missing->error_detail, qr/stat/i, 'missing file detail explains the failed stat');

# A path whose parent directory does not exist is also missing, not a crash.
my $no_parent = PMG::AIClassifier::Config->new(path => "$empty_dir/absent/config.json");
ok(!$no_parent->is_available, 'nonexistent parent directory is unavailable');
is($no_parent->error, 'missing_file', 'nonexistent parent reports missing_file');

# An empty file is not valid JSON.
my $blank_dir  = make_temp_dir();
my $blank_path = write_config($blank_dir, '');
my $blank      = PMG::AIClassifier::Config->new(path => $blank_path);
ok(!$blank->is_available, 'empty file is unavailable');
is($blank->error, 'invalid_json', 'empty file reports invalid_json');

# Malformed JSON must not leak the document fragment that the JSON parser quotes in its message.
my $secret = 'sk-or-v1-SECRETFRAGMENTMUSTNOTLEAK';
my $bad_dir  = make_temp_dir();
my $bad_path = write_config($bad_dir, '{"openrouter_api_key": "' . $secret . '", "model": }');
my $bad      = PMG::AIClassifier::Config->new(path => $bad_path);
ok(!$bad->is_available, 'malformed JSON is unavailable');
is($bad->error, 'invalid_json', 'malformed JSON category');
unlike($bad->error_detail, qr/\Q$secret\E/, 'parser detail does not quote the document');
unlike($bad->to_string, qr/\Q$secret\E/, 'summary of a malformed file does not leak the fragment');
like($bad->error_detail, qr/character offset \d+/, 'detail keeps a usable position');

# A JSON document that is not an object cannot carry keys.
my $array_dir  = make_temp_dir();
my $array_path = write_config($array_dir, '[1, 2, 3]');
my $array      = PMG::AIClassifier::Config->new(path => $array_path);
ok(!$array->is_available, 'JSON array is unavailable');
is($array->error, 'invalid_config', 'non-object document reports invalid_config');

# Required key: absent, null, empty and whitespace-only all mean missing_api_key.
for my $case (
    ['absent',   { model => 'test/model' }],
    ['null',     { openrouter_api_key => undef }],
    ['empty',    { openrouter_api_key => '' }],
    ['spaces',   { openrouter_api_key => "   \t " }],
) {
    my ($label, $payload) = @{$case};
    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode($payload));
    my $c    = PMG::AIClassifier::Config->new(path => $path);
    ok(!$c->is_available, "api key $label is unusable");
    is($c->error, 'missing_api_key', "api key $label reports missing_api_key");
}

# A non-scalar API key is a type error, not a missing key.
my $refkey_dir  = make_temp_dir();
my $refkey_path = write_config($refkey_dir, '{"openrouter_api_key": ["nested"]}');
my $refkey      = PMG::AIClassifier::Config->new(path => $refkey_path);
ok(!$refkey->is_available, 'array API key is unavailable');
is($refkey->error, 'invalid_config', 'array API key reports invalid_config');

# Per-key invalid values: same category, detail names the key, values are never echoed.
my $hidden_value = 'sk-or-v1-VALUE-MUST-NOT-APPEAR';
my @invalid_cases = (
    ['model as array',        { model => ['test/model'] },                     qr/model/],
    ['model empty',           { model => '' },                                 qr/model/],
    ['timeout zero',          { timeout_seconds => 0 },                        qr/timeout_seconds/],
    ['timeout negative',      { timeout_seconds => -3 },                       qr/timeout_seconds/],
    ['timeout text',          { timeout_seconds => 'fast' },                   qr/timeout_seconds/],
    ['max_tokens fractional', { max_tokens => 2.5 },                           qr/max_tokens/],
    ['max_tokens zero',       { max_tokens => 0 },                             qr/max_tokens/],
    ['max_body_chars text',   { max_body_chars => 'lots' },                    qr/max_body_chars/],
    ['max_header_chars zero', { max_header_chars => 0 },                       qr/max_header_chars/],
    ['low above one',         { low_threshold => 1.5 },                        qr/low_threshold/],
    ['high below zero',       { high_threshold => -0.1 },                      qr/high_threshold/],
    ['threshold text',        { low_threshold => 'high' },                     qr/low_threshold/],
    ['clean above one',       { clean_threshold => 1.5 },                      qr/clean_threshold/],
    ['clean below zero',      { clean_threshold => -0.1 },                     qr/clean_threshold/],
    ['clean garbage',         { clean_threshold => 'garbage' },                qr/clean_threshold/],
    ['clean array',           { clean_threshold => [0.1] },                    qr/clean_threshold/],
    ['url not http',          { openrouter_url => 'ftp://example.invalid/x' }, qr/openrouter_url/],
    ['url empty',             { openrouter_url => '' },                        qr/openrouter_url/],
    ['log_path empty',        { log_path => '' },                              qr/log_path/],
    ['include_body text',     { include_body => 'yes' },                       qr/include_body/],
    ['include_body two',      { include_body => 2 },                           qr/include_body/],
    ['include_body array',    { include_body => [JSON::PP::true] },            qr/include_body/],
    ['include_body object',   { include_body => { value => 1 } },              qr/include_body/],
    ['log_explanation text',  { log_explanation => 'yes' },                    qr/log_explanation/],
    ['log_explanation two',   { log_explanation => 2 },                        qr/log_explanation/],
    ['log_explanation array', { log_explanation => [JSON::PP::true] },         qr/log_explanation/],
    ['log_explanation object', { log_explanation => { value => 1 } },          qr/log_explanation/],
    ['model object',          { model => { name => 'test/model' } },           qr/model/],
);

for my $case (@invalid_cases) {
    my ($label, $overrides, $key_re) = @{$case};
    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        openrouter_api_key => $hidden_value,
        log_path           => '/tmp/pmg-ai-test.log',
        %{$overrides},
    }));
    my $c = PMG::AIClassifier::Config->new(path => $path);

    ok(!$c->is_available, "invalid value rejected: $label");
    is($c->error, 'invalid_config', "invalid value category: $label");
    like($c->error_detail, $key_re, "detail names the offending key: $label");
    unlike($c->error_detail, qr/\Q$hidden_value\E/, "detail does not echo the API key: $label");
    is($c->get('model'), undef, "no values are exposed: $label");
}

# Threshold ordering is a cross-field rule.
my $order_dir  = make_temp_dir();
my $order_path = write_config($order_dir, $json->encode({
    openrouter_api_key => $hidden_value,
    low_threshold      => 0.95,
    high_threshold     => 0.50,
}));
my $order = PMG::AIClassifier::Config->new(path => $order_path);
ok(!$order->is_available, 'low_threshold above high_threshold is rejected');
is($order->error, 'invalid_config', 'threshold ordering reports invalid_config');
like($order->error_detail, qr/low_threshold must not exceed high_threshold/, 'ordering detail is explicit');

# clean_threshold must be strictly less than low_threshold: equal and above are both rejected.
for my $case (
    ['equal to low',  0.70, 0.70, qr/clean_threshold must be less than low_threshold/],
    ['above low',     0.80, 0.70, qr/clean_threshold must be less than low_threshold/],
    ['equal zero',    0.00, 0.00, qr/clean_threshold must be less than low_threshold/],
) {
    my ($label, $clean, $low, $detail_re) = @{$case};
    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        openrouter_api_key => $hidden_value,
        clean_threshold    => $clean,
        low_threshold      => $low,
        high_threshold     => 0.90,
    }));
    my $c = PMG::AIClassifier::Config->new(path => $path);

    ok(!$c->is_available, "clean_threshold $label is rejected");
    is($c->error, 'invalid_config', "clean_threshold $label reports invalid_config");
    like($c->error_detail, $detail_re, "clean_threshold $label detail is explicit");
    unlike($c->error_detail, qr/\Q$hidden_value\E/, "clean_threshold $label detail does not echo the key");
    is($c->clean_threshold, undef, "clean_threshold $label exposes no value");
}

# A directory, a device or a FIFO at the config path is refused instead of being opened, because
# opening a FIFO or a device there could block the mail filter.
my $dir_as_path = PMG::AIClassifier::Config->new(path => $empty_dir);
ok(!$dir_as_path->is_available, 'directory path is unavailable');
is($dir_as_path->error, 'invalid_config', 'directory path reports invalid_config');
like($dir_as_path->error_detail, qr/not a regular file/, 'directory detail explains the file type rule');

if (-c '/dev/null') {
    my $device = PMG::AIClassifier::Config->new(path => '/dev/null');
    ok(!$device->is_available, 'character device path is unavailable');
    is($device->error, 'invalid_config', 'character device reports invalid_config');
}

my $fifo_dir  = make_temp_dir();
my $fifo_path = "$fifo_dir/config.json";
if (POSIX::mkfifo($fifo_path, 0600) == 0) {
    my $fifo = PMG::AIClassifier::Config->new(path => $fifo_path);
    ok(!$fifo->is_available, 'FIFO path is unavailable without blocking');
    is($fifo->error, 'invalid_config', 'FIFO reports invalid_config');
    like($fifo->error_detail, qr/not a regular file/, 'FIFO detail explains the file type rule');
}
else {
    diag('mkfifo unavailable, FIFO guard not exercised');
}

# A mode 000 file is unreadable for the runtime identity even though root could read it.
my $locked_dir  = make_temp_dir();
my $locked_path = write_config($locked_dir, $json->encode({ openrouter_api_key => 'test-key-locked' }));
chmod 0000, $locked_path;

my $denied = read_denied($locked_path);
if (!defined $denied) {
    diag('mode 000 probe needs the pmg-smtp-filter identity; install it to exercise this case');
}
else {
    is($denied, 1, 'mode 000 file is unreadable to the runtime identity');
    my $runtime = availability_as_runtime($locked_path);
    is($runtime, 'unavailable:unreadable_file', 'mode 000 file yields unavailability for the runtime identity');
}
chmod 0644, $locked_path;

# An absurdly large file is refused instead of slurped.
my $big_dir  = make_temp_dir();
my $big_path = write_config($big_dir, '{"openrouter_api_key": "test-key-big", "pad": "' . ('a' x 1_100_000) . '"}');
my $big      = PMG::AIClassifier::Config->new(path => $big_path);
ok(!$big->is_available, 'oversized config is unavailable');
is($big->error, 'invalid_config', 'oversized config reports invalid_config');
like($big->error_detail, qr/larger than/, 'oversized detail explains the size limit');

# The reader must never die, whatever the path looks like.
my $weird_index = 0;
for my $weird (undef, '', '/dev/null/x', "/tmp/pmg-ai-\n-newline/config.json") {
    $weird_index++;
    my ($ok, $error);
    {
        local $@;
        $ok = eval {
            my $c = PMG::AIClassifier::Config->new(path => $weird);
            my $rendered = $c->to_string;
            my $available = $c->is_available;
            1;
        };
        $error = $@;
    }
    ok($ok, "construction and rendering never die for hostile path $weird_index");
    is($error, '', "no exception left behind for hostile path $weird_index");
}

# A broken file that is then corrected becomes usable on the next access, no restart needed.
my $recover_dir  = make_temp_dir();
my $recover_path = write_config($recover_dir, '{"openrouter_api_key": }');
my $recover      = PMG::AIClassifier::Config->new(path => $recover_path);
ok(!$recover->is_available, 'broken config starts unavailable');
my $now = time();
write_config($recover_dir, $json->encode({ openrouter_api_key => 'test-key-recovered' }));
utime $now + 10, $now + 10, $recover_path;
ok($recover->is_available, 'corrected config is picked up without a new object');
is($recover->model, 'qwen/qwen4-35b-a3b', 'corrected config exposes defaults again');

done_testing();
