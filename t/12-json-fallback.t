#!/usr/bin/perl
# Legacy JSON fallback: accepted shapes, percent normalization, subordination to the sentinel,
# and the cases where neither path may produce a verdict.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use PMG::AIClassifier::Sentinel;

# Parses one reply and returns the result object.
sub parse_reply {
    my ($text) = @_;
    return PMG::AIClassifier::Sentinel->parse($text);
}

# Asserts that the legacy JSON path produced the probability.
sub check_json {
    my ($text, $expected, $label) = @_;

    my $result = parse_reply($text);
    ok($result->is_ok, "JSON fallback parsed: $label");
    is($result->probability, $expected, "probability is $expected: $label");
    is($result->source, 'json', "source is json: $label");
    ok($result->from_json, "from_json is true: $label");
    ok(!$result->from_sentinel, "from_sentinel is false: $label");
    return $result;
}

# Asserts that the reply cannot produce a probability and reports the expected error code.
sub check_failure {
    my ($text, $expected_error, $label) = @_;

    my $result = parse_reply($text);
    ok(!$result->is_ok, "no probability: $label");
    is($result->error, $expected_error, "error is $expected_error: $label");
    return $result;
}

# The plain legacy shape: one JSON object with a probability field.
check_json('{"probability": 0.82}', 0.82, 'plain JSON object');
check_json('{"spam": false, "probability": 0.64, "reason": "bulk"}', 0.64, 'JSON object with other keys');
check_json('{"probability": 0}', 0, 'zero probability');
check_json('{"probability": 1}', 1, 'one is the unit ceiling');
check_json('{"probability": 0.007}', 0.007, 'small decimal');

# Percent normalization applies to the fallback too.
check_json('{"probability": 93}', 0.93, 'integer percent in JSON');
check_json('{"probability": 42.5}', 0.425, 'fractional percent in JSON');
check_json('{"probability": 100}', 1, 'hundred percent in JSON');

# Quoted values and alternate quoting appear in real legacy replies.
check_json('{"probability": "0.77"}', 0.77, 'number written as a string');
check_json("{'probability': 0.55}", 0.55, 'single quoted key and value');
check_json('{"Probability": 0.66}', 0.66, 'upper case key');
check_json('{"probability": 0.9,}', 0.9, 'trailing comma after the field');

# A model often wraps the object in prose or a code fence; the field is still found.
check_json(
    "Here is the structured result:\n```json\n{\"probability\": 0.71, \"label\": \"spam\"}\n```\n",
    0.71,
    'fenced JSON inside prose',
);
check_json('Result: {"probability": 0.45} (confidence: medium)', 0.45, 'inline JSON inside prose');
check_json('{"probability": 0.2} and later {"probability": 0.8}', 0.8, 'the last JSON field wins');

# The sentinel is authoritative whenever it appears, whatever the order of the two forms.
my $sentinel_first = parse_reply("SPAM_PROBABILITY: 0.95\n{\"probability\": 0.10}");
ok($sentinel_first->is_ok, 'sentinel first: parsed');
is($sentinel_first->probability, 0.95, 'sentinel first wins over the later JSON field');
is($sentinel_first->source, 'sentinel', 'sentinel first reports the sentinel source');

my $json_first = parse_reply("{\"probability\": 0.10}\nSPAM_PROBABILITY: 0.95");
ok($json_first->is_ok, 'sentinel last: parsed');
is($json_first->probability, 0.95, 'sentinel last wins over the earlier JSON field');
is($json_first->source, 'sentinel', 'sentinel last reports the sentinel source');

# A sentinel that fails its range check does not fall through to a valid JSON field: the model
# answered with the contracted form, so that answer is the verdict.
my $range = check_failure(
    'SPAM_PROBABILITY: 150 {"probability": 0.4}',
    'out_of_range',
    'out of range sentinel does not fall back to JSON',
);
like($range->error_detail, qr/above 100/, 'range failure detail explains the ceiling');

# A negative value is rejected rather than silently flipped into a positive probability.
check_failure('{"probability": -0.5}', 'out_of_range', 'negative JSON value');
check_failure('{"probability": 140}', 'out_of_range', 'JSON value above the percent ceiling');

# The fallback must not fire on prose or on shapes a legacy reply never uses.
check_failure('The probability of this message being spam is very high.', 'no_probability', 'prose mention of probability');
check_failure('probability: 0.9', 'no_probability', 'unquoted key is not a legacy field');
check_failure('probability=0.9', 'no_probability', 'unquoted key with equals sign');
check_failure('{"probability": "high"}', 'no_probability', 'non numeric JSON value');
check_failure('{"probability": null}', 'no_probability', 'null JSON value');
check_failure('{"spam": true}', 'no_probability', 'JSON object without a probability field');
check_failure('{}', 'no_probability', 'empty JSON object');
check_failure('The JSON reply was truncated: {"probabi', 'no_probability', 'truncated JSON before the value');

# Diagnostics for the fallback path: raw value, matched excerpt and log rendering.
my $diagnostic = parse_reply("Verdict follows.\n{\"probability\": 88}\n");
is($diagnostic->raw_value, '88', 'raw JSON value is preserved');
is($diagnostic->matched_text, '"probability": 88', 'matched excerpt is the JSON field');
like($diagnostic->to_string, qr/source=json/, 'rendering names the JSON source');
like($diagnostic->to_string, qr/raw=88/, 'rendering carries the raw value');
unlike($diagnostic->to_string, qr/Verdict follows/, 'rendering does not echo the reply body');
is(
    $diagnostic->explanation,
    "Verdict follows.\n{\"probability\": 88}",
    'the legacy JSON explanation is the trimmed reply text',
);
is($diagnostic->probability, 0.88, 'the legacy JSON probability is unchanged');

done_testing();
