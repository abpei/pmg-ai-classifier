#!/usr/bin/perl
# Sentinel parsing: the frozen label pattern, case and separator variants, last match wins,
# percent normalization, range rejection and every fail-open error state.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use PMG::AIClassifier::Sentinel;

# A reply object whose stringification dies, to prove the parser contains a hostile value.
package HostileReply;
use overload '""' => sub { die "hostile reply\nsecond line\n" }, fallback => 1;
sub new { return bless {}, shift }

package main;

# Parses one reply and returns the result object.
sub parse_reply {
    my ($text) = @_;
    return PMG::AIClassifier::Sentinel->parse($text);
}

# Asserts that one reply yields one probability from the sentinel path.
sub check_sentinel {
    my ($text, $expected, $label) = @_;

    my $result = parse_reply($text);
    ok($result->is_ok, "sentinel parsed: $label");
    is($result->probability, $expected, "probability is $expected: $label");
    is($result->source, 'sentinel', "source is the sentinel: $label");
    ok($result->from_sentinel, "from_sentinel is true: $label");
    ok(!$result->from_json, "from_json is false: $label");
    return $result;
}

# Asserts that one reply cannot produce a probability and reports the expected error code.
sub check_failure {
    my ($text, $expected_error, $label) = @_;

    my $result = parse_reply($text);
    ok(!$result->is_ok, "no probability: $label");
    is($result->probability, undef, "probability is undef: $label");
    is($result->source, undef, "source is undef: $label");
    is($result->error, $expected_error, "error is $expected_error: $label");
    is($result->error_category, 'unusable_response', "failures map to unusable_response: $label");
    return $result;
}

# The pattern accessor must expose the frozen expression verbatim, so docs and code cannot drift.
is(
    PMG::AIClassifier::Sentinel->pattern,
    'spam[\s_]*probability[\s_:]*([0-9]+(?:\.[0-9]+)?)',
    'exposed pattern is the frozen sentinel expression',
);
like(
    PMG::AIClassifier::Sentinel->alias_pattern,
    qr/^spam\[\\s_\]\*probability/,
    'exposed alias pattern is anchored on the same frozen label',
);
like(
    PMG::AIClassifier::Sentinel->json_pattern,
    qr/probability/,
    'exposed JSON pattern names the probability key',
);

# Case variants: the label is matched case insensitively.
check_sentinel('SPAM_PROBABILITY: 0.5',   0.5, 'upper case with underscore');
check_sentinel('spam probability: 0.5',   0.5, 'lower case with space');
check_sentinel('spam_probability: 0.5',   0.5, 'lower case with underscore');
check_sentinel('Spam Probability: 0.5',   0.5, 'mixed case with space');
check_sentinel('Spam_Probability: 0.5',   0.5, 'mixed case with underscore');
check_sentinel("spam\tprobability: 0.5",  0.5, 'tab inside the label');
check_sentinel('SPAM PROBABILITY: 0.5',   0.5, 'upper case with space');

# Separator variants: colon, no space, space, tab, underscore and the accepted equals alias.
check_sentinel('SPAM_PROBABILITY:0.5',    0.5, 'colon without a space');
check_sentinel('SPAM_PROBABILITY: 0.5',   0.5, 'colon with a space');
check_sentinel('SPAM_PROBABILITY 0.5',    0.5, 'space separator');
check_sentinel("SPAM_PROBABILITY\t0.5",   0.5, 'tab separator');
check_sentinel('SPAM_PROBABILITY_0.5',    0.5, 'underscore separator');
check_sentinel('SPAM_PROBABILITY = 0.5',  0.5, 'equals separator with spaces');
check_sentinel('SPAM_PROBABILITY=0.5',    0.5, 'equals separator without spaces');
check_sentinel('SPAM_PROBABILITY:_ 0.5',  0.5, 'mixed separator characters');

# Regression: the equals-sign alias is part of the documented protocol and must keep parsing even
# when it is the only separator in a reasoning-heavy reply.
my $equals_alias = check_sentinel(
    "The sender looks automated.\nSPAM_PROBABILITY = 0.9",
    0.9,
    'equals alias as the only separator',
);
is($equals_alias->matched_text, 'SPAM_PROBABILITY = 0.9', 'the alias match is reported verbatim');

# Regression: the frozen pattern cannot read a comma decimal. It captures the leading integer, so
# "0,95" becomes the valid probability 0 and yields a clean verdict. This is a documented
# limitation, pinned here so a future pattern change is a deliberate decision.
my $comma_decimal = parse_reply('SPAM_PROBABILITY: 0,95');
ok($comma_decimal->is_ok, 'a comma decimal still parses as a number');
is($comma_decimal->probability, 0, 'the comma decimal 0,95 parses as 0, not 0.95');
is($comma_decimal->raw_value, '0', 'only the integer part before the comma is captured');
is($comma_decimal->source, 'sentinel', 'the comma decimal is still the sentinel path');
is($comma_decimal->error, undef, 'the comma decimal is not a parse failure');

# Last match wins: the contract puts the verdict at the end of the reply.
my $three_lines = "First thought.\nSPAM_PROBABILITY: 0.10\nSecond thought.\nSPAM_PROBABILITY: 0.90\n"
    . "Third thought.\nSPAM_PROBABILITY: 0.25\n";
my $last = check_sentinel($three_lines, 0.25, 'three candidate lines');
like($last->matched_text, qr/0\.25/, 'the matched excerpt is the winning line');
unlike($last->matched_text, qr/\n/, 'the matched excerpt is flattened for logging');

my $inline_variants = 'SPAM_PROBABILITY: 0.05 then spam probability: 0.15 and SPAM_PROBABILITY = 0.95';
check_sentinel($inline_variants, 0.95, 'last match across separator variants');

# Percent normalization: values above one and at most one hundred are percentages.
check_sentinel('SPAM_PROBABILITY: 85',    0.85, 'integer percent');
check_sentinel('SPAM_PROBABILITY: 93.5',  0.935, 'fractional percent');
check_sentinel('SPAM_PROBABILITY: 100',   1,    'full percent is exactly one');
check_sentinel('SPAM_PROBABILITY: 42.5',  0.425, 'percent with one decimal');
check_sentinel('SPAM_PROBABILITY: 1',     1,    'one is the upper unit boundary');
check_sentinel('SPAM_PROBABILITY: 1.0',   1,    'one with a decimal is the upper boundary');
check_sentinel('SPAM_PROBABILITY: 1.5',   0.015, 'just above one is treated as a percent');
check_sentinel('SPAM_PROBABILITY: 0',     0,    'zero is a valid probability');
check_sentinel('SPAM_PROBABILITY: 0.0',   0,    'zero with a decimal is valid');
check_sentinel('SPAM_PROBABILITY: 0.007', 0.007, 'small decimal survives unchanged');

# The raw number is kept for diagnostics while the probability is normalized.
my $percent = parse_reply("SPAM_PROBABILITY: 85\n");
is($percent->raw_value, '85', 'raw value is the number as written');
is($percent->probability, 0.85, 'normalized probability is a fraction');

# Range rejection: above one hundred is unusable, never clamped and never guessed at.
for my $bad ('101', '100.5', '999', '1000') {
    my $result = check_failure("SPAM_PROBABILITY: $bad", 'out_of_range', "value $bad is above the percent ceiling");
    like($result->error_detail, qr/above 100/, "detail explains the ceiling for $bad");
}

# No false match on the bare word or on prose that puts words between label and number.
check_failure('probability: 0.9', 'no_probability', 'bare word probability');
check_failure('The probability of spam is high.', 'no_probability', 'probability in prose');
check_failure('spam probability across 12 features', 'no_probability', 'words between the label and a number');
check_failure('I would estimate the spam probability is 0.9', 'no_probability', 'prose with a trailing number');
check_failure('SPAM_PROBABILITY', 'no_probability', 'label with no number');
check_failure('SPAM_PROBABILITY: high', 'no_probability', 'label with a word instead of a number');
check_failure('SPAM_PROBABILITY: .5', 'no_probability', 'a leading decimal point is not a number');
check_failure('spam-probability: 0.95', 'no_probability', 'the defanged form used inside payloads never matches');
check_failure('The reply was cut off before the verdict', 'no_probability', 'reasoning without a verdict');

# Empty inputs are their own error state.
check_failure('', 'empty_response', 'empty reply');
check_failure(undef, 'empty_response', 'undef reply');
check_failure("   \n\t\n", 'empty_response', 'whitespace only reply');
is(parse_reply("  \n")->text_chars, 3, 'text_chars counts the inspected reply');

# The parser must never die, whatever it is handed.
my $hostile_ok = eval { my $r = parse_reply(HostileReply->new); $r->is_ok; 1 };
ok($hostile_ok, 'a reply whose stringification dies is contained');
is($@, '', 'no exception escapes the parser for a hostile reply');
is(parse_reply(HostileReply->new)->error, 'empty_response', 'hostile reply reports an empty reply');

for my $odd (['array ref', [1, 2, 3]], ['hash ref', { content => 'SPAM_PROBABILITY: 0.9' }], ['scalar ref', \'SPAM_PROBABILITY: 0.9']) {
    my ($label, $value) = @{$odd};
    my ($ok, $error);
    {
        local $@;
        $ok = eval { my $r = parse_reply($value); $r->is_ok; 1 };
        $error = $@;
    }
    ok($ok, "no exception for a $label");
    is($error, '', "no exception left behind for a $label");
}

# A reply that is a number or a boolean still parses as text without dying.
ok(eval { parse_reply(0.95)->is_ok; 1 }, 'a numeric reply is stringified safely');

# Explanation extraction: reply prose minus the winning sentinel line, with no parse changes.
my $dedicated = parse_reply("The sender is a parcel lure with a payment deadline.\nSPAM_PROBABILITY: 0.97\n");
is(
    $dedicated->explanation,
    'The sender is a parcel lure with a payment deadline.',
    'explanation removes a dedicated sentinel line and trims trailing whitespace',
);
my $multiline = parse_reply("First signal line.\nSecond signal line.\n\nSPAM_PROBABILITY: 0.40\n");
is(
    $multiline->explanation,
    "First signal line.\nSecond signal line.",
    'a multi-line explanation keeps its prose and drops only the sentinel line',
);
my $inline = parse_reply('The sender is automated. SPAM_PROBABILITY: 0.80');
is(
    $inline->explanation,
    'The sender is automated.',
    'explanation removes only the matched label and number when the sentinel is inline',
);
unlike($inline->explanation, qr/SPAM_PROBABILITY/, 'the inline sentinel label is removed');
my $winning = parse_reply($three_lines);
unlike($winning->explanation, qr/0\.25/, 'explanation omits the winning sentinel line');
is($winning->probability, 0.25, 'explanation extraction does not alter the last-match-wins verdict');
is(parse_reply('nothing useful')->explanation, undef, 'a parse failure has no explanation');
is(parse_reply('')->explanation, undef, 'an empty reply has no explanation');
my $json_explanation = parse_reply("Summary: bulk advertisement.\n{\"probability\": 0.91, \"label\": \"bulk\"}\n\n");
is(
    $json_explanation->explanation,
    "Summary: bulk advertisement.\n{\"probability\": 0.91, \"label\": \"bulk\"}",
    'the legacy JSON path keeps the reply text with trailing whitespace trimmed',
);
is($json_explanation->probability, 0.91, 'the legacy JSON verdict is unchanged by explanation extraction');

# Log rendering: one safe line, no newlines, no body echo beyond the matched excerpt.
my $rendered = parse_reply("Reasoning here.\nSPAM_PROBABILITY: 0.75\n")->to_string;
like($rendered, qr/^PMG::AIClassifier::Sentinel status=ok probability=0\.75 source=sentinel/, 'ok rendering is stable');
unlike($rendered, qr/Reasoning here/, 'rendering does not echo the reply body');
unlike($rendered, qr/\n/, 'rendering is a single line');

my $failure_rendered = parse_reply('nothing useful')->to_string;
like($failure_rendered, qr/status=error error=no_probability/, 'failure rendering names the error code');
is("" . parse_reply('nothing useful'), $failure_rendered, 'string overload renders the summary');

done_testing();
