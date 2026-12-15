#!/usr/bin/perl
# Logger unit tests: the frozen line format, Message-ID sanitization and truncation, verdict
# derivation, fail-open line shape, best-effort writes that never die, and proof that no payload,
# header, reply or API key can reach the log.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();

use PMG::AIClassifier::Logger;
use PMG::AIClassifier::Config;
use TestHelper qw(make_temp_dir write_file write_config);

my $json   = JSON::PP->new->canonical;
my $secret = 'sk-or-v1-0123456789abcdef';

# 2026-12-07T10:15:30Z, the fixed clock used by every exact-format assertion.
my $EPOCH = 1_796_638_530;

# Minimal stand-in for a client or breaker result, so record() is tested without HTTP code.
package LoggerTest::Result;

# Stores the fields the logger inspects.
sub new {
    my ($class, %args) = @_;
    return bless { %args }, $class;
}

# True only for a simulated success.
sub ok { return $_[0]->{'ok'} ? 1 : 0 }

# The simulated probability, if any.
sub probability { return $_[0]->{'probability'} }

# The simulated error category, if any.
sub error { return $_[0]->{'error'} }

# The simulated latency in milliseconds.
sub latency_ms { return $_[0]->{'latency_ms'} }

# The simulated opt-in explanation, or undef.
sub explanation { return $_[0]->{'explanation'} }

# Accessing reasoning must fail loudly: the logger is never allowed to read that field.
sub reasoning { die "the logger must never read the reasoning field\n" }

package main;

# Builds a logger over a temporary file with the fixed clock and an optional real config.
sub logger {
    my (%args) = @_;

    my $dir  = make_temp_dir();
    my $path = defined $args{'path'} ? $args{'path'} : "$dir/classifier.log";

    my %new_args = (
        'path'  => $path,
        'clock' => sub { return $EPOCH },
    );
    $new_args{'config'} = $args{'config'} if exists $args{'config'};
    $new_args{'max_message_id_chars'} = $args{'max_message_id_chars'} if exists $args{'max_message_id_chars'};

    return PMG::AIClassifier::Logger->new(%new_args);
}

# Builds a real config object over a temporary file, used for path, thresholds and secret tests.
sub build_config {
    my (%overrides) = @_;

    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        'openrouter_api_key' => $secret,
        %overrides,
    }));

    return PMG::AIClassifier::Config->new(path => $path);
}

# Reads a whole file as one scalar.
sub slurp {
    my ($path) = @_;

    open(my $fh, '<', $path) or die "cannot read $path: $!";
    local $/;
    my $content = <$fh>;
    close($fh);

    return defined $content ? $content : '';
}

# Returns the non-empty lines of a log file.
sub log_lines {
    my ($path) = @_;
    return grep { length } split /\n/, slurp($path);
}

# Builds a simulated successful classification result with optional extra fields.
sub success_result {
    my ($probability, $latency, %extra) = @_;
    return LoggerTest::Result->new(
        'ok'          => 1,
        'probability' => $probability,
        'latency_ms'  => $latency,
        %extra,
    );
}

# Builds a simulated failed classification result.
sub failure_result {
    my ($category, $latency) = @_;
    return LoggerTest::Result->new(
        'ok'          => 0,
        'error'       => $category,
        'latency_ms'  => $latency,
    );
}

# The module loads and exposes the frozen default path.
use_ok('PMG::AIClassifier::Logger');
is(
    PMG::AIClassifier::Logger->default_path,
    '/var/log/pmg-ai-classifier.log',
    'the default log path matches the frozen decision',
);
is(PMG::AIClassifier::Logger->new->path, '/var/log/pmg-ai-classifier.log', 'a logger without arguments uses the default path');

# Message-ID sanitization: control characters and whitespace can never forge a second line.
my %sanitize_cases = (
    'undef becomes a dash'        => [undef, '-'],
    'empty becomes a dash'        => ['', '-'],
    'spaces become a dash'        => ['   ', '-'],
    'angle brackets are removed'  => ['<abc123@example.invalid>', 'abc123@example.invalid'],
    'a newline is removed'        => ["abc\nDEF", 'abcDEF'],
    'CRLF is removed'             => ["abc\r\nDEF", 'abcDEF'],
    'NUL, BEL and ESC are removed' => ["abc\x00\x07\x1bDEF", 'abcDEF'],
    'a tab is removed'            => ["abc\tDEF", 'abcDEF'],
    'inner spaces are removed'    => [' abc def ', 'abcdef'],
    'the normal form is unchanged' => ['abc=def@example.invalid', 'abc=def@example.invalid'],
    'non-ASCII bytes are removed' => ["caf\x{e9}", 'caf'],
    'a reference becomes a dash'  => [[], '-'],
);

for my $label (sort keys %sanitize_cases) {
    my ($input, $expected) = @{ $sanitize_cases{$label} };
    is(
        PMG::AIClassifier::Logger::sanitize_message_id($input),
        $expected,
        "sanitization: $label",
    );
}

# A 100 character identifier is cut to the frozen 24 characters, never with an ellipsis.
my $long_id = 'abcdefghijklmnopqrstuvwxyz0123456789';
is(
    PMG::AIClassifier::Logger::sanitize_message_id($long_id),
    'abcdefghijklmnopqrstuvwx',
    'a long Message-ID is cut to 24 characters',
);
is(length(PMG::AIClassifier::Logger::sanitize_message_id($long_id)), 24, 'the truncation length is exactly 24');
my $exact_id = 'abcdefghijklmnopqrstuvwx';
is(PMG::AIClassifier::Logger::sanitize_message_id($exact_id), $exact_id, 'an identifier of exactly 24 characters is unchanged');
is(length(PMG::AIClassifier::Logger::sanitize_message_id('a' x 25)), 24, '25 characters are cut to 24');
is(
    PMG::AIClassifier::Logger::sanitize_message_id($long_id, 8),
    'abcdefgh',
    'the truncation length is configurable',
);
is(
    PMG::AIClassifier::Logger::sanitize_message_id("x\nverdict=high error=evil", 24),
    'xverdict=higherror=evil',
    'a newline injection cannot introduce whitespace between fields',
);

# Explanation sanitization: attacker-influenced reply prose must stay one bounded, printable field.
my %explanation_cases = (
    'undef becomes a dash'                    => [undef, '-'],
    'empty becomes a dash'                    => ['', '-'],
    'whitespace becomes a dash'               => [" \t\r\n ", '-'],
    'a newline becomes a space'               => ["first line\nsecond line", 'first line second line'],
    'CRLF becomes a space'                    => ["first\r\nsecond", 'first second'],
    'newline runs collapse to one space'      => ["first\r\r\n\nsecond", 'first second'],
    'C0 controls become spaces'               => ["esc\x00\x07\x1bend", 'esc end'],
    'DEL becomes a space'                     => ["del\x7fend", 'del end'],
    'C1 controls become spaces'               => ["a\x{80}\x{9b}b", 'a b'],
    'Unicode line separators become spaces'   => ["a\x{2028}b\x{2029}c", 'a b c'],
    'format controls become spaces'           => ["a\x{200b}b", 'a b'],
    'surrounding whitespace is trimmed'       => ["  padded text  ", 'padded text'],
    'printable non-ASCII is preserved'        => ["caf\x{e9} note", "caf\x{e9} note"],
    'a reference becomes a dash'              => [[], '-'],
);

for my $label (sort keys %explanation_cases) {
    my ($input, $expected) = @{ $explanation_cases{$label} };
    is(
        PMG::AIClassifier::Logger::sanitize_explanation($input),
        $expected,
        "explanation sanitization: $label",
    );
}

# The explanation cap is 350 characters by default and can be overridden for tests.
my $exact_explanation = 'a' x 350;
is(
    PMG::AIClassifier::Logger::sanitize_explanation($exact_explanation),
    $exact_explanation,
    'an explanation of exactly 350 characters is unchanged',
);
my $long_explanation = PMG::AIClassifier::Logger::sanitize_explanation('b' x 400);
is(length($long_explanation), 350, 'an explanation beyond 350 characters is capped at 350');
is($long_explanation, 'b' x 350, 'the cap keeps the leading 350 characters');
my $wrapped_explanation = PMG::AIClassifier::Logger::sanitize_explanation(('word ' x 100));
cmp_ok(length($wrapped_explanation), '<=', 350, 'the cap also bounds multi-word explanations');
unlike($wrapped_explanation, qr/\s\z/, 'the truncated explanation has no trailing whitespace');
is(
    PMG::AIClassifier::Logger::sanitize_explanation('c' x 10, 4),
    'cccc',
    'the explanation cap length is configurable',
);

# Verdict derivation at and around both frozen thresholds.
my $verdict_logger = logger();
is($verdict_logger->verdict_for('probability' => 0.95), 'high', '0.95 is high');
is($verdict_logger->verdict_for('probability' => 0.90), 'high', 'the high threshold is inclusive');
is($verdict_logger->verdict_for('probability' => 0.8999), 'low', 'just below the high threshold is low');
is($verdict_logger->verdict_for('probability' => 0.70), 'low', 'the low threshold is inclusive');
is($verdict_logger->verdict_for('probability' => 0.6999), 'clean', 'just below the low threshold is clean');
is($verdict_logger->verdict_for('probability' => 0), 'clean', 'zero probability is clean');
is($verdict_logger->verdict_for('probability' => 1), 'high', 'probability one is high');
is($verdict_logger->verdict_for('probability' => undef), 'fail_open', 'no probability fails open');
is($verdict_logger->verdict_for('probability' => 'high'), 'fail_open', 'a non-numeric probability fails open');
is($verdict_logger->verdict_for('probability' => -0.1), 'fail_open', 'a negative probability fails open');
is($verdict_logger->verdict_for('probability' => 1.1), 'fail_open', 'a probability above one fails open');
is($verdict_logger->verdict_for('probability' => 0.85, 'low_threshold' => 0.5, 'high_threshold' => 0.8), 'high', 'explicit thresholds are honoured');
is($verdict_logger->verdict_for('probability' => 0.6, 'low_threshold' => 0.5, 'high_threshold' => 0.8), 'low', 'an explicit low threshold is honoured');
is($verdict_logger->verdict_for('probability' => 0.4, 'low_threshold' => 0.5, 'high_threshold' => 0.8), 'clean', 'an explicit clean band is honoured');
is($verdict_logger->verdict_for('probability' => 0.95, 'low_threshold' => 0.9, 'high_threshold' => 0.5), 'high', 'an inverted threshold pair is repaired');

# The exact line shape for a normal high classification.
my $logger = logger();
my $high_line = $logger->format_line(
    'message_id'  => '<abc123@example.invalid>',
    'verdict'     => 'high',
    'probability' => 0.9412,
    'latency_ms'  => 250,
    'timestamp'   => $EPOCH,
);
is(
    $high_line,
    "2026-12-07T10:15:30Z message_id=abc123\@example.invalid verdict=high probability=0.9412 latency_ms=250\n",
    'a normal high line has the frozen format',
);
is(scalar(split /\n/, $high_line), 1, 'a normal line contains no embedded newline');
like($high_line, qr/\n\z/, 'a normal line ends with exactly one newline');

# The opt-in explanation field is absent by default and byte-identical when disabled.
my $with_hidden_explanation = $logger->format_line(
    'message_id'  => '<abc123@example.invalid>',
    'verdict'     => 'high',
    'probability' => 0.9412,
    'latency_ms'  => 250,
    'timestamp'   => $EPOCH,
    'explanation' => 'this must not appear',
);
is(
    $with_hidden_explanation,
    "2026-12-07T10:15:30Z message_id=abc123\@example.invalid verdict=high probability=0.9412 latency_ms=250\n",
    'a disabled line ignores an explanation argument and keeps the frozen shape',
);
unlike($with_hidden_explanation, qr/explanation=/, 'no explanation field is written when disabled');

my $false_config_logger = logger('config' => build_config('log_explanation' => JSON::PP::false));
is(
    $false_config_logger->format_line(
        'message_id'  => 'abc123@example.invalid',
        'verdict'     => 'high',
        'probability' => 0.9412,
        'latency_ms'  => 250,
        'timestamp'   => $EPOCH,
        'explanation' => 'hidden by explicit false',
    ),
    "2026-12-07T10:15:30Z message_id=abc123\@example.invalid verdict=high probability=0.9412 latency_ms=250\n",
    'an explicit false config keeps the frozen line shape',
);

# When enabled, the explanation is appended after sanitization and stays on one physical line.
my $enabled_logger = logger('config' => build_config('log_explanation' => JSON::PP::true));
my $adversarial_line = $enabled_logger->format_line(
    'message_id'  => 'adv1',
    'verdict'     => 'low',
    'probability' => 0.86,
    'latency_ms'  => 7,
    'timestamp'   => $EPOCH,
    'explanation' => "Claim one.\nFORGED SECOND LINE\r\n\x00\x1b tail ",
);
is(
    $adversarial_line,
    "2026-12-07T10:15:30Z message_id=adv1 verdict=low probability=0.8600 latency_ms=7 explanation=Claim one. FORGED SECOND LINE tail\n",
    'an enabled line carries the sanitized explanation as the trailing field',
);
is(scalar(split /\n/, $adversarial_line), 1, 'adversarial explanation content cannot add a physical line');
my $adversarial_body = $adversarial_line;
chomp($adversarial_body);
unlike($adversarial_body, qr/[\x00-\x1f\x7f]/, 'the enabled line contains no control characters');
unlike($adversarial_line, qr/FORGED SECOND LINE\r?\n/, 'an injection newline is replaced rather than preserved');

# Empty, missing and over-long explanations are bounded and rendered safely.
like(
    $enabled_logger->format_line('message_id' => 'e1', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => $EPOCH, 'explanation' => ''),
    qr/ explanation=-\n\z/,
    'an empty explanation becomes a dash when enabled',
);
like(
    $enabled_logger->format_line('message_id' => 'e2', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => $EPOCH),
    qr/ explanation=-\n\z/,
    'a missing explanation becomes a dash when enabled',
);
my $capped_line = $enabled_logger->format_line(
    'message_id'  => 'e3',
    'verdict'     => 'clean',
    'probability' => 0.1,
    'latency_ms'  => 1,
    'timestamp'   => $EPOCH,
    'explanation' => ('x' x 400),
);
like($capped_line, qr/ explanation=x{350}\n\z/, 'an over-long explanation is capped at 350 characters on the line');

# The low and clean shapes carry a probability and no error.
my $low_line = $logger->format_line('message_id' => 'm1', 'verdict' => 'low', 'probability' => 0.75, 'latency_ms' => 42, 'timestamp' => $EPOCH);
is($low_line, "2026-12-07T10:15:30Z message_id=m1 verdict=low probability=0.7500 latency_ms=42\n", 'a low line is formatted');
my $clean_line = $logger->format_line('message_id' => 'm2', 'verdict' => 'clean', 'probability' => 0.12, 'latency_ms' => 7, 'timestamp' => $EPOCH);
is($clean_line, "2026-12-07T10:15:30Z message_id=m2 verdict=clean probability=0.1200 latency_ms=7\n", 'a clean line is formatted');

# The fail-open shape has no probability and always carries an error category.
my $fail_line = $logger->format_line('message_id' => 'm3', 'verdict' => 'fail_open', 'error' => 'timeout', 'latency_ms' => 0, 'timestamp' => $EPOCH);
is(
    $fail_line,
    "2026-12-07T10:15:30Z message_id=m3 verdict=fail_open latency_ms=0 error=timeout\n",
    'a fail-open line has the frozen format',
);
unlike($fail_line, qr/probability=/, 'a fail-open line carries no probability');

# Contradictory fields are dropped rather than written.
my $fail_with_probability = $logger->format_line('message_id' => 'm4', 'verdict' => 'fail_open', 'probability' => 0.95, 'error' => 'unavailable', 'latency_ms' => 1, 'timestamp' => $EPOCH);
unlike($fail_with_probability, qr/probability=/, 'a fail-open line ignores a supplied probability');
my $high_with_error = $logger->format_line('message_id' => 'm5', 'verdict' => 'high', 'probability' => 0.95, 'error' => 'timeout', 'latency_ms' => 1, 'timestamp' => $EPOCH);
unlike($high_with_error, qr/error=/, 'a successful line ignores a supplied error category');

# An unexpected verdict is recorded as fail_open with an unknown error.
my $bogus = $logger->format_line('message_id' => 'm6', 'verdict' => 'exploded', 'latency_ms' => 1, 'timestamp' => $EPOCH);
like($bogus, qr/verdict=fail_open/, 'an unknown verdict becomes fail_open');
like($bogus, qr/error=unknown/, 'an unknown verdict carries error=unknown');
my $upper = $logger->format_line('message_id' => 'm7', 'verdict' => 'HIGH', 'probability' => 0.95, 'latency_ms' => 1, 'timestamp' => $EPOCH);
like($upper, qr/verdict=high/, 'a verdict is case-insensitive');

# Probability and latency normalization keeps the fields bounded and numeric.
like($logger->format_line('message_id' => 'm8', 'verdict' => 'high', 'probability' => 0.99999, 'latency_ms' => 1, 'timestamp' => $EPOCH), qr/probability=1\.0000/, 'a probability is rendered with four decimals');
unlike($logger->format_line('message_id' => 'm9', 'verdict' => 'high', 'probability' => 1.5, 'latency_ms' => 1, 'timestamp' => $EPOCH), qr/probability=/, 'an out of range probability is omitted');
like($logger->format_line('message_id' => 'm10', 'verdict' => 'high', 'probability' => 0.9, 'latency_ms' => undef, 'timestamp' => $EPOCH), qr/latency_ms=0\b/, 'a missing latency becomes zero');
like($logger->format_line('message_id' => 'm11', 'verdict' => 'high', 'probability' => 0.9, 'latency_ms' => -5, 'timestamp' => $EPOCH), qr/latency_ms=0\b/, 'a negative latency becomes zero');
like($logger->format_line('message_id' => 'm12', 'verdict' => 'high', 'probability' => 0.9, 'latency_ms' => 12.6, 'timestamp' => $EPOCH), qr/latency_ms=13\b/, 'a fractional latency is rounded to whole milliseconds');
like($logger->format_line('message_id' => 'm13', 'verdict' => 'high', 'probability' => 0.9, 'latency_ms' => 'not-a-number', 'timestamp' => $EPOCH), qr/latency_ms=0\b/, 'a non-numeric latency becomes zero');

# A missing or hostile Message-ID still produces a valid single line.
like($logger->format_line('verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => $EPOCH), qr/message_id=- verdict=clean/, 'a missing Message-ID becomes a dash');
my $injected = $logger->format_line('message_id' => "a\r\nb\x00c", 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => $EPOCH);
is(scalar(split /\n/, $injected), 1, 'a control character injection cannot add a second line');
my $injected_body = $injected;
chomp($injected_body);
unlike($injected_body, qr/[\x00-\x1f\x7f]/, 'the formatted line contains no control characters');

# Timestamp formatting is ISO 8601 UTC and never dies on a broken clock.
like($logger->format_line('message_id' => 'ts1', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => 0), qr/\A1970-01-01T00:00:00Z /, 'epoch zero is formatted as UTC');
my $broken_clock = PMG::AIClassifier::Logger->new('path' => '/nonexistent/log', 'clock' => sub { die "clock is broken\n" });
my $fallback_line = eval { $broken_clock->format_line('message_id' => 'ts2', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1) };
is($@, '', 'a dying clock does not make formatting die');
like($fallback_line, qr/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z /, 'a dying clock falls back to the real UTC timestamp');
my $nonsense_clock = PMG::AIClassifier::Logger->new('path' => '/nonexistent/log', 'clock' => sub { return 'later' });
like($nonsense_clock->format_line('message_id' => 'ts3', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1), qr/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z /, 'a nonsense clock falls back to real time');
like($logger->format_line('message_id' => 'ts4', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'timestamp' => 1e300), qr/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z /, 'an out of range epoch falls back to real time');

# The line length guard keeps a pathological caller bounded.
my $short = PMG::AIClassifier::Logger->new('path' => '/nonexistent/log', 'max_line_bytes' => 64);
my $short_line = $short->format_line('message_id' => 'a' x 24, 'verdict' => 'fail_open', 'error' => 'unavailable', 'latency_ms' => 123, 'timestamp' => $EPOCH);
ok(length($short_line) <= 64, 'the configured line cap is respected');
like($short_line, qr/\n\z/, 'a capped line still ends with one newline');

# Writing a normal line appends exactly once.
my $write_dir  = make_temp_dir();
my $write_path = "$write_dir/classifier.log";
my $writer = PMG::AIClassifier::Logger->new('path' => $write_path, 'clock' => sub { return $EPOCH });
is($writer->path, $write_path, 'the explicit path is used');
is($writer->log_classification('message_id' => '<abc@example.invalid>', 'verdict' => 'high', 'probability' => 0.94, 'latency_ms' => 250), 1, 'a writable log returns success');
ok(-e $write_path, 'the log file is created');
my @lines = log_lines($write_path);
is(scalar @lines, 1, 'exactly one line was written');
is($lines[0], '2026-12-07T10:15:30Z message_id=abc@example.invalid verdict=high probability=0.9400 latency_ms=250', 'the written line matches the formatted line');
is($writer->write_count, 1, 'the write counter advanced');
is($writer->failure_count, 0, 'no failures were counted');
is($writer->last_error, undef, 'no last error is recorded');
is($writer->last_line, $lines[0] . "\n", 'the last line is retained for diagnostics');

# Appending across calls and across logger instances keeps one line per classification.
$writer->log_classification('message_id' => 'second', 'verdict' => 'clean', 'probability' => 0.2, 'latency_ms' => 9);
my $writer_again = PMG::AIClassifier::Logger->new('path' => $write_path, 'clock' => sub { return $EPOCH });
$writer_again->log_classification('message_id' => 'third', 'verdict' => 'fail_open', 'error' => 'circuit_open', 'latency_ms' => 0);
@lines = log_lines($write_path);
is(scalar @lines, 3, 'three classifications produced three lines');
like($lines[2], qr/message_id=third verdict=fail_open latency_ms=0 error=circuit_open\z/, 'the fail-open line is appended last');

# record() derives the verdict, probability, latency and error from a result object.
my $record_dir  = make_temp_dir();
my $record_path = "$record_dir/classifier.log";
my $recorder = PMG::AIClassifier::Logger->new('path' => $record_path, 'clock' => sub { return $EPOCH });
$recorder->record('message_id' => 'r-high', 'result' => success_result(0.95, 120));
$recorder->record('message_id' => 'r-low', 'result' => success_result(0.75, 80));
$recorder->record('message_id' => 'r-clean', 'result' => success_result(0.2, 60));
$recorder->record('message_id' => 'r-high-edge', 'result' => success_result(0.90, 50));
$recorder->record('message_id' => 'r-low-edge', 'result' => success_result(0.70, 40));
$recorder->record('message_id' => 'r-clean-edge', 'result' => success_result(0.6999, 30));
$recorder->record('message_id' => 'r-timeout', 'result' => failure_result('timeout', 5001));
$recorder->record('message_id' => 'r-rate', 'result' => failure_result('rate_limited', 12));
@lines = log_lines($record_path);
is(scalar @lines, 8, 'record wrote one line per result');
like($lines[0], qr/verdict=high probability=0\.9500 latency_ms=120\z/, 'record maps 0.95 to high');
like($lines[1], qr/verdict=low probability=0\.7500 latency_ms=80\z/, 'record maps 0.75 to low');
like($lines[2], qr/verdict=clean probability=0\.2000 latency_ms=60\z/, 'record maps 0.20 to clean');
like($lines[3], qr/verdict=high probability=0\.9000 latency_ms=50\z/, 'record maps the high threshold to high');
like($lines[4], qr/verdict=low probability=0\.7000 latency_ms=40\z/, 'record maps the low threshold to low');
like($lines[5], qr/verdict=clean probability=0\.6999 latency_ms=30\z/, 'record maps just below low to clean');
like($lines[6], qr/verdict=fail_open latency_ms=5001 error=timeout\z/, 'record maps a timeout result to fail_open with the category');
like($lines[7], qr/verdict=fail_open latency_ms=12 error=rate_limited\z/, 'record maps a rate limit result to fail_open with the category');

# record() also accepts explicit overrides and a missing result.
my $override_path = (make_temp_dir()) . '/classifier.log';
my $override_logger = PMG::AIClassifier::Logger->new('path' => $override_path, 'clock' => sub { return $EPOCH });
$override_logger->record('message_id' => 'o1', 'result' => success_result(0.95, 10), 'verdict' => 'low', 'probability' => 0.75, 'latency_ms' => 11);
$override_logger->record('message_id' => 'o2', 'result' => undef, 'verdict' => 'fail_open', 'error' => 'missing_file', 'latency_ms' => 0);
$override_logger->record('message_id' => 'o3', 'result' => failure_result('auth_error', 5), 'verdict' => 'fail_open');
@lines = log_lines($override_path);
like($lines[0], qr/verdict=low probability=0\.7500 latency_ms=11\z/, 'explicit record fields override derivation');
like($lines[1], qr/verdict=fail_open latency_ms=0 error=missing_file\z/, 'a missing result records the supplied fail-open category');
like($lines[2], qr/verdict=fail_open latency_ms=5 error=auth_error\z/, 'an explicit fail-open verdict falls back to the result category');

# Opt-in explanation logging through record(): disabled omits it, enabled sanitizes it, and the
# separate reasoning field is never read or written.
my $explain_disabled_path = (make_temp_dir()) . '/classifier.log';
my $explain_disabled_config = build_config('log_explanation' => JSON::PP::false);
my $explain_disabled = PMG::AIClassifier::Logger->new(
    'path'   => $explain_disabled_path,
    'config' => $explain_disabled_config,
    'clock'  => sub { return $EPOCH },
);
$explain_disabled->record(
    'message_id' => 'ex-off',
    'result'     => success_result(0.95, 12, 'explanation' => 'must stay hidden', 'reasoning' => 'REASONING-DISABLED-MARKER'),
    'config'     => $explain_disabled_config,
);
my @explain_disabled_lines = log_lines($explain_disabled_path);
is(scalar @explain_disabled_lines, 1, 'disabled explanation logging writes one line');
is(
    $explain_disabled_lines[0],
    '2026-12-07T10:15:30Z message_id=ex-off verdict=high probability=0.9500 latency_ms=12',
    'disabled explanation logging keeps the frozen five-field line',
);
unlike($explain_disabled_lines[0], qr/explanation=/, 'a disabled result explanation is not written');
unlike($explain_disabled_lines[0], qr/REASONING-DISABLED-MARKER/, 'reasoning is never written when disabled');

my $explain_enabled_path = (make_temp_dir()) . '/classifier.log';
my $explain_enabled_config = build_config('log_explanation' => JSON::PP::true);
my $explain_enabled = PMG::AIClassifier::Logger->new(
    'path'   => $explain_enabled_path,
    'config' => $explain_enabled_config,
    'clock'  => sub { return $EPOCH },
);
$explain_enabled->record(
    'message_id' => 'ex-on',
    'result'     => success_result(0.95, 12, 'explanation' => "Claim\nFORGED\trow", 'reasoning' => 'REASONING-ENABLED-MARKER'),
    'config'     => $explain_enabled_config,
);
$explain_enabled->record(
    'message_id' => 'ex-empty',
    'result'     => success_result(0.2, 5, 'explanation' => '', 'reasoning' => 'REASONING-EMPTY-MARKER'),
    'config'     => $explain_enabled_config,
);
$explain_enabled->record(
    'message_id' => 'ex-reasoning-only',
    'result'     => success_result(0.2, 5, 'reasoning' => 'REASONING-ONLY-MARKER'),
    'config'     => $explain_enabled_config,
);
$explain_enabled->record(
    'message_id' => 'ex-fail',
    'result'     => failure_result('unavailable', 3),
    'config'     => $explain_enabled_config,
);
my @explain_enabled_lines = log_lines($explain_enabled_path);
is(scalar @explain_enabled_lines, 4, 'enabled explanation logging wrote one line per result');
like(
    $explain_enabled_lines[0],
    qr/verdict=high probability=0\.9500 latency_ms=12 explanation=Claim FORGED row\z/,
    'an enabled result explanation is sanitized and appended',
);
unlike($explain_enabled_lines[0], qr/\t/, 'a tab in the explanation never reaches the line');
unlike($explain_enabled_lines[0], qr/REASONING-ENABLED-MARKER/, 'the reasoning field never reaches the line');
like($explain_enabled_lines[1], qr/ explanation=-\z/, 'an empty result explanation logs as a dash');
unlike($explain_enabled_lines[1], qr/REASONING-EMPTY-MARKER/, 'reasoning stays absent for an empty explanation');
like($explain_enabled_lines[2], qr/ explanation=-\z/, 'a result with only reasoning logs no explanation text');
unlike($explain_enabled_lines[2], qr/REASONING-ONLY-MARKER/, 'a result with only reasoning never leaks it');
like($explain_enabled_lines[3], qr/verdict=fail_open latency_ms=3 error=unavailable explanation=-\z/, 'a fail-open line logs a dash explanation when enabled');

# Thresholds come from a real config object, and the log path comes from it too.
my $config_dir  = make_temp_dir();
my $config_path = "$config_dir/classifier.log";
my $config      = build_config('low_threshold' => 0.5, 'high_threshold' => 0.8, 'log_path' => $config_path);
my $configured  = PMG::AIClassifier::Logger->new('config' => $config, 'clock' => sub { return $EPOCH });
is($configured->path, $config_path, 'the configuration log_path is used');
$configured->record('message_id' => 'c1', 'result' => success_result(0.8, 5), 'config' => $config);
$configured->record('message_id' => 'c2', 'result' => success_result(0.6, 5), 'config' => $config);
$configured->record('message_id' => 'c3', 'result' => success_result(0.4, 5), 'config' => $config);
@lines = log_lines($config_path);
is(scalar @lines, 3, 'the configured logger wrote three lines');
like($lines[0], qr/verdict=high/, 'the configured high threshold applies');
like($lines[1], qr/verdict=low/, 'the configured low threshold applies');
like($lines[2], qr/verdict=clean/, 'the configured clean band applies');

# An unavailable config falls back to the frozen defaults and never exposes its error as a line.
my $missing_config = PMG::AIClassifier::Config->new(path => '/nonexistent/pmg-ai-classifier/config.json');
is(PMG::AIClassifier::Logger->new('config' => $missing_config)->path, '/var/log/pmg-ai-classifier.log', 'an unavailable config falls back to the default path');
is(PMG::AIClassifier::Logger->new('config' => $missing_config)->verdict_for('probability' => 0.95), 'high', 'an unavailable config uses the default thresholds');

# An unwritable log path is a silent best-effort failure: no die, no warning, no file.
my $block_dir = make_temp_dir();
my $blocker   = write_file("$block_dir/blocker", 'not a directory');
my $blocked   = PMG::AIClassifier::Logger->new('path' => "$blocker/classifier.log", 'clock' => sub { return $EPOCH });
my @warnings;
{
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    my $ok = eval {
        $blocked->log_classification('message_id' => 'w1', 'verdict' => 'high', 'probability' => 0.9, 'latency_ms' => 1);
    };
    is($@, '', 'an unwritable log path does not throw');
    is($ok, 0, 'an unwritable log path returns failure');
}
is(scalar @warnings, 0, 'an unwritable log path does not warn');
ok(!-e "$blocker/classifier.log", 'no log file can be created under a regular file');
is($blocked->write_count, 1, 'the failed attempt was counted');
is($blocked->failure_count, 1, 'the failure was counted');
like($blocked->last_error, qr/cannot open the log file/, 'the failure reason is retained for diagnostics');

# A directory used as the log path is equally contained.
my $as_dir = PMG::AIClassifier::Logger->new('path' => $block_dir, 'clock' => sub { return $EPOCH });
my $dir_ok = eval { $as_dir->log_classification('message_id' => 'w2', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1) };
is($@, '', 'a directory as the log path does not throw');
is($dir_ok, 0, 'a directory as the log path returns failure');
is($as_dir->failure_count, 1, 'the directory failure is counted');

# A permission-denied file is handled the same way when the test process cannot write it.
my $denied_path = write_file("$block_dir/denied.log", '', 0400);
if ($> != 0) {
    my $denied = PMG::AIClassifier::Logger->new('path' => $denied_path, 'clock' => sub { return $EPOCH });
    my $denied_ok = eval { $denied->log_classification('message_id' => 'w3', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1) };
    is($@, '', 'a read-only log file does not throw');
    is($denied_ok, 0, 'a read-only log file returns failure');
}
else {
    pass('root bypasses a read-only mode, so the permission case is covered in the client integration suite');
    pass('the same case is covered against the real runtime identity there');
}

# Privacy: the logger has no field for a payload, a header, a reply or the key.
my $privacy_path = (make_temp_dir()) . '/classifier.log';
my $privacy = PMG::AIClassifier::Logger->new('path' => $privacy_path, 'config' => $config, 'clock' => sub { return $EPOCH });
$privacy->log_classification(
    'message_id' => 'p1',
    'verdict'    => 'high',
    'probability' => 0.9,
    'latency_ms' => 1,
    'payload'    => 'BODY-MARKER-777',
    'headers'    => 'X-SECRET: HEADER-MARKER-888',
    'response'   => 'REPLY-MARKER-999',
    'api_key'    => $secret,
);
my $privacy_log = slurp($privacy_path);
unlike($privacy_log, qr/BODY-MARKER/, 'a payload argument never reaches the log');
unlike($privacy_log, qr/HEADER-MARKER/, 'a header argument never reaches the log');
unlike($privacy_log, qr/REPLY-MARKER/, 'a reply argument never reaches the log');
unlike($privacy_log, qr/\Q$secret\E/, 'an api_key argument never reaches the log');

# An exact configured secret is redacted even if it appears inside the Message-ID.
my $secret_path = (make_temp_dir()) . '/classifier.log';
my $secret_logger = PMG::AIClassifier::Logger->new('path' => $secret_path, 'config' => $config, 'clock' => sub { return $EPOCH });
$secret_logger->record('message_id' => "id-$secret", 'result' => success_result(0.9, 1), 'config' => $config);
my $secret_log = slurp($secret_path);
unlike($secret_log, qr/\Q$secret\E/, 'the configured API key never reaches the log');
like($secret_log, qr/\[redacted\]/, 'the credential is replaced with a redaction marker');

# An opaque secret that does not match a provider pattern is still redacted exactly.
my $opaque_path = (make_temp_dir()) . '/classifier.log';
my $opaque = 'AbCdEf0123456789';
my $opaque_logger = PMG::AIClassifier::Logger->new('path' => $opaque_path, 'secret' => $opaque, 'clock' => sub { return $EPOCH });
$opaque_logger->log_classification('message_id' => "x${opaque}y", 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1, 'secret' => $opaque);
my $opaque_log = slurp($opaque_path);
unlike($opaque_log, qr/\Q$opaque\E/, 'an exact secret passed to the writer is redacted');
like($opaque_log, qr/x\[redacted\]y/, 'the exact secret is replaced in place');

# An error value that is not a documented category becomes unknown, never a credential.
my $bad_category_path = (make_temp_dir()) . '/classifier.log';
my $bad_category = PMG::AIClassifier::Logger->new('path' => $bad_category_path, 'clock' => sub { return $EPOCH });
$bad_category->record('message_id' => 'e1', 'result' => undef, 'verdict' => 'fail_open', 'error' => $secret, 'latency_ms' => 0);
my $bad_category_log = slurp($bad_category_path);
unlike($bad_category_log, qr/\Q$secret\E/, 'a credential passed as an error category never reaches the log');
like($bad_category_log, qr/error=unknown\n\z/, 'an undocumented error category becomes unknown');
my $with_detail = $logger->format_line('message_id' => 'e2', 'verdict' => 'fail_open', 'error' => 'unavailable (HTTP 503)', 'latency_ms' => 1, 'timestamp' => $EPOCH);
like($with_detail, qr/error=unavailable\b/, 'a documented category followed by free text is normalised');

# The writer summary is safe and reports silent log loss.
my $summary = $blocked->to_string;
like($summary, qr/^PMG::AIClassifier::Logger path=/, 'the summary names the writer and path');
like($summary, qr/failures=1/, 'the summary reports the failure count');
unlike($summary, qr/\Q$secret\E/, 'the summary never contains the API key');
is("" . $blocked, $summary, 'the string overload renders the same summary');

# The first write attempt to a path in a missing directory also fails silently.
my $missing_dir_logger = PMG::AIClassifier::Logger->new('path' => $block_dir . '/missing/classifier.log', 'clock' => sub { return $EPOCH });
is($missing_dir_logger->log_classification('message_id' => 'w4', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1), 0, 'a missing parent directory is a best-effort failure');

done_testing();
