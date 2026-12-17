#!/usr/bin/perl
# Unit tests for the PMG::AIClassifier plugin entry point: eval test registration, threshold to
# symbol mapping, the single-symbol invariant, one classification per message, the fail-open
# paths (config, circuit, exception, missing message), lint abstention and the log contract.
# Collaborators are injected so no test opens a socket or writes outside its temporary tree.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use JSON::PP ();
use Test::More;

use PMG::AIClassifier;
use PMG::AIClassifier::Breaker;
use PMG::AIClassifier::Logger;
use TestHelper qw(make_temp_dir write_config);

my $CLEAN = 'PMG_AI_SPAM_CLEAN';
my $LOW  = 'PMG_AI_SPAM_LOW';
my $HIGH = 'PMG_AI_SPAM_HIGH';

# A fake SpamAssassin configuration object that records the eval rules a plugin registers.
{
    package FakeConf;

    sub new {
        my ($class) = @_;
        return bless { 'rules' => [] }, $class;
    }

    sub register_eval_rule {
        my ($self, $plugin, $name) = @_;
        push @{ $self->{'rules'} }, $name;
        return;
    }

    sub rules {
        my ($self) = @_;
        return @{ $self->{'rules'} };
    }
}

# A fake Mail::SpamAssassin object: the plugin only needs main->{conf} at construction time.
{
    package FakeMain;

    sub new {
        my ($class, %args) = @_;
        return bless { 'conf' => FakeConf->new(), %args }, $class;
    }
}

# A fake message object exposing the one method the evidence builder needs.
{
    package FakeMessage;

    sub new {
        my ($class, $raw) = @_;
        return bless { 'raw' => $raw }, $class;
    }

    sub get_pristine {
        my ($self) = @_;
        return $self->{'raw'};
    }
}

# A fake per-message status object: the plugin reads the message object and the Message-ID.
{
    package FakeStatus;

    sub new {
        my ($class, %args) = @_;
        return bless { %args }, $class;
    }

    sub get {
        my ($self, $name) = @_;
        return $self->{'message_id'} if defined $name && lc $name eq 'message-id';
        return undef;
    }
}

# A fake configuration that satisfies every duck-typed call the plugin and its collaborators make.
{
    package FakeConfig;

    sub new {
        my ($class, %args) = @_;
        return bless {
            'available'       => 1,
            'error'           => undef,
            'error_detail'    => undef,
            'clean_threshold' => 0.10,
            'low_threshold'   => 0.70,
            'high_threshold'  => 0.90,
            'log_path'        => undef,
            'api_key'         => 'sk-unit-test-0123456789',
            'include_body'    => 0,
            'max_body_chars'  => 3000,
            'max_header_chars' => 2000,
            %args,
        }, $class;
    }

    sub is_available  { return $_[0]->{'available'} ? 1 : 0 }
    sub error         { return $_[0]->{'error'} }
    sub error_detail  { return $_[0]->{'error_detail'} }
    sub clean_threshold { return $_[0]->{'clean_threshold'} }
    sub low_threshold { return $_[0]->{'low_threshold'} }
    sub high_threshold { return $_[0]->{'high_threshold'} }
    sub log_path      { return $_[0]->{'log_path'} }
    sub api_key       { return $_[0]->{'api_key'} }
    sub include_body  { return $_[0]->{'include_body'} }
    sub max_body_chars { return $_[0]->{'max_body_chars'} }
    sub max_header_chars { return $_[0]->{'max_header_chars'} }
}

# A duck-typed client result: enough surface for the plugin and the logger.
{
    package FakeResult;

    sub new {
        my ($class, %args) = @_;
        return bless {
            'ok'          => defined $args{'ok'} ? $args{'ok'} : 1,
            'probability' => $args{'probability'},
            'error'       => $args{'error'},
            'latency_ms'  => defined $args{'latency_ms'} ? $args{'latency_ms'} : 12,
            'http_status' => $args{'http_status'},
        }, $class;
    }

    sub ok          { return $_[0]->{'ok'} ? 1 : 0 }
    sub probability { return $_[0]->{'probability'} }
    sub error       { return $_[0]->{'error'} }
    sub latency_ms  { return $_[0]->{'latency_ms'} }
    sub http_status { return $_[0]->{'http_status'} }
}

# A logger that counts derivation and record calls, so the plugin's per-message work is observable.
{
    package CountingLogger;

    sub new {
        my ($class) = @_;
        return bless { 'verdict_calls' => 0, 'recorded' => [] }, $class;
    }

    sub verdict_for {
        my ($self, %args) = @_;
        $self->{'verdict_calls'}++;

        my $probability = $args{'probability'};
        return 'fail_open' unless defined $probability && !ref $probability;

        my $config = $args{'config'};
        my $low    = 0.70;
        my $high   = 0.90;
        if (defined $config && ref $config && eval { $config->can('low_threshold') }) {
            $low  = $config->low_threshold  if defined $config->low_threshold;
            $high = $config->high_threshold if defined $config->high_threshold;
        }

        return 'high' if $probability >= $high;
        return 'low'  if $probability >= $low;
        return 'clean';
    }

    sub record {
        my ($self, %args) = @_;
        push @{ $self->{'recorded'} }, { %args };
        return 1;
    }
}

# A fake breaker: counts calls and returns, dies or returns undef exactly as instructed.
{
    package FakeBreaker;

    sub new {
        my ($class, %args) = @_;
        return bless { 'calls' => 0, %args }, $class;
    }

    sub classify {
        my ($self, %args) = @_;
        $self->{'calls'}++;
        $self->{'last_args'} = \%args;
        die $self->{'die'} if defined $self->{'die'};
        return $self->{'result'};
    }
}

# A fake client: counts calls and optionally dies, so the plugin's containment is observable.
{
    package FakeClient;

    sub new {
        my ($class, %args) = @_;
        return bless { 'calls' => 0, %args }, $class;
    }

    sub classify {
        my ($self) = @_;
        $self->{'calls'}++;
        die $self->{'die'} if defined $self->{'die'};
        return $self->{'result'};
    }
}

my $MESSAGE_ID = '20261207120000.999888777@example.test';

# Builds a small RFC 822 message that the evidence builder can walk.
sub raw_message {
    my ($id) = @_;

    return join(
        "\n",
        'From: "Sender" <sender@example.test>',
        'To: recipient@example.net',
        'Subject: Routine note',
        "Message-ID: <$id>",
        'Date: Mon, 07 Dec 2026 12:00:00 +0000',
        'Content-Type: text/plain; charset="utf-8"',
        '',
        'Plain body used by the entry point tests.',
        '',
    );
}

# Builds a fresh status object so every case gets its own cache entry.
sub status_for {
    my ($id) = @_;

    $id = $MESSAGE_ID unless defined $id;
    return FakeStatus->new(
        'msg'        => FakeMessage->new(raw_message($id)),
        'message_id' => "<$id>",
    );
}

# Builds a plugin wired to fakes plus a real logger writing into the given log path.
sub build_plugin {
    my (%args) = @_;

    my $log    = $args{'log_path'};
    my $config = $args{'config'} || FakeConfig->new('log_path' => $log);

    my $main = FakeMain->new();
    $main->{'lint_rules'} = 1 if $args{'lint'};

    my $plugin = PMG::AIClassifier->new($main);
    $plugin->set_config($config);
    $plugin->set_logger(
        defined $args{'logger'} ? $args{'logger'} : PMG::AIClassifier::Logger->new('config' => $config)
    );

    my $client  = $args{'client'}  || FakeClient->new('result' => FakeResult->new('probability' => 0.02));
    my $breaker = $args{'breaker'} || FakeBreaker->new('result' => $client->{'result'});

    $plugin->set_client($client);
    $plugin->set_breaker($breaker);

    return ($plugin, $config, $main, $client, $breaker);
}

# Runs all three eval tests for one message and returns the three boolean answers.
sub both_evals {
    my ($plugin, $pms) = @_;

    my $clean = eval { $plugin->check_pmg_ai_spam_clean($pms) };
    my $low   = eval { $plugin->check_pmg_ai_spam_low($pms) };
    my $high  = eval { $plugin->check_pmg_ai_spam_high($pms) };

    return ($clean, $low, $high, $@);
}

# Reads every line of a log file, returning the list (empty when the file does not exist).
sub log_lines {
    my ($path) = @_;

    return () unless defined $path && -e $path;

    open(my $fh, '<', $path) or return ();
    my @lines = <$fh>;
    close($fh);
    chomp @lines;
    return @lines;
}

my $DIR = make_temp_dir();
my $LOG = "$DIR/classifier.log";

# Construction registers exactly the three eval rules and performs no I/O.
{
    my ($plugin, undef, $main) = build_plugin('log_path' => $LOG);

    isa_ok($plugin, 'PMG::AIClassifier', 'entry point constructs');
    isa_ok($plugin, 'Mail::SpamAssassin::Plugin', 'entry point is a SpamAssassin plugin');

    my @rules = $main->{'conf'}->rules();
    is_deeply(
        [ sort @rules ],
        [ 'check_pmg_ai_spam_clean', 'check_pmg_ai_spam_high', 'check_pmg_ai_spam_low' ],
        'exactly the three eval tests are registered',
    );
    ok(!-e $LOG, 'construction performs no write');
}

# Probability at or above the high threshold fires HIGH only.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin, undef, undef, undef, $breaker) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high, $error) = both_evals($plugin, status_for());
    is($error, '', 'all eval tests run without an exception');
    is($high, 1, '0.96 fires the high symbol');
    is($low, 0, '0.96 does not fire the low symbol');
    is($clean, 0, '0.96 does not fire the clean symbol');
    is($clean + $low + $high, 1, 'exactly one symbol fires in the high band');
    is($breaker->{'calls'}, 1, 'three eval tests cost exactly one classification');

    my @lines = log_lines($LOG);
    is(scalar @lines, 1, 'exactly one log line for the message');
    like($lines[0], qr/verdict=high probability=0\.9600\b/, 'log line records the high verdict');
    unlike($lines[0], qr/error=/, 'a successful line carries no error category');
}

# Every band boundary is checked below, at and above: clean 0.10, low 0.70, high 0.90.
for my $case (
    ['0.00 below clean and low',        0.00,   1, 0, 0, 'clean'],
    ['0.0999 just below clean',         0.0999, 1, 0, 0, 'clean'],
    ['0.10 exactly at clean',           0.10,   0, 0, 0, 'none'],
    ['0.1001 just above clean',         0.1001, 0, 0, 0, 'none'],
    ['0.6999 just below low',           0.6999, 0, 0, 0, 'none'],
    ['0.70 exactly at low',             0.70,   0, 1, 0, 'low'],
    ['0.7001 just above low',           0.7001, 0, 1, 0, 'low'],
    ['0.8999 just below high',          0.8999, 0, 1, 0, 'low'],
    ['0.90 exactly at high',            0.90,   0, 0, 1, 'high'],
    ['0.9001 just above high',          0.9001, 0, 0, 1, 'high'],
    ['1.00 top of range',               1.00,   0, 0, 1, 'high'],
) {
    my ($label, $probability, $want_clean, $want_low, $want_high, $band) = @{$case};
    my $client = FakeClient->new('result' => FakeResult->new('probability' => $probability));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for());
    is($clean, $want_clean, "$label clean symbol expectation");
    is($low, $want_low, "$label low symbol expectation");
    is($high, $want_high, "$label high symbol expectation");
    is($clean + $low + $high, ($band eq 'none' ? 0 : 1), "$label mutual exclusion ($band)");
}

# A probability below clean_threshold is logged as clean and fires the clean symbol only.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.02));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for('clean-case@example.test'));
    is($clean, 1, '0.02 fires the clean symbol');
    is($low + $high, 0, '0.02 fires neither spam symbol');

    my @lines = grep { /message_id=clean-case/ } log_lines($LOG);
    is(scalar @lines, 1, 'the clean message logged one line');
    like($lines[0], qr/verdict=clean probability=0\.0200\b/, 'log line records the clean verdict');
}

# A probability in the gap between clean_threshold and low_threshold logs clean but fires nothing.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.69));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for('gap-case@example.test'));
    is($clean + $low + $high, 0, 'the gap between clean and low fires no symbol');

    my @lines = grep { /message_id=gap-case/ } log_lines($LOG);
    is(scalar @lines, 1, 'the gap message logged one line');
    like($lines[0], qr/verdict=clean probability=0\.6900\b/, 'log line records the clean verdict');
}

# Configured thresholds replace the defaults for all three bands.
{
    my $config = FakeConfig->new(
        'log_path'        => $LOG,
        'clean_threshold' => 0.05,
        'low_threshold'   => 0.50,
        'high_threshold'  => 0.80,
    );

    my $clean_client = FakeClient->new('result' => FakeResult->new('probability' => 0.04));
    my ($clean_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $clean_client);
    my ($clean_clean, $clean_low, $clean_high) = both_evals($clean_plugin, status_for());
    is($clean_clean, 1, '0.04 fires the configured clean symbol');
    is($clean_low + $clean_high, 0, 'configured clean band suppresses the spam symbols');

    my $edge_client = FakeClient->new('result' => FakeResult->new('probability' => 0.05));
    my ($edge_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $edge_client);
    my ($edge_clean, $edge_low, $edge_high) = both_evals($edge_plugin, status_for());
    is($edge_clean + $edge_low + $edge_high, 0, '0.05 exactly at the configured clean threshold fires nothing');

    my $high_client = FakeClient->new('result' => FakeResult->new('probability' => 0.80));
    my ($high_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $high_client);
    my ($high_clean, $low_high, $high_high) = both_evals($high_plugin, status_for());
    is($high_high, 1, '0.80 reaches the configured high threshold');
    is($low_high + $high_clean, 0, 'configured high also suppresses the low and clean symbols');

    my $low_client = FakeClient->new('result' => FakeResult->new('probability' => 0.50));
    my ($low_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $low_client);
    my ($low_clean, $low_low, $high_low) = both_evals($low_plugin, status_for());
    is($low_low, 1, '0.50 reaches the configured low threshold');
    is($high_low + $low_clean, 0, '0.50 stays below the configured high threshold');

    my $none_client = FakeClient->new('result' => FakeResult->new('probability' => 0.49));
    my ($none_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $none_client);
    my ($none_clean, $none_low, $none_high) = both_evals($none_plugin, status_for());
    is($none_clean + $none_low + $none_high, 0, '0.49 stays below the configured low threshold and above clean');
}

# An explicit 0.10 clean_threshold behaves like the default; a missing accessor never emits CLEAN.
{
    my $config = FakeConfig->new('log_path' => $LOG, 'clean_threshold' => 0.10);
    my $below_client = FakeClient->new('result' => FakeResult->new('probability' => 0.0999));
    my ($below_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $below_client);
    my ($below_clean) = both_evals($below_plugin, status_for());
    is($below_clean, 1, 'explicit 0.10 clean_threshold fires CLEAN at 0.0999');

    my $edge_client = FakeClient->new('result' => FakeResult->new('probability' => 0.10));
    my ($edge_plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $edge_client);
    my ($edge_clean) = both_evals($edge_plugin, status_for());
    is($edge_clean, 0, 'explicit 0.10 clean_threshold does not fire CLEAN at 0.10');

    my $legacy_config = FakeConfig->new('log_path' => $LOG);
    undef $legacy_config->{'clean_threshold'};
    my ($legacy_plugin) = build_plugin(
        'log_path' => $LOG,
        'config'   => $legacy_config,
        'client'   => FakeClient->new('result' => FakeResult->new('probability' => 0.02)),
    );
    my ($legacy_clean) = both_evals($legacy_plugin, status_for());
    is($legacy_clean, 0, 'a config without clean_threshold never emits CLEAN');
}

# Invalid clean_threshold configuration fails open through the real Config reader: no symbol and no API call.
{
    my $bad_dir  = make_temp_dir();
    my $bad_path = write_config(
        $bad_dir,
        JSON::PP->new->canonical->encode({
            'openrouter_api_key' => 'test-key-bad-clean',
            'clean_threshold'    => 0.70,
            'low_threshold'      => 0.70,
            'high_threshold'     => 0.90,
            'log_path'           => $LOG,
        }),
    );
    my $bad_config = PMG::AIClassifier::Config->new('path' => $bad_path);
    ok(!$bad_config->is_available, 'the invalid clean_threshold config is unavailable');
    is($bad_config->error, 'invalid_config', 'the invalid clean_threshold config reports invalid_config');

    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.02));
    my $bad_logger = PMG::AIClassifier::Logger->new('config' => $bad_config, 'path' => $LOG);
    my ($plugin) = build_plugin(
        'log_path' => $LOG,
        'config'   => $bad_config,
        'client'   => $client,
        'logger'   => $bad_logger,
    );
    my ($clean, $low, $high) = both_evals($plugin, status_for('bad-clean-config@example.test'));
    is($clean + $low + $high, 0, 'invalid clean_threshold configuration fires no symbol');
    is($client->{'calls'}, 0, 'invalid clean_threshold configuration makes no API call');

    my @lines = grep { /message_id=bad-clean-config/ } log_lines($LOG);
    like($lines[0], qr/verdict=fail_open .* error=invalid_config\b/, 'the invalid config fail-open line names invalid_config');
}

# An unavailable configuration fails open without any call.
{
    my $config = FakeConfig->new(
        'log_path'     => $LOG,
        'available'    => 0,
        'error'        => 'missing_file',
        'error_detail' => '/etc/pmg-ai-classifier/config.json: no such file',
    );
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'config' => $config, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for('missing-config@example.test'));
    is($clean + $low + $high, 0, 'an unavailable configuration fires no symbol');
    is($client->{'calls'}, 0, 'an unavailable configuration makes no API call');

    my @lines = grep { /message_id=missing-config/ } log_lines($LOG);
    is(scalar @lines, 1, 'the abstention logged one line');
    like($lines[0], qr/verdict=fail_open\b/, 'the abstention is logged as fail_open');
    like($lines[0], qr/error=missing_file\b/, 'the log names the configuration category');
    unlike($lines[0], qr/probability=/, 'a fail-open line carries no probability');
}

# A message with no extractable evidence fails open without calling the breaker or the API.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin, undef, undef, undef, $breaker) = build_plugin('log_path' => $LOG, 'client' => $client);

    # Only a To header (outside the frozen policy) and an empty body: nothing to classify.
    my $empty_pms = FakeStatus->new(
        'msg'        => FakeMessage->new("To: someone\@example.test\n\n"),
        'message_id' => '<no-evidence@example.test>',
    );

    my ($clean, $low, $high) = both_evals($plugin, $empty_pms);
    is($clean + $low + $high, 0, 'an evidence-free message fires no symbol');
    is($client->{'calls'}, 0, 'an evidence-free message makes no API call');
    is($breaker->{'calls'}, 0, 'an evidence-free message never reaches the breaker');

    my @lines = grep { /message_id=no-evidence/ } log_lines($LOG);
    is(scalar @lines, 1, 'the evidence-free abstention logged one line');
    like($lines[0], qr/verdict=fail_open .* error=no_evidence\b/, 'the log names no_evidence');
    unlike($lines[0], qr/probability=/, 'the evidence-free line carries no probability');
}

# An entirely empty message is also evidence-free and never reaches the API.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin, undef, undef, undef, $breaker) = build_plugin('log_path' => $LOG, 'client' => $client);

    my $blank_pms = FakeStatus->new('msg' => FakeMessage->new("  \n\t\n"), 'message_id' => '<blank@example.test>');
    my ($clean, $low, $high) = both_evals($plugin, $blank_pms);
    is($clean + $low + $high, 0, 'a blank message fires no symbol');
    is($client->{'calls'}, 0, 'a blank message makes no API call');
    is($breaker->{'calls'}, 0, 'a blank message never reaches the breaker');

    my @lines = grep { /message_id=blank/ } log_lines($LOG);
    like($lines[0], qr/error=no_evidence\b/, 'a blank message is logged as no_evidence');
}

# One successful message derives its verdict once and records once, so the log and symbol share
# the same threshold comparison (D1).
{
    my $logger = CountingLogger->new();
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client, 'logger' => $logger);

    my ($clean, $low, $high) = both_evals($plugin, status_for('one-verdict@example.test'));
    is($high, 1, 'the high symbol still fires with the counting logger');
    is($logger->{'verdict_calls'}, 1, 'the verdict is derived exactly once per message');
    is(scalar @{ $logger->{'recorded'} }, 1, 'exactly one record call is made per message');

    my $recorded = $logger->{'recorded'}[0];
    is($recorded->{'verdict'}, 'high', 'record receives the already derived verdict');
    is($recorded->{'probability'}, 0.96, 'record receives the already derived probability');
}

# An open circuit fails open with its own category and no client call.
{
    my $breaker = FakeBreaker->new(
        'result' => FakeResult->new('ok' => 0, 'error' => 'circuit_open', 'latency_ms' => 0),
    );
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client, 'breaker' => $breaker);

    my ($clean, $low, $high) = both_evals($plugin, status_for('circuit-case@example.test'));
    is($clean + $low + $high, 0, 'an open circuit fires no symbol');
    is($client->{'calls'}, 0, 'an open circuit never reaches the client');

    my @lines = grep { /message_id=circuit-case/ } log_lines($LOG);
    is(scalar @lines, 1, 'the refused classification logged one line');
    like($lines[0], qr/verdict=fail_open .* error=circuit_open\b/, 'the log names circuit_open');
}

# A classification exception is contained and logged as plugin_error.
{
    my $breaker = FakeBreaker->new('die' => "boom in the classifier\n");
    my ($plugin) = build_plugin('log_path' => $LOG, 'breaker' => $breaker);

    my ($clean, $low, $high, $error) = both_evals($plugin, status_for('exception-case@example.test'));
    is($error, '', 'an exception inside the classifier never escapes the eval tests');
    is($clean + $low + $high, 0, 'an exception fires no symbol');

    my @lines = grep { /message_id=exception-case/ } log_lines($LOG);
    is(scalar @lines, 1, 'the exception logged one line');
    like($lines[0], qr/verdict=fail_open .* error=plugin_error\b/, 'the log names plugin_error');
}

# A classifier that returns no object at all is also a contained plugin_error.
{
    my $breaker = FakeBreaker->new('result' => undef);
    my ($plugin) = build_plugin('log_path' => $LOG, 'breaker' => $breaker);

    my ($clean, $low, $high, $error) = both_evals($plugin, status_for('no-result@example.test'));
    is($error, '', 'a missing result never escapes');
    is($clean + $low + $high, 0, 'a missing result fires no symbol');

    my @lines = grep { /message_id=no-result/ } log_lines($LOG);
    like($lines[0], qr/error=plugin_error\b/, 'a missing result is logged as plugin_error');
}

# A real breaker turns a dying client into plugin_error without letting the exception out.
{
    my $client  = FakeClient->new('die' => "socket exploded\n");
    my $breaker = PMG::AIClassifier::Breaker->new();
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client, 'breaker' => $breaker);

    my ($clean, $low, $high, $error) = both_evals($plugin, status_for('client-die@example.test'));
    is($error, '', 'a dying client never escapes the eval tests');
    is($clean + $low + $high, 0, 'a dying client fires no symbol');
    is($client->{'calls'}, 1, 'the client was attempted once');

    my @lines = grep { /message_id=client-die/ } log_lines($LOG);
    like($lines[0], qr/verdict=fail_open .* error=plugin_error\b/, 'the contained exception is logged');
}

# A real breaker refuses further calls after its failure threshold is reached.
{
    my $client = FakeClient->new(
        'result' => FakeResult->new(
            'ok'          => 0,
            'error'       => 'unavailable',
            'latency_ms'  => 7,
            'http_status' => 503,
        ),
    );
    my $breaker = PMG::AIClassifier::Breaker->new('failure_threshold' => 2, 'cooldown_seconds' => 300);
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client, 'breaker' => $breaker);

    my ($first_clean, $first_low, $first_high) = both_evals($plugin, status_for('breaker-1@example.test'));
    is($first_clean + $first_low + $first_high, 0, 'the first upstream failure fires no symbol');

    my ($second_clean, $second_low, $second_high) = both_evals($plugin, status_for('breaker-2@example.test'));
    is($second_clean + $second_low + $second_high, 0, 'the second upstream failure fires no symbol');

    my ($third_clean, $third_low, $third_high) = both_evals($plugin, status_for('breaker-3@example.test'));
    is($third_clean + $third_low + $third_high, 0, 'the refused message fires no symbol');
    is($client->{'calls'}, 2, 'the open circuit stops further client calls');

    my @lines = grep { /message_id=breaker-/ } log_lines($LOG);
    my @categories = map { /error=(\S+)/ ? $1 : '' } @lines;
    is_deeply(
        \@categories,
        [ 'unavailable', 'unavailable', 'circuit_open' ],
        'the log shows two upstream failures then circuit_open',
    );
}

# A successful result with no usable probability fires no symbol.
{
    my $client = FakeClient->new('result' => FakeResult->new('ok' => 1, 'probability' => undef));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for('no-probability@example.test'));
    is($clean + $low + $high, 0, 'a result without a probability fires no symbol');

    my @lines = grep { /message_id=no-probability/ } log_lines($LOG);
    like($lines[0], qr/verdict=fail_open\b/, 'the unusable result is logged as fail_open');
}

# A failed API result never fires CLEAN even if it carries a low probability field.
{
    my $client = FakeClient->new(
        'result' => FakeResult->new('ok' => 0, 'probability' => 0.02, 'error' => 'unavailable'),
    );
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my ($clean, $low, $high) = both_evals($plugin, status_for('failed-low@example.test'));
    is($clean + $low + $high, 0, 'a failed API result fires no symbol including CLEAN');

    my @lines = grep { /message_id=failed-low/ } log_lines($LOG);
    is(scalar @lines, 1, 'the failed low-probability result logged one line');
    like($lines[0], qr/verdict=fail_open .* error=unavailable\b/, 'the failed result is logged as fail_open');
    unlike($lines[0], qr/probability=/, 'the failed result line carries no probability');
}

# A missing message object fails open without a call.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my $pms = FakeStatus->new('message_id' => '<no-message@example.test>');
    my ($clean, $low, $high) = both_evals($plugin, $pms);
    is($clean + $low + $high, 0, 'a missing message object fires no symbol');
    is($client->{'calls'}, 0, 'a missing message object makes no API call');

    my @lines = grep { /message_id=no-message/ } log_lines($LOG);
    like($lines[0], qr/verdict=fail_open .* error=plugin_error\b/, 'the missing message is logged');
}

# A lint pass abstains silently: no API call and no log line.
{
    my $before = scalar log_lines($LOG);
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin, undef, $main) = build_plugin('log_path' => $LOG, 'client' => $client, 'lint' => 1);

    my ($clean, $low, $high, $error) = both_evals($plugin, status_for('lint-pass@lint_rules'));
    is($error, '', 'a lint pass never raises');
    is($clean + $low + $high, 0, 'a lint pass fires no symbol');
    is($client->{'calls'}, 0, 'a lint pass makes no API call');
    is(scalar log_lines($LOG), $before, 'a lint pass writes no log line');
    ok($main->{'lint_rules'}, 'the lint flag was set for the case');
}

# An eval test never returns undef, whatever the collaborators do.
{
    my $breaker = FakeBreaker->new('die' => "still fine\n");
    my ($plugin) = build_plugin('log_path' => $LOG, 'breaker' => $breaker);

    my $clean = $plugin->check_pmg_ai_spam_clean(status_for());
    my $low   = $plugin->check_pmg_ai_spam_low(status_for());
    my $high  = $plugin->check_pmg_ai_spam_high(status_for());
    is($clean, 0, 'the clean eval test returns 0 rather than undef');
    is($low, 0, 'the low eval test returns 0 rather than undef');
    is($high, 0, 'the high eval test returns 0 rather than undef');
}

# A missing or non-object per-message status fails open instead of dying.
{
    my $client = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $client);

    my $undef_clean = eval { $plugin->check_pmg_ai_spam_clean(undef) };
    is($@, '', 'an absent message status never raises');
    is($undef_clean, 0, 'an absent message status fires no symbol');

    my $scalar_clean = eval { $plugin->check_pmg_ai_spam_clean('not-an-object') };
    is($@, '', 'a non-object message status never raises');
    is($scalar_clean, 0, 'a non-object message status fires no symbol');
    is($client->{'calls'}, 0, 'a missing message object makes no API call');
}

# The cache must not leak an outcome from one message to the next.
{
    my $spam = FakeClient->new('result' => FakeResult->new('probability' => 0.96));
    my ($plugin) = build_plugin('log_path' => $LOG, 'client' => $spam);

    my ($spam_clean, $spam_low, $spam_high) = both_evals($plugin, status_for('first@example.test'));
    is($spam_high, 1, 'the first message fires the high symbol');

    $plugin->set_client(FakeClient->new('result' => FakeResult->new('probability' => 0.02)));
    $plugin->set_breaker(FakeBreaker->new('result' => FakeResult->new('probability' => 0.02)));

    my ($ham_clean, $ham_low, $ham_high) = both_evals($plugin, status_for('second@example.test'));
    is($ham_clean, 1, 'a later message uses the new clean client result');
    is($ham_low + $ham_high, 0, 'a later message never inherits the earlier spam symbol');
}

done_testing();
