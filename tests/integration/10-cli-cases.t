#!/usr/bin/perl
# End-to-end P3a integration: installs the real plugin and rules file in the sandbox production
# paths, points the frozen config path at a loopback OpenRouter stub, then runs the real
# SpamAssassin CLI once per clean-room case. It asserts the fired symbols and scores, one API call
# and one log line per message, the log contract, fail-open categories, and the bounded payload
# sent for an oversized body with and without include_body.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/../../lib";

use File::Temp ();
use Test::More;

use TestEnv qw(
    fixtures_root fixture_path load_cases case_filter sandbox_status
    install_production_files write_config suite_key
    run_sa effective_score status_symbols log_records fixture_message_id
);
use StubServer;

# The suite writes the plugin into shared perl paths and the frozen config path, so it refuses to
# run anywhere but the disposable P0 sandbox.
my ($sandbox_ok, $sandbox_reason) = sandbox_status();
plan skip_all => $sandbox_reason unless $sandbox_ok;

my $manifest = load_cases();
my @cases    = case_filter($manifest->{'cases'});
ok(scalar(@cases) > 0, 'the manifest selects at least one case');

my $fixtures = fixtures_root();
my $tmp      = File::Temp->newdir('p3a-cli-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
my $log      = $tmp->dirname . '/classifier.log';
my $records  = $tmp->dirname . '/requests.jsonl';

$ENV{'PMG_AI_TEST_LOG'} = $log;

install_production_files();

my $stub = StubServer->new(
    'fixtures_root' => $fixtures,
    'cases'         => $manifest->{'cases'},
    'request_log'   => $records,
);
my $port = $stub->start();
$ENV{'PMG_AI_TEST_STUB_URL'} = "http://127.0.0.1:$port/v1/chat/completions";

# Cases that share a mail fixture share its marker; the stub routes to the first owner, so the
# routing assertion accepts any case that carries the same marker.
my %marker_owner;
for my $entry (@{ $manifest->{'cases'} }) {
    next unless defined $entry->{'marker'};
    push @{ $marker_owner{ $entry->{'marker'} } }, $entry->{'id'};
}

for my $case (@cases) {
    _run_case($case);
}

# After the loop every case has proven its own call count, so the only remaining global property
# is that no message was routed to the unknown fallback.
$stub->stop();

done_testing();

# Runs one case end to end and asserts every observable field against the manifest.
sub _run_case {
    my ($case) = @_;

    subtest $case->{'id'} => sub {
        my $mail = fixture_path($case->{'mail'});
        ok(-f $mail, 'the mail fixture exists');

        write_config(%{ $case->{'config'} || {} });
        $stub->reset_requests();
        unlink $log if -e $log;

        my ($rc, $output) = run_sa('-L', '-t', $mail);
        is($rc, 0, 'spamassassin exits 0');

        # Symbols: exactly the expected set, and no other classifier symbol.
        my $symbols  = status_symbols($output);
        my @observed = sort keys %{$symbols};
        my @expected = sort @{ $case->{'expect'}{'symbols'} };
        is_deeply(\@observed, \@expected, 'exactly the expected classifier symbols fire');

        # Scores: the default score is asserted for a fired symbol, absence for the others.
        my $expect_scores = $case->{'expect'}{'scores'};
        for my $symbol (qw(PMG_AI_SPAM_CLEAN PMG_AI_SPAM_LOW PMG_AI_SPAM_HIGH)) {
            my $observed_score = effective_score($output, $symbol);
            if (exists $expect_scores->{$symbol}) {
                is($observed_score, $expect_scores->{$symbol}, "$symbol carries its default score");
            }
            else {
                ok(!defined $observed_score, "$symbol carries no score");
            }
        }

        # Traffic: the expected number of calls, routed by marker, authenticated, model named.
        my $requests = $stub->requests();
        is(scalar @{$requests}, $case->{'expect'}{'requests'}, 'the expected number of API calls');
        if (@{$requests}) {
            my @owners = @{ $marker_owner{ $case->{'marker'} } || [] };
            ok(
                scalar(grep { $_ eq $requests->[0]{'case'} } @owners),
                'the stub matched a case that carries this marker',
            );
            is($requests->[0]{'auth'}, 1, 'the request carried an Authorization header');
            like($requests->[0]{'model'}, qr{\A\S+\z}, 'the request named a model');
        }

        # Log: exactly one line, the documented fields, and no message text or credential.
        my @lines = @{ log_records($log) };
        is(scalar @lines, 1, 'exactly one log line for one classification');

        if (@lines) {
            my $record = $lines[0];
            is($record->{'verdict'}, $case->{'expect'}{'verdict'}, 'the log verdict matches');

            if (defined $case->{'expect'}{'error'}) {
                is($record->{'error'}, $case->{'expect'}{'error'}, 'the log error category matches');
            }
            else {
                ok(!defined $record->{'error'}, 'a usable verdict carries no error category');
            }

            if (defined $case->{'expect'}{'probability'}) {
                is(
                    $record->{'probability'},
                    sprintf('%.4f', $case->{'expect'}{'probability'}),
                    'the log probability matches',
                );
            }
            else {
                ok(!defined $record->{'probability'}, 'a fail-open line carries no probability');
            }

            my $prefix = substr(fixture_message_id($mail), 0, 24);
            my $key    = suite_key();
            is($record->{'message_id'}, $prefix, 'the log message id is the 24 character prefix');
            like($record->{'line'}, qr{\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z }, 'the log line is ISO 8601 UTC');
            unlike($record->{'line'}, qr/\Q$case->{'marker'}\E/, 'the log line carries no body marker');
            unlike($record->{'line'}, qr/\Q$key\E/, 'the log line carries no API key');
            unlike($record->{'line'}, qr/SPAM_PROBABILITY/, 'the log line carries no reply sentinel');

            # Explanation: enabled appends the sanitized field on one line; disabled keeps the
            # frozen five-field shape and never writes the field.
            if (defined $case->{'expect'}{'explanation'}) {
                is(
                    $record->{'explanation'},
                    $case->{'expect'}{'explanation'},
                    'the enabled log line carries the sanitized explanation',
                );
                unlike($record->{'line'}, qr/[\x00-\x1f\x7f]/, 'the enabled log line carries no control characters');
                like(
                    $record->{'line'},
                    qr/ explanation=\Q$case->{'expect'}{'explanation'}\E\z/,
                    'the enabled log line ends with the explanation field',
                );
            }
            else {
                ok(!defined $record->{'explanation'}, 'the disabled log line omits the explanation field');
                unlike($record->{'line'}, qr/\bexplanation=/, 'the disabled log line has no explanation key');
                is(
                    scalar(split / /, $record->{'line'}),
                    5,
                    'the disabled log line keeps the frozen five-field shape',
                );
            }

            # Reasoning stays unlogged whenever the stub returns a separate reasoning field.
            if (defined $case->{'reasoning'}) {
                unlike(
                    $record->{'line'},
                    qr/\Q$case->{'reasoning'}\E/,
                    'the provider reasoning field never reaches the log line',
                );
            }
        }

        # Payload bounds: token presence and body size recorded by the stub, never the body.
        my $request_expect = $case->{'request'} || {};
        if (@{$requests}) {
            my %token = map { $_ => 1 } @{ $requests->[0]{'tokens'} };

            for my $token (@{ $request_expect->{'contains'} || [] }) {
                ok($token{$token}, "the request carries $token");
            }
            for my $token (@{ $request_expect->{'excludes'} || [] }) {
                ok(!$token{$token}, "the request does not carry $token");
            }
            if (defined $request_expect->{'body_max'}) {
                cmp_ok(
                    $requests->[0]{'body_bytes'}, '<=', $request_expect->{'body_max'},
                    'the request body stays under the bound',
                );
            }
            if (defined $request_expect->{'body_min'}) {
                cmp_ok(
                    $requests->[0]{'body_bytes'}, '>=', $request_expect->{'body_min'},
                    'the request body reaches the bound',
                );
            }
        }

        return;
    };
}
