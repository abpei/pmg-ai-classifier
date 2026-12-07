#!/usr/bin/perl
# Real-socket probe for the P1d circuit breaker: a loopback HTTP server counts every connection,
# so "no HTTP traffic while open" is observed server side rather than asserted by a mock. The
# probe also exercises the cooldown with an injected clock, half-open recovery, reopen on a failed
# probe and per-process isolation. Exits non-zero when an expectation fails.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../../lib";

use POSIX ();
use IO::Socket::INET;
use JSON::PP ();
use File::Temp ();
use Time::HiRes ();

use PMG::AIClassifier::Breaker;
use PMG::AIClassifier::Client;
use PMG::AIClassifier::Config;

# Unbuffered output so a hang or a partial run is visible in the probe transcript.
$| = 1;

my $failures = 0;

# Prints one probe result and records a failure without aborting the remaining checks.
sub check {
    my ($ok, $label) = @_;
    print(($ok ? 'PASS' : 'FAIL') . " $label\n");
    $failures++ unless $ok;
    return $ok;
}

# Reads one HTTP request (line, headers, body) so the server can answer in protocol order.
sub read_request {
    my ($conn) = @_;

    my $request_line = <$conn>;
    my %headers;
    while (my $line = <$conn>) {
        last if $line =~ m{\A\r?\n\z};
        $headers{lc $1} = $2 if $line =~ m{\A([^:]+):\s*(.*?)\r?\n\z};
    }

    my $length = defined $headers{'content-length'} ? $headers{'content-length'} : 0;
    my $body   = '';
    while (length($body) < $length) {
        my $read = read($conn, my $buffer, $length - length $body);
        last unless $read;
        $body .= $buffer;
    }

    return ($request_line, \%headers, $body);
}

# Writes one response. Mode "ok" is a sentinel reply, "fail" is a 500, "deny" is a 401.
sub write_response {
    my ($conn, $mode) = @_;

    if ($mode eq 'ok') {
        my $body = JSON::PP->new->canonical->encode({
            'id'      => 'gen-breaker-probe',
            'object'  => 'chat.completion',
            'choices' => [{
                'index'   => 0,
                'message' => {
                    'role'    => 'assistant',
                    'content' => "Bulk mailing with a lookalike link and no unsubscribe path.\n"
                        . "SPAM_PROBABILITY: 0.91",
                },
                'finish_reason' => 'stop',
            }],
        });

        print {$conn} 'HTTP/1.1 200 OK' . "\r\n"
            . 'Content-Type: application/json' . "\r\n"
            . 'Content-Length: ' . length($body) . "\r\n"
            . 'Connection: close' . "\r\n\r\n"
            . $body;
        return;
    }

    if ($mode eq 'deny') {
        my $body = '{"error":{"message":"no valid credential","code":401}}';
        print {$conn} 'HTTP/1.1 401 Unauthorized' . "\r\n"
            . 'Content-Type: application/json' . "\r\n"
            . 'Content-Length: ' . length($body) . "\r\n"
            . 'Connection: close' . "\r\n\r\n"
            . $body;
        return;
    }

    my $body = 'upstream unavailable';
    print {$conn} 'HTTP/1.1 500 Internal Server Error' . "\r\n"
        . 'Content-Type: text/plain' . "\r\n"
        . 'Content-Length: ' . length($body) . "\r\n"
        . 'Connection: close' . "\r\n\r\n"
        . $body;

    return;
}

# Starts a loopback server. It serves the plan in order, then keeps accepting (and counting) so a
# stray request after the plan is still visible in the counter. Returns pid, port and count path.
sub start_server {
    my (@plan) = @_;

    my $listener = IO::Socket::INET->new(
        'LocalAddr' => '127.0.0.1',
        'LocalPort' => 0,
        'Listen'    => 16,
        'ReuseAddr' => 1,
        'Proto'     => 'tcp',
    ) or die "cannot listen on loopback: $!\n";

    my $count_file = File::Temp->new('SUFFIX' => '.count', 'TMPDIR' => 1);
    my $count_path = $count_file->filename;
    my $port       = $listener->sockport;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        # Child: serve one connection per plan entry, then count any further connection as a
        # protocol failure so the probe notices traffic that should never have been sent.
        for my $mode (@plan) {
            my $conn = $listener->accept();
            POSIX::_exit(1) unless $conn;
            binmode($conn);
            read_request($conn);
            _count_connection($count_path);
            write_response($conn, $mode);
            close($conn);
        }

        while (my $conn = $listener->accept()) {
            binmode($conn);
            read_request($conn);
            _count_connection($count_path);
            write_response($conn, 'fail');
            close($conn);
        }

        POSIX::_exit(0);
    }

    close($listener);

    return ($pid, $port, $count_path);
}

# Appends one marker per accepted connection and closes at once so the parent sees the count.
sub _count_connection {
    my ($path) = @_;

    open(my $fh, '>>', $path) or return;
    print {$fh} 'x';
    close($fh);
    return;
}

# Returns the number of connections the server has accepted so far.
sub connection_count {
    my ($path) = @_;
    my $size = -s $path;
    return defined $size ? $size : 0;
}

# Waits for the server child without blocking forever; kills it on timeout.
sub reap_child {
    my ($pid, $timeout) = @_;

    my $deadline = time() + $timeout;
    while (time() < $deadline) {
        my $waited = waitpid($pid, POSIX::WNOHANG());
        return 1 if $waited == $pid || $waited == -1;
        select(undef, undef, undef, 0.05);
    }

    kill('KILL', $pid);
    waitpid($pid, 0);
    return 0;
}

# Writes a config file pointing at the loopback endpoint and returns a Config object.
sub build_config {
    my ($port) = @_;

    my $dir  = File::Temp::tempdir('pmgai-breaker-probe-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
    my $path = "$dir/config.json";

    open(my $fh, '>', $path) or die "cannot write config: $!\n";
    print {$fh} JSON::PP->new->canonical->encode({
        'openrouter_api_key' => 'probe-key-0123456789',
        'openrouter_url'     => "http://127.0.0.1:$port/v1/chat/completions",
        'model'              => 'probe/model',
        'timeout_seconds'    => 5,
        'max_tokens'         => 400,
    });
    close($fh);
    chmod 0644, $path;

    return PMG::AIClassifier::Config->new('path' => $path);
}

# A controllable clock for the breaker, so the 300 second cooldown needs no wall clock wait.
my $NOW   = 10_000;
my $clock = sub { return $NOW };

# One classification through breaker and client.
sub classify_once {
    my ($breaker, $client) = @_;
    return $breaker->classify('client' => $client, 'payload' => "== evidence ==\nsubject: breaker probe");
}

# Scenario 1: five real 5xx replies open the circuit, further calls send nothing, and one real
# successful probe after the cooldown closes it again.
{
    my ($pid, $port, $count_path) = start_server(('fail') x 5, 'ok');
    my $client  = PMG::AIClassifier::Client->new('config' => build_config($port));
    my $breaker = PMG::AIClassifier::Breaker->new('clock' => $clock);

    my $last;
    $last = classify_once($breaker, $client) for 1 .. 5;

    check(!$last->ok, 'open: the fifth real reply is not a success');
    check($last->error eq 'unavailable', 'open: the real 500 is classified as unavailable');
    check(defined $last->latency_ms, 'open: the real attempt records latency');
    check($breaker->state eq 'open', 'open: five real 500 replies open the circuit');
    check($breaker->consecutive_failures == 5, 'open: the real failures are all counted');
    check(connection_count($count_path) == 5, 'open: the server observed exactly five calls');

    for my $attempt (1 .. 3) {
        my $refused = classify_once($breaker, $client);
        check($refused->error eq 'circuit_open', "cooldown: refusal $attempt reports circuit_open");
        check($refused->latency_ms == 0, "cooldown: refusal $attempt records no latency");
        check(!defined $refused->probability, "cooldown: refusal $attempt has no probability");
    }
    check(connection_count($count_path) == 5, 'cooldown: the server saw zero further connections');
    check($breaker->retry_after_seconds == 300, 'cooldown: the full 300 second cooldown is reported');

    $NOW += 299;
    my $early = classify_once($breaker, $client);
    check($early->error eq 'circuit_open', 'cooldown: a call at 299 seconds is still refused');
    check($early->retry_after_seconds == 1, 'cooldown: one second remains');
    check(connection_count($count_path) == 5, 'cooldown: the 299 second refusal sent no traffic');

    $NOW += 1;
    check($breaker->state eq 'half_open', 'half open: the state follows the injected clock');
    my $probe = classify_once($breaker, $client);
    check($probe->ok, 'half open: one real probe after the cooldown succeeds');
    check($probe->probability == 0.91, 'half open: the probe carries the parsed probability');
    check($breaker->state eq 'closed', 'half open: a successful probe closes the circuit');
    check($breaker->consecutive_failures == 0, 'half open: a successful probe resets the counter');
    check(connection_count($count_path) == 6, 'half open: exactly one probe reached the server');

    kill('KILL', $pid);
    reap_child($pid, 5);
}

# Scenario 2: a failed probe reopens the circuit with a fresh cooldown, and the next call sends
# nothing. A real 401 is also proven to count, since it carries an HTTP status.
{
    my ($pid, $port, $count_path) = start_server(('fail') x 5, 'fail');
    my $client  = PMG::AIClassifier::Client->new('config' => build_config($port));
    my $breaker = PMG::AIClassifier::Breaker->new('clock' => $clock);

    classify_once($breaker, $client) for 1 .. 5;
    check($breaker->state eq 'open', 'reopen: five real failures open the circuit');
    check(connection_count($count_path) == 5, 'reopen: five connections were observed');

    $NOW += 300;
    my $failed_probe = classify_once($breaker, $client);
    check($failed_probe->error eq 'unavailable', 'reopen: the failed probe reports the real category');
    check($breaker->state eq 'open', 'reopen: a failed probe reopens the circuit');
    check($breaker->retry_after_seconds == 300, 'reopen: the failed probe restarts the cooldown');
    check(connection_count($count_path) == 6, 'reopen: the probe made exactly one connection');

    my $blocked = classify_once($breaker, $client);
    check($blocked->error eq 'circuit_open', 'reopen: the next call is refused');
    check(connection_count($count_path) == 6, 'reopen: the refused call sent no connection');

    # A forked child must start from a fresh breaker, not the parent's open state.
    my $fork_pid = fork();
    die "cannot fork: $!\n" unless defined $fork_pid;
    if ($fork_pid == 0) {
        my $child = PMG::AIClassifier::Breaker->instance;
        POSIX::_exit($child->is_closed && $child->consecutive_failures == 0 ? 0 : 1);
    }
    waitpid($fork_pid, 0);
    check(($? >> 8) == 0, 'per process: a forked child starts from a fresh closed breaker');
    check($breaker->state eq 'open', 'per process: the parent breaker is still open after the fork');

    kill('KILL', $pid);
    reap_child($pid, 5);
}

# Scenario 3: a real 401 counts as a genuine attempt and opens the circuit.
{
    my ($pid, $port, $count_path) = start_server(('deny') x 5);
    my $client  = PMG::AIClassifier::Client->new('config' => build_config($port));
    my $breaker = PMG::AIClassifier::Breaker->new('clock' => $clock);

    my $last;
    $last = classify_once($breaker, $client) for 1 .. 5;

    check($last->error eq 'auth_error', 'auth: the real 401 is classified as auth_error');
    check($breaker->state eq 'open', 'auth: five real 401 replies open the circuit');
    check(connection_count($count_path) == 5, 'auth: five connections were observed');

    kill('KILL', $pid);
    reap_child($pid, 5);
}

# Scenario 4: an unusable configuration makes no connection at all and never opens the circuit.
{
    my ($pid, $port, $count_path) = start_server();
    my $dir    = File::Temp::tempdir('pmgai-breaker-probe-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
    my $client = PMG::AIClassifier::Client->new('config' => PMG::AIClassifier::Config->new('path' => "$dir/absent.json"));
    my $breaker = PMG::AIClassifier::Breaker->new('clock' => $clock);

    my $last;
    $last = classify_once($breaker, $client) for 1 .. 6;

    check($last->error eq 'unavailable', 'preflight: an unusable config reports unavailable');
    check($last->error_detail =~ m{configuration unavailable: missing_file}, 'preflight: the config category is preserved');
    check($breaker->state eq 'closed', 'preflight: a broken config never opens the circuit');
    check($breaker->consecutive_failures == 0, 'preflight: pre-flight failures are not counted');
    check(connection_count($count_path) == 0, 'preflight: the server saw no connection');

    kill('KILL', $pid);
    reap_child($pid, 5);
}

print $failures ? "RESULT: $failures probe check(s) failed\n" : "RESULT: all probe checks passed\n";
exit($failures ? 1 : 0);
