#!/usr/bin/perl
# Real-socket probe for the P1c client: a loopback HTTP server exercises the actual LWP path, so
# the request shape, the sentinel verdict, the measured latency and the timeout category are
# verified end to end without any external network. Exits non-zero when an expectation fails.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../../lib";

use POSIX ();
use IO::Socket::INET;
use JSON::PP ();
use File::Temp ();
use Time::HiRes ();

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

# Starts a single-connection loopback server. Mode "reply" answers with a sentinel reply and
# records the request; mode "stall" accepts and then sends nothing, forcing an inactivity timeout.
# Returns the child pid, the port, and the path of the request record file.
sub start_server {
    my ($mode) = @_;

    my $listener = IO::Socket::INET->new(
        'LocalAddr' => '127.0.0.1',
        'LocalPort' => 0,
        'Listen'    => 5,
        'ReuseAddr' => 1,
        'Proto'     => 'tcp',
    ) or die "cannot listen on loopback: $!\n";

    my $record = File::Temp->new('SUFFIX' => '.json', 'TMPDIR' => 1);
    my $record_path = $record->filename;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        # Child: serve exactly one connection, then leave without running any parent cleanup.
        my $conn = $listener->accept();
        POSIX::_exit(1) unless $conn;
        binmode($conn);

        if ($mode eq 'stall') {
            sleep 20;
            POSIX::_exit(0);
        }

        my $request_line = <$conn>;
        my %headers;
        while (my $line = <$conn>) {
            last if $line =~ m{\A\r?\n\z};
            $headers{lc $1} = $2 if $line =~ m{\A([^:]+):\s*(.*?)\r?\n\z};
        }

        my $length = defined $headers{'content-length'} ? $headers{'content-length'} : 0;
        my $body = '';
        while (length($body) < $length) {
            my $read = read($conn, my $buffer, $length - length $body);
            last unless $read;
            $body .= $buffer;
        }

        open(my $out, '>', $record_path) or POSIX::_exit(1);
        print {$out} JSON::PP->new->canonical->encode({
            'request_line' => defined $request_line ? $request_line : '',
            'headers'      => \%headers,
            'body'         => $body,
        });
        close($out);

        my $payload = JSON::PP->new->canonical->encode({
            'id'      => 'gen-probe-1',
            'object'  => 'chat.completion',
            'choices' => [{
                'index'         => 0,
                'message'       => {
                    'role'    => 'assistant',
                    'content' => "Bulk mailing with a lookalike link and no unsubscribe path.\n"
                        . "SPAM_PROBABILITY: 0.91",
                },
                'finish_reason' => 'stop',
            }],
        });

        print {$conn} 'HTTP/1.1 200 OK' . "\r\n"
            . 'Content-Type: application/json' . "\r\n"
            . 'Content-Length: ' . length($payload) . "\r\n"
            . 'Connection: close' . "\r\n\r\n"
            . $payload;
        close($conn);
        POSIX::_exit(0);
    }

    return ($pid, $listener->sockport, $record_path);
}

# Waits for the server child without ever blocking the probe forever; kills it on timeout.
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

# Writes a config file pointing at the loopback endpoint and returns a Config object. The
# directory cleans up at exit, so the file outlives this function and the client can read it.
sub build_config {
    my ($port, $timeout) = @_;

    my $dir  = File::Temp::tempdir('pmgai-probe-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
    my $path = "$dir/config.json";

    open(my $fh, '>', $path) or die "cannot write config: $!\n";
    print {$fh} JSON::PP->new->canonical->encode({
        'openrouter_api_key' => 'probe-key-0123456789',
        'openrouter_url'     => "http://127.0.0.1:$port/v1/chat/completions",
        'model'              => 'probe/model',
        'timeout_seconds'    => $timeout,
        'max_tokens'         => 400,
    });
    close($fh);
    chmod 0644, $path;

    return PMG::AIClassifier::Config->new('path' => $path);
}

# Scenario 1: a real 200 reply over a real socket, with the parsed verdict and the request shape.
{
    my ($pid, $port, $record_path) = start_server('reply');
    my $config = build_config($port, 5);
    my $client = PMG::AIClassifier::Client->new('config' => $config);

    my $started = Time::HiRes::time();
    my $result  = $client->classify('payload' => "== evidence ==\nsubject: probe message");
    my $wall_ms = int((Time::HiRes::time() - $started) * 1000 + 0.5);

    check(reap_child($pid, 10), 'reply: the server child finished');

    check($result->ok, 'reply: the call succeeded');
    check($result->probability == 0.91, 'reply: the sentinel probability is parsed');
    check($result->source eq 'sentinel', 'reply: the verdict source is the sentinel');
    check($result->http_status == 200, 'reply: the status is 200');
    check($result->latency_ms >= 0, 'reply: elapsed milliseconds are recorded');
    check($result->latency_ms <= $wall_ms + 100, 'reply: the recorded latency is inside the wall clock');
    check($result->model eq 'probe/model', 'reply: the configured model is echoed');

    my $observed = JSON::PP->new->decode(_slurp($record_path));
    check($observed->{'request_line'} =~ m{\APOST /v1/chat/completions HTTP/1\.[01]}, 'reply: the server saw a POST to the configured path');
    check(($observed->{'headers'}{'content-type'} // '') =~ m{\Aapplication/json}, 'reply: the server saw a JSON content type');
    check(($observed->{'headers'}{'authorization'} // '') eq 'Bearer probe-key-0123456789', 'reply: the key arrived in the Authorization header');

    my $body = JSON::PP->new->decode($observed->{'body'});
    check(join(',', sort keys %{$body}) eq 'max_tokens,messages,model', 'reply: the body carries exactly the three frozen keys');
    check($body->{'messages'}[1]{'content'} eq "== evidence ==\nsubject: probe message", 'reply: the evidence payload arrived unchanged');
    check($body->{'messages'}[0]{'content'} =~ m{SPAM_PROBABILITY: <number between 0 and 1>\s*\z}, 'reply: the system prompt ends with the sentinel contract');
    check(!exists $body->{'response_format'}, 'reply: no response_format parameter was sent');
}

# Scenario 2: a server that accepts and then goes silent must surface as the timeout category,
# and the client must give up near the configured inactivity limit rather than at the stall end.
{
    my ($pid, $port, $record_path) = start_server('stall');
    my $config = build_config($port, 1);
    my $client = PMG::AIClassifier::Client->new('config' => $config);

    my $started = Time::HiRes::time();
    my $result  = $client->classify('payload' => 'probe');
    my $wall_ms = int((Time::HiRes::time() - $started) * 1000 + 0.5);

    kill('KILL', $pid);
    reap_child($pid, 5);

    check(!$result->ok, 'stall: the call failed');
    check($result->error eq 'timeout', 'stall: the category is timeout');
    check($result->latency_ms >= 900, 'stall: the latency reached the configured limit');
    check($wall_ms < 6000, 'stall: the client returned long before the 20s stall ended');
    check($result->error_detail !~ m{probe-key}, 'stall: the failure detail carries no credential');
}

print $failures ? "RESULT: $failures probe check(s) failed\n" : "RESULT: all probe checks passed\n";
exit($failures ? 1 : 0);

# Reads a whole file, returning an empty string when it is missing.
sub _slurp {
    my ($path) = @_;

    open(my $fh, '<', $path) or return '';
    local $/;
    my $content = <$fh>;
    close($fh);
    return defined $content ? $content : '';
}
