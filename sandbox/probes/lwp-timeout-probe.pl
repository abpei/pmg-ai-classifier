#!/usr/bin/perl
# Probes whether LWP::UserAgent's timeout is an inactivity limit or a wall-clock cap.
# Drip mode sends one body byte per second for longer than the timeout; stall mode goes silent.
use strict;
use warnings;
use IO::Socket::INET;
use LWP::UserAgent;
use HTTP::Response;
use Time::HiRes qw(time sleep);
use POSIX qw(_exit);

my $mode    = shift(@ARGV) // 'drip';
my $timeout = 3;    # LWP timeout in seconds
my $bytes   = 8;    # body bytes, delivered one per second in drip mode
my $stall   = 12;   # seconds of silence in stall mode
my $failures = 0;

die "usage: $0 [drip|stall]\n" unless $mode eq 'drip' || $mode eq 'stall';

print "lwp_version=$LWP::UserAgent::VERSION http_message_version=$HTTP::Message::VERSION perl=$]\n";

# Opens a loopback listener on an ephemeral port and returns it.
my $listener = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => 0,
    Proto     => 'tcp',
    Listen    => 5,
    ReuseAddr => 1,
) or die "cannot listen on loopback: $!\n";

my $port = $listener->sockport;

# Forks a single-request server that either drips bytes slowly or stalls after the headers.
STDOUT->flush();
my $pid = fork();
die "fork failed: $!\n" unless defined $pid;

if ($pid == 0) {
    my $conn = $listener->accept();
    _exit(1) unless $conn;
    $conn->autoflush(1);
    print $conn "HTTP/1.1 200 OK\r\n"
      . "Content-Type: text/plain\r\n"
      . "Content-Length: $bytes\r\n"
      . "Connection: close\r\n\r\n";
    if ($mode eq 'drip') {
        for my $i (1 .. $bytes) {
            sleep 1;
            print $conn 'x';
        }
    }
    else {
        sleep $stall;
        print $conn 'x' x $bytes;
    }
    close $conn;
    _exit(0);
}

close $listener;

# Runs one timed request against the probe server.
my $ua = LWP::UserAgent->new(timeout => $timeout, keep_alive => 0, agent => 'pmg-ai-classifier-sandbox-probe');
my $started = time;
my $response = $ua->get("http://127.0.0.1:$port/");
my $wall_ms = int(0.5 + (time - $started) * 1000);

my $summary = sprintf(
    'mode=%s timeout_s=%d wall_ms=%d success=%d status=%s body_bytes=%d client_warning=%s',
    $mode, $timeout, $wall_ms, ($response->is_success ? 1 : 0),
    ($response->status_line // 'none'), length($response->decoded_content // ''),
    ($response->header('Client-Warning') // 'none'),
);
$summary =~ s/\s+/ /g;
print "$summary\n";

# Judges the observation against the documented semantics of each mode.
if ($mode eq 'drip') {
    if ($response->is_success && $wall_ms > $timeout * 1000) {
        print "VERDICT drip: request completed in ${wall_ms}ms with a ${timeout}s timeout"
          . " -> timeout is an inactivity limit, not a wall-clock cap\n";
    }
    else {
        print "VERDICT drip: FAIL unexpected result (success="
          . ($response->is_success ? 1 : 0) . ", wall_ms=$wall_ms)\n";
        $failures++;
    }
}
else {
    my $body = $response->decoded_content // '';
    my $truncated = length($body) < $bytes;
    my $window_ok = $wall_ms >= 2000 && $wall_ms <= 8000;
    if ($truncated && $window_ok) {
        print "VERDICT stall: request aborted after ${wall_ms}ms of silence with a ${timeout}s timeout"
          . " -> inactivity timeout is enforced\n";
        print "NOTE stall: the client still reported status="
          . ($response->status_line // 'none')
          . " and is_success=" . ($response->is_success ? 1 : 0)
          . " with " . length($body) . " of $bytes body bytes,"
          . " so a mid-body timeout cannot be detected from is_success alone\n";
    }
    else {
        print "VERDICT stall: FAIL unexpected result (success="
          . ($response->is_success ? 1 : 0) . ", wall_ms=$wall_ms, status="
          . ($response->status_line // 'none') . ", body_bytes=" . length($body) . ")\n";
        $failures++;
    }
}

kill 'KILL', $pid;
waitpid($pid, 0);

exit($failures ? 1 : 0);
