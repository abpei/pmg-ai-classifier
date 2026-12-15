#!/usr/bin/perl
# Logger integration tests: real client and breaker result objects flow into the log, every
# failure category produces the fail-open line shape, privacy markers in the payload and reply
# never reach the file, and the runtime identity can actually append to a correctly owned log.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();
use POSIX ();

use ClientMock;
use PMG::AIClassifier::Breaker;
use PMG::AIClassifier::Client;
use PMG::AIClassifier::Config;
use PMG::AIClassifier::Logger;
use TestHelper qw(make_temp_dir write_file write_config);

my $json   = JSON::PP->new->canonical;
my $SECRET = 'sk-or-v1-fedcba9876543210';

# Distinct markers in the payload and in the reply, so either one reaching the log is provable.
my $BODY_MARKER   = 'BODY-MARKER-4242';
my $HEADER_MARKER = 'HEADER-MARKER-5353';
my $REPLY_MARKER  = 'REPLY-MARKER-6464';

# Builds a real config object over a temporary file, with the option to override any key.
sub build_config {
    my (%overrides) = @_;

    my $dir  = make_temp_dir();
    my $path = write_config($dir, $json->encode({
        'openrouter_api_key' => $SECRET,
        %overrides,
    }));

    return PMG::AIClassifier::Config->new(path => $path);
}

# Builds an evidence payload that carries the API key and both markers, exactly as a message
# header and body would after P1b extraction.
sub sensitive_payload {
    return join(
        "\n",
        'subject: Invoice 4711 is ready',
        "x-custom-header: $HEADER_MARKER $SECRET",
        '',
        "Body text with $BODY_MARKER and $SECRET",
    );
}

# Wraps assistant content in an OpenAI style chat completions envelope.
sub reply_body {
    my ($content, %args) = @_;

    my $finish = exists $args{'finish_reason'} ? $args{'finish_reason'} : 'stop';
    my $message = { 'role' => 'assistant', 'content' => $content };
    $message->{'reasoning'} = $args{'reasoning'} if exists $args{'reasoning'};

    return $json->encode({
        'choices' => [
            {
                'message'       => $message,
                'finish_reason' => $finish,
            },
        ],
    });
}

# Runs one client classification against a canned response, with a deterministic clock.
sub classify_once {
    my (%args) = @_;

    my $agent = ClientMock->new(responder => sub {
        return ClientMock->response($args{'code'}, $args{'message'}, $args{'body'});
    });

    my @ticks = (1000.000, 1000.250);
    my $client = PMG::AIClassifier::Client->new(
        'config'     => $args{'config'},
        'user_agent' => $agent,
        'clock'      => sub { return shift @ticks; },
    );

    my $payload = exists $args{'payload'} ? $args{'payload'} : sensitive_payload();
    my $result  = $client->classify('payload' => $payload);

    return ($result, $agent);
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

# Builds a fresh logger over a temporary file, configured for secret redaction.
sub new_logger {
    my ($config) = @_;

    my $dir = make_temp_dir();
    my $path = "$dir/classifier.log";

    return (
        PMG::AIClassifier::Logger->new(
            'path'   => $path,
            'config' => $config,
            'clock'  => sub { return 1_796_638_530 },
        ),
        $path,
    );
}

# A successful classification reaches the log as one high line, with no payload or reply text.
my $config = build_config();
my ($success, $success_agent) = classify_once(
    'config'  => $config,
    'code'    => 200,
    'message' => 'OK',
    'body'    => reply_body(
        "The message looks suspicious. $REPLY_MARKER $SECRET\nSPAM_PROBABILITY: 0.94",
        'reasoning' => 'REASONING-DEFAULT-MARKER must never reach the log',
    ),
);
ok($success->ok, 'the client parsed the sentinel reply');
is($success->probability, 0.94, 'the client produced the expected probability');
is($success_agent->call_count, 1, 'the client made exactly one call');

my ($logger, $log_path) = new_logger($config);
is($logger->record('message_id' => '<abc123@example.invalid>', 'result' => $success, 'config' => $config), 1, 'record writes the line');
my @lines = log_lines($log_path);
is(scalar @lines, 1, 'one classification produced one line');
is(
    $lines[0],
    '2026-12-07T10:15:30Z message_id=abc123@example.invalid verdict=high probability=0.9400 latency_ms=250',
    'the integrated high line has the frozen format',
);
is(scalar(split ' ', $lines[0]), 5, 'the high line carries exactly the five documented fields');

my $first_log = slurp($log_path);
unlike($first_log, qr/\Q$SECRET\E/, 'the API key never reaches the log');
unlike($first_log, qr/\Q$BODY_MARKER\E/, 'the body marker never reaches the log');
unlike($first_log, qr/\Q$HEADER_MARKER\E/, 'the header marker never reaches the log');
unlike($first_log, qr/\Q$REPLY_MARKER\E/, 'the reply marker never reaches the log');
unlike($first_log, qr/Invoice 4711/, 'the subject never reaches the log');
unlike($first_log, qr/x-custom-header/, 'a header name never reaches the log');
unlike($first_log, qr/SPAM_PROBABILITY/, 'the reply sentinel never reaches the log');
unlike($first_log, qr/suspicious/i, 'the model explanation never reaches the log by default');
unlike($first_log, qr/REASONING-DEFAULT-MARKER/, 'the provider reasoning field never reaches the log');
like($first_log, qr/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z /, 'the line starts with an ISO 8601 UTC timestamp');
ok(!-e "$log_path.tmp", 'no temporary file is left behind');

# A percent sentinel still becomes the documented low verdict.
my ($percent) = classify_once(
    'config'  => $config,
    'code'    => 200,
    'message' => 'OK',
    'body'    => reply_body("$REPLY_MARKER\nSPAM_PROBABILITY: 85"),
);
$logger->record('message_id' => 'percent-id', 'result' => $percent, 'config' => $config);
my $percent_line = (log_lines($log_path))[-1];
like($percent_line, qr/message_id=percent-id verdict=low probability=0\.8500 latency_ms=250\z/, 'a percent reply is normalised and logged as low');

# Every documented failure category produces a fail-open line with that category.
my @failure_cases = (
    ['server error',        500, 'Internal Server Error', "upstream error $REPLY_MARKER $SECRET", 'unavailable'],
    ['rate limited',        429, 'Too Many Requests',     "slow down $REPLY_MARKER $SECRET",   'rate_limited'],
    ['unauthorized',        401, 'Unauthorized',          "denied $REPLY_MARKER $SECRET",      'auth_error'],
    ['bad gateway',         502, 'Bad Gateway',           "bad gateway $REPLY_MARKER $SECRET", 'unavailable'],
    ['inactivity timeout',  500, 'Internal Server Error', 'read timeout while reading the response', 'timeout'],
    ['request timeout',     408, 'Request Timeout',       "timeout $REPLY_MARKER $SECRET",     'timeout'],
    ['garbage reply',       200, 'OK',                    "not json $REPLY_MARKER $SECRET",    'unusable_response'],
    ['empty reply',         200, 'OK',                    '',                                  'unusable_response'],
    ['missing sentinel',    200, 'OK',                    reply_body("$REPLY_MARKER no verdict here"), 'unusable_response'],
    ['unusable sentinel',   200, 'OK',                    reply_body("$REPLY_MARKER\nSPAM_PROBABILITY: 250"), 'unusable_response'],
);

for my $case (@failure_cases) {
    my ($label, $code, $message, $body, $expected) = @{$case};

    my ($result) = classify_once(
        'config'  => $config,
        'code'    => $code,
        'message' => $message,
        'body'    => $body,
    );

    is($result->error, $expected, "$label is categorised as $expected before logging");
    $logger->record('message_id' => 'fail-' . $expected, 'result' => $result, 'config' => $config);
    my $line = (log_lines($log_path))[-1];
    like(
        $line,
        qr/verdict=fail_open latency_ms=250 error=\Q$expected\E\z/,
        "$label is logged as fail_open with $expected",
    );
    unlike($line, qr/probability=/, "$label logs no probability");
}

# The whole log stays clean after every failure case.
my $all_log = slurp($log_path);
unlike($all_log, qr/\Q$SECRET\E/, 'no failure case leaked the API key');
unlike($all_log, qr/\Q$BODY_MARKER\E/, 'no failure case leaked the body marker');
unlike($all_log, qr/\Q$HEADER_MARKER\E/, 'no failure case leaked the header marker');
unlike($all_log, qr/\Q$REPLY_MARKER\E/, 'no failure case leaked the reply marker');
like($all_log, qr/verdict=fail_open/, 'the log carries fail-open lines');

# An open breaker result is duck-typed and logs circuit_open with zero latency.
my $breaker_agent = ClientMock->new(responder => sub {
    return ClientMock->response(500, 'Internal Server Error', "outage $REPLY_MARKER $SECRET");
});
my $breaker_client = PMG::AIClassifier::Client->new('config' => $config, 'user_agent' => $breaker_agent);
my $breaker = PMG::AIClassifier::Breaker->new();
for my $attempt (1 .. 5) {
    my $failed = $breaker->classify('client' => $breaker_client, 'payload' => sensitive_payload());
    is($failed->error, 'unavailable', "breaker attempt $attempt reached the transport and failed");
}
is($breaker_agent->call_count, 5, 'five failed calls reached the transport');
my $open_result = $breaker->classify('client' => $breaker_client, 'payload' => sensitive_payload());
is($open_result->error, 'circuit_open', 'the sixth call is refused by the open circuit');
is($breaker_agent->call_count, 5, 'the refused call made no HTTP request');
$logger->record('message_id' => 'circuit-1', 'result' => $open_result, 'config' => $config);
my $circuit_line = (log_lines($log_path))[-1];
like($circuit_line, qr/verdict=fail_open latency_ms=0 error=circuit_open\z/, 'an open circuit logs fail_open with circuit_open and zero latency');
unlike($circuit_line, qr/\Q$SECRET\E/, 'the open circuit line never contains the API key');

# A configuration that never became usable records its own category, not a client error.
my $missing_config = PMG::AIClassifier::Config->new(path => '/nonexistent/pmg-ai-classifier/config.json');
is($missing_config->error, 'missing_file', 'the missing config reports missing_file');
$logger->record(
    'message_id' => 'config-1',
    'result'     => undef,
    'verdict'    => 'fail_open',
    'error'      => $missing_config->error,
    'latency_ms' => 0,
    'config'     => $config,
);
my $config_line = (log_lines($log_path))[-1];
like($config_line, qr/verdict=fail_open latency_ms=0 error=missing_file\z/, 'a missing config is logged as fail_open with missing_file');

# The configuration log_path is used when no explicit path is supplied.
my $configured_dir  = make_temp_dir();
my $configured_path = "$configured_dir/configured.log";
my $configured      = build_config('log_path' => $configured_path);
my $from_config     = PMG::AIClassifier::Logger->new('config' => $configured, 'clock' => sub { return 1_796_638_530 });
is($from_config->path, $configured_path, 'the logger follows the configured log_path');
my ($configured_result) = classify_once(
    'config'  => $configured,
    'code'    => 200,
    'message' => 'OK',
    'body'    => reply_body("$REPLY_MARKER\nSPAM_PROBABILITY: 0.12"),
);
$from_config->record('message_id' => 'config-path', 'result' => $configured_result);
is(scalar(log_lines($configured_path)), 1, 'the configured path received the line');
like((log_lines($configured_path))[0], qr/verdict=clean probability=0\.1200/, 'the clean verdict is logged at the configured path');

# Opt-in explanation logging through a real client result: the sanitized explanation is appended,
# adversarial newlines stay on one physical line, and the reasoning field is never logged.
{
    my $dir  = make_temp_dir();
    my $path = "$dir/explanation.log";
    my $enabled = build_config('log_explanation' => JSON::PP::true, 'log_path' => $path);
    my ($result) = classify_once(
        'config'  => $enabled,
        'code'    => 200,
        'message' => 'OK',
        'body'    => reply_body(
            "The message is a clear payment lure.\nFORGED SECOND LINE\r\nSPAM_PROBABILITY: 0.94",
            'reasoning' => 'REASONING-ENABLED-MARKER must stay out of the log',
        ),
    );
    ok($result->ok, 'the enabled-config classification parsed');
    is($result->explanation, "The message is a clear payment lure.\nFORGED SECOND LINE", 'the client retains the reply text minus the sentinel');
    my $enabled_logger = PMG::AIClassifier::Logger->new('config' => $enabled, 'clock' => sub { return 1_796_638_530 });
    $enabled_logger->record('message_id' => 'expl-enabled', 'result' => $result, 'config' => $enabled);
    my @enabled_lines = log_lines($path);
    is(scalar @enabled_lines, 1, 'enabled explanation logging writes one physical line');
    is(
        $enabled_lines[0],
        '2026-12-07T10:15:30Z message_id=expl-enabled verdict=high probability=0.9400 latency_ms=250 explanation=The message is a clear payment lure. FORGED SECOND LINE',
        'the enabled line appends the sanitized explanation in the frozen format',
    );
    unlike($enabled_lines[0], qr/[\x00-\x1f\x7f]/, 'the enabled line contains no control characters');
    unlike($enabled_lines[0], qr/REASONING-ENABLED-MARKER/, 'the reasoning field never reaches the enabled log line');
    unlike($enabled_lines[0], qr/SPAM_PROBABILITY/, 'the sentinel line is absent from the logged explanation');
}

# The runtime identity can append only to a log it is allowed to write, and never dies when it
# cannot. This is the ownership trap P0 documented: mode 0660 with the runtime group works,
# mode 0640 or 0600 for root does not, and the failure is silent.
my $identity_dir = make_temp_dir();

# Appends one line in a child that drops to pmg-smtp-filter. Returns the child exit code, or undef
# when the identity is unavailable. Exit 1 means the writer returned false without dying.
sub append_as_runtime {
    my ($path) = @_;

    my $uid = getpwnam('pmg-smtp-filter');
    return undef unless defined $uid && $uid > 0;
    my $gid = (getgrnam('pmg-smtp-filter'))[2];
    return undef unless defined $gid;

    my $pid = fork();
    return undef unless defined $pid;

    if ($pid == 0) {
        POSIX::setgid($gid);

        # Drop the inherited supplementary groups (root in a root test run), so the child is as
        # privileged as runuser's pmg-smtp-filter, not more.
        eval { $) = "$gid $gid"; 1 } or POSIX::_exit(3);

        POSIX::_exit(2) if POSIX::setuid($uid) != 0;

        my $runtime_logger = PMG::AIClassifier::Logger->new(
            'path'  => $path,
            'clock' => sub { return 1_796_638_530 },
        );
        my $ok = eval {
            $runtime_logger->log_classification(
                'message_id'  => 'runtime-id',
                'verdict'     => 'low',
                'probability' => 0.75,
                'latency_ms'  => 42,
            );
        };

        # A die would exit 255; exit 1 proves the writer returned false rather than raising.
        POSIX::_exit($@ ? 255 : ($ok ? 0 : 1));
    }

    waitpid($pid, 0);
    return ($? & 127) ? undef : ($? >> 8);
}

SKIP: {
    skip 'the runtime ownership matrix needs root to create files for another identity', 10 if $> != 0;

    my $uid = getpwnam('pmg-smtp-filter');
    my $gid = (getgrnam('pmg-smtp-filter'))[2];
    skip 'the pmg-smtp-filter identity is not present in this environment', 10
        unless defined $uid && defined $gid;

    my $writable = write_file("$identity_dir/log-0660.log", '', 0660);
    chown(0, $gid, $writable);
    is(append_as_runtime($writable), 0, 'pmg-smtp-filter can append to a root:pmg-smtp-filter 0660 log');
    my @runtime_lines = log_lines($writable);
    is(scalar @runtime_lines, 1, 'the runtime identity wrote exactly one line');
    is(
        $runtime_lines[0],
        '2026-12-07T10:15:30Z message_id=runtime-id verdict=low probability=0.7500 latency_ms=42',
        'the line written by the runtime identity has the frozen format',
    );

    my $group_writable = write_file("$identity_dir/log-0664.log", '', 0664);
    chown(0, $gid, $group_writable);
    is(append_as_runtime($group_writable), 0, 'pmg-smtp-filter can append to a root:pmg-smtp-filter group writable 0664 log');

    my $group_readable = write_file("$identity_dir/log-0640.log", '', 0640);
    chown(0, $gid, $group_readable);
    is(append_as_runtime($group_readable), 1, 'pmg-smtp-filter cannot append to a group readable 0640 log and does not die');
    is(slurp($group_readable), '', 'the silent failure leaves the 0640 log empty');

    my $root_only = write_file("$identity_dir/log-0600.log", '', 0600);
    is(append_as_runtime($root_only), 1, 'pmg-smtp-filter cannot append to a root only 0600 log and does not die');
    is(slurp($root_only), '', 'the silent failure leaves the 0600 log empty');

    my $wrong_group = write_file("$identity_dir/log-0660-root.log", '', 0660);
    is(append_as_runtime($wrong_group), 1, 'pmg-smtp-filter cannot append to a 0660 log with the wrong group and does not die');

    is(scalar(log_lines($group_writable)), 1, 'the group writable log received its line');
}

SKIP: {
    skip 'the non-root runtime branch runs under the pmg-smtp-filter identity', 3 if $> == 0;

    my $runtime_log = write_file("$identity_dir/direct.log", '', 0660);
    my $runtime_logger = PMG::AIClassifier::Logger->new('path' => $runtime_log);
    is(
        $runtime_logger->log_classification('message_id' => 'direct-id', 'verdict' => 'high', 'probability' => 0.91, 'latency_ms' => 7),
        1,
        'the runtime identity appends to its own log',
    );
    like((log_lines($runtime_log))[0], qr/verdict=high probability=0\.9100 latency_ms=7\z/, 'the direct line is formatted');

    my $read_only = write_file("$identity_dir/direct-0400.log", '', 0400);
    my $read_only_logger = PMG::AIClassifier::Logger->new('path' => $read_only);
    is($read_only_logger->log_classification('message_id' => 'direct-2', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1), 0, 'a read-only log fails silently for the runtime identity');
}

done_testing();
