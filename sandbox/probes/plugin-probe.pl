#!/usr/bin/perl
# End-to-end probe for P1f: installs the real plugin and rules file into the production paths
# inside the disposable sandbox, then drives the real SpamAssassin CLI against clean-room
# fixtures with a loopback OpenRouter stub. It proves symbol selection, fail-open behaviour,
# one API call per message, GUI score override precedence and the log contract, and exits
# non-zero on the first failed expectation.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../../lib";

use File::Basename ();
use File::Copy ();
use File::Path ();
use File::Temp ();
use IO::Socket::INET;
use JSON::PP ();
use POSIX ();

# Unbuffered output so a hang or a partial run is visible in the probe transcript.
$| = 1;

my $FAILURES = 0;

# Prints one probe result and records a failure without aborting the remaining checks.
sub check {
    my ($ok, $label, $detail) = @_;

    print(($ok ? 'PASS' : 'FAIL') . " $label");
    print " ($detail)" if !$ok && defined $detail && length $detail;
    print "\n";

    $FAILURES++ unless $ok;
    return $ok;
}

# Prints a section heading so the transcript reads as a checklist.
sub section {
    my ($title) = @_;
    print "\n== $title ==\n";
}

# Refuses to run on a real host: this probe writes the production install paths.
if (-d '/run/systemd/system') {
    print "FAIL plugin probe must not run on a systemd host (use the P0 sandbox)\n";
    exit 1;
}

my $REPO     = File::Basename::dirname(File::Basename::dirname($FindBin::Bin));
my $FIXTURES = "$REPO/t/fixtures/plugin";
my $PLUGIN   = "$REPO/lib/PMG/AIClassifier.pm";
my $CF       = "$REPO/etc/10-pmg-ai-classifier.cf";

# Production paths, exactly as the installer writes them.
my $PERL5      = '/usr/share/perl5';
my $SITE       = '/etc/mail/spamassassin';
my $RULES      = "$SITE/10-pmg-ai-classifier.cf";
my $GUI_RULES  = "$SITE/pmg-scores.cf";
my $CONFIG_DIR = '/etc/pmg-ai-classifier';
my $CONFIG     = "$CONFIG_DIR/config.json";
my $DEFAULT_LOG = '/var/log/pmg-ai-classifier.log';

# Fixture key: long enough for the logger's redaction rule and never a real credential.
my $KEY = 'probe-key-0123456789abcdef';

# Marker in the provider reasoning field, to prove that field never reaches the log.
my $REASONING_MARKER = 'REASONING-PROBE-MARKER-6d21';

# Throwaway workspace for the server transcript, the log and staged backups. The handle is kept
# alive so the directory outlives this statement and is removed at exit.
my $TMP_HANDLE = File::Temp->newdir('pmg-ai-plugin-probe-XXXXXX', TMPDIR => 1, CLEANUP => 1);
my $TMP        = $TMP_HANDLE->dirname;
my $BACKUP     = "$TMP/backup";
my $REQUEST_LOG = "$TMP/requests.jsonl";
my $LOG        = "$TMP/classifier.log";

File::Path::make_path($BACKUP);

# Files this probe created or replaced, restored in reverse order at exit.
my @RESTORE;
my $SERVER_PID;
my $DEFAULT_LOG_PREEXISTING = -e $DEFAULT_LOG;
my @CREATED_DIRS;

# Loopback port of the stub server, set before any config file is written.
our $PORT;

# Records the pre-existing state of a target path and returns the staged backup, if any.
sub stage_target {
    my ($target) = @_;

    if (-e $target) {
        my $backup = "$BACKUP/" . File::Basename::basename($target) . '.' . scalar(@RESTORE);
        File::Copy::copy($target, $backup) or die "cannot back up $target: $!\n";
        push @RESTORE, [ $target, $backup ];
        return $backup;
    }

    push @RESTORE, [ $target, undef ];
    return undef;
}

# Creates a directory, remembering it for removal when this probe created it.
sub ensure_dir {
    my ($dir) = @_;

    return if -d $dir;
    File::Path::make_path($dir);
    push @CREATED_DIRS, $dir;
    return;
}

# Installs one file with an explicit mode, staging any previous copy first.
sub install_file {
    my ($source, $target, $mode) = @_;

    stage_target($target);
    File::Copy::copy($source, $target) or die "cannot install $target: $!\n";
    chmod $mode, $target;
    return;
}

# Removes everything this probe installed or created, restoring staged copies first.
sub cleanup {
    if ($ENV{'PMG_AI_PROBE_KEEP'}) {
        print "KEEP temp dir: $TMP\nKEEP classifier log: $LOG\nKEEP config: $CONFIG\n";
        return;
    }

    if (defined $SERVER_PID && $SERVER_PID > 0) {
        # Reaping a signal-killed child would otherwise become this process's exit status.
        local $?;
        kill 'TERM', $SERVER_PID;
        waitpid($SERVER_PID, 0);
        undef $SERVER_PID;
    }

    for my $entry (reverse @RESTORE) {
        my ($target, $backup) = @{$entry};
        if (defined $backup) {
            File::Copy::copy($backup, $target);
        }
        elsif (-e $target || -l $target) {
            unlink $target;
        }
    }
    @RESTORE = ();

    unlink $DEFAULT_LOG if !$DEFAULT_LOG_PREEXISTING && -e $DEFAULT_LOG;
    unlink "$CONFIG.off" if -e "$CONFIG.off";

    for my $dir (reverse @CREATED_DIRS) {
        rmdir $dir if -d $dir;
    }
    @CREATED_DIRS = ();

    return;
}

# Cleanup runs on every exit path, including an unexpected die.
END {
    cleanup();
}

# Chooses the stub reply and the HTTP status from a marker in the evidence payload.
my %STUB_CASE = (
    'STUB-CASE-SPAM'      => 'SPAM',
    'STUB-CASE-HAM'       => 'HAM',
    'STUB-CASE-LOW'       => 'LOW',
    'STUB-CASE-MALFORMED' => 'MALFORMED',
    'STUB-CASE-FAIL'      => 'FAIL',
);

my %STUB_CONTENT = (
    'SPAM'      => "Bulk campaign with a lookalike link.\nSPAM_PROBABILITY: 0.96",
    'HAM'       => "Routine meeting notes.\nSPAM_PROBABILITY: 0.02",
    'LOW'       => "Seasonal catalog mailing.\nSPAM_PROBABILITY: 0.75",
    'MALFORMED' => 'I am unable to comply with that request.',
    'FAIL'      => '',
);

# Appends one request record to the transcript, never persisting the request body or the key.
sub record_request {
    my ($case, $body, $auth_present) = @_;

    my $model = '';
    my $parsed = eval { JSON::PP->new->decode($body) };
    $model = $parsed->{'model'} if ref $parsed eq 'HASH' && defined $parsed->{'model'};

    my $line = JSON::PP->new->canonical->encode({
        'case' => $case,
        'model' => $model,
        'auth' => $auth_present ? 1 : 0,
    }) . "\n";

    open(my $fh, '>>', $REQUEST_LOG) or return;
    print {$fh} $line;
    close($fh);
    return;
}

# Starts the loopback chat-completions stub and returns its port. The child never runs cleanup.
sub start_server {
    my $listener = IO::Socket::INET->new(
        'LocalAddr' => '127.0.0.1',
        'LocalPort' => 0,
        'Listen'    => 8,
        'ReuseAddr' => 1,
        'Proto'     => 'tcp',
    ) or die "cannot listen on loopback: $!\n";

    my $port = $listener->sockport;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        while (1) {
            my $conn = $listener->accept();
            next unless $conn;
            binmode($conn);

            my $request_line = <$conn>;
            my %headers;
            while (my $line = <$conn>) {
                last if $line =~ m{\A\r?\n\z};
                $headers{ lc $1 } = $2 if $line =~ m{\A([^:]+):\s*(.*?)\r?\n\z};
            }

            my $length = defined $headers{'content-length'} ? $headers{'content-length'} : 0;
            my $body = '';
            while (length($body) < $length) {
                my $read = read($conn, my $chunk, $length - length $body);
                last unless $read;
                $body .= $chunk;
            }

            my $case = 'UNKNOWN';
            for my $marker (sort keys %STUB_CASE) {
                if (index($body, $marker) >= 0) {
                    $case = $STUB_CASE{$marker};
                    last;
                }
            }

            record_request($case, $body, defined $headers{'authorization'} ? 1 : 0);

            my ($status, $payload);
            if ($case eq 'FAIL') {
                $status  = '500 Internal Server Error';
                $payload = JSON::PP->new->canonical->encode({ 'error' => { 'message' => 'upstream failed' } });
            }
            else {
                $status  = '200 OK';
                $payload = JSON::PP->new->canonical->encode({
                    'id'      => 'probe-reply',
                    'object'  => 'chat.completion',
                    'choices' => [{
                        'index'         => 0,
                        'message'       => {
                            'role'      => 'assistant',
                            'content'   => $STUB_CONTENT{$case} // $STUB_CONTENT{'MALFORMED'},
                            'reasoning' => "$REASONING_MARKER chain of thought that must stay hidden",
                        },
                        'finish_reason' => 'stop',
                    }],
                });
            }

            print {$conn} 'HTTP/1.1 ' . $status . "\r\n"
                . 'Content-Type: application/json' . "\r\n"
                . 'Content-Length: ' . length($payload) . "\r\n"
                . 'Connection: close' . "\r\n\r\n"
                . $payload;
            close($conn);
        }
        POSIX::_exit(0);
    }

    $SERVER_PID = $pid;
    return $port;
}

# Writes the per-node config file the plugin reads, with the given key overrides.
sub write_config {
    my (%override) = @_;

    my $data = {
        'openrouter_api_key' => $KEY,
        'openrouter_url'     => "http://127.0.0.1:$PORT/v1/chat/completions",
        'model'              => 'probe/model',
        'max_tokens'         => 400,
        'timeout_seconds'    => 3,
        'log_path'           => $LOG,
        %override,
    };

    open(my $fh, '>', $CONFIG) or die "cannot write $CONFIG: $!\n";
    binmode($fh);
    print {$fh} JSON::PP->new->canonical->encode($data);
    close($fh) or die "cannot close $CONFIG: $!\n";
    chmod 0640, $CONFIG;
    return;
}

# Runs the real SpamAssassin CLI with captured output and returns (exit code, output).
sub run_cli {
    my (@args) = @_;

    my $capture = File::Temp->new('SUFFIX' => '.out', 'TMPDIR' => 1);
    my $path = $capture->filename;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        open(STDOUT, '>', $path) or POSIX::_exit(127);
        open(STDERR, '>', $path) or POSIX::_exit(127);

        # exec() replaces this child; the warning about unreachable code is expected.
        {
            no warnings 'exec';
            exec('spamassassin', @args);
        }
        POSIX::_exit(127);
    }

    waitpid($pid, 0);
    my $status = $?;

    my $output = '';
    if (open(my $fh, '<', $path)) {
        local $/;
        $output = <$fh>;
        close($fh);
    }

    return (($status & 127) ? 128 + ($status & 127) : $status >> 8, defined $output ? $output : '');
}

# Runs one fixture and returns its CLI output plus the exit code.
sub run_fixture {
    my (@fixtures) = @_;

    my @paths = map { "$FIXTURES/$_" } @fixtures;
    return run_cli('-L', '-t', @paths);
}

# Extracts the effective score of one symbol from the SpamAssassin report.
sub effective_score {
    my ($output, $symbol) = @_;

    while ($output =~ /^\s*(-?\d+(?:\.\d+)?)\s+\Q$symbol\E\b/gm) {
        return $1;
    }
    return undef;
}

# Returns the set of symbols listed in the X-Spam-Status header of the rewritten message. The
# header may be folded across continuation lines, so those are joined before matching.
sub status_symbols {
    my ($output) = @_;

    my $header = '';
    if ($output =~ /^X-Spam-Status: ([^\n]*)\n((?:[ \t][^\n]*\n)*)/m) {
        $header = $1 . ' ' . $2;
    }

    my %symbols;
    $symbols{$1} = 1 while $header =~ /\b(PMG_AI_SPAM_[A-Z]+)\b/g;
    return \%symbols;
}

# Counts the stub requests that carried one case marker, without reading the body back.
sub request_count {
    my ($case) = @_;

    my $count = 0;
    open(my $fh, '<', $REQUEST_LOG) or return 0;
    while (my $line = <$fh>) {
        my $record = eval { JSON::PP->new->decode($line) };
        next unless ref $record eq 'HASH';
        $count++ if defined $record->{'case'} && $record->{'case'} eq $case;
    }
    close($fh);
    return $count;
}

# Reads the plugin log and returns the parsed key=value fields of every line. The fixed field
# order is parsed from the start so an explanation containing spaces stays one field.
sub log_records {
    my ($path) = @_;

    my @records;
    open(my $fh, '<', $path) or return \@records;
    while (my $line = <$fh>) {
        chomp $line;
        my %field = ('line' => $line);

        if ($line =~ /\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) message_id=(\S+) verdict=(\S+)(?: probability=(\S+))? latency_ms=(\S+)(?: error=(\S+))?(?: explanation=(.*))?\z/s) {
            $field{'timestamp'}   = $1;
            $field{'message_id'}  = $2;
            $field{'verdict'}     = $3;
            $field{'probability'} = $4 if defined $4;
            $field{'latency_ms'}  = $5;
            $field{'error'}       = $6 if defined $6;
            $field{'explanation'} = $7 if defined $7;
        }
        else {
            $field{$1} = $2 while $line =~ /\b([a-z_]+)=(\S+)/g;
            $field{'explanation'} = $1 if $line =~ /(?:^| )explanation=(.*)\z/s;
        }

        push @records, \%field;
    }
    close($fh);
    return \@records;
}

# Compares one expected log record with the observed one.
sub check_record {
    my ($label, $record, $verdict, $error) = @_;

    if (!defined $record) {
        return check(0, $label, 'no log line');
    }

    return 0 unless check($record->{'verdict'} eq $verdict, "$label verdict=$verdict", $record->{'line'});

    my $expected_error = defined $error ? $error : '>none<';
    my $observed_error = $record->{'error'} // '>none<';
    return check($observed_error eq $expected_error, "$label error=$expected_error", $record->{'line'});
}

# Collects the ordered list of config files SpamAssassin read, from debug output.
sub read_order {
    my ($output) = @_;

    my @paths;
    while ($output =~ /read file\s+(\S+)/g) {
        push @paths, $1;
    }
    return \@paths;
}

# Returns the index of the first entry matching a suffix, or -1.
sub order_index {
    my ($paths, $suffix) = @_;

    for my $index (0 .. $#{$paths}) {
        return $index if $paths->[$index] =~ /\Q$suffix\E\z/;
    }
    return -1;
}

# Reads a fixture's Message-ID so the log can be checked against its truncated form.
sub fixture_message_id {
    my ($fixture) = @_;

    open(my $fh, '<', "$FIXTURES/$fixture") or return '';
    while (my $line = <$fh>) {
        if ($line =~ /\AMessage-ID:\s*(\S+)/) {
            close($fh);
            return $1;
        }
    }
    close($fh);
    return '';
}

section('P1f plugin probe: environment');
my ($sa_version) = do {
    my ($rc, $out) = run_cli('-V');
    chomp $out;
    my ($first) = split /\n/, $out;
    check($rc == 0, 'spamassassin -V exits 0');
    print "  $first\n";
    $first // '';
};

check(-f $PLUGIN, 'plugin entry module exists');
check(-f $CF, 'rules file exists');

section('P1f plugin probe: install into the production paths');
ensure_dir($CONFIG_DIR);
ensure_dir($PERL5);
ensure_dir("$PERL5/PMG");
install_file($PLUGIN, "$PERL5/PMG/AIClassifier.pm", 0644);
ensure_dir("$PERL5/PMG/AIClassifier");
for my $module (sort glob("$REPO/lib/PMG/AIClassifier/*.pm")) {
    install_file($module, "$PERL5/PMG/AIClassifier/" . File::Basename::basename($module), 0644);
}
install_file($CF, $RULES, 0644);
check(-f "$PERL5/PMG/AIClassifier.pm", 'entry module installed under /usr/share/perl5');
check(-f $RULES, 'rules installed at /etc/mail/spamassassin/10-pmg-ai-classifier.cf');

$PORT = start_server();
stage_target($CONFIG);
write_config();

section('P1f plugin probe: lint');
{
    my ($rc, $output) = run_cli('--lint');
    my $clean = $rc == 0 && $output !~ /failed to|can't locate|warn:/i && $output !~ /\S/;
    check($clean, 'spamassassin --lint exit 0 with no warnings', "rc=$rc output=$output");
    check(!-e $LOG || !-s $LOG, 'a lint pass makes no API call and writes no log line',
        'log exists with ' . (-s $LOG // 0) . ' bytes');
}

section('P1f plugin probe: symbol selection');
{
    my ($rc, $output) = run_fixture('spam.eml');
    my $scores = status_symbols($output);
    my $high = effective_score($output, 'PMG_AI_SPAM_HIGH');
    check($rc == 0, 'spam fixture exit 0');
    check(defined $high && $high eq '5.0', 'spam fires PMG_AI_SPAM_HIGH at 5.0',
        'score=' . ($high // '<none>'));
    check(!defined effective_score($output, 'PMG_AI_SPAM_LOW'), 'spam does not fire PMG_AI_SPAM_LOW');
    check(!defined effective_score($output, 'PMG_AI_SPAM_CLEAN'), 'spam does not fire PMG_AI_SPAM_CLEAN');
    check($scores->{'PMG_AI_SPAM_HIGH'} && !$scores->{'PMG_AI_SPAM_LOW'} && !$scores->{'PMG_AI_SPAM_CLEAN'},
        'X-Spam-Status lists only the high symbol', join(',', sort keys %{$scores}));
    if (!defined $high) {
        print "---- spam output ----\n$output\n---- end ----\n";
        print 'classifier log exists: ' . (-e $LOG ? 'yes' : 'no') . "\n";
        if (-e $LOG) {
            open(my $fh, '<', $LOG) or die;
            local $/;
            my $logged = <$fh>;
            close($fh);
            print "---- classifier log ----\n$logged\n---- end ----\n";
        }
    }
}
{
    my ($rc, $output) = run_fixture('ham.eml');
    my $scores = status_symbols($output);
    check($rc == 0, 'ham fixture exit 0');
    check(effective_score($output, 'PMG_AI_SPAM_CLEAN') eq '-2.0',
        'ham fires PMG_AI_SPAM_CLEAN at -2.0',
        'score=' . (effective_score($output, 'PMG_AI_SPAM_CLEAN') // '<none>'));
    check(!defined effective_score($output, 'PMG_AI_SPAM_HIGH') && !defined effective_score($output, 'PMG_AI_SPAM_LOW'),
        'ham fires neither spam symbol');
    check($scores->{'PMG_AI_SPAM_CLEAN'} && !$scores->{'PMG_AI_SPAM_HIGH'} && !$scores->{'PMG_AI_SPAM_LOW'},
        'X-Spam-Status lists only the clean symbol', join(',', sort keys %{$scores}));
}
{
    my ($rc, $output) = run_fixture('low.eml');
    check($rc == 0, 'low fixture exit 0');
    check(effective_score($output, 'PMG_AI_SPAM_LOW') eq '2.0', 'low fixture fires PMG_AI_SPAM_LOW at 2.0',
        'score=' . (effective_score($output, 'PMG_AI_SPAM_LOW') // '<none>'));
    check(!defined effective_score($output, 'PMG_AI_SPAM_HIGH'), 'low fixture does not fire PMG_AI_SPAM_HIGH');
    check(!defined effective_score($output, 'PMG_AI_SPAM_CLEAN'), 'low fixture does not fire PMG_AI_SPAM_CLEAN');
}
{
    my ($rc, $output) = run_fixture('malformed.eml');
    check($rc == 0, 'malformed fixture exit 0');
    check(!defined effective_score($output, 'PMG_AI_SPAM_HIGH') && !defined effective_score($output, 'PMG_AI_SPAM_LOW')
        && !defined effective_score($output, 'PMG_AI_SPAM_CLEAN'),
        'malformed API reply fires no symbol');
}

section('P1f plugin probe: one API call per message');
{
    my $spam_requests = request_count('SPAM');
    check($spam_requests == 1, 'three eval tests on one message cost exactly one API call', "requests=$spam_requests");
    my $auth_missing = 0;
    open(my $fh, '<', $REQUEST_LOG) or die "cannot read $REQUEST_LOG: $!\n";
    while (my $line = <$fh>) {
        my $record = eval { JSON::PP->new->decode($line) };
        $auth_missing++ if ref $record eq 'HASH' && !$record->{'auth'};
    }
    close($fh);
    check($auth_missing == 0, 'every stub request carried an Authorization header');
}

section('P1f plugin probe: config missing fails open with no API traffic');
{
    rename($CONFIG, "$CONFIG.off") or die "cannot move the config aside: $!\n";

    my ($rc, $output) = run_fixture('spam.eml');
    check($rc == 0, 'config-missing fixture exit 0');
    check(!defined effective_score($output, 'PMG_AI_SPAM_HIGH') && !defined effective_score($output, 'PMG_AI_SPAM_LOW')
        && !defined effective_score($output, 'PMG_AI_SPAM_CLEAN'),
        'config-missing fires no symbol');
    check(request_count('SPAM') == 1, 'config-missing made no API call', 'requests=' . request_count('SPAM'));

    my $records = log_records($DEFAULT_LOG);
    my ($missing) = grep { defined $_->{'error'} && $_->{'error'} eq 'missing_file' } @{$records};
    check(defined $missing, 'default log records error=missing_file',
        scalar(@{$records}) . ' line(s): ' . join(' | ', map { $_->{'line'} } @{$records}));

    rename("$CONFIG.off", $CONFIG) or die "cannot restore the config: $!\n";
    check(-f $CONFIG, 'config restored after the missing-file scenario');
}

section('P1f plugin probe: GUI score override precedence');
{
    open(my $fh, '>', $GUI_RULES) or die "cannot write $GUI_RULES: $!\n";
    print {$fh} "score PMG_AI_SPAM_LOW 2.5\nscore PMG_AI_SPAM_HIGH 3.5\n";
    close($fh);

    my ($lint_rc, $lint_out) = run_cli('--lint');
    check($lint_rc == 0 && $lint_out !~ /failed to|can't locate/i, 'lint passes with a custom score file present',
        "rc=$lint_rc output=$lint_out");

    my ($rc, $output) = run_cli('-L', '-D', '--debug=config', '-t', "$FIXTURES/spam.eml");
    my $high = effective_score($output, 'PMG_AI_SPAM_HIGH');
    check(defined $high && $high eq '3.5', 'custom high score 3.5 wins over the 5.0 default', 'score=' . ($high // '<none>'));

    my $paths = read_order($output);
    my $plugin_index = order_index($paths, '/10-pmg-ai-classifier.cf');
    my $gui_index    = order_index($paths, '/pmg-scores.cf');
    check($plugin_index >= 0, 'SpamAssassin read the shipped rules file', "read $plugin_index of $#{$paths}");
    check($gui_index >= 0, 'SpamAssassin read the custom score file', "read $gui_index of $#{$paths}");
    check($plugin_index >= 0 && $gui_index >= 0 && $plugin_index < $gui_index,
        'the shipped rules file loads before the custom score file',
        "plugin=$plugin_index gui=$gui_index");

    my ($low_rc, $low_output) = run_fixture('low.eml');
    my $low = effective_score($low_output, 'PMG_AI_SPAM_LOW');
    check($low_rc == 0 && defined $low && $low eq '2.5', 'custom low score 2.5 wins over the 2.0 default',
        'score=' . ($low // '<none>'));

    unlink $GUI_RULES or die "cannot remove $GUI_RULES: $!\n";
    my ($default_rc, $default_output) = run_fixture('spam.eml');
    my $default_high = effective_score($default_output, 'PMG_AI_SPAM_HIGH');
    check($default_rc == 0 && defined $default_high && $default_high eq '5.0',
        'default 5.0 applies again once the custom score file is gone', 'score=' . ($default_high // '<none>'));
}

section('P1f plugin probe: open circuit fails open without traffic');
{
    my $before = request_count('FAIL');
    my ($rc, $output) = run_fixture(('fail.eml') x 6);
    my $after = request_count('FAIL');

    check($rc == 0, 'circuit fixture exit 0');
    check(!defined effective_score($output, 'PMG_AI_SPAM_HIGH') && !defined effective_score($output, 'PMG_AI_SPAM_LOW')
        && !defined effective_score($output, 'PMG_AI_SPAM_CLEAN'),
        'open circuit fires no symbol on any message');
    check(($after - $before) == 5, 'the sixth message is refused without an API call',
        'requests=' . ($after - $before));
}

section('P1f plugin probe: log contract');
{
    my $records = log_records($LOG);

    my @expect = (
        [ 'spam',                 'high',      undef ],
        [ 'ham',                  'clean',     undef ],
        [ 'low',                  'low',       undef ],
        [ 'malformed',            'fail_open', 'unusable_response' ],
        [ 'spam with override',   'high',      undef ],
        [ 'low with override',    'low',       undef ],
        [ 'spam default again',   'high',      undef ],
        [ 'circuit 1',            'fail_open', 'unavailable' ],
        [ 'circuit 2',            'fail_open', 'unavailable' ],
        [ 'circuit 3',            'fail_open', 'unavailable' ],
        [ 'circuit 4',            'fail_open', 'unavailable' ],
        [ 'circuit 5',            'fail_open', 'unavailable' ],
        [ 'circuit 6',            'fail_open', 'circuit_open' ],
    );

    check(scalar(@{$records}) == scalar(@expect), 'one log line per classification',
        scalar(@{$records}) . ' lines for ' . scalar(@expect) . ' classifications');

    for my $index (0 .. $#expect) {
        my ($label, $verdict, $error) = @{ $expect[$index] };
        check_record("line " . ($index + 1) . " ($label)", $records->[$index], $verdict, $error);
    }

    my $spam_id = fixture_message_id('spam.eml');
    my $clean_id = $spam_id;
    $clean_id =~ s/\A<//;
    $clean_id =~ s/>\z//;
    my $truncated = substr($clean_id, 0, 24);
    my ($spam_line) = grep { defined $_->{'message_id'} && $_->{'message_id'} eq $truncated } @{$records};
    check(defined $spam_line, 'Message-ID is truncated to a 24 character prefix', "expected $truncated");

    my $malformed_line = $records->[3];
    check(defined $malformed_line && !defined $malformed_line->{'probability'},
        'fail-open line carries no probability field',
        defined $malformed_line ? $malformed_line->{'line'} : 'no line');

    my $bad = 0;
    my $bad_detail = '';
    for my $record (@{$records}) {
        my $line = $record->{'line'};
        next if $line !~ /\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z message_id=\S+ verdict=(?:low|high|clean|fail_open)\b/;
        if ($line =~ /\Q$KEY\E/ || $line =~ /BODY-MARKER-P1F/ || $line =~ /STUB-CASE-/ || $line =~ /SPAM_PROBABILITY/ || index($line, $REASONING_MARKER) >= 0) {
            $bad++;
            $bad_detail = $line;
        }
    }
    check($bad == 0, 'log lines carry no API key, body text, subject marker, reply sentinel or reasoning field', $bad_detail);

    my $explanation_bad = 0;
    for my $record (@{$records}) {
        $explanation_bad++ if $record->{'line'} =~ /\bexplanation=/;
    }
    check($explanation_bad == 0, 'default-off log lines carry no explanation field');

    my $shape_bad = 0;
    for my $record (@{$records}) {
        $shape_bad++ unless $record->{'line'} =~ /\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z message_id=\S+ verdict=(?:low|high|clean|fail_open)\b/;
    }
    check($shape_bad == 0, 'every log line starts with an ISO 8601 UTC timestamp and verdict');
}

section('P1f plugin probe: opt-in explanation logging');
{
    my $before = scalar @{ log_records($LOG) };

    write_config('log_explanation' => JSON::PP::true);
    my ($rc, $output) = run_fixture('spam.eml');
    my $high = effective_score($output, 'PMG_AI_SPAM_HIGH');
    check($rc == 0 && defined $high && $high eq '5.0', 'enabled-config spam fixture still fires HIGH at 5.0', 'score=' . ($high // '<none>'));

    my $records = log_records($LOG);
    check(
        scalar(@{$records}) == $before + 1,
        'the enabled-config run adds exactly one log line',
        scalar(@{$records}) . ' lines, expected ' . ($before + 1),
    );

    my $record = $records->[-1];
    my $expected_explanation = 'Bulk campaign with a lookalike link.';
    check(
        defined $record && defined $record->{'explanation'} && $record->{'explanation'} eq $expected_explanation,
        'the enabled-config run logs the sanitized explanation',
        defined $record ? $record->{'line'} : 'no line',
    );
    check(
        defined $record && $record->{'line'} =~ / explanation=\Q$expected_explanation\E\z/,
        'the enabled-config log line carries the explanation as its trailing field',
        defined $record ? $record->{'line'} : 'no line',
    );
    check(
        defined $record && $record->{'line'} !~ /[\x00-\x1f\x7f]/,
        'the enabled-config log line contains no control characters',
        defined $record ? $record->{'line'} : 'no line',
    );
    check(
        defined $record && index($record->{'line'}, $REASONING_MARKER) < 0,
        'the reasoning field stays unlogged when the explanation is enabled',
        defined $record ? $record->{'line'} : 'no line',
    );

    write_config();
}

section('P1f plugin probe: rules file contents');
{
    open(my $fh, '<', $CF) or die "cannot read $CF: $!\n";
    my $cf = do { local $/; <$fh> };
    close($fh);

    my %declared;
    while ($cf =~ /^(?:header|body|rawbody|meta|describe|score)\s+(\S+)/gm) {
        $declared{$1} = 1;
    }
    my @symbols = sort keys %declared;
    check(scalar(@symbols) == 3
        && $symbols[0] eq 'PMG_AI_SPAM_CLEAN'
        && $symbols[1] eq 'PMG_AI_SPAM_HIGH'
        && $symbols[2] eq 'PMG_AI_SPAM_LOW',
        'the rules file declares exactly the three symbols', join(',', @symbols));
    check($cf =~ /^loadplugin PMG::AIClassifier$/m, 'the rules file loads the plugin');
    check($cf =~ /^score\s+PMG_AI_SPAM_CLEAN\s+-2\.0$/m, 'the clean default score is -2.0');
    check($cf =~ /^score\s+PMG_AI_SPAM_LOW\s+2\.0$/m, 'the low default score is 2.0');
    check($cf =~ /^score\s+PMG_AI_SPAM_HIGH\s+5\.0$/m, 'the high default score is 5.0');
    check($cf =~ /load order/i, 'the rules file documents the load order reasoning');
    check($cf !~ /PMG_AI_SPAM_(?:MED|HAM|BOOST)\b/, 'no MED, HAM or boost symbol is declared');

    for my $source ($PLUGIN, $CF) {
        open(my $src, '<', $source) or next;
        my $text = do { local $/; <$src> };
        close($src);
        check($text !~ /PMG_AI_SPAM_(?:MED|HAM|BOOST)\b/, 'no forbidden symbol in ' . File::Basename::basename($source));
    }
}

section('P1f plugin probe: result');
if ($FAILURES == 0) {
    print "RESULT: all plugin probe expectations passed ($sa_version)\n";
    exit 0;
}

print "RESULT: $FAILURES plugin probe expectation(s) failed\n";
exit 1;
