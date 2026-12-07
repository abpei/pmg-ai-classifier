#!/usr/bin/perl
# Runtime probe for PMG::AIClassifier::Logger: appends as the real pmg-smtp-filter identity to a
# correctly owned log, proves the documented ownership trap makes writes fail silently, and checks
# the line format, sanitization, truncation and secret redaction against real files.
# Run inside the P0 sandbox as root. It exits non-zero when any expectation fails.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../../lib";

use File::Temp ();
use POSIX ();

use PMG::AIClassifier::Logger;

my $EPOCH = 1_796_638_530;
my $CHECKS = 0;
my $FAILED = 0;

# Records one gate result and prints a readable line.
sub check {
    my ($label, $ok, $detail) = @_;

    $CHECKS++;
    if ($ok) {
        print "ok $CHECKS - $label\n";
        return 1;
    }

    $FAILED++;
    print "FAIL $CHECKS - $label";
    print " ($detail)" if defined $detail && length $detail;
    print "\n";
    return 0;
}

# Reads a whole file as one scalar, or an empty string when it is absent.
sub slurp {
    my ($path) = @_;

    open(my $fh, '<', $path) or return '';
    local $/;
    my $content = <$fh>;
    close($fh);

    return defined $content ? $content : '';
}

# Returns the non-empty lines of a file.
sub lines {
    my ($path) = @_;
    return grep { length } split /\n/, slurp($path);
}

# Runs one logger write in a child that drops to pmg-smtp-filter. Returns the child exit code, or
# undef when the identity is missing. Exit 1 means the write returned false without dying.
sub write_as_runtime {
    my ($path, $message_id, $verdict, $probability) = @_;

    my $uid = getpwnam('pmg-smtp-filter');
    return undef unless defined $uid && $uid > 0;
    my $gid = (getgrnam('pmg-smtp-filter'))[2];
    return undef unless defined $gid;

    my $pid = fork();
    return undef unless defined $pid;

    if ($pid == 0) {
        POSIX::setgid($gid);

        # Drop the inherited supplementary groups so the child matches runuser's identity.
        eval { $) = "$gid $gid"; 1 } or POSIX::_exit(3);

        POSIX::_exit(2) if POSIX::setuid($uid) != 0;

        my $logger = PMG::AIClassifier::Logger->new(
            'path'  => $path,
            'clock' => sub { return $EPOCH },
        );

        my $ok = eval {
            $logger->log_classification(
                'message_id'  => $message_id,
                'verdict'     => $verdict,
                'probability' => $probability,
                'latency_ms'  => 42,
            );
        };

        # A die would exit 255; exit 1 proves the writer contained the failure.
        POSIX::_exit($@ ? 255 : ($ok ? 0 : 1));
    }

    waitpid($pid, 0);
    return ($? & 127) ? undef : ($? >> 8);
}

my $uid = getpwnam('pmg-smtp-filter');
my $gid = defined $uid ? (getgrnam('pmg-smtp-filter'))[2] : undef;

if ($> != 0) {
    print "logger-probe: must run as root inside the sandbox to exercise another identity\n";
    exit 2;
}
if (!defined $uid || !defined $gid) {
    print "logger-probe: the pmg-smtp-filter identity does not exist in this environment\n";
    exit 2;
}

my $dir = File::Temp::tempdir('pmgai-logger-probe-XXXXXX', TMPDIR => 1, CLEANUP => 1);
chmod 0755, $dir;

# A normal write as root produces the exact frozen line.
my $root_log = "$dir/root.log";
my $root_logger = PMG::AIClassifier::Logger->new('path' => $root_log, 'clock' => sub { return $EPOCH });
my $root_ok = $root_logger->log_classification(
    'message_id'  => '<20261207101530.abcdef@example.invalid>',
    'verdict'     => 'high',
    'probability' => 0.9412,
    'latency_ms'  => 250,
);
check('the logger appends a line', $root_ok);
check(
    'the root written line has the frozen format',
    (@{ [ lines($root_log) ] } == 1
        && (lines($root_log))[0] eq '2026-12-07T10:15:30Z message_id=20261207101530.abcdef@ex verdict=high probability=0.9412 latency_ms=250'),
    scalar slurp($root_log),
);

# The documented working ownership: root:pmg-smtp-filter mode 0660.
my $good_log = "$dir/log-0660.log";
open(my $good_fh, '>>', $good_log) or die "cannot create $good_log: $!";
close($good_fh);
chmod 0660, $good_log;
chown(0, $gid, $good_log);
check('a root:pmg-smtp-filter 0660 log exists', -f $good_log && (stat($good_log))[4] == 0 && (stat($good_log))[5] == $gid);

my $good_exit = write_as_runtime($good_log, 'runtime-id', 'low', 0.75);
check('pmg-smtp-filter can append to a 0660 log', defined $good_exit && $good_exit == 0, 'exit=' . (defined $good_exit ? $good_exit : 'undef'));
my @good_lines = lines($good_log);
check('the runtime identity wrote exactly one line', scalar @good_lines == 1);
check(
    'the runtime written line has the frozen format',
    @good_lines && $good_lines[0] eq '2026-12-07T10:15:30Z message_id=runtime-id verdict=low probability=0.7500 latency_ms=42',
    scalar slurp($good_log),
);

my $mode_0664 = "$dir/log-0664.log";
open(my $f664, '>>', $mode_0664) or die "cannot create $mode_0664: $!";
close($f664);
chmod 0664, $mode_0664;
chown(0, $gid, $mode_0664);
my $exit_0664 = write_as_runtime($mode_0664, 'runtime-2', 'clean', 0.12);
check('pmg-smtp-filter can append to a 0664 log', defined $exit_0664 && $exit_0664 == 0, 'exit=' . (defined $exit_0664 ? $exit_0664 : 'undef'));

# The trap: readable but not writable, and not even readable.
for my $scenario (
    ['0640 root:pmg-smtp-filter', 0640, 'root-group', "$dir/log-0640.log"],
    ['0600 root:root',            0600, 'root-only',  "$dir/log-0600.log"],
    ['0660 root:root',            0660, 'root-only',  "$dir/log-0660-root.log"],
) {
    my ($label, $mode, $owner, $path) = @{$scenario};

    open(my $fh, '>>', $path) or die "cannot create $path: $!";
    close($fh);
    chmod $mode, $path;
    chown(0, $gid, $path) if $owner eq 'root-group';
    chown(0, 0, $path) if $owner eq 'root-only';

    my $exit = write_as_runtime($path, 'denied-id', 'high', 0.95);
    check("pmg-smtp-filter cannot append to a $label log", defined $exit && $exit == 1, 'exit=' . (defined $exit ? $exit : 'undef'));
    check("the $label failure is silent and leaves the log empty", slurp($path) eq '');
}

# An unwritable path is contained in-process and does not die.
my $contained = eval {
    my $logger = PMG::AIClassifier::Logger->new('path' => "$dir/missing/log.log", 'clock' => sub { return $EPOCH });
    $logger->log_classification('message_id' => 'x', 'verdict' => 'clean', 'probability' => 0.1, 'latency_ms' => 1);
};
check('a missing log directory does not throw', $@ eq '', $@);
check('a missing log directory returns failure', defined $contained && $contained == 0);

# Sanitization, truncation and single line output against a real file.
my $hostile_log = "$dir/hostile.log";
my $hostile = PMG::AIClassifier::Logger->new('path' => $hostile_log, 'clock' => sub { return $EPOCH });
$hostile->log_classification(
    'message_id'  => "<abc\r\nINJECT\x00\x1b> with a very long tail 0123456789",
    'verdict'     => 'fail_open',
    'error'       => 'unavailable',
    'latency_ms'  => 0,
);
my @hostile_lines = lines($hostile_log);
check('a hostile Message-ID still produces exactly one line', scalar @hostile_lines == 1);
check('the hostile line has no control characters', @hostile_lines && $hostile_lines[0] !~ /[\x00-\x1f\x7f]/);
check('the hostile Message-ID is truncated to 24 characters', @hostile_lines && $hostile_lines[0] =~ /message_id=([^ ]+) / && length($1) <= 24);
check('the hostile line is the fail-open shape', @hostile_lines && $hostile_lines[0] =~ /verdict=fail_open latency_ms=0 error=unavailable\z/);

# Secret redaction against a real file.
my $secret = 'sk-or-v1-0123456789abcdef';
my $secret_log = "$dir/secret.log";
my $secret_logger = PMG::AIClassifier::Logger->new('path' => $secret_log, 'clock' => sub { return $EPOCH });
$secret_logger->log_classification(
    'message_id'  => "id-$secret",
    'verdict'     => 'high',
    'probability' => 0.9,
    'latency_ms'  => 1,
    'secret'      => $secret,
);
my $secret_content = slurp($secret_log);
check('the API key never reaches the log file', $secret_content !~ /\Q$secret\E/);
check('the API key is replaced by a redaction marker', $secret_content =~ /\[redacted\]/);

print "\nlogger-probe: " . ($FAILED ? "FAIL ($FAILED of $CHECKS checks failed)" : "PASS ($CHECKS checks)") . "\n";
exit($FAILED ? 1 : 0);
