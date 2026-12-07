#!/usr/bin/perl
# Proves the P3a suite fails on seeded faults. For each fault it copies the fixture tree to a temp
# directory, damages exactly one thing, runs the affected test against that copy and requires a
# non-zero exit with the expected diagnostic. A fault the suite does not notice fails this script.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/lib";

use File::Basename ();
use File::Temp ();
use JSON::PP ();
use POSIX ();

use TestEnv qw(sandbox_status);

my $ROOT     = File::Basename::dirname(File::Basename::dirname(__FILE__));
my $FIXTURES = "$ROOT/tests/fixtures";
my $FAILURES = 0;

my ($sandbox_ok, $sandbox_reason) = sandbox_status();
if (!$sandbox_ok) {
    print "SKIP seeded faults: $sandbox_reason\n";
    exit 0;
}

# Each fault damages one copy of the fixture tree and names the diagnostic the test must print.
my @FAULTS = (
    {
        'label'  => 'deleted case entry',
        'test'   => 'tests/integration/00-manifest.t',
        'mutate' => sub {
            my ($dir) = @_;
            my $path = "$dir/cases.json";
            my $data = JSON::PP->new->decode(_read($path));
            my @kept = grep { $_->{'id'} ne 'ham-plain' } @{ $data->{'cases'} };
            $data->{'cases'} = \@kept;
            _write($path, JSON::PP->new->canonical->encode($data));
        },
        'expect' => qr/the manifest declares the expected number of cases/,
    },
    {
        'label'  => 'deleted mail fixture',
        'test'   => 'tests/integration/00-manifest.t',
        'mutate' => sub {
            my ($dir) = @_;
            unlink "$dir/mail/spam-obvious.eml" or die "cannot delete the mail fixture: $!\n";
        },
        'expect' => qr/every case names a mail fixture that exists/,
    },
    {
        'label'  => 'deleted reply fixture',
        'test'   => 'tests/integration/00-manifest.t',
        'mutate' => sub {
            my ($dir) = @_;
            unlink "$dir/model/percent-value.txt" or die "cannot delete the reply fixture: $!\n";
        },
        'expect' => qr/every reply fixture named by a case exists/,
    },
    {
        'label'  => 'reply with no sentinel',
        'test'   => 'tests/integration/10-cli-cases.t',
        'only'   => 'spam-obvious',
        'mutate' => sub {
            my ($dir) = @_;
            _write("$dir/model/spam-obvious.txt", "No numeric verdict is present in this reply.\n");
        },
        'expect' => qr/exactly the expected classifier symbols fire/,
    },
);

for my $fault (@FAULTS) {
    my $tmp = File::Temp->newdir('p3a-fault-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
    my $dir = $tmp->dirname;

    my $copied = system('cp', '-a', "$FIXTURES/.", $dir);
    if ($copied != 0) {
        _result(0, "seeded fault: $fault->{'label'}", 'cannot copy the fixture tree');
        next;
    }

    my $mutated = eval { $fault->{'mutate'}->($dir); 1 };
    if (!$mutated) {
        _result(0, "seeded fault: $fault->{'label'}", "mutation failed: $@");
        next;
    }

    my %env = ('PMG_AI_TEST_FIXTURES' => $dir);
    $env{'PMG_AI_TEST_ONLY'} = $fault->{'only'} if defined $fault->{'only'};

    my ($rc, $output) = _run(
        [ 'prove', '-I', 'lib', '-I', 'tests/lib', $fault->{'test'} ],
        \%env,
    );

    my $matched  = $output =~ $fault->{'expect'} ? 1 : 0;
    my $detected = $rc != 0 && $matched;
    my $detail   = $detected
        ? "rc=$rc"
        : "rc=$rc, diagnostic match=$matched, output bytes=" . length($output);
    _result($detected, "seeded fault: $fault->{'label'}", $detail, $detected ? '' : _tail($output));
}

print "\n";
if ($FAILURES) {
    print "RESULT: $FAILURES seeded fault(s) went undetected\n";
    exit 1;
}

print 'RESULT: every seeded fault was detected' . "\n";
exit 0;

# Prints one fault verdict and records a failure.
sub _result {
    my ($ok, $label, $detail, $output) = @_;

    print(($ok ? 'PASS' : 'FAIL') . " $label");
    print " ($detail)" if defined $detail && length $detail;
    print "\n";
    print $output if defined $output && length $output;

    $FAILURES++ unless $ok;
    return;
}

# Runs a command in the repository root with extra environment, capturing combined output.
sub _run {
    my ($cmd, $env) = @_;

    my $capture = File::Temp->new('SUFFIX' => '.out', 'TMPDIR' => 1);
    my $path    = $capture->filename;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        chdir $ROOT or POSIX::_exit(126);
        $ENV{$_} = $env->{$_} for keys %{$env};

        # One open file description is shared by both streams, so their writes cannot overlap.
        open(my $sink, '>', $path) or POSIX::_exit(127);
        open(STDOUT, '>&', $sink) or POSIX::_exit(127);
        open(STDERR, '>&', $sink) or POSIX::_exit(127);
        close($sink);

        {
            no warnings 'exec';
            exec(@{$cmd});
        }
        POSIX::_exit(127);
    }

    waitpid($pid, 0);
    my $status = $?;

    return (($status & 127) ? 128 + ($status & 127) : $status >> 8, _read($path));
}

# Returns the last few lines of captured output so a failure is diagnosable.
sub _tail {
    my ($text) = @_;

    my @lines = grep { /\S/ } split /\n/, $text;
    @lines = @lines[ -6 .. -1 ] if @lines > 6;

    return join("\n", @lines) . "\n";
}

# Reads a file as raw bytes, or returns an empty string.
sub _read {
    my ($path) = @_;

    open(my $fh, '<:raw', $path) or return '';
    local $/;
    my $text = <$fh>;
    close($fh);

    return defined $text ? $text : '';
}

# Writes raw bytes to a file, dying loudly because a failed mutation invalidates the fault.
sub _write {
    my ($path, $content) = @_;

    open(my $fh, '>', $path) or die "cannot write $path: $!\n";
    binmode($fh);
    print {$fh} $content;
    close($fh) or die "cannot close $path: $!\n";

    return 1;
}
