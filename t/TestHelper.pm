package TestHelper;

# Shared fixtures for the unit tests: throwaway directories, config writers, response fixtures,
# a privilege-dropping readability probe (root otherwise ignores mode 000) and a fake user agent.

use strict;
use warnings;

use Exporter 'import';
use File::Temp ();
use FindBin ();
use POSIX ();

use lib "$FindBin::Bin/../lib";

our @EXPORT_OK = qw(
    make_temp_dir
    write_file
    write_config
    set_mtime
    read_denied
    availability_as_runtime
    fixture_path
    read_fixture
    response_fixture_path
    read_response_fixture
);

# Creates a world-traversable scratch directory so a dropped-privilege child can reach its files.
sub make_temp_dir {
    my $dir = File::Temp::tempdir('pmgai-config-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    chmod 0755, $dir;
    return $dir;
}

# Writes a file with explicit content and mode, returning its path.
sub write_file {
    my ($path, $content, $mode) = @_;

    open(my $fh, '>', $path) or die "cannot write $path: $!";
    binmode($fh);
    print {$fh} $content;
    close($fh) or die "cannot close $path: $!";
    chmod(defined $mode ? $mode : 0644, $path);
    return $path;
}

# Writes config.json inside a directory and returns the full path.
sub write_config {
    my ($dir, $content, $mode) = @_;
    return write_file("$dir/config.json", $content, $mode);
}

# Sets the modification time explicitly so cache tests are independent of timestamp granularity.
sub set_mtime {
    my ($path, $epoch) = @_;
    return utime $epoch, $epoch, $path;
}

# Returns the absolute path of a clean-room fixture in t/fixtures/evidence.
sub fixture_path {
    my ($name) = @_;
    return "$FindBin::Bin/fixtures/evidence/$name";
}

# Reads a fixture as one scalar with line endings normalized, dying loudly when it is missing.
sub read_fixture {
    my ($name) = @_;

    my $path = fixture_path($name);
    open(my $fh, '<:raw', $path) or die "cannot read fixture $path: $!";
    local $/;
    my $content = <$fh>;
    close($fh);
    $content = '' unless defined $content;
    $content =~ s/\r\n/\n/g;
    return $content;
}

# Returns 1 when the path cannot be read by the runtime identity, 0 when it can, undef when untestable.
# Running as root bypasses mode bits, so the check happens in a child that drops to pmg-smtp-filter.
sub read_denied {
    my ($path) = @_;

    if ($> != 0) {
        my $fh;
        my $opened = open($fh, '<', $path);
        close($fh) if $opened;
        return $opened ? 0 : 1;
    }

    my $uid = getpwnam('pmg-smtp-filter');
    return undef unless defined $uid && $uid > 0;
    my $gid = (getgrnam('pmg-smtp-filter'))[2];

    my $pid = fork();
    return undef unless defined $pid;

    if ($pid == 0) {
        # The child must not flush the parent's buffered TAP output.
        POSIX::setgid($gid) if defined $gid;
        if (POSIX::setuid($uid) != 0) {
            POSIX::_exit(2);
        }
        my $fh;
        my $opened = open($fh, '<', $path);
        close($fh) if $opened;
        POSIX::_exit($opened ? 1 : 0);
    }

    waitpid($pid, 0);
    my $status = $?;
    return undef if $status & 127;

    my $code = $status >> 8;
    return undef if $code == 2;
    return $code == 0 ? 1 : 0;
}

# Loads the config through the module in the runtime identity, reporting "available" or
# "unavailable:<category>". Root runs the check in a forked child that drops privileges, because
# root bypasses mode bits and would otherwise read a mode 000 fixture. The child keeps the root
# group in its supplementary list, so it is marginally more privileged than the real runtime; a
# denial observed there also holds for the real identity.
sub availability_as_runtime {
    my ($path) = @_;

    if ($> != 0) {
        my $config = PMG::AIClassifier::Config->new(path => $path);
        return $config->is_available ? 'available' : 'unavailable:' . _category($config);
    }

    my $uid = getpwnam('pmg-smtp-filter');
    return undef unless defined $uid && $uid > 0;
    my $gid = (getgrnam('pmg-smtp-filter'))[2];

    pipe(my $reader, my $writer) or return undef;
    my $pid = fork();
    return undef unless defined $pid;

    if ($pid == 0) {
        # The child reports through the pipe only, never through the parent's TAP stream.
        close($reader);
        POSIX::setgid($gid) if defined $gid;
        POSIX::_exit(2) if POSIX::setuid($uid) != 0;

        my $config = PMG::AIClassifier::Config->new(path => $path);
        my $result = $config->is_available ? 'available' : 'unavailable:' . _category($config);
        syswrite($writer, $result);
        POSIX::_exit(0);
    }

    close($writer);
    my $result = do { local $/; <$reader> };
    close($reader);
    waitpid($pid, 0);

    return (defined $result && length $result) ? $result : undef;
}

# Normalizes a missing error category so callers can compare exact strings.
sub _category {
    my ($config) = @_;
    my $category = $config->error;
    return defined $category ? $category : 'undef';
}

# Returns the absolute path of a clean-room OpenRouter response fixture.
sub response_fixture_path {
    my ($name) = @_;
    return "$FindBin::Bin/fixtures/openrouter/$name";
}

# Reads an OpenRouter response fixture as raw bytes, dying loudly when it is missing.
sub read_response_fixture {
    my ($name) = @_;

    my $path = response_fixture_path($name);
    open(my $fh, '<:raw', $path) or die "cannot read fixture $path: $!";
    local $/;
    my $content = <$fh>;
    close($fh);

    return defined $content ? $content : '';
}

1;
