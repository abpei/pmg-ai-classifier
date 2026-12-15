package TestEnv;

# Shared environment for the P3a integration suite: repository paths, the sandbox guard, a staged
# install of the plugin and rules into the sandbox production paths with unconditional restore,
# a writer for the frozen config path, and parsers for the SpamAssassin CLI report and the
# classifier log. Nothing here is production code; it exists only for tests.

use strict;
use warnings;

use Exporter 'import';
use Cwd ();
use File::Basename ();
use File::Copy ();
use File::Path ();
use File::Temp ();
use JSON::PP ();
use POSIX ();

our @EXPORT_OK = qw(
    repo_root fixtures_root fixture_path cases_path load_cases case_filter
    sandbox_status install_production_files
    config_path write_config remove_config suite_key
    run_sa effective_score status_symbols log_records
    fixture_message_id read_text
);

# State for the staged install: one entry per target path plus every directory this process made.
my $REPO_ROOT;
my @STAGED;
my @CREATED_DIRS;
my $RESTORED = 0;
my $BACKUP_DIR;
my $BACKUP_HANDLE;
my $CASES_CACHE;
my $CASES_ROOT;

# The synthetic credential written into the sandbox config. It is long enough to exercise the
# logger's redaction rule and is never a real key.
my $SUITE_KEY = 'p3a-suite-key-0123456789abcdef';

# tests/lib/TestEnv.pm -> the repository root is three directory levels up from this file. The
# path is canonicalized because @INC may carry an unresolved "somewhere/../lib" entry.
sub repo_root {
    if (!defined $REPO_ROOT) {
        my $file = Cwd::abs_path(__FILE__);
        $file = __FILE__ unless defined $file && length $file;
        my $lib = File::Basename::dirname($file);
        $REPO_ROOT = File::Basename::dirname(File::Basename::dirname($lib));
    }
    return $REPO_ROOT;
}

# Returns the fixture tree root, honouring the override the seeded-fault harness uses to point
# the suite at a deliberately damaged copy.
sub fixtures_root {
    my $override = $ENV{'PMG_AI_TEST_FIXTURES'};
    return $override if defined $override && length $override;
    return repo_root() . '/tests/fixtures';
}

# Resolves a fixture-relative path such as mail/ham-plain.eml.
sub fixture_path {
    my ($relative) = @_;
    return fixtures_root() . '/' . $relative;
}

# Absolute path of the case manifest.
sub cases_path {
    return fixtures_root() . '/cases.json';
}

# Loads and decodes the case manifest. A corrupt manifest is a hard error: the static manifest
# test reports it as a test failure, while the CLI test treats it as a broken suite setup.
sub load_cases {
    my $root = fixtures_root();
    return $CASES_CACHE if defined $CASES_CACHE && defined $CASES_ROOT && $CASES_ROOT eq $root;

    my $text = read_text(cases_path());
    die "cannot read " . cases_path() . "\n" unless length $text;

    my $data = eval { JSON::PP->new->decode($text) };
    die "cannot decode " . cases_path() . ": $@" unless ref $data eq 'HASH';

    $CASES_CACHE = $data;
    $CASES_ROOT  = $root;
    return $CASES_CACHE;
}

# Returns the selected cases in manifest order, narrowed by PMG_AI_TEST_ONLY when it is set. The
# filter keeps a single-case run possible for the seeded-fault harness and for debugging.
sub case_filter {
    my ($cases) = @_;

    my $only = $ENV{'PMG_AI_TEST_ONLY'};
    return @{$cases} if !defined $only || !length $only;

    my %wanted = map { $_ => 1 } grep { length } split /,/, $only;
    my @selected = grep { defined $_->{'id'} && $wanted{ $_->{'id'} } } @{$cases};
    die "PMG_AI_TEST_ONLY names no known case: $only\n" unless @selected;

    return @selected;
}

# Reports whether this process may install into the sandbox production paths. The suite refuses
# to touch a systemd host, a non-root process, or a machine without the sandbox runtime identity.
sub sandbox_status {
    return (0, 'the integration suite must run as root inside the P0 Docker sandbox') if $> != 0;
    return (0, 'refusing to touch a systemd host; use the P0 Docker sandbox')
        if -d '/run/systemd/system';
    return (0, 'the pmg-smtp-filter runtime identity is missing; use the P0 sandbox image')
        unless defined getpwnam('pmg-smtp-filter');
    return (1, 'inside the P0 sandbox');
}

# Installs the plugin modules and the rules file at the paths the installer uses, staging every
# pre-existing file so the END block can restore the container byte for byte.
sub install_production_files {
    my $repo = repo_root();

    my $perl_dir   = '/usr/share/perl5/PMG';
    my $module_dir = "$perl_dir/AIClassifier";

    _ensure_dir($perl_dir);
    _ensure_dir($module_dir);
    _install("$repo/lib/PMG/AIClassifier.pm", "$perl_dir/AIClassifier.pm");

    for my $module (sort glob("$repo/lib/PMG/AIClassifier/*.pm")) {
        _install($module, "$module_dir/" . File::Basename::basename($module));
    }

    _install("$repo/etc/10-pmg-ai-classifier.cf", '/etc/mail/spamassassin/10-pmg-ai-classifier.cf');

    return 1;
}

# The frozen per-node configuration path.
sub config_path {
    return '/etc/pmg-ai-classifier/config.json';
}

# Returns the synthetic API key so a test can assert it never reaches a log line.
sub suite_key {
    return $SUITE_KEY;
}

# Writes the config file the plugin reads, pointing at the loopback stub and the test log. The
# caller sets PMG_AI_TEST_STUB_URL and PMG_AI_TEST_LOG before the first write.
sub write_config {
    my (%override) = @_;

    _ensure_dir('/etc/pmg-ai-classifier');
    _stage(config_path());

    my $log = $ENV{'PMG_AI_TEST_LOG'};
    $log = '/tmp/p3a-suite.log' if !defined $log || !length $log;

    my $url = $ENV{'PMG_AI_TEST_STUB_URL'};
    $url = 'http://127.0.0.1:1/v1/chat/completions' if !defined $url || !length $url;

    my $data = {
        'openrouter_api_key' => $SUITE_KEY,
        'openrouter_url'     => $url,
        'model'              => 'p3a/suite-model',
        'timeout_seconds'    => 3,
        'max_tokens'         => 400,
        'log_path'           => $log,
        %override,
    };

    my $text = JSON::PP->new->canonical->encode($data);

    open(my $fh, '>', config_path()) or die "cannot write " . config_path() . ": $!\n";
    binmode($fh);
    print {$fh} $text;
    close($fh) or die "cannot close " . config_path() . ": $!\n";
    chmod 0640, config_path();

    return 1;
}

# Removes the config file for the fail-open scenarios, staging it for restoration first.
sub remove_config {
    _stage(config_path());
    unlink config_path() if -e config_path();
    return 1;
}

# Runs the real SpamAssassin CLI with the given arguments and returns (exit code, combined
# output). The child only writes to a temp file, so the TAP stream stays clean.
sub run_sa {
    my (@args) = @_;

    my $capture = File::Temp->new('SUFFIX' => '.out', 'TMPDIR' => 1);
    my $path    = $capture->filename;

    my $pid = fork();
    die "cannot fork: $!\n" unless defined $pid;

    if ($pid == 0) {
        # One open file description is shared by both streams, so their writes cannot overlap.
        open(my $sink, '>', $path) or POSIX::_exit(127);
        open(STDOUT, '>&', $sink) or POSIX::_exit(127);
        open(STDERR, '>&', $sink) or POSIX::_exit(127);
        close($sink);

        # exec() replaces this child; the warning about unreachable code is expected.
        {
            no warnings 'exec';
            exec('spamassassin', @args);
        }
        POSIX::_exit(127);
    }

    waitpid($pid, 0);
    my $status = $?;
    my $output = read_text($path);

    return (($status & 127) ? 128 + ($status & 127) : $status >> 8, $output);
}

# Extracts the effective score of one symbol from the SpamAssassin report, or undef.
sub effective_score {
    my ($output, $symbol) = @_;

    while ($output =~ /^\s*(-?\d+(?:\.\d+)?)\s+\Q$symbol\E\b/gm) {
        return $1;
    }
    return undef;
}

# Returns the classifier symbols listed in X-Spam-Status. The header may be folded, so its
# continuation lines are joined before matching.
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

# Reads the classifier log and returns the parsed key=value fields of every line. The fixed field
# order is parsed from the start so an explanation containing spaces stays one field.
sub log_records {
    my ($path) = @_;

    my @records;
    my $text = read_text($path);

    for my $line (split /\n/, $text) {
        next unless length $line;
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

    return \@records;
}

# Returns the fixture Message-ID without its angle brackets, or an empty string.
sub fixture_message_id {
    my ($path) = @_;

    my $text = read_text($path);
    return '' unless length $text;

    my ($head) = split /\r?\n\r?\n/, $text, 2;
    return '' unless defined $head;

    return $1 if $head =~ /^Message-ID:\s*<?([^>\s]+)>?/mi;
    return '';
}

# Reads a file as raw bytes, returning an empty string when the read fails.
sub read_text {
    my ($path) = @_;
    return '' unless defined $path && !ref $path && -f $path;

    open(my $fh, '<:raw', $path) or return '';
    local $/;
    my $text = <$fh>;
    close($fh);

    return defined $text ? $text : '';
}

# Creates a directory tree, remembering only the directories this process actually created.
sub _ensure_dir {
    my ($dir) = @_;

    return if -d $dir;

    # Record each missing level before creating it, so cleanup removes exactly what it added.
    my @levels;
    my $cursor = $dir;
    while (defined $cursor && length $cursor && $cursor ne '/' && !-d $cursor) {
        unshift @levels, $cursor;
        $cursor = File::Basename::dirname($cursor);
    }

    File::Path::make_path($dir, { 'error' => \my $errors });
    die "cannot create $dir: @{$errors}\n" if !-d $dir;

    push @CREATED_DIRS, @levels;
    return;
}

# Copies one file into a sandbox path with a fixed mode, staging the old copy first.
sub _install {
    my ($source, $target) = @_;

    _stage($target);
    File::Copy::copy($source, $target) or die "cannot install $target: $!\n";
    chmod 0644, $target;
    return;
}

# Remembers the original content and mode of a target path once per process.
sub _stage {
    my ($target) = @_;

    return if grep { $_->[0] eq $target } @STAGED;

    my ($backup, $mode);
    if (-e $target || -l $target) {
        if (!defined $BACKUP_HANDLE) {
            $BACKUP_HANDLE = File::Temp->newdir('p3a-test-backup-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
            $BACKUP_DIR    = $BACKUP_HANDLE->dirname;
        }
        $backup = $BACKUP_DIR . '/' . scalar(@STAGED) . '-' . File::Basename::basename($target);
        File::Copy::copy($target, $backup) or die "cannot back up $target: $!\n";
        $mode = (stat($target))[2];
        $mode = defined $mode ? $mode & 07777 : undef;
    }

    push @STAGED, [ $target, $backup, $mode ];
    return;
}

# Restores every staged file and removes every directory this process created. Idempotent.
sub _restore {
    return if $RESTORED;
    $RESTORED = 1;

    for my $entry (reverse @STAGED) {
        my ($target, $backup, $mode) = @{$entry};
        if (defined $backup) {
            File::Copy::copy($backup, $target);
            chmod $mode, $target if defined $mode;
        }
        elsif (-e $target || -l $target) {
            unlink $target;
        }
    }
    @STAGED = ();

    for my $dir (reverse @CREATED_DIRS) {
        rmdir $dir if -d $dir;
    }
    @CREATED_DIRS = ();

    return;
}

# Cleanup runs on every exit path, including an unexpected die inside a test file.
END {
    _restore();
}

1;

__END__

=head1 NAME

TestEnv - sandboxed environment helpers for the P3a integration suite

=head1 DESCRIPTION

Provides repository and fixture paths, a hard sandbox guard, a staged install of the plugin and
rules into the sandbox production paths (restored on exit), a writer for the frozen per-node
config path, and parsers for the SpamAssassin CLI report, the classifier log and fixture
Message-IDs. Test scaffolding only; nothing here ships.

=head1 LICENSE

MIT.
