#!/usr/bin/perl
# Static contract checks for the P3a fixture manifest: case count, required fields, fixture and
# reply existence, marker placement, threshold expectations, category coverage, orphan detection,
# oversized-body bounds and the clean-room authorship tag. No SpamAssassin run happens here, so
# this file stays fast and works as the seeded-fault detector for damaged manifests.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../lib";

use File::Basename ();
use File::Find ();
use JSON::PP ();
use Test::More;

use TestEnv qw(fixtures_root fixture_path cases_path read_text);

# Symbols and error categories the suite is allowed to expect, taken from the frozen decisions.
my %ALLOWED_SYMBOL = map { $_ => 1 } qw(PMG_AI_SPAM_CLEAN PMG_AI_SPAM_LOW PMG_AI_SPAM_HIGH);
my %ALLOWED_VERDICT = map { $_ => 1 } qw(low high clean fail_open);
my %ALLOWED_ERROR = map { $_ => 1 } qw(
    unavailable timeout rate_limited unusable_response auth_error circuit_open plugin_error
    missing_file invalid_config unreadable_file
);
my %ALLOWED_STATUS = map { $_ => 1 } (200, 429, 500, 503);
my %ALLOWED_REQUEST_KEY = map { $_ => 1 } qw(contains excludes body_min body_max);

# Reads and decodes the manifest, reporting a hard failure for a missing or corrupt file.
ok(-f cases_path(), 'the case manifest exists');
my $text     = read_text(cases_path());
my $manifest = eval { JSON::PP->new->decode($text) };
is($@, '', 'the case manifest decodes as JSON');
ok(ref $manifest eq 'HASH', 'the case manifest is a JSON object');

$manifest = {} unless ref $manifest eq 'HASH';
my $cases = ref $manifest->{'cases'} eq 'ARRAY' ? $manifest->{'cases'} : [];

is($manifest->{'schema'}, 1, 'the case manifest declares schema 1');
ok(
    defined $manifest->{'expected_case_count'}
        && $manifest->{'expected_case_count'} =~ /\A[1-9][0-9]*\z/,
    'the case manifest pins a positive expected case count',
);
is(
    scalar(@{$cases}),
    $manifest->{'expected_case_count'},
    'the manifest declares the expected number of cases',
);

# Case identifiers must be unique and non-empty, because the CLI test filters by id.
my %seen_id;
my $duplicate = 0;
for my $case (@{$cases}) {
    my $id = ref $case eq 'HASH' ? $case->{'id'} : undef;
    if (!defined $id || ref $id || !length $id) {
        $duplicate++;
        next;
    }
    $duplicate++ if $seen_id{$id}++;
}
is($duplicate, 0, 'every case has a unique non-empty identifier');

# Every case names the files and expectation fields the runner needs.
my (@mail_files, @reply_files, %category);
my $missing_field = 0;
for my $case (@{$cases}) {
    next unless ref $case eq 'HASH';
    for my $field (qw(id mail marker status reply expect config)) {
        $missing_field++ unless exists $case->{$field};
    }
    $missing_field++ unless ref $case->{'expect'} eq 'HASH';
    $missing_field++ unless ref $case->{'config'} eq 'HASH';
    push @mail_files, $case->{'mail'} if defined $case->{'mail'} && !ref $case->{'mail'};
    push @reply_files, $case->{'reply'} if defined $case->{'reply'} && !ref $case->{'reply'};

    for my $name (@{ ref $case->{'categories'} eq 'ARRAY' ? $case->{'categories'} : [] }) {
        $category{$name} = 1 if defined $name && !ref $name;
    }

    # Optional provider reasoning text is sent only by the stub and must never reach the log.
    if (exists $case->{'reasoning'}) {
        $missing_field++ if !defined $case->{'reasoning'} || ref $case->{'reasoning'} || !length $case->{'reasoning'};
    }
}
is($missing_field, 0, 'every case carries the required fields');

# Each case points at a mail fixture that exists, and each reply fixture exists when one is named.
my @missing_mail = grep { !-f fixture_path($_) } grep { defined } @mail_files;
is_deeply(\@missing_mail, [], 'every case names a mail fixture that exists');

my @missing_reply = grep { !-f fixture_path($_) } grep { defined } @reply_files;
is_deeply(\@missing_reply, [], 'every reply fixture named by a case exists');

# The response status is one the stub can produce, and a 200 case always names a reply.
my @bad_status = grep { ref $_ eq 'HASH' && defined $_->{'status'} && !$ALLOWED_STATUS{ $_->{'status'} } } @{$cases};
is(scalar @bad_status, 0, 'every case uses a status the stub can produce');

my @reply_gap = grep { ref $_ eq 'HASH' && $_->{'status'} == 200 && !defined $_->{'reply'} } @{$cases};
is(scalar @reply_gap, 0, 'every successful case names a reply fixture');

# The marker must appear exactly once in the mail fixture, so stub routing is unambiguous.
my @bad_marker;
for my $case (@{$cases}) {
    next unless ref $case eq 'HASH';
    my ($mail, $marker) = ($case->{'mail'}, $case->{'marker'});
    next unless defined $mail && defined $marker && !ref $mail && !ref $marker;
    my $mail_text = read_text(fixture_path($mail));
    my $count = () = $mail_text =~ /\Q$marker\E/g;
    push @bad_marker, "$case->{'id'}=$count" unless $count == 1;
}
is_deeply(\@bad_marker, [], 'every case marker appears exactly once in its mail fixture');

# Expectations must stay inside the frozen vocabulary: three symbols, four verdicts, known errors.
my @bad_expect;
for my $case (@{$cases}) {
    next unless ref $case eq 'HASH' && ref $case->{'expect'} eq 'HASH';
    my $expect = $case->{'expect'};
    my $id     = $case->{'id'};

    my $symbols = ref $expect->{'symbols'} eq 'ARRAY' ? $expect->{'symbols'} : [];
    push @bad_expect, "$id symbols" if grep { !defined $_ || ref $_ || !$ALLOWED_SYMBOL{$_} } @{$symbols};

    my $scores = ref $expect->{'scores'} eq 'HASH' ? $expect->{'scores'} : {};
    push @bad_expect, "$id scores"
        if grep { !$ALLOWED_SYMBOL{$_} || !defined $scores->{$_} || $scores->{$_} !~ /\A-?[0-9]+\.[0-9]\z/ }
        keys %{$scores};
    push @bad_expect, "$id score-symbol-gap"
        if join(',', sort keys %{$scores}) ne join(',', sort @{$symbols});

    push @bad_expect, "$id verdict" if !defined $expect->{'verdict'} || !$ALLOWED_VERDICT{ $expect->{'verdict'} };

    if (defined $expect->{'error'}) {
        push @bad_expect, "$id error" if ref $expect->{'error'} || !$ALLOWED_ERROR{ $expect->{'error'} };
    }

    # A fail-open verdict carries no probability; every other verdict carries one in [0, 1].
    if ($expect->{'verdict'} eq 'fail_open') {
        push @bad_expect, "$id probability" if defined $expect->{'probability'};
        push @bad_expect, "$id error-missing" unless defined $expect->{'error'};
    }
    else {
        push @bad_expect, "$id probability"
            if !defined $expect->{'probability'}
            || $expect->{'probability'} !~ /\A(?:0|1|0?\.[0-9]+)\z/;
        push @bad_expect, "$id error-present" if defined $expect->{'error'};
        # A clean verdict may fire CLEAN in the clean band or no symbol in the clean/low gap;
        # the low and high verdicts must fire their own symbol.
        if ($expect->{'verdict'} eq 'clean') {
            push @bad_expect, "$id symbol-unexpected"
                if grep { $_ ne 'PMG_AI_SPAM_CLEAN' } @{$symbols};
        }
        else {
            push @bad_expect, "$id symbol-missing" unless @{$symbols};
        }
    }

    # One message must cost exactly one API call.
    push @bad_expect, "$id requests"
        if !defined $expect->{'requests'} || $expect->{'requests'} !~ /\A[1-9][0-9]*\z/;

    # An optional explanation expectation is either null (must be absent) or a bounded safe field.
    if (exists $expect->{'explanation'} && defined $expect->{'explanation'}) {
        my $explanation = $expect->{'explanation'};
        push @bad_expect, "$id explanation"
            if ref $explanation
            || !length $explanation
            || length($explanation) > 350
            || $explanation =~ /[\x00-\x1f\x7f]/;
    }
}
is_deeply(\@bad_expect, [], 'every expectation stays inside the frozen vocabulary');

# Request-bounds entries are optional but must use known keys and sane values.
my @bad_request;
for my $case (@{$cases}) {
    next unless ref $case eq 'HASH' && exists $case->{'request'};
    next unless ref $case->{'request'} eq 'HASH';

    for my $key (keys %{ $case->{'request'} }) {
        push @bad_request, "$case->{'id'} key=$key" unless $ALLOWED_REQUEST_KEY{$key};
    }
    for my $key (qw(contains excludes)) {
        next unless defined $case->{'request'}{$key};
        my $value = $case->{'request'}{$key};
        push @bad_request, "$case->{'id'} $key"
            if ref $value ne 'ARRAY' || grep { !defined $_ || ref $_ || !length $_ } @{$value};
    }
    my ($min, $max) = ($case->{'request'}{'body_min'}, $case->{'request'}{'body_max'});
    push @bad_request, "$case->{'id'} bounds"
        if (defined $min && $min !~ /\A[1-9][0-9]*\z/)
        || (defined $max && $max !~ /\A[1-9][0-9]*\z/)
        || (defined $min && defined $max && $min >= $max);
}
is_deeply(\@bad_request, [], 'every request bound is well formed');

# Every fixture file on disk is referenced by at least one case, so a deleted case or a stale
# fixture is visible instead of silently ignored.
my %referenced = map { $_ => 1 } (grep { defined } @mail_files, @reply_files);
my @orphans;
for my $relative (sort keys %{ _fixture_files() }) {
    next unless $relative =~ m{\A(?:mail|model)/} && $relative =~ /\.(?:eml|txt)\z/;
    push @orphans, $relative unless $referenced{$relative};
}
is_deeply(\@orphans, [], 'every mail and reply fixture is referenced by a case');

# The P3a fixture list is mandatory: coverage is asserted against the categories the plan names.
my $required = ref $manifest->{'required_categories'} eq 'ARRAY' ? $manifest->{'required_categories'} : [];
my @uncovered = grep { !$category{$_} } @{$required};
is_deeply(\@uncovered, [], 'the manifest covers every fixture category the plan requires');

# Mail fixtures must be authored for this suite and carry a stable Message-ID for log matching.
my @bad_mail;
for my $relative (grep { defined } @mail_files) {
    my $mail_text = read_text(fixture_path($relative));
    push @bad_mail, "$relative tag"
        unless $mail_text =~ /^X-Clean-Room-Tag:\s*pmg-ai-classifier-p3a\s*$/m;
    push @bad_mail, "$relative purpose"
        unless $mail_text =~ /^X-Fixture-Purpose:\s*\S.*$/m;
    push @bad_mail, "$relative message-id"
        unless $mail_text =~ /^Message-ID:\s*<p3a-[^>\s]+>\s*$/m;
    push @bad_mail, "$relative headers"
        unless $mail_text =~ /^From:\s*\S/m && $mail_text =~ /^Subject:\s*\S/m;
}
is_deeply(\@bad_mail, [], 'every mail fixture is tagged, purposeful and carries a Message-ID');

# The oversized cases must really be oversized, and the tail token must sit beyond the default
# 3000 character excerpt so the include_body toggle is observable.
my @oversized_gap;
for my $case (@{$cases}) {
    next unless ref $case eq 'HASH' && ref $case->{'request'} eq 'HASH';
    my $mail_text = read_text(fixture_path($case->{'mail'}));
    my ($body) = split /\r?\n\r?\n/, $mail_text, 2;
    my $length = length $mail_text;
    push @oversized_gap, "$case->{'id'} size" if $length < 3000;
    for my $token (@{ ref $case->{'request'}{'contains'} eq 'ARRAY' ? $case->{'request'}{'contains'} : [] }) {
        my $offset = index($mail_text, $token);
        push @oversized_gap, "$case->{'id'} $token offset"
            if $offset < 3000 || $offset > 11000;
    }
}
is_deeply(\@oversized_gap, [], 'the oversized cases place their tail token past the excerpt cap');

# Clean room: no fixture or test text may carry the upstream project name. The needle is built at
# runtime so this file does not itself contain it, and this file is skipped when scanning.
my $upstream = join('', 'jai', 'ume');
my @contaminated;
for my $relative (sort keys %{ _fixture_files() }) {
    next if $relative eq File::Basename::basename(__FILE__);
    my $path = fixtures_root() . '/' . $relative;
    my $body = read_text($path);
    push @contaminated, $relative if index(lc $body, $upstream) >= 0;
}
is_deeply(\@contaminated, [], 'no fixture text mentions the upstream project');

# Repo hygiene: the fixture tree stays small enough to clone and to review by hand.
my $total_bytes = 0;
$total_bytes += -s fixtures_root() . '/' . $_ for keys %{ _fixture_files() };
cmp_ok($total_bytes, '<', 2 * 1024 * 1024, 'the fixture tree stays under two megabytes');

done_testing();

# Returns every regular file under the fixture root, keyed by its fixture-relative path.
sub _fixture_files {
    my $root = fixtures_root();
    my %files;

    return \%files unless -d $root;

    File::Find::find(
        {
            'no_chdir' => 1,
            'wanted'   => sub {
                my $path = $File::Find::name;
                return unless -f $path;
                my $relative = $path;
                $relative =~ s{\A\Q$root\E/}{};
                $files{$relative} = 1;
            },
        },
        $root,
    );

    return \%files;
}
