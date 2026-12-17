#!/usr/bin/perl
# Repository-wide guard for the frozen symbol set. The v0.1.5 classifier defines three symbols
# (clean, low, high), so a MED, HAM or reputation-boost modifier symbol must never appear in code,
# rules, fixtures, docs or tests. The forbidden names are assembled at runtime so this guard
# cannot match itself.

use strict;
use warnings;

use FindBin ();
use File::Find ();
use File::Spec ();

use Test::More;

# Repo root is one level above t/. The pattern pieces are concatenated so no forbidden name is
# ever written out literally, which keeps the guard honest about its own source file.
my $ROOT    = File::Spec->catdir($FindBin::Bin, File::Spec->updir());
my $PREFIX  = 'PMG_' . 'AI' . '_SPAM_';
my $FORBIDDEN = qr/\b\Q$PREFIX\E(?:MED|HAM|BOOST)\b/;

# Reads a file only when it looks like text, so binary fixtures cannot produce false noise.
sub read_text_file {
    my ($path) = @_;

    open(my $fh, '<', $path) or return undef;
    binmode($fh);
    local $/;
    my $content = <$fh>;
    close($fh);

    return undef if !defined $content;
    return undef if index($content, "\0") >= 0;

    return $content;
}

my @files;
File::Find::find(
    {
        'wanted' => sub {
            if (-d $_) {
                $File::Find::prune = 1 if $_ eq '.git';
                return;
            }
            push @files, $File::Find::name if -f $_;
        },
        'no_chdir' => 1,
    },
    $ROOT,
);

ok(scalar @files > 0, 'the scan found repository files') or done_testing();

# Every text file in the repo is examined, so a forbidden symbol cannot hide in a docs file, a
# fixture, an installer or a workflow.
my @offenders;
my $scanned = 0;
for my $path (sort @files) {
    my $content = read_text_file($path);
    next unless defined $content;
    $scanned++;
    push @offenders, $path if $content =~ $FORBIDDEN;
}

is_deeply(\@offenders, [], 'no forbidden modifier symbol appears anywhere in the repository')
    or diag('offending files: ' . join(', ', @offenders));

my $relative = File::Spec->abs2rel($ROOT, File::Spec->curdir());
cmp_ok($scanned, '>', 0, "scanned $scanned text files under $relative");

# The plugin entry point names exactly the three frozen symbols.
{
    my $entry = File::Spec->catfile($ROOT, 'lib', 'PMG', 'AIClassifier.pm');
    my $source = read_text_file($entry);
    ok(defined $source, 'the plugin entry module is readable');

    my @declared;
    push @declared, $1 while $source =~ /\$CLEAN_RULE\s*=\s*'([^']+)'/g;
    push @declared, $1 while $source =~ /\$LOW_RULE\s*=\s*'([^']+)'/g;
    push @declared, $1 while $source =~ /\$HIGH_RULE\s*=\s*'([^']+)'/g;

    is_deeply(
        [ sort @declared ],
        [ 'PMG_AI_SPAM_CLEAN', 'PMG_AI_SPAM_HIGH', 'PMG_AI_SPAM_LOW' ],
        'the plugin declares exactly the three frozen symbols',
    );
}

# The shipped rules file declares exactly the same three symbols.
{
    my $rules = File::Spec->catfile($ROOT, 'etc', '10-pmg-ai-classifier.cf');
    my $source = read_text_file($rules);
    ok(defined $source, 'the rules file is readable');

    my %declared;
    $declared{$1} = 1 while $source =~ /^(?:header|body|rawbody|meta|describe|score)\s+(\S+)/gm;

    is_deeply(
        [ sort keys %declared ],
        [ 'PMG_AI_SPAM_CLEAN', 'PMG_AI_SPAM_HIGH', 'PMG_AI_SPAM_LOW' ],
        'the rules file declares exactly the three frozen symbols',
    );
}

done_testing();
