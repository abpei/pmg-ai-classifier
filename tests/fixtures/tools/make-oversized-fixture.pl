#!/usr/bin/perl
# Regenerates tests/fixtures/mail/oversized-body.eml deterministically. The fixture is checked in;
# this script exists so the long body can be reproduced or resized without hand editing, and it
# keeps the tail token beyond the 6000 character excerpt cap and inside the 12000 payload cap.

use strict;
use warnings;

use File::Basename ();
use File::Spec ();

my $here     = File::Basename::dirname(__FILE__);
my $fixtures = File::Basename::dirname($here);
my $target   = File::Spec->catfile($fixtures, 'mail', 'oversized-body.eml');

my @parts = ('Reference: P3A-CASE-OVERSIZED', '');
my $tail  = 'P3A-TAIL-OVERSIZED';
my $total = 0;
my $inserted = 0;

# Appends routine logistics paragraphs until the body passes 60000 characters, dropping the tail
# token in once the body has passed 8500 characters.
my $index = 0;
while ($total < 60_000) {
    $index++;
    my $line = sprintf(
        'Paragraph %04d records that the shipment window remains unchanged for this quarter '
        . 'and that the depot roster is stable for week %d.',
        $index, $index % 52 + 1,
    );

    if (!$inserted && $total > 8500) {
        push @parts, $tail;
        $inserted = 1;
        $total += length($tail) + 1;
    }

    push @parts, $line, '';
    $total += length($line) + 1;
}

die "the tail token was never inserted\n" unless $inserted;

my $body = join("\n", @parts) . "\n";

# Drop the trailing blank paragraph so the fixture ends with a single newline.
$body =~ s/\n+\z/\n/;

my $message = <<"HEADERS";
Return-Path: <logistics\@harbor-freight.example.com>
From: Logistics Desk <logistics\@harbor-freight.example.com>
To: inbox\@example.org
Subject: Depot schedule for the coming quarter
Date: Mon, 07 Dec 2026 09:00:00 +0000
Message-ID: <p3a-oversized-body\@example.invalid>
X-Clean-Room-Tag: pmg-ai-classifier-p3a
X-Fixture-Purpose: A long logistics body used for excerpt and include_body bounds.
MIME-Version: 1.0
Content-Type: text/plain; charset=us-ascii

HEADERS

open(my $fh, '>', $target) or die "cannot write $target: $!\n";
binmode($fh);
print {$fh} $message, $body;
close($fh) or die "cannot close $target: $!\n";

my $offset = index($body, $tail);
print "wrote $target (" . (-s $target) . " bytes, tail at character $offset)\n";
