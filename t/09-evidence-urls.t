#!/usr/bin/perl
# URL evidence: domain extraction, deobfuscation, ordering, caps and display/link mismatch.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use PMG::AIClassifier::Evidence;
use TestHelper qw(read_fixture);

# Repeated domains are counted, emails are not domains and ordering is by count then name.
my $plain = PMG::AIClassifier::Evidence->new(message => read_fixture('plain-simple.eml'));
is_deeply(
    $plain->url_hosts,
    ['portal.example.invalid', 'www.billing.example.invalid'],
    'URL domains are deduplicated and ordered by occurrence count',
);
my %counts = map { $_->{host} => $_->{count} } @{ $plain->url_domains };
is($counts{'portal.example.invalid'}, 2, 'a domain seen twice is counted twice');
is($counts{'www.billing.example.invalid'}, 1, 'a single occurrence counts once');
like($plain->payload, qr/^portal\.example\.invalid \(2\)$/m, 'a repeated domain carries its count');
like($plain->payload, qr/^www\.billing\.example\.invalid$/m, 'a single domain has no count suffix');
ok(!$counts{'billing.example.invalid'}, 'the email domain in the body is not counted as a URL');

# An address-only body yields no URL evidence.
my $emails_only = PMG::AIClassifier::Evidence->new(
    message => "Subject: contact\n\nwrite to alice\@example.invalid or bob\@mail.example.invalid\n",
);
is_deeply($emails_only->url_hosts, [], 'email addresses are not URL evidence');

# Common deobfuscation tricks are undone before the host is read.
my $obfuscated = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: obfuscated',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Try hxxp://a[.]example[.]invalid/x and hxxps[:]//b(.)example.invalid/y',
    'or c[dot]example.invalid and d dot example.invalid.',
    '',
));
my $hosts = $obfuscated->url_hosts;
is_deeply(
    $hosts,
    [qw(a.example.invalid b.example.invalid c.example.invalid d.example.invalid)],
    'obfuscated schemes, bracketed dots and spelled dots are deobfuscated',
);

# Host extraction normalizes case, ports, userinfo, trailing dots and punctuation.
my $normalized = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: normalized',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'HTTP://UPPER.Example.Invalid/Path, http://port.example.invalid:8443/x',
    'and http://user:secret@hidden.example.invalid/y plus http://dot.example.invalid./z',
    '',
));
is_deeply(
    $normalized->url_hosts,
    [qw(dot.example.invalid hidden.example.invalid port.example.invalid upper.example.invalid)],
    'URLs are normalized to a lowercase host without port, userinfo or trailing dot',
);
unlike($normalized->payload, qr/secret/, 'URL userinfo never reaches the payload');

# IP literals and www forms are kept as distinct hosts.
my $literals = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: literals',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'see http://192.0.2.10/x and www.example.invalid and example.invalid',
    '',
));
is_deeply(
    $literals->url_hosts,
    [qw(192.0.2.10 example.invalid www.example.invalid)],
    'IP literals and bare domains are reported, and www stays distinct from the bare domain',
);

# File-extension lookalikes are not domains.
my $lookalikes = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: files',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'See report.pdf and notes.txt and archive.zip plus real.example.invalid, e.g. this.',
    '',
));
is_deeply($lookalikes->url_hosts, ['real.example.invalid'], 'file names with extensions are not treated as domains');

# A display text naming one domain while the link goes elsewhere is a phishing signal.
my $html = PMG::AIClassifier::Evidence->new(message => read_fixture('html-only.eml'));
is_deeply(
    $html->url_mismatches,
    [{ display => 'secure.example.invalid', host => 'tracker.example.invalid' }],
    'a display/link host mismatch is reported',
);
like(
    $html->payload,
    qr/^secure\.example\.invalid -> tracker\.example\.invalid$/m,
    'the mismatch is rendered as display -> link host',
);
my %html_counts = map { $_->{host} => $_->{count} } @{ $html->url_domains };
ok($html_counts{'tracker.example.invalid'}, 'an anchor target is counted');
ok($html_counts{'pixel.example.invalid'}, 'a tracking pixel image target is counted');
ok($html_counts{'submit.example.invalid'}, 'a form action target is counted');
ok($html_counts{'www.example.invalid'}, 'an anchor target that also appears in the text is counted');

# Subdomains and www variants of the displayed domain are not mismatches.
my $subdomain = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: subdomain',
    'Content-Type: text/html; charset=utf-8',
    '',
    '<a href="http://login.example.invalid/x">example.invalid</a>',
    '<a href="https://www.example.invalid/y">www.example.invalid</a>',
    '',
));
is_deeply($subdomain->url_mismatches, [], 'a subdomain or www variant of the displayed domain is not a mismatch');

# Mismatches are capped so a link farm cannot balloon the payload.
my $many_mismatches = join("\n",
    'Subject: many mismatches',
    'Content-Type: text/html; charset=utf-8',
    '',
    '',
);
for my $index (1 .. 9) {
    $many_mismatches .= "<a href=\"http://link$index.example.invalid/x\">display$index.example.invalid</a>\n";
}
my $capped = PMG::AIClassifier::Evidence->new(message => $many_mismatches);
is(scalar @{ $capped->url_mismatches }, 5, 'mismatches are capped at the default of five');
my $capped_two = PMG::AIClassifier::Evidence->new(message => $many_mismatches, max_url_mismatches => 2);
is(scalar @{ $capped_two->url_mismatches }, 2, 'an explicit mismatch cap is honored');

# A URL flood is capped and the omission is reported.
my $heavy = PMG::AIClassifier::Evidence->new(message => read_fixture('url-heavy.eml'));
is(scalar @{ $heavy->url_hosts }, 20, 'URL domains are capped at the default of twenty');
is($heavy->url_hosts->[0], 'host-13.example.invalid', 'the most frequent domain is listed first');
like($heavy->payload, qr/^\+ 5 more domains not shown$/m, 'omitted domains are reported');
my $heavy_five = PMG::AIClassifier::Evidence->new(message => read_fixture('url-heavy.eml'), max_urls => 5);
is(scalar @{ $heavy_five->url_hosts }, 5, 'an explicit domain cap is honored');
like($heavy_five->payload, qr/^\+ 20 more domains not shown$/m, 'the omission count follows the explicit cap');

# The URL section is absent when there are no URLs.
my $clean = PMG::AIClassifier::Evidence->new(message => "Subject: quiet\n\nnothing to see here\n");
is_deeply($clean->url_hosts, [], 'a message without URLs has no URL evidence');
unlike($clean->payload, qr/== urls ==/, 'an empty URL section is not rendered');

done_testing();
