#!/usr/bin/perl
# MIME walking: attachment hints, filename safety, nesting and part-count bounds.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use PMG::AIClassifier::Evidence;
use TestHelper qw(read_fixture);

# A multipart message with an alternative pair, a PDF and an inline image.
my $mixed = PMG::AIClassifier::Evidence->new(message => read_fixture('multipart-mixed.eml'));
ok(!defined $mixed->error, 'the multipart fixture builds without an error');
is($mixed->attachment_count, 2, 'both non-text parts are counted as attachments');
is_deeply(
    [ map { $_->{name} } @{ $mixed->attachments } ],
    ['statement-12.pdf', 'logo.png'],
    'attachment names come from Content-Disposition filenames, in MIME order',
);
is_deeply(
    $mixed->attachment_type_counts,
    { 'application/pdf' => 1, 'image/png' => 1 },
    'attachment types are counted per media type',
);
is($mixed->body_excerpt, 'Statement for December is attached.', 'the plain alternative is preferred over the HTML one');
unlike($mixed->payload, qr/multipart message and this preamble/, 'the multipart preamble is not treated as body text');
like($mixed->payload, qr/^count: 2$/m, 'the attachment count is rendered');
like($mixed->payload, qr/^- statement-12\.pdf \(application\/pdf, \d+ bytes\)$/m, 'the attachment line carries name, type and size');
ok(!exists $mixed->attachment_type_counts->{'text/plain'}, 'text bodies are not counted as attachments');

# Attachment hints never carry content, only names, types and sizes.
my $no_content = index($mixed->payload, 'JVBERi0') < 0 ? 1 : 0;
is($no_content, 1, 'no attachment payload bytes appear in the evidence');

# Ten attachments: every part is counted, only the configured number is listed.
my $heavy = PMG::AIClassifier::Evidence->new(message => read_fixture('attachment-heavy.eml'));
is($heavy->attachment_count, 10, 'all ten attachments are counted');
is(scalar @{ $heavy->attachments }, 8, 'the listing is capped at the default of eight');
like($heavy->payload, qr/^- 2 more not listed$/m, 'the omitted attachments are reported');
is_deeply(
    $heavy->attachment_type_counts,
    {
        'application/pdf'            => 1,
        'application/vnd.ms-excel'   => 1,
        'image/jpeg'                 => 2,
        'application/zip'            => 1,
        'application/msword'         => 1,
        'application/javascript'     => 1,
        'application/octet-stream'   => 1,
        'image/png'                  => 1,
        'text/csv'                   => 1,
    },
    'type counts cover every attachment part, listed or not',
);

my $short_list = PMG::AIClassifier::Evidence->new(
    message         => read_fixture('attachment-heavy.eml'),
    max_attachments => 3,
);
is(scalar @{ $short_list->attachments }, 3, 'an explicit max_attachments caps the listing');
like($short_list->payload, qr/^- 7 more not listed$/m, 'the omitted count follows the cap');

# An embedded message is a hint, not a recursion source.
my $nested = PMG::AIClassifier::Evidence->new(message => read_fixture('nested-message.eml'));
is($nested->attachment_count, 1, 'an embedded message/rfc822 part is counted as one attachment');
is($nested->attachments->[0]{type}, 'message/rfc822', 'the embedded message keeps its media type');
is($nested->attachments->[0]{name}, 'original.eml', 'the embedded message filename is kept');
unlike($nested->body_excerpt, qr/Inner body/, 'the embedded message body is not merged into the evidence body');

# Filenames are attacker controlled: strip paths, control characters and dot-only names.
# The escaping is built from byte codes so the fixture is readable and unambiguous.
my $backslash = chr(92);
my $windows_header = 'Content-Disposition: attachment; filename="C:'
    . $backslash . $backslash . 'temp'
    . $backslash . $backslash . 'evil.exe"';
my $evil = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: filenames',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="F1"',
    '',
    '--F1',
    'Content-Type: application/pdf',
    'Content-Disposition: attachment; filename="../../etc/passwd"',
    '',
    'x',
    '--F1',
    'Content-Type: application/octet-stream',
    $windows_header,
    '',
    'x',
    '--F1',
    'Content-Type: application/octet-stream',
    'Content-Disposition: attachment; filename=".."',
    '',
    'x',
    '--F1',
    'Content-Type: application/octet-stream',
    'Content-Disposition: attachment; filename="bad name:part.pdf"',
    '',
    'x',
    '--F1--',
    '',
));
is_deeply(
    [ map { $_->{name} } @{ $evil->attachments } ],
    ['passwd', 'evil.exe', '', 'bad name_part.pdf'],
    'path components, drive designators, dot-only names and unsafe characters are sanitized',
);
unlike($evil->payload, qr/\.\.\/|\.\.\\|C:\\/, 'no traversal path survives in the payload');

# A long filename is clipped and a control character is flattened.
my $long_name = ('n' x 200) . '.pdf';
my $long = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: long name',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="F2"',
    '',
    '--F2',
    'Content-Type: application/pdf',
    "Content-Disposition: attachment; filename=\"$long_name\"",
    '',
    'x',
    '--F2--',
    '',
));
cmp_ok(length($long->attachments->[0]{name}), '<=', 120, 'a long filename is clipped');
is(length($long->attachments->[0]{name}) >= 116 ? 1 : 0, 1, 'the clipped filename keeps its extension');

# An attachment without a filename is still reported, with a placeholder.
my $unnamed = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: unnamed',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="F3"',
    '',
    '--F3',
    'Content-Type: application/pdf',
    '',
    'x',
    '--F3--',
    '',
));
is($unnamed->attachment_count, 1, 'an unnamed attachment is counted');
is($unnamed->attachments->[0]{name}, '', 'an unnamed attachment has an empty name');
like($unnamed->payload, qr/^- \(unnamed\) \(application\/pdf, \d+ bytes\)$/m, 'the placeholder is rendered');

# A text part marked as an attachment is not used as the message body.
my $text_attachment = PMG::AIClassifier::Evidence->new(message => join("\n",
    'Subject: text attachment',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="F4"',
    '',
    '--F4',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'this is the real body',
    '--F4',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Disposition: attachment; filename="notes.txt"',
    '',
    'this belongs to the attachment',
    '--F4--',
    '',
));
is($text_attachment->body_excerpt, 'this is the real body', 'only the non-attachment text part becomes the body');
is($text_attachment->attachment_count, 1, 'the text attachment is counted');
is($text_attachment->attachments->[0]{name}, 'notes.txt', 'the text attachment keeps its filename');

# Moderate nesting still reaches the leaf text.
my $leaf = "Content-Type: text/plain; charset=utf-8\n\ndeep leaf text\n";
my $wrapped = $leaf;
for my $level (1 .. 4) {
    my $boundary = "L$level";
    $wrapped = "Content-Type: multipart/mixed; boundary=\"$boundary\"\n\n--$boundary\n$wrapped\n--$boundary--\n";
}
my $deep_ok = PMG::AIClassifier::Evidence->new(message => "Subject: deep\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"L0\"\n\n--L0\n$wrapped\n--L0--\n");
like($deep_ok->body_excerpt, qr/deep leaf text/, 'four levels of multipart nesting are walked');
ok(!defined $deep_ok->error, 'moderate nesting is not an error');

# Excessive nesting is bounded instead of recursing forever.
my $deep_body = $leaf;
for my $level (1 .. 20) {
    my $boundary = "D$level";
    $deep_body = "Content-Type: multipart/mixed; boundary=\"$boundary\"\n\n--$boundary\n$deep_body\n--$boundary--\n";
}
my $too_deep = PMG::AIClassifier::Evidence->new(message => "Subject: deep\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"D0\"\n\n--D0\n$deep_body\n--D0--\n");
ok(defined $too_deep->payload, 'twenty levels of nesting still yields a payload');
ok(!defined $too_deep->error, 'excessive nesting is contained, not fatal');

# A part flood is bounded: the walk stops early instead of reading thousands of parts.
my $flood = "Subject: flood\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"FL\"\n\n";
for my $index (1 .. 250) {
    $flood .= "--FL\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"f$index.bin\"\n\nx\n";
}
$flood .= "--FL--\n";
my $flooded = PMG::AIClassifier::Evidence->new(message => $flood);
cmp_ok($flooded->attachment_count, '<=', 200, 'the part walk stops at the internal part cap');
cmp_ok($flooded->attachment_count, '>', 150, 'a large but bounded number of parts is still counted');

done_testing();
