#!/usr/bin/perl
# Hard bounds, configuration integration, message-object adapters and fail-open containment.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();

use PMG::AIClassifier::Config;
use PMG::AIClassifier::Evidence;
use TestHelper qw(make_temp_dir write_config read_fixture);

# A duck typed message holder, standing in for any object that can render itself as text.
package FakeMessage {
    sub new {
        my ($class, $text) = @_;
        return bless { text => $text }, $class;
    }
    sub as_string {
        my ($self) = @_;
        return $self->{text};
    }
}

package FakePristine {
    sub new {
        my ($class, $text) = @_;
        return bless { text => $text }, $class;
    }
    sub get_pristine {
        my ($self) = @_;
        return $self->{text};
    }
}

package main;

my $fixture = read_fixture('multipart-mixed.eml');

# An object exposing as_string or get_pristine is accepted as a message source.
is(
    PMG::AIClassifier::Evidence->new(message => FakeMessage->new($fixture))->payload,
    PMG::AIClassifier::Evidence->new(message => $fixture)->payload,
    'an as_string object is used as the raw message',
);
is(
    PMG::AIClassifier::Evidence->new(message => FakePristine->new($fixture))->payload,
    PMG::AIClassifier::Evidence->new(message => $fixture)->payload,
    'a get_pristine object is used as the raw message',
);

# The real SpamAssassin message object is the production source; compare when it is available.
SKIP: {
    my $loaded = eval { require Mail::SpamAssassin; 1 };
    skip 'Mail::SpamAssassin is not installed in this environment', 2 unless $loaded;

    my $sa_message = Mail::SpamAssassin::Message->new({ message => $fixture });
    skip 'Mail::SpamAssassin could not build a message from the fixture', 2 unless $sa_message;

    my $from_object = PMG::AIClassifier::Evidence->new(message => $sa_message);
    is(
        $from_object->payload,
        PMG::AIClassifier::Evidence->new(message => $fixture)->payload,
        'a SpamAssassin message object produces the same payload as its raw text',
    );
    is($from_object->attachment_count, 2, 'attachments are still detected through the message object');
}

# A config object drives the budgets that the plan ties to the config file.
my $dir  = make_temp_dir();
my $path = write_config($dir, JSON::PP->new->encode({
    openrouter_api_key => 'test-key-limits',
    max_body_chars     => 33,
    max_header_chars   => 12,
    include_body       => 0,
}));
my $config = PMG::AIClassifier::Config->new(path => $path);
my $configured = PMG::AIClassifier::Evidence->new(
    message => "Subject: a very long subject line indeed\n\n" . ('z' x 500),
    config  => $config,
);
is($configured->max_body_chars, 33, 'max_body_chars comes from the config file');
is($configured->max_header_chars, 12, 'max_header_chars comes from the config file');
is(length $configured->body_excerpt, 33, 'the config body budget is applied');
is(length $configured->headers->{subject}, 12, 'the config header budget is applied');
ok(!defined $configured->error, 'a usable config leaves the builder error free');

# An explicit argument beats the config file.
my $override = PMG::AIClassifier::Evidence->new(
    message        => "Subject: a very long subject line indeed\n\n" . ('z' x 500),
    config         => $config,
    max_body_chars => 7,
    include_body   => 1,
);
is($override->max_body_chars, 7, 'an explicit budget beats the config value');
is($override->include_body, 1, 'an explicit include_body beats the config value');

# An unavailable config is reported but never blocks the payload.
my $missing = PMG::AIClassifier::Config->new(path => '/nonexistent/pmg-ai-classifier/config.json');
my $unconfigured = PMG::AIClassifier::Evidence->new(
    message => "Subject: s\n\n" . ('z' x 100),
    config  => $missing,
);
is($unconfigured->error, 'missing_file', 'an unusable config surfaces its own error category');
like($unconfigured->error_detail, qr/config error: missing_file/, 'the detail names the config failure');
is($unconfigured->max_body_chars, 3000, 'an unusable config falls back to the documented default');
is(length $unconfigured->body_excerpt, 100, 'the payload is still built with default budgets');

# A plain hashref is accepted as a budget source.
my $hash_config = PMG::AIClassifier::Evidence->new(
    message  => "Subject: s\n\n" . ('z' x 100),
    config   => { max_body_chars => 11 },
);
is($hash_config->max_body_chars, 11, 'a hashref config supplies budgets');
is(length $hash_config->body_excerpt, 11, 'the hashref budget is applied');

# The whole payload is capped even when the header block alone is large.
my $wide_headers = join('', map { "Subject: " . ('h' x 400) . "\n" } 1 .. 3);
my $wide = PMG::AIClassifier::Evidence->new(
    message            => $wide_headers . "From: a\@example.invalid\n\n" . ('b' x 20000),
    include_body       => 1,
    max_header_chars   => 500,
);
cmp_ok($wide->payload_chars, '<=', 12000, 'a wide header block cannot push the payload past the cap');
cmp_ok($wide->max_payload_chars, '>=', 12000, 'the cap is not silently lowered');

# A tiny hard cap is honoured, with the truncation reported.
my $tiny = PMG::AIClassifier::Evidence->new(
    message           => "Subject: " . ('t' x 200) . "\n\n" . ('b' x 500),
    max_payload_chars => 60,
);
cmp_ok($tiny->payload_chars, '<=', 60, 'a small hard cap is honoured');
is($tiny->payload_truncated, 1, 'a payload cut by the hard cap is flagged');

# Every clean-room fixture stays inside the default caps and builds without error.
for my $name (qw(plain-simple.eml multipart-mixed.eml html-only.eml url-heavy.eml attachment-heavy.eml encoded.eml nested-message.eml)) {
    my $text = read_fixture($name);
    my $evidence = PMG::AIClassifier::Evidence->new(message => $text);
    is($evidence->error, undef, "$name builds without an error");
    cmp_ok($evidence->payload_chars, '<=', 12000, "$name stays inside the hard payload cap");
    is(
        $evidence->payload,
        PMG::AIClassifier::Evidence->new(message => $text)->payload,
        "$name builds deterministically",
    );
}

# Binary garbage is contained: no exception, no control characters, no unbounded payload.
my $garbage = "\x00\x01\x02\xff\xfe garbage \x7f with bytes\n\n" . ("\x00\x81\x82" x 500);
my $binary = PMG::AIClassifier::Evidence->new(message => $garbage);
ok(defined $binary->payload, 'binary garbage still yields a payload');
cmp_ok($binary->payload_chars, '<=', 12000, 'binary garbage cannot balloon the payload');
unlike($binary->payload, qr/[\x00-\x08\x0b\x0c\x0e-\x1f]/, 'binary garbage is stripped of control characters');

# A whitespace only message is an empty message, not a wasted API call.
my $spaces = PMG::AIClassifier::Evidence->new(message => "   \n\n \t\n");
is($spaces->error, 'empty_message', 'a whitespace only message is reported as empty');

# A 2 MiB message is bounded before parsing.
my $oversized_input = "Subject: big\n\n" . ('q' x 2_000_000);
my $bounded = PMG::AIClassifier::Evidence->new(message => $oversized_input);
cmp_ok($bounded->input_chars, '<=', 1_048_576, 'the raw input is bounded to one mebibyte');
ok(defined $bounded->payload, 'an oversized input still yields a payload');

# A declared boundary that never appears leaves the message body empty but harmless.
my $broken_mime = join("\n",
    'Subject: broken mime',
    'Content-Type: multipart/mixed; boundary="missing"',
    '',
    'no delimiter in sight',
    '',
);
my $broken = PMG::AIClassifier::Evidence->new(message => $broken_mime);
ok(!defined $broken->error, 'a broken multipart message is not an error');
is($broken->body_chars_total, 0, 'a multipart message without its delimiter yields no body');
is($broken->attachment_count, 0, 'a broken multipart message yields no attachments');

# A text-part flood is bounded by the shared analysis budget.
my $part_flood = join("\n",
    'Subject: part flood',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="P1"',
    '',
);
for my $index (1 .. 40) {
    $part_flood .= "--P1\nContent-Type: text/plain; charset=utf-8\n\n" . ('p' x 20000) . "\n";
}
$part_flood .= "--P1--\n";
my $flooded_parts = PMG::AIClassifier::Evidence->new(message => $part_flood);
cmp_ok($flooded_parts->body_chars_total, '<=', 262144, 'collected body text is bounded by the analysis ceiling');
cmp_ok($flooded_parts->payload_chars, '<=', 12000, 'a text-part flood cannot balloon the payload');

# An anchor flood is bounded before URL extraction.
my $anchor_flood = join("\n",
    'Subject: anchor flood',
    'Content-Type: text/html; charset=utf-8',
    '',
);
for my $index (1 .. 500) {
    $anchor_flood .= "<a href=\"http://link$index.example.invalid/x\">text$index.example.invalid</a>\n";
}
my $flooded_anchors = PMG::AIClassifier::Evidence->new(message => $anchor_flood);
ok(defined $flooded_anchors->payload, 'an anchor flood still yields a payload');
cmp_ok($flooded_anchors->payload_chars, '<=', 12000, 'an anchor flood cannot balloon the payload');
cmp_ok(scalar @{ $flooded_anchors->url_hosts }, '<=', 20, 'an anchor flood cannot exceed the URL cap');

# Malformed transfer encodings do not raise.
my $bad_encoding = join("\n",
    'Subject: bad encoding',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    '!!!not base64 at all###',
    '',
);
my $bad = PMG::AIClassifier::Evidence->new(message => $bad_encoding);
ok(defined $bad->payload, 'a malformed base64 part does not raise');

# An absurd charset declaration falls back instead of dying.
my $bad_charset = join("\n",
    'Subject: bad charset',
    'Content-Type: text/plain; charset=x-totally-unknown',
    '',
    'plain text survives',
    '',
);
my $charset = PMG::AIClassifier::Evidence->new(message => $bad_charset);
like($charset->body_excerpt, qr/plain text survives/, 'an unknown charset falls back to decodable text');

done_testing();
