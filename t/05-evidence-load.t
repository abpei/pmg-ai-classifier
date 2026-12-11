#!/usr/bin/perl
# Load, defaults, argument coercion and fail-open constructor behaviour for the evidence builder.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use PMG::AIClassifier::Evidence;

use_ok('PMG::AIClassifier::Evidence');

# The documented defaults are exposed without instantiating a builder.
my $defaults = PMG::AIClassifier::Evidence->defaults;
is_deeply(
    $defaults,
    {
        include_body       => 0,
        max_body_chars     => 3000,
        max_header_chars   => 200,
        max_payload_chars  => 12000,
        max_urls           => 20,
        max_url_mismatches => 5,
        max_attachments    => 8,
    },
    'defaults cover every budget with the documented values',
);

# The frozen header set is a class method so docs and tests cannot drift apart.
my @policy = PMG::AIClassifier::Evidence->header_policy;
is_deeply(
    \@policy,
    [qw(from reply-to subject date return-path content-type precedence list-id list-unsubscribe x-mailer)],
    'header policy is the frozen selected set in payload order',
);
ok(!grep({ $_ eq 'to' || $_ eq 'cc' || $_ eq 'bcc' } @policy), 'recipient headers are not in the policy');
ok(!grep({ $_ eq 'received' || $_ eq 'authentication-results' } @policy), 'relay headers are not in the policy');
ok(!grep({ $_ =~ m{\Ax-} && $_ ne 'x-mailer' } @policy), 'no X- header other than X-Mailer is in the policy');

# An absent message is an error state, never an exception.
my $none = PMG::AIClassifier::Evidence->new;
isa_ok($none, 'PMG::AIClassifier::Evidence');
is($none->error, 'empty_message', 'no message yields the empty_message category');
ok(defined $none->payload && length $none->payload, 'an empty message still renders a payload');
ok($none->is_empty, 'no message is reported as empty');
is($none->body_chars_total, 0, 'no body for an absent message');
is($none->attachment_count, 0, 'no attachments for an absent message');

my $undef_msg = PMG::AIClassifier::Evidence->new(message => undef);
is($undef_msg->error, 'empty_message', 'undef message yields the empty_message category');

my $blank = PMG::AIClassifier::Evidence->new(message => '');
is($blank->error, 'empty_message', 'empty string message yields the empty_message category');

# A reference with no usable string form is contained, not fatal.
my $useless_ref = PMG::AIClassifier::Evidence->new(message => [1, 2, 3]);
is($useless_ref->error, 'empty_message', 'an unusable reference is treated as no message');

# A scalar reference is accepted as message text.
my $scalar_ref = PMG::AIClassifier::Evidence->new(message => \'Just a body with no headers at all.');
ok(!defined $scalar_ref->error, 'scalar reference is accepted');
like($scalar_ref->body_excerpt, qr/Just a body/, 'scalar reference text becomes the body');

# The string overload and to_string both return the payload.
my $simple = PMG::AIClassifier::Evidence->new(message => "From: a\@example.invalid\nSubject: hi\n\nBody text\n");
is("$simple", $simple->payload, 'string overload returns the payload');
is($simple->to_string, $simple->payload, 'to_string returns the payload');
is($simple->payload_chars, length $simple->payload, 'payload_chars matches the payload length');
ok(!defined $simple->error, 'a usable message has no error category');
ok(!$simple->is_empty, 'a usable message is not empty');

# Every documented accessor exists.
for my $method (qw(
    error error_detail payload to_string payload_chars payload_truncated
    headers header_lines url_domains url_hosts url_mismatches
    attachments attachment_count attachment_type_counts
    body_excerpt body_chars_total body_truncated
    include_body max_header_chars max_body_chars max_payload_chars
    input_chars is_empty defaults header_policy
)) {
    can_ok('PMG::AIClassifier::Evidence', $method);
}

# Explicit budget overrides win and bogus values fall back to the default.
my $body100 = 'x' x 100;
my $over = PMG::AIClassifier::Evidence->new(
    message        => "Subject: t\n\n$body100",
    max_body_chars => 40,
    include_body   => 1,
);
is($over->max_body_chars, 40, 'explicit max_body_chars is applied');
is($over->include_body, 1, 'explicit include_body is applied');
is(length $over->body_excerpt, 100, 'include_body includes the whole short body');

my $bogus = PMG::AIClassifier::Evidence->new(
    message           => "Subject: t\n\n$body100",
    max_body_chars    => 'not-a-number',
    max_header_chars  => -5,
    max_payload_chars => 0,
    max_urls          => undef,
);
is($bogus->max_body_chars, 3000, 'a non numeric body budget falls back to the default');
is($bogus->max_header_chars, 200, 'a negative header budget falls back to the default');
is($bogus->max_payload_chars, 12000, 'a zero payload cap falls back to the default');

# A body-only message is valid evidence.
my $no_headers = PMG::AIClassifier::Evidence->new(message => "Buy now at www.example.invalid today.\n");
ok(!defined $no_headers->error, 'a header-less message is not an error');
is(scalar @{ $no_headers->header_lines }, 0, 'no headers are reported for a header-less message');
is_deeply($no_headers->url_hosts, ['www.example.invalid'], 'URL evidence still works without headers');

# Determinism is a contract, not a coincidence.
my $fixture = "From: a\@example.invalid\nTo: b\@example.invalid\nSubject: s\n\nhello http://example.invalid/x\n";
is(
    PMG::AIClassifier::Evidence->new(message => $fixture)->payload,
    PMG::AIClassifier::Evidence->new(message => $fixture)->payload,
    'two builds of the same message produce identical payloads',
);

done_testing();
