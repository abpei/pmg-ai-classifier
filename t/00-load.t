#!/usr/bin/perl
# Load and basic API surface checks for PMG::AIClassifier::Config.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;

use_ok('PMG::AIClassifier::Config');

# The frozen production path is the default and is exposed without instantiation.
is(
    PMG::AIClassifier::Config->default_path,
    '/etc/pmg-ai-classifier/config.json',
    'default config path matches the frozen decision',
);

# A reader built on an absent path still constructs and stringifies without dying.
my $missing = PMG::AIClassifier::Config->new(path => '/nonexistent/pmg-ai-classifier/config.json');
isa_ok($missing, 'PMG::AIClassifier::Config');
ok(!$missing->is_available, 'absent path yields the unavailable state instead of an exception');
is($missing->error, 'missing_file', 'absent path reports missing_file');
like("$missing", qr/status=unavailable/, 'string overload renders the unavailable summary');
is($missing->path, '/nonexistent/pmg-ai-classifier/config.json', 'explicit path is remembered');

# Every documented accessor exists and answers undef while unavailable.
for my $method (qw(
    openrouter_url model timeout_seconds max_tokens clean_threshold low_threshold high_threshold
    include_body max_body_chars max_header_chars log_path api_key
)) {
    can_ok($missing, $method);
    is($missing->$method, undef, "$method returns undef when unavailable");
}

done_testing();
