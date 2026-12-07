#!/usr/bin/perl
# mtime cache behaviour: edits apply without a restart, and an unchanged mtime keeps the cache.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use JSON::PP ();
use TestHelper qw(make_temp_dir write_config set_mtime);

use PMG::AIClassifier::Config;

my $json = JSON::PP->new->canonical;

# A stable base timestamp keeps the assertions independent of filesystem granularity.
my $base = 1_700_000_000;

# Fixture model names share one byte length so only mtime or explicit reload can change the answer.
my $dir  = make_temp_dir();
my $path = write_config($dir, $json->encode({
    openrouter_api_key => 'test-key-cache',
    model              => 'test/model-aaa',
}));
set_mtime($path, $base);

my $config = PMG::AIClassifier::Config->new(path => $path);
is($config->model, 'test/model-aaa', 'initial content is loaded');

# Rewriting the same path without touching mtime must not invalidate the cache.
write_config($dir, $json->encode({
    openrouter_api_key => 'test-key-cache',
    model              => 'test/model-bbb',
}));
set_mtime($path, $base);
is($config->model, 'test/model-aaa', 'unchanged mtime keeps the cached parse');

# A changed mtime is the trigger that makes an edit visible without a new object.
set_mtime($path, $base + 5);
is($config->model, 'test/model-bbb', 'changed mtime re-reads the file in place');
ok($config->is_available, 'config stays available after the re-read');

# reload() is the explicit escape hatch when mtime and size did not change.
write_config($dir, $json->encode({
    openrouter_api_key => 'test-key-cache',
    model              => 'test/model-ccc',
}));
set_mtime($path, $base + 5);
is($config->model, 'test/model-bbb', 'cache still keyed on mtime before an explicit reload');
$config->reload;
is($config->model, 'test/model-ccc', 'reload forces a fresh parse');
is($config->api_key, 'test-key-cache', 'reload keeps the credential');

# Other keys are re-read together with the model, so a single mtime bump refreshes the whole view.
write_config($dir, $json->encode({
    openrouter_api_key => 'test-key-cache',
    model              => 'test/model-ddd',
    timeout_seconds    => 12,
    low_threshold      => 0.60,
}));
set_mtime($path, $base + 60);
is($config->model, 'test/model-ddd', 'model refreshed');
is($config->timeout_seconds, 12, 'timeout refreshed');
is($config->low_threshold, 0.60, 'threshold refreshed');

# A file that disappears after a successful load becomes unavailable.
unlink($path);
ok(!$config->is_available, 'deleted file makes the config unavailable');
is($config->error, 'missing_file', 'deleted file reports missing_file');
is($config->model, undef, 'deleted file exposes no values');

# Failure states are not cached, so a file that appears is honoured on the very next access.
write_config($dir, $json->encode({
    openrouter_api_key => 'test-key-cache',
    model              => 'test/model-eee',
}));
ok($config->is_available, 'created file is picked up by the existing object');
is($config->model, 'test/model-eee', 'created file values are used');

# A rejection is never cached. The broken and fixed fixtures have identical length, inode, mode
# and mtime, so only a reader that retries after a failure can recover here.
my $fixed  = $json->encode({ openrouter_api_key => 'test-key-cache', model => 'test/model-fff' });
my $broken = $fixed;
substr($broken, 0, 1, 'x');

write_config($dir, $broken);
set_mtime($path, $base + 120);
is($config->is_available, 0, 'broken file becomes unavailable');
write_config($dir, $fixed);
set_mtime($path, $base + 120);
ok($config->is_available, 'fixed file recovers even with an identical cache signature');
is($config->model, 'test/model-fff', 'fixed file values are used');

done_testing();
