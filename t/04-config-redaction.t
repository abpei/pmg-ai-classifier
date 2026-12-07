#!/usr/bin/perl
# The API key must never appear in any stringified, logged or copied view of the config.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin";
use lib "$FindBin::Bin/../lib";

use Test::More;
use Data::Dumper ();
use JSON::PP ();
use TestHelper qw(make_temp_dir write_config);

use PMG::AIClassifier::Config;

my $json = JSON::PP->new->canonical;

# A distinctive fake credential makes a leak impossible to miss.
my $api_key   = 'sk-or-v1-REDACTIONCHECKDISTINCTIVE042';
my $marker_re = qr/REDACTIONCHECKDISTINCTIVE/;

my $dir  = make_temp_dir();
my $path = write_config($dir, $json->encode({
    openrouter_api_key => $api_key,
    model              => 'test/redaction-model',
    include_body       => JSON::PP::true,
}));

my $config = PMG::AIClassifier::Config->new(path => $path);
ok($config->is_available, 'redaction fixture is usable');

# The credential is reachable only through the explicit accessor the HTTP client uses.
is($config->api_key, $api_key, 'api_key returns the configured credential');
is($config->get('openrouter_api_key'), undef, 'get never returns the credential');
ok($config->has_api_key, 'has_api_key reports presence without the value');

# Every cheap stringification route must be redacted.
unlike($config->to_string, $marker_re, 'to_string does not contain the key');
unlike($config->summary, $marker_re, 'summary does not contain the key');
unlike("$config", $marker_re, 'string overload does not contain the key');
like($config->to_string, qr/api_key=set/, 'summary shows the key as set');
like($config->to_string, qr/include_body=1/, 'summary states that the full body leaves the host');

# The public settings copy is what a log helper would dump; it must be key free.
my $public = $config->public_config;
ok(!exists $public->{'openrouter_api_key'}, 'public_config omits the credential');
unlike(Data::Dumper->new([$public])->Terse(1)->Dump, $marker_re, 'dumped public_config is key free');

# Interpolating the object into a warning (the plugin's log helper pattern) stays clean.
my $captured = '';
{
    local $SIG{__WARN__} = sub { $captured .= $_[0] };
    warn $config;
}
like($captured, qr/status=available/, 'interpolated warning renders the summary');
unlike($captured, $marker_re, 'interpolated warning does not contain the key');

# Unavailable states must be equally clean, both for invalid values and for invalid JSON.
my $bad_value_dir  = make_temp_dir();
my $bad_value_path = write_config($bad_value_dir, $json->encode({
    openrouter_api_key => $api_key,
    timeout_seconds    => -1,
}));
my $bad_value = PMG::AIClassifier::Config->new(path => $bad_value_path);
ok(!$bad_value->is_available, 'invalid value fixture is unavailable');
unlike($bad_value->to_string, $marker_re, 'unavailable summary hides the key on a value error');
unlike($bad_value->error_detail, $marker_re, 'value error detail hides the key');

my $bad_json_dir  = make_temp_dir();
my $bad_json_path = write_config($bad_json_dir, '{"openrouter_api_key": "' . $api_key . '", "model": [}');
my $bad_json = PMG::AIClassifier::Config->new(path => $bad_json_path);
ok(!$bad_json->is_available, 'invalid JSON fixture is unavailable');
is($bad_json->error, 'invalid_json', 'invalid JSON category');
unlike($bad_json->to_string, $marker_re, 'invalid JSON summary hides the key');
unlike($bad_json->error_detail, $marker_re, 'JSON parser detail hides the key');

# A missing file has no values at all, and still renders safely.
my $missing = PMG::AIClassifier::Config->new(path => "$dir/absent.json");
unlike($missing->to_string, $marker_re, 'missing file summary is clean');
is($missing->api_key, undef, 'missing file has no credential');

done_testing();
