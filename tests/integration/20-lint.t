#!/usr/bin/perl
# Installer-facing lint gate for the P3a suite: installs the plugin and rules at the production
# paths in the sandbox, then proves that spamassassin --lint is clean and silent with a valid
# config and with no config at all, that a lint pass makes no API call and writes no log line,
# and that the shipped rules file declares exactly the two frozen symbols with their defaults.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../lib";

use File::Temp ();
use Test::More;

use TestEnv qw(
    repo_root sandbox_status install_production_files
    write_config remove_config read_text run_sa
);

my ($sandbox_ok, $sandbox_reason) = sandbox_status();
plan skip_all => $sandbox_reason unless $sandbox_ok;

my $tmp = File::Temp->newdir('p3a-lint-XXXXXX', 'TMPDIR' => 1, 'CLEANUP' => 1);
my $log = $tmp->dirname . '/classifier.log';
$ENV{'PMG_AI_TEST_LOG'} = $log;

# A config that would fail open loudly if a lint pass ever tried to classify: port 1 refuses.
$ENV{'PMG_AI_TEST_STUB_URL'} = 'http://127.0.0.1:1/v1/chat/completions';

install_production_files();

# The installer's lint gate runs on a configured host, so that is the first scenario.
write_config();
my ($rc, $output) = run_sa('--lint');
is($rc, 0, 'spamassassin --lint exits 0 with the plugin installed');
is($output, '', 'lint emits no warnings or output');
ok(!-e $log, 'a lint pass writes no classification log line');

# The same gate must pass on a host with no config file yet, because install lints before the
# operator has a chance to write one.
remove_config();
my ($rc_no_config, $output_no_config) = run_sa('--lint');
is($rc_no_config, 0, 'spamassassin --lint exits 0 with no config file');
is($output_no_config, '', 'lint stays silent with no config file');
ok(!-e $log, 'a lint pass with no config writes no log line');

# The installed rules file is the shipped file, byte for byte.
my $installed_cf = read_text('/etc/mail/spamassassin/10-pmg-ai-classifier.cf');
my $shipped_cf   = read_text(repo_root() . '/etc/10-pmg-ai-classifier.cf');
is($installed_cf, $shipped_cf, 'the installed rules file matches the shipped file');

# The rules file declares the three classifier symbols with their frozen scores, including the
# negative clean score that must lint cleanly.
my %declared;
$declared{$1} = 1 while $installed_cf =~ /^(?:header|body|rawbody|meta|describe|score)\s+(\S+)/gm;
is_deeply(
    [ sort keys %declared ],
    [ 'PMG_AI_SPAM_CLEAN', 'PMG_AI_SPAM_HIGH', 'PMG_AI_SPAM_LOW' ],
    'the rules file declares exactly the three frozen symbols',
);
like($installed_cf, qr/^loadplugin\s+PMG::AIClassifier\s*$/m, 'the rules file loads the plugin');
like($installed_cf, qr/^header\s+PMG_AI_SPAM_CLEAN\s+eval:check_pmg_ai_spam_clean\(\)\s*$/m, 'the clean header binds the clean eval test');
like($installed_cf, qr/^score\s+PMG_AI_SPAM_CLEAN\s+-2\.0\s*$/m, 'the clean default score is -2.0');
like($installed_cf, qr/^score\s+PMG_AI_SPAM_LOW\s+2\.0\s*$/m, 'the low default score is 2.0');
like($installed_cf, qr/^score\s+PMG_AI_SPAM_HIGH\s+5\.0\s*$/m, 'the high default score is 5.0');
unlike($installed_cf, qr/PMG_AI_SPAM_(?:MED|HAM|BOOST)\b/, 'the rules file declares no forbidden symbol');
like($installed_cf, qr/load order/i, 'the rules file documents the load order reasoning');

done_testing();
