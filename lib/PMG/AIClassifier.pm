package PMG::AIClassifier;

# SpamAssassin plugin entry point for the AI spam classifier. It registers one eval test per
# symbol, classifies each message at most once, and emits exactly one symbol or none at all.
#
# Fail-open contract: every failure inside this module (unavailable configuration, evidence
# extraction, transport, parsing, logging, or an unexpected exception) results in no symbol and
# one fail-open log line whose error category names the cause. Mail delivery never depends on
# the classifier.

use strict;
use warnings;

use Scalar::Util qw(blessed looks_like_number refaddr);

use Mail::SpamAssassin::Plugin;

use PMG::AIClassifier::Breaker;
use PMG::AIClassifier::Client;
use PMG::AIClassifier::Config;
use PMG::AIClassifier::Evidence;
use PMG::AIClassifier::Logger;

our @ISA = qw(Mail::SpamAssassin::Plugin);
our $VERSION = '0.1.5';

# The three eval test names that the shipped rules file binds to its three header rules.
our $CLEAN_EVAL = 'check_pmg_ai_spam_clean';
our $LOW_EVAL   = 'check_pmg_ai_spam_low';
our $HIGH_EVAL  = 'check_pmg_ai_spam_high';

# The only three symbols this plugin may emit: one clean boost and the two spam bands.
our $CLEAN_RULE = 'PMG_AI_SPAM_CLEAN';
our $LOW_RULE   = 'PMG_AI_SPAM_LOW';
our $HIGH_RULE  = 'PMG_AI_SPAM_HIGH';

# Creates the plugin and registers all three eval tests. No I/O happens here, so linting a host is
# cheap and cannot be affected by a missing config file or an unreachable API.
sub new {
    my ($class, $mailsa) = @_;

    $class = ref($class) || $class;

    my $self = $class->SUPER::new($mailsa);
    bless($self, $class);

    # register_eval_rule() is what lets "header NAME eval:check_..." resolve from the rules file.
    $self->register_eval_rule($CLEAN_EVAL);
    $self->register_eval_rule($LOW_EVAL);
    $self->register_eval_rule($HIGH_EVAL);

    return $self;
}

# Replaces the configuration reader (test seam); the value is used by every later call.
sub set_config {
    my ($self, $config) = @_;
    $self->{'config'} = $config;
    return $self;
}

# Replaces the circuit breaker (test seam) so a unit test can return a canned result.
sub set_breaker {
    my ($self, $breaker) = @_;
    $self->{'breaker'} = $breaker;
    return $self;
}

# Replaces the API client (test seam) so a unit test never opens a socket.
sub set_client {
    my ($self, $client) = @_;
    $self->{'client'} = $client;
    return $self;
}

# Replaces the log writer (test seam) so a unit test chooses the log path.
sub set_logger {
    my ($self, $logger) = @_;
    $self->{'logger'} = $logger;
    return $self;
}

# Eval test for the clean symbol: true only when a genuine result sits below the clean threshold.
sub check_pmg_ai_spam_clean {
    my ($self, $pms) = @_;
    return $self->_eval_for($pms, $CLEAN_RULE);
}

# Eval test for the low symbol: true only when the classified probability sits in the low band.
sub check_pmg_ai_spam_low {
    my ($self, $pms) = @_;
    return $self->_eval_for($pms, $LOW_RULE);
}

# Eval test for the high symbol: true only when the classified probability reaches the high band.
sub check_pmg_ai_spam_high {
    my ($self, $pms) = @_;
    return $self->_eval_for($pms, $HIGH_RULE);
}

# Runs one eval test. Any outcome that is not a plain hash becomes "no symbol", which is the
# fail-open answer SpamAssassin needs from a broken plugin.
sub _eval_for {
    my ($self, $pms, $wanted_symbol) = @_;

    my $outcome = eval { $self->_outcome_for($pms) };
    return 0 unless defined $outcome && ref $outcome eq 'HASH';

    my $symbol = $outcome->{'symbol'};
    return (defined $symbol && !ref $symbol && $symbol eq $wanted_symbol) ? 1 : 0;
}

# Returns the classification outcome for this message, reusing the cached one when a later
# eval test asks about the same message, so one message costs at most one API call and one line.
sub _outcome_for {
    my ($self, $pms) = @_;

    my $cached = eval { $self->_cached_outcome($pms) };
    return $cached if defined $cached;

    my $outcome = eval { $self->_classify($pms) };
    if (!defined $outcome || ref $outcome ne 'HASH') {
        my $detail = defined $@ && length $@ ? $@ : 'classification produced no outcome';
        $outcome = eval { $self->_fail_open($pms, 'plugin_error', $detail) };
    }
    $outcome = { 'symbol' => '', 'error' => 'plugin_error' }
        if !defined $outcome || ref $outcome ne 'HASH';

    return $self->_store_outcome($pms, $outcome);
}

# Returns the cached outcome when the exact same message status object is asking again.
sub _cached_outcome {
    my ($self, $pms) = @_;

    return undef unless defined $pms && ref $pms;

    my $cached = $self->{'cached_status'};
    return undef unless defined $cached && ref $cached;
    return undef unless refaddr($cached) == refaddr($pms);

    return $self->{'cached_outcome'};
}

# Caches an outcome against the message status object that produced it. The strong reference
# keeps that address unique, so a later message can never inherit a stale outcome.
sub _store_outcome {
    my ($self, $pms, $outcome) = @_;

    $self->{'cached_status'}  = (defined $pms && ref $pms) ? $pms : undef;
    $self->{'cached_outcome'} = $outcome;

    return $outcome;
}

# Runs the full classification for one message: config, evidence, guarded call, log, symbol.
# Every step that can fail is converted into a fail-open outcome instead of an exception.
sub _classify {
    my ($self, $pms) = @_;

    # A lint pass is not a message. SpamAssassin feeds a synthetic message through the rules so
    # the installer's lint gate must stay offline and silent: no API call, no log line, no symbol.
    return { 'symbol' => '', 'error' => 'lint' } if $self->_in_lint_mode($pms);

    my $config = $self->_config;

    # An unavailable configuration (missing, unreadable, invalid) fails open with its category.
    if (!eval { $config->can('is_available') && $config->is_available }) {
        my $category = eval { $config->can('error') ? $config->error : undef };
        $category = 'invalid_config' unless defined $category && length $category;
        my $detail = eval { $config->can('error_detail') ? $config->error_detail : undef };
        return $self->_fail_open($pms, $category, $detail);
    }

    my $message = $self->_message_object($pms);
    if (!defined $message) {
        return $self->_fail_open($pms, 'plugin_error', 'the message object is unavailable');
    }

    my $evidence = eval { $self->_evidence($message, $config) };
    if (!defined $evidence || !ref $evidence) {
        return $self->_fail_open($pms, 'plugin_error', 'the evidence payload could not be built');
    }

    # A message with no usable headers, URLs, attachments or body has nothing to classify. Skipping
    # the call keeps both the breaker and the API untouched, and the log still records why.
    my $empty = eval { $evidence->can('is_empty') ? $evidence->is_empty : 0 };
    if ($empty) {
        return $self->_fail_open($pms, 'no_evidence', 'the message produced no evidence to classify');
    }

    my $payload = eval { $evidence->payload };
    if (!defined $payload || !length $payload) {
        return $self->_fail_open($pms, 'plugin_error', 'the evidence payload could not be built');
    }

    my $breaker = $self->_breaker;
    my $client  = $self->_client($config);
    my $result  = eval { $breaker->classify('client' => $client, 'payload' => $payload) };
    if (!defined $result || !ref $result) {
        my $detail = defined $@ && length $@ ? $@ : 'the classifier returned no result';
        return $self->_fail_open($pms, 'plugin_error', $detail);
    }

    # One logger and one threshold comparison per message: the verdict drives both the symbol and
    # the log line, so the two can never disagree and no work is repeated.
    my $logger  = eval { $self->_logger($config) };
    my $derived = eval { $self->_verdict_for_result($logger, $result, $config) };

    my $symbol = '';
    if (defined $derived && ref $derived eq 'HASH') {
        $symbol = $self->_symbol_for_verdict($derived->{'verdict'}, $derived->{'probability'}, $config);
    }

    if (defined $logger && ref $logger) {
        my %line = (
            'message_id' => $self->_message_id($pms),
            'result'     => $result,
            'config'     => $config,
        );
        $line{'verdict'}     = $derived->{'verdict'}     if defined $derived && ref $derived eq 'HASH';
        $line{'probability'} = $derived->{'probability'} if defined $derived && ref $derived eq 'HASH';

        eval { $logger->record(%line); 1 };
    }

    return {
        'symbol' => $symbol,
        'result' => $result,
    };
}

# Derives the single verdict for a successful result. Returns undef when the result is not a
# success or carries no usable probability, so record() keeps its normal fail-open derivation.
sub _verdict_for_result {
    my ($self, $logger, $result, $config) = @_;

    return undef unless defined $logger && ref $logger;
    return undef unless eval { $logger->can('verdict_for') };
    return undef unless defined $result && ref $result;

    my $ok = eval { $result->can('ok') ? $result->ok : 0 };
    return undef unless $ok;

    my $probability = eval { $result->can('probability') ? $result->probability : undef };
    return undef if !defined $probability || ref $probability;

    my $verdict = eval { $logger->verdict_for('probability' => $probability, 'config' => $config) };
    return undef unless defined $verdict && !ref $verdict;

    return { 'verdict' => $verdict, 'probability' => $probability };
}

# Maps a derived verdict to the one symbol it may fire, or the empty string for no symbol. The
# clean verdict only emits when the genuine probability is strictly below clean_threshold; the gap
# between clean_threshold and low_threshold emits nothing.
sub _symbol_for_verdict {
    my ($self, $verdict, $probability, $config) = @_;

    return '' unless defined $verdict && !ref $verdict;

    return $HIGH_RULE if $verdict eq 'high';
    return $LOW_RULE  if $verdict eq 'low';

    if ($verdict eq 'clean') {
        return '' unless defined $probability && !ref $probability && looks_like_number($probability);

        my $clean = $self->_clean_threshold($config);
        return '' unless defined $clean;
        return $CLEAN_RULE if $probability < $clean;
    }

    return '';
}

# Safely reads clean_threshold from the configuration, returning undef when it is missing or invalid.
sub _clean_threshold {
    my ($self, $config) = @_;

    return undef unless defined $config && ref $config;
    return undef unless eval { $config->can('clean_threshold') };

    my $value = eval { $config->clean_threshold };
    return undef if !defined $value || ref $value;
    return undef unless looks_like_number($value);
    return undef if $value != $value;
    return undef if $value < 0 || $value > 1;

    return 0 + $value;
}

# Logs one fail-open line and returns the matching outcome: no symbol, with the category kept
# for tests and for any caller that wants to report why the classifier abstained.
sub _fail_open {
    my ($self, $pms, $category, $detail) = @_;

    my $logger = eval { $self->_logger };
    if (defined $logger && ref $logger) {
        eval {
            $logger->record(
                'message_id' => $self->_message_id($pms),
                'verdict'    => 'fail_open',
                'error'      => $category,
                'latency_ms' => 0,
            );
            1;
        };
    }

    return {
        'symbol' => '',
        'error'  => $category,
        'detail' => $detail,
    };
}

# True when SpamAssassin is linting rules rather than scanning a delivered message. The flag is
# set on the plugin's parent object and on the shared configuration during a lint pass.
sub _in_lint_mode {
    my ($self, $pms) = @_;

    my $main = $self->{'main'};
    return 1 if defined $main && ref $main && $main->{'lint_rules'};

    my $config_reader = eval { $main->{'conf'} };
    return 1 if defined $config_reader && ref $config_reader && $config_reader->{'lint_rules'};

    return 1 if defined $pms && ref $pms && $pms->{'lint_rules'};

    return 0;
}

# Returns the process wide configuration reader, created on first use. The reader caches on
# mtime, so a config edit applies to the next message without restarting the consumer.
sub _config {
    my ($self) = @_;

    return $self->{'config'} if defined $self->{'config'};

    $self->{'config'} = PMG::AIClassifier::Config->new();
    return $self->{'config'};
}

# Returns the per-process circuit breaker that guards outbound calls.
sub _breaker {
    my ($self) = @_;

    return $self->{'breaker'} if defined $self->{'breaker'};

    $self->{'breaker'} = PMG::AIClassifier::Breaker->instance();
    return $self->{'breaker'};
}

# Returns a client bound to the given configuration; a fresh client is cheap and follows a
# reconfigured endpoint or model on the next message.
sub _client {
    my ($self, $config) = @_;

    return $self->{'client'} if defined $self->{'client'};

    return PMG::AIClassifier::Client->new('config' => $config);
}

# Returns the log writer for this message; a fresh writer follows a changed log_path on the
# next message while an injected one wins for tests.
sub _logger {
    my ($self, $config) = @_;

    return $self->{'logger'} if defined $self->{'logger'};

    $config = $self->_config unless defined $config;

    return PMG::AIClassifier::Logger->new('config' => $config);
}

# Builds the bounded evidence object from the SpamAssassin message object. The caller checks
# is_empty before asking for the payload, so an empty message never reaches the API.
sub _evidence {
    my ($self, $message, $config) = @_;

    my $evidence = PMG::AIClassifier::Evidence->new(
        'message' => $message,
        'config'  => $config,
    );

    return undef unless defined $evidence && ref $evidence;

    return $evidence;
}

# Returns the SpamAssassin message object that carries the raw text, or undef when this is not
# a real per-message scan (the eval tests then fail open instead of guessing).
sub _message_object {
    my ($self, $pms) = @_;

    return undef unless defined $pms && ref $pms;

    my $msg = eval { $pms->{'msg'} };
    return $msg if blessed($msg) && eval { $msg->can('get_pristine') };

    return $pms if blessed($pms) && eval { $pms->can('get_pristine') };

    return undef;
}

# Returns the raw Message-ID for the log, or undef. Sanitizing and truncating it to a matchable
# prefix is the logger's job, so this method never alters the value.
sub _message_id {
    my ($self, $pms) = @_;

    return undef unless defined $pms && ref $pms;
    return undef unless eval { $pms->can('get') };

    my $value = eval { $pms->get('Message-ID') };
    $value = $value->[0] if ref $value eq 'ARRAY';
    return undef if ref $value;

    return defined $value ? $value : undef;
}

1;

__END__

=head1 NAME

PMG::AIClassifier - SpamAssassin plugin that scores a message with an AI classifier

=head1 SYNOPSIS

    loadplugin PMG::AIClassifier

    header PMG_AI_SPAM_CLEAN eval:check_pmg_ai_spam_clean()
    score  PMG_AI_SPAM_CLEAN -2.0
    header PMG_AI_SPAM_LOW  eval:check_pmg_ai_spam_low()
    score  PMG_AI_SPAM_LOW  2.0
    header PMG_AI_SPAM_HIGH eval:check_pmg_ai_spam_high()
    score  PMG_AI_SPAM_HIGH 5.0

=head1 DESCRIPTION

The plugin registers three eval tests, one per symbol. The first eval test invoked for a message
builds the evidence payload (L<PMG::AIClassifier::Evidence>), asks the configured OpenRouter
endpoint through the guarded client (L<PMG::AIClassifier::Client> behind
L<PMG::AIClassifier::Breaker>), records one classification line (L<PMG::AIClassifier::Logger>)
and maps a genuine API probability to at most one symbol:

=over 4

=item *

probability strictly below C<clean_threshold> (default 0.10): C<PMG_AI_SPAM_CLEAN> only,

=item *

probability at or above C<clean_threshold> and below C<low_threshold> (default 0.70): no symbol,

=item *

probability at or above C<low_threshold> and below C<high_threshold> (default 0.90):
C<PMG_AI_SPAM_LOW> only,

=item *

probability at or above C<high_threshold>: C<PMG_AI_SPAM_HIGH> only,

=item *

any failure or non-genuine result: no symbol.

=back

The remaining eval tests for the same message reuse the cached outcome, so one message costs at
most one API call and one log line. The three symbols are mutually exclusive: at most one can
fire for a message, and nothing fires in the gap between the clean and low thresholds or on any
fail-open path.

=head1 FAIL OPEN

The plugin never dies and never emits a symbol because of an error. An unavailable configuration,
a message with no extractable evidence, an open circuit, a transport failure, an unusable reply,
an internal exception and an unwritable log all produce no symbol and one C<fail_open> log line
naming the category. The exception paths are contained inside this module so SpamAssassin never
reports a rule error to the mail log.

=head1 LINTING

SpamAssassin feeds a synthetic message through every rule during C<spamassassin --lint>. The
plugin recognises that pass and abstains without contacting the API and without writing a log
line, so the installer's lint gate works on a host with no credentials, no reachable endpoint
and no writable log. A lint failure therefore reflects the rules or the module, never the
classifier's runtime environment.

=head1 METHODS

=over 4

=item C<new($mailsa)>

SpamAssassin constructor. Registers C<check_pmg_ai_spam_clean>,
C<check_pmg_ai_spam_low> and C<check_pmg_ai_spam_high>; performs no file or network I/O.

=item C<check_pmg_ai_spam_clean($pms)>, C<check_pmg_ai_spam_low($pms)>,
C<check_pmg_ai_spam_high($pms)>

The three eval tests. Each returns 1 or 0, never undef and never an exception.

=item C<set_config>, C<set_breaker>, C<set_client>, C<set_logger>

Test seams that inject a collaborator instead of the production default.

=back

=head1 LICENSE

MIT. Original implementation.

=cut
