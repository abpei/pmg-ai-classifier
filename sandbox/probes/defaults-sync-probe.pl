#!/usr/bin/perl
# Standalone probe for D4: verifies that the twelve configuration defaults agree across the raw
# JSON literals in install.sh migrate_config, the %DEFAULTS table in Config.pm, and the shipped
# etc/config.json.example. It parses all three sources as data, never loads Config.pm, prints one
# PASS or FAIL line per assertion, and exits non-zero when a source cannot be parsed or a key or
# typed value differs.

use strict;
use warnings;

use B ();
use FindBin ();
use JSON::PP ();
use Scalar::Util qw(blessed);

# Resolve the repository root relative to this script so the probe works on any checkout.
my $ROOT = "$FindBin::RealBin/../..";
my $CONFIG_PM = "$ROOT/lib/PMG/AIClassifier/Config.pm";
my $INSTALL_SH = "$ROOT/install.sh";
my $EXAMPLE_JSON = "$ROOT/etc/config.json.example";

# Expected number of documented defaults in each source.
my $EXPECTED_DEFAULTS = 12;

# Keys allowed in the example beyond the twelve defaults, each with its expected type.
my %EXAMPLE_EXTRA_KEYS = ( openrouter_api_key => 'string' );

# Counters for the PASS and FAIL assertion lines printed by the probe.
my $PASSED = 0;
my $FAILED = 0;

# Records one passing assertion and prints its label.
sub pass {
    my ($label) = @_;
    $PASSED++;
    print "PASS $label\n";
}

# Records one failing assertion and prints its label with a short diagnostic.
sub fail {
    my ($label, $detail) = @_;
    $FAILED++;
    print "FAIL $label";
    print " ($detail)" if defined $detail && length $detail;
    print "\n";
}

# Reads a whole file without dying, returning undef and an error string on failure.
sub read_text {
    my ($path) = @_;
    open my $fh, '<:raw', $path or return (undef, "cannot read $path: $!");
    local $/;
    my $raw = <$fh>;
    close $fh;
    return (undef, "cannot read $path: empty read") if !defined $raw;
    return ($raw, undef);
}

# Classifies a decoded JSON::PP scalar into string, number or boolean with its typed value.
sub classify_json_scalar {
    my ($value, $context) = @_;

    if (JSON::PP::is_bool($value)) {
        return ({ kind => 'boolean', value => ($value ? 1 : 0), literal => ($value ? 'true' : 'false') }, undef);
    }
    if (!defined $value) {
        return (undef, "$context is JSON null, not a string, number or boolean");
    }
    if (blessed($value) || ref $value) {
        return (undef, "$context is a JSON object or array, not a scalar default");
    }

    my $flags = B::svref_2object(\$value)->FLAGS;
    my $is_string = ($flags & B::SVp_POK) && !($flags & (B::SVp_IOK | B::SVp_NOK));
    if ($is_string) {
        return ({ kind => 'string', value => "$value", literal => "$value" }, undef);
    }
    if ($flags & (B::SVp_IOK | B::SVp_NOK)) {
        my $number = 0 + $value;
        return ({ kind => 'number', value => $number, literal => "$value" }, undef);
    }
    return (undef, "$context has an unsupported JSON scalar type");
}

# Parses the value half of one Perl %DEFAULTS entry from Config.pm source text.
sub parse_perl_literal {
    my ($literal, $context) = @_;

    $literal =~ s/\A\s+//;
    $literal =~ s/\s+\z//;
    if ($literal =~ /\A'(.*)'\z/s) {
        my $value = $1;
        $value =~ s/\\(['\\])/$1/g;
        return ({ kind => 'string', value => $value, literal => $literal }, undef);
    }
    if ($literal =~ /\A"(.*)"\z/s) {
        my $value = $1;
        $value =~ s/\\(["\\])/$1/g;
        return ({ kind => 'string', value => $value, literal => $literal }, undef);
    }
    if ($literal =~ /\A-?(?:0|[1-9][0-9]*)\z/) {
        return ({ kind => 'number', value => 0 + $literal, literal => $literal }, undef);
    }
    if ($literal =~ /\A-?(?:(?:0|[1-9][0-9]*)\.[0-9]+|[0-9]+\.[0-9]+)\z/) {
        return ({ kind => 'number', value => 0 + $literal, literal => $literal }, undef);
    }
    return (undef, "$context has an unsupported Perl literal: $literal");
}

# Parses the twelve defaults out of the Config.pm %DEFAULTS declaration without executing it.
sub parse_config_defaults {
    my ($path) = @_;
    my ($raw, $read_error) = read_text($path);
    return (undef, $read_error) if defined $read_error;

    if ($raw !~ /^my\s+%DEFAULTS\s*=\s*\(\s*\n(.*?)^\);/ms) {
        return (undef, "Config.pm: cannot locate the %DEFAULTS declaration");
    }
    my $body = $1;
    my %defaults;
    my $line_no = 0;

    for my $line (split /\n/, $body) {
        $line_no++;
        next if $line =~ /\A\s*(?:#.*)?\z/;
        if ($line !~ /\A\s*'([A-Za-z0-9_]+)'\s*=>\s*(.+?)\s*,?\s*(?:#.*)?\z/) {
            return (undef, "Config.pm: cannot parse %DEFAULTS line $line_no: $line");
        }
        my ($key, $literal) = ($1, $2);
        return (undef, "Config.pm: duplicate %DEFAULTS key $key") if exists $defaults{$key};
        my ($entry, $parse_error) = parse_perl_literal($literal, "Config.pm key $key");
        return (undef, $parse_error) if defined $parse_error;
        $defaults{$key} = $entry;
    }
    return (undef, "Config.pm: %DEFAULTS declaration has no entries") if !keys %defaults;
    return (\%defaults, undef);
}

# Parses the %BOOLEAN_KEYS list from Config.pm so 0/1 and JSON true/false compare as the same type.
sub parse_boolean_keys {
    my ($path) = @_;
    my ($raw, $read_error) = read_text($path);
    return (undef, $read_error) if defined $read_error;

    if ($raw !~ /^my\s+%BOOLEAN_KEYS\s*=\s*map\s*\{\s*\$_ => 1\s*\}\s*qw\(\s*([^)]*)\);/ms) {
        return (undef, "Config.pm: cannot locate the %BOOLEAN_KEYS declaration");
    }
    my %boolean = map { $_ => 1 } split /\s+/, $1;
    return (undef, "Config.pm: %BOOLEAN_KEYS declaration has no keys") if !keys %boolean;
    return (\%boolean, undef);
}

# Parses the raw JSON literal hash inside install.sh migrate_config without running the installer.
sub parse_installer_defaults {
    my ($path) = @_;
    my ($raw, $read_error) = read_text($path);
    return (undef, $read_error) if defined $read_error;

    my $function_start = index($raw, 'migrate_config() {');
    return (undef, "install.sh: cannot locate the migrate_config function") if $function_start < 0;
    my $function_tail = substr($raw, $function_start);

    if ($function_tail !~ /my\s+%raw\s*=\s*\(\s*\n(.*?)\n\s*\);/ms) {
        return (undef, "install.sh: cannot locate the %raw literal hash in migrate_config");
    }
    my $body = $1;
    my %defaults;
    my $line_no = 0;
    my $json = JSON::PP->new->utf8;

    for my $line (split /\n/, $body) {
        $line_no++;
        next if $line =~ /\A\s*(?:#.*)?\z/;
        if ($line !~ /\A\s*([A-Za-z0-9_]+)\s*=>\s*q\{(.*)\}\s*,?\s*(?:#.*)?\z/) {
            return (undef, "install.sh: cannot parse migrate_config raw defaults line $line_no: $line");
        }
        my ($key, $literal) = ($1, $2);
        return (undef, "install.sh: duplicate migrate_config default key $key") if exists $defaults{$key};
        my $trimmed = $literal;
        $trimmed =~ s/\A\s+//;
        $trimmed =~ s/\s+\z//;
        my $decoded = eval { $json->decode($trimmed) };
        if ($@) {
            my $error = $@;
            $error =~ s/\s+at\s+.*?line\s+\d+\.?\s*\z//s;
            $error =~ s/\s+\z//;
            return (undef, "install.sh: key $key literal is not valid JSON: $error");
        }
        my ($entry, $classify_error) = classify_json_scalar($decoded, "install.sh key $key");
        return (undef, $classify_error) if defined $classify_error;
        $entry->{literal} = $trimmed;
        $defaults{$key} = $entry;
    }
    return (undef, "install.sh: migrate_config %raw hash has no entries") if !keys %defaults;
    return (\%defaults, undef);
}

# Parses the shipped JSON example file and classifies every value by JSON type.
sub parse_example_defaults {
    my ($path) = @_;
    my ($raw, $read_error) = read_text($path);
    return (undef, $read_error) if defined $read_error;

    my $data = eval { JSON::PP->new->utf8->decode($raw) };
    if ($@) {
        my $error = $@;
        $error =~ s/\s+at\s+.*?line\s+\d+\.?\s*\z//s;
        $error =~ s/\s+\z//;
        return (undef, "etc/config.json.example: not valid JSON: $error");
    }
    if (!ref $data || ref $data ne 'HASH') {
        return (undef, "etc/config.json.example: top level value is not a JSON object");
    }

    my %values;
    for my $key (sort keys %$data) {
        my ($entry, $classify_error) = classify_json_scalar($data->{$key}, "etc/config.json.example key $key");
        return (undef, $classify_error) if defined $classify_error;
        $values{$key} = $entry;
    }
    return (undef, "etc/config.json.example: object has no keys") if !keys %values;
    return (\%values, undef);
}

# Converts a typed source entry into a canonical value using the declared boolean key set.
sub canonicalize {
    my ($key, $entry, $boolean_keys) = @_;

    if ($boolean_keys->{$key}) {
        if ($entry->{kind} eq 'boolean') {
            return { kind => 'boolean', value => $entry->{value}, display => ($entry->{value} ? 'true' : 'false') };
        }
        if ($entry->{kind} eq 'number' && $entry->{literal} =~ /\A(?:0|1)\z/) {
            my $value = $entry->{value} ? 1 : 0;
            return { kind => 'boolean', value => $value, display => ($value ? 'true' : 'false') };
        }
        return { kind => $entry->{kind}, value => $entry->{value}, display => $entry->{literal} };
    }

    if ($entry->{kind} eq 'number') {
        return { kind => 'number', value => $entry->{value}, display => $entry->{literal} };
    }
    if ($entry->{kind} eq 'string') {
        return { kind => 'string', value => $entry->{value}, display => "'$entry->{value}'" };
    }
    return { kind => 'boolean', value => $entry->{value}, display => $entry->{literal} };
}

# Formats a canonical typed value for clear mismatch diagnostics.
sub format_canonical {
    my ($value) = @_;
    return $value->{display} . " [$value->{kind}]";
}

# True when two canonical typed values have the same kind and equal typed value.
sub canonical_equal {
    my ($left, $right) = @_;
    return 0 if $left->{kind} ne $right->{kind};
    if ($left->{kind} eq 'number') {
        return $left->{value} == $right->{value} ? 1 : 0;
    }
    return $left->{value} eq $right->{value} ? 1 : 0;
}

# Removes allowed non-default example keys and returns the remaining defaults hash.
sub strip_example_extras {
    my ($example, $errors) = @_;
    my %defaults = %$example;

    for my $key (sort keys %EXAMPLE_EXTRA_KEYS) {
        next if !exists $defaults{$key};
        my $entry = delete $defaults{$key};
        my $expected_kind = $EXAMPLE_EXTRA_KEYS{$key};
        if ($entry->{kind} ne $expected_kind) {
            push @$errors, "etc/config.json.example key $key has type $entry->{kind}, expected $expected_kind";
        }
    }
    for my $key (sort keys %defaults) {
        next if !$EXAMPLE_EXTRA_KEYS{$key};
        push @$errors, "etc/config.json.example key $key should not be counted as a default";
    }
    return \%defaults;
}

# Parse each source independently and report structural assertions before comparing typed values.
print "== defaults sync probe: D4 three-source defaults ==\n";

my ($config_defaults, $config_error) = parse_config_defaults($CONFIG_PM);
if (defined $config_error) {
    fail 'Config.pm %DEFAULTS can be parsed', $config_error;
} else {
    pass 'Config.pm %DEFAULTS can be parsed';
    if (scalar(keys %$config_defaults) == $EXPECTED_DEFAULTS) {
        pass "Config.pm %DEFAULTS defines exactly $EXPECTED_DEFAULTS keys";
    } else {
        fail "Config.pm %DEFAULTS defines exactly $EXPECTED_DEFAULTS keys",
            'found ' . scalar(keys %$config_defaults) . ' keys: ' . join(', ', sort keys %$config_defaults);
    }
}

my ($boolean_keys, $boolean_error) = parse_boolean_keys($CONFIG_PM);
if (defined $boolean_error) {
    fail 'Config.pm %BOOLEAN_KEYS can be parsed', $boolean_error;
} else {
    pass 'Config.pm %BOOLEAN_KEYS can be parsed';
}

my ($install_defaults, $install_error) = parse_installer_defaults($INSTALL_SH);
if (defined $install_error) {
    fail 'install.sh migrate_config raw defaults can be parsed', $install_error;
} else {
    pass 'install.sh migrate_config raw defaults can be parsed';
    if (scalar(keys %$install_defaults) == $EXPECTED_DEFAULTS) {
        pass "install.sh migrate_config defines exactly $EXPECTED_DEFAULTS keys";
    } else {
        fail "install.sh migrate_config defines exactly $EXPECTED_DEFAULTS keys",
            'found ' . scalar(keys %$install_defaults) . ' keys: ' . join(', ', sort keys %$install_defaults);
    }
}

my ($example_all, $example_error) = parse_example_defaults($EXAMPLE_JSON);
my $example_defaults;
if (defined $example_error) {
    fail 'etc/config.json.example can be parsed', $example_error;
} else {
    pass 'etc/config.json.example can be parsed';
    my @extra_errors;
    $example_defaults = strip_example_extras($example_all, \@extra_errors);
    for my $error (@extra_errors) {
        fail 'etc/config.json.example extra key is valid', $error;
    }
    if (scalar(keys %$example_defaults) == $EXPECTED_DEFAULTS) {
        pass "etc/config.json.example defines exactly $EXPECTED_DEFAULTS default keys";
    } else {
        fail "etc/config.json.example defines exactly $EXPECTED_DEFAULTS default keys",
            'found ' . scalar(keys %$example_defaults) . ' keys: ' . join(', ', sort keys %$example_defaults);
    }
}

# Compare sources only when all three parsed cleanly and the boolean key table is known.
if (defined $config_defaults && defined $install_defaults && defined $example_defaults && defined $boolean_keys) {
    my %all_keys = map { $_ => 1 } (keys %$config_defaults, keys %$install_defaults, keys %$example_defaults);

    for my $source (
        [ 'install.sh migrate_config', $install_defaults ],
        [ 'etc/config.json.example', $example_defaults ],
    ) {
        my ($name, $values) = @$source;
        my @missing = grep { !exists $values->{$_} } sort keys %$config_defaults;
        my @extra = grep { !exists $config_defaults->{$_} } sort keys %$values;
        if (@missing) {
            fail "$name has no missing defaults", 'missing key(s): ' . join(', ', @missing);
        } else {
            pass "$name has no missing defaults";
        }
        if (@extra) {
            fail "$name has no unexpected default keys", 'unexpected key(s): ' . join(', ', @extra);
        } else {
            pass "$name has no unexpected default keys";
        }
    }

    for my $key (sort keys %all_keys) {
        my $in_config = exists $config_defaults->{$key};
        my $in_install = exists $install_defaults->{$key};
        my $in_example = exists $example_defaults->{$key};
        if (!$in_config || !$in_install || !$in_example) {
            next;
        }

        my $baseline = canonicalize($key, $config_defaults->{$key}, $boolean_keys);
        my $install = canonicalize($key, $install_defaults->{$key}, $boolean_keys);
        my $example = canonicalize($key, $example_defaults->{$key}, $boolean_keys);

        my @mismatches;
        if (!canonical_equal($install, $baseline)) {
            push @mismatches, 'install.sh migrate_config has ' . format_canonical($install)
                . ', Config.pm has ' . format_canonical($baseline);
        }
        if (!canonical_equal($example, $baseline)) {
            push @mismatches, 'etc/config.json.example has ' . format_canonical($example)
                . ', Config.pm has ' . format_canonical($baseline);
        }
        if (@mismatches) {
            fail "default $key matches across all three sources", join('; ', @mismatches);
        } else {
            pass "default $key matches across all three sources";
        }
    }
} else {
    fail 'three-source defaults comparison', 'skipped because at least one source or the boolean key table could not be parsed';
}

# Print the final assertion tally and make any failure a non-zero gate exit.
print "\ndefaults sync summary: $PASSED passed, $FAILED failed\n";
exit($FAILED > 0 ? 1 : 0);
