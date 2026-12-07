package ClientMock;

# A fake LWP user agent for the client tests: it records every request and answers with a canned
# HTTP::Response, an arbitrary value, or a die, so every client branch is reachable without a
# network call. No production code belongs here.

use strict;
use warnings;

use HTTP::Response ();

# Creates a mock. Options: responder (code ref receiving the request), die (message to die with),
# value (any value to return), which makes the mock answer with something that is not a response.
sub new {
    my ($class, %args) = @_;

    return bless {
        'calls'     => [],
        'responder' => $args{'responder'},
        'die'       => $args{'die'},
        'value'     => $args{'value'},
        'use_value' => exists $args{'value'} ? 1 : 0,
    }, $class;
}

# Builds a plain HTTP response for a responder to return.
sub response {
    my ($class, $code, $message, $body) = @_;

    return HTTP::Response->new($code, $message, [], defined $body ? $body : '');
}

# Records the request, then answers according to how the mock was built.
sub request {
    my ($self, $request) = @_;

    push @{ $self->{'calls'} }, $request;

    die $self->{'die'} if defined $self->{'die'};
    return $self->{'responder'}->($request) if defined $self->{'responder'};
    return $self->{'value'} if $self->{'use_value'};

    return undef;
}

# Number of requests the client made through this mock.
sub call_count {
    my ($self) = @_;
    return scalar @{ $self->{'calls'} };
}

# Every request object, in call order.
sub requests {
    my ($self) = @_;
    return [ @{ $self->{'calls'} } ];
}

# The most recent request object, or undef.
sub last_request {
    my ($self) = @_;
    return $self->{'calls'}[-1];
}

1;

__END__

=head1 NAME

ClientMock - fake user agent for the OpenRouter client unit tests

=head1 DESCRIPTION

Test scaffolding only. C<request> records the outgoing request and returns whatever the test
configured: a canned response, an arbitrary non-response value, or no value at all, and it can
die to exercise the client's containment of a broken transport.

=head1 LICENSE

MIT.
