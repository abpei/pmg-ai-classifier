package StubServer;

# Loopback OpenRouter chat-completions stub for the P3a CLI cases. It maps a marker found in the
# request body to that case's reply fixture or to an HTTP error status, answers in the
# chat-completions shape, and appends one JSON request record per call. The record keeps the case
# id, status, auth presence, body size and the synthetic marker tokens, never the body itself.

use strict;
use warnings;

use IO::Socket::INET ();
use JSON::PP ();
use POSIX ();

# The child pid, so the END block can always reap a stub left behind by a dying test.
my $ACTIVE_PID;

# Creates a stub bound to a fixture tree, the case manifest entries, and a request transcript path.
sub new {
    my ($class, %args) = @_;

    my $self = bless {
        'fixtures_root' => $args{'fixtures_root'},
        'cases'         => $args{'cases'},
        'request_log'   => $args{'request_log'},
        'port'          => undef,
    }, $class;

    return $self;
}

# Binds a loopback port, forks the responder and returns the port for the config file. The child
# never touches the TAP stream and exits through POSIX::_exit so no test END block runs twice.
sub start {
    my ($self) = @_;

    my $listener = IO::Socket::INET->new(
        'LocalAddr' => '127.0.0.1',
        'LocalPort' => 0,
        'Listen'    => 16,
        'ReuseAddr' => 1,
        'Proto'     => 'tcp',
    ) or die "cannot listen on loopback: $!\n";

    $self->{'port'} = $listener->sockport;

    my $pid = fork();
    die "cannot fork the stub server: $!\n" unless defined $pid;

    if ($pid == 0) {
        _serve($self, $listener);
        POSIX::_exit(0);
    }

    close($listener);
    $ACTIVE_PID = $pid;

    return $self->{'port'};
}

# The port the stub listens on.
sub port {
    my ($self) = @_;
    return $self->{'port'};
}

# Empties the request transcript so one case sees only its own calls.
sub reset_requests {
    my ($self) = @_;
    open(my $fh, '>', $self->{'request_log'}) or return 0;
    close($fh);
    return 1;
}

# Returns every recorded request as a hashref, in call order.
sub requests {
    my ($self) = @_;

    my @records;
    open(my $fh, '<', $self->{'request_log'}) or return \@records;
    while (my $line = <$fh>) {
        my $record = eval { JSON::PP->new->decode($line) };
        push @records, $record if ref $record eq 'HASH';
    }
    close($fh);

    return \@records;
}

# Stops the responder, ignoring the case where it already exited.
sub stop {
    my ($self) = @_;

    return unless defined $ACTIVE_PID && $ACTIVE_PID > 0;

    local $?;
    kill 'TERM', $ACTIVE_PID;
    waitpid($ACTIVE_PID, 0);
    $ACTIVE_PID = undef;

    return 1;
}

# Accepts connections forever; a handled request never kills the loop.
sub _serve {
    my ($self, $listener) = @_;

    $SIG{'TERM'} = sub { POSIX::_exit(0) };
    $SIG{'INT'}  = $SIG{'TERM'};
    $SIG{'PIPE'} = 'IGNORE';

    while (1) {
        my $conn = $listener->accept();
        next unless $conn;

        eval { _handle($self, $conn); };
        close($conn);
    }
}

# Reads one HTTP/1.x request, records a body-free summary and writes the mapped reply.
sub _handle {
    my ($self, $conn) = @_;

    binmode($conn);

    my $request_line = <$conn>;
    return unless defined $request_line;

    my %headers;
    while (my $line = <$conn>) {
        last if $line =~ /\A\r?\n\z/;
        $headers{ lc $1 } = $2 if $line =~ /\A([^:]+):\s*(.*?)\r?\n\z/;
    }

    my $length = defined $headers{'content-length'} ? int($headers{'content-length'}) : 0;
    my $body   = '';
    while (length($body) < $length) {
        my $read = read($conn, my $chunk, $length - length($body));
        last unless $read;
        $body .= $chunk;
    }

    my $entry  = _match($self, $body);
    my $record = _record($entry, $body, defined $headers{'authorization'} ? 1 : 0);
    _append($self->{'request_log'}, $record);

    my ($status, $payload) = _respond($self, $entry);

    print {$conn} 'HTTP/1.1 ' . $status . "\r\n"
        . 'Content-Type: application/json' . "\r\n"
        . 'Content-Length: ' . length($payload) . "\r\n"
        . 'Connection: close' . "\r\n\r\n"
        . $payload;

    return;
}

# Picks the case whose marker appears in the request body; an unroutable request fails open.
sub _match {
    my ($self, $body) = @_;

    for my $case (@{ $self->{'cases'} }) {
        my $marker = $case->{'marker'};
        next unless defined $marker && length $marker;
        return $case if index($body, $marker) >= 0;
    }

    return { 'id' => 'unknown', 'marker' => '', 'status' => 200, 'reply' => undef };
}

# Builds the body-free request record: no message text, only synthetic markers and sizes. The
# token scan avoids \b because a JSON-escaped newline puts a word character right before a token.
sub _record {
    my ($entry, $body, $auth) = @_;

    my %tokens;
    $tokens{$1} = 1 while $body =~ /(?<![A-Z0-9-])(P3A-[A-Z0-9-]{2,48})(?![A-Z0-9-])/g;

    my $model = '';
    my $parsed = eval { JSON::PP->new->decode($body) };
    $model = $parsed->{'model'} if ref $parsed eq 'HASH' && defined $parsed->{'model'};

    return {
        'case'       => $entry->{'id'},
        'status'     => $entry->{'status'} // 200,
        'auth'       => $auth ? 1 : 0,
        'body_bytes' => length($body),
        'model'      => "$model",
        'tokens'     => [ sort keys %tokens ],
    };
}

# Builds the status line and payload: an error object for a configured failure, otherwise one
# assistant message carrying the reply fixture read fresh from disk.
sub _respond {
    my ($self, $entry) = @_;

    my $status = $entry->{'status'} // 200;

    if ($status != 200) {
        my $payload = JSON::PP->new->canonical->encode({
            'error' => { 'message' => 'stub failure', 'code' => $status },
        });
        return (_status_line($status), $payload);
    }

    my $content = '';
    my $reply   = $entry->{'reply'};
    if (defined $reply && length $reply) {
        $content = _read_text($self->{'fixtures_root'} . '/' . $reply);
    }

    my $message = { 'role' => 'assistant', 'content' => $content };
    $message->{'reasoning'} = $entry->{'reasoning'} if defined $entry->{'reasoning'};

    my $payload = JSON::PP->new->canonical->encode({
        'id'      => 'p3a-stub-' . $entry->{'id'},
        'object'  => 'chat.completion',
        'created' => time,
        'model'   => 'p3a/suite-model',
        'choices' => [{
            'index'         => 0,
            'message'       => $message,
            'finish_reason' => 'stop',
        }],
    });

    return ('200 OK', $payload);
}

# Maps a configured HTTP status to its reason phrase.
sub _status_line {
    my ($status) = @_;

    my %reason = (
        429 => 'Too Many Requests',
        500 => 'Internal Server Error',
        503 => 'Service Unavailable',
    );

    return $status . ' ' . ($reason{$status} // 'Error');
}

# Appends one JSON line to the transcript, ignoring a failure the test will notice anyway.
sub _append {
    my ($path, $record) = @_;

    open(my $fh, '>>', $path) or return 0;
    print {$fh} JSON::PP->new->canonical->encode($record) . "\n";
    close($fh);

    return 1;
}

# Reads a reply fixture as raw bytes.
sub _read_text {
    my ($path) = @_;

    open(my $fh, '<:raw', $path) or return '';
    local $/;
    my $text = <$fh>;
    close($fh);

    return defined $text ? $text : '';
}

# A stub left running by a dying test is reaped here; a missing child is ignored.
END {
    if (defined $ACTIVE_PID && $ACTIVE_PID > 0) {
        local $?;
        kill 'TERM', $ACTIVE_PID;
        waitpid($ACTIVE_PID, 0);
        $ACTIVE_PID = undef;
    }
}

1;

__END__

=head1 NAME

StubServer - loopback chat-completions stub for the P3a CLI cases

=head1 DESCRIPTION

Listens on an ephemeral loopback port, routes each request to a case by the marker found in the
request body, and answers either with the case's reply fixture wrapped in the OpenRouter
chat-completions shape or with a configured HTTP error. Every call appends a JSON record with the
case id, status, Authorization presence, body size, model and synthetic marker tokens, so the
suite can assert call counts and payload bounds without persisting message content.

=head1 LICENSE

MIT.
