#!/usr/bin/perl

# Tests for Coraza-nginx connector: coraza_thread_pool, the request-body phase
# (coraza_process_request_body) running in an nginx thread pool.
#
# Phase 2 is held deterministically with Coraza's @inspectFile operator: the
# rule on ARGS_POST:hold runs hold.sh with the argument's value, and hold.sh
# writes a "started-<id>" marker, then waits for a "release-<id>" marker
# before it answers "1" (no match).  While it waits, the task is pending in
# the pool thread, so the tests can act at that point instead of racing it.
#
# Coverage:
#   (1) clean and blocked bodies through the pool: in memory, in a temp file
#       (client_body_in_file_only) and over HTTP/2;
#   (2) the worker serves another request while a task is pending;
#   (3) client abort while a task is pending;
#   (4) `nginx -s reload` while a task is pending: the old worker must keep
#       the connection until the task completes and the response is sent
#       (the task's timer keeps a gracefully exiting worker alive);
#   (5) a full queue (max_queue) falls back to the inline phase, and an
#       error_page re-entry is not posted at all;
#   (6) SecRequestBodyLimitAction: with ProcessPartial the engine evaluates
#       phase 2 while the body is submitted, so the submission must be in the
#       pool too, from memory and from a temp file; Reject still blocks;
#   (7) client abort while a subrequest's task is pending: the subrequest must
#       not run on after its main request was terminated.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;
use IO::Socket::INET;
use IO::Select;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use lib '.';
use coraza_crash_check;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy mirror/);

plan(skip_all => 'nginx built without --with-threads')
    unless $t->has_module('--with-threads');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
master_process on;
worker_processes 1;

thread_pool coraza threads=2;
thread_pool coraza_full threads=1 max_queue=0;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8081%%;
        server_name  localhost;

        location / {
            return 200 "BACKEND-OK";
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        listen       127.0.0.1:%%PORT_8082%% http2;
        server_name  localhost;

        coraza on;
        coraza_thread_pool coraza;
        coraza_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecAction "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
            SecRule REQUEST_BODY "@rx BAD BODY" "id:11,phase:2,deny,log,status:403"
            SecRule ARGS_POST:hold "@inspectFile %%TESTDIR%%/hold.sh" "id:12,phase:2,deny,log,status:403"
        ';

        location /body {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /tempfile {
            client_body_in_file_only on;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /full {
            coraza_thread_pool coraza_full;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /partial {
            coraza_rules '
                SecRequestBodyLimit 64
                SecRequestBodyLimitAction ProcessPartial
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;

            location /partial/file {
                client_body_in_file_only on;
                proxy_pass http://127.0.0.1:%%PORT_8081%%;
            }
        }

        location /reject {
            coraza_rules '
                SecRequestBodyLimit 64
                SecRequestBodyLimitAction Reject
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;

            location /reject/file {
                client_body_in_file_only on;
                proxy_pass http://127.0.0.1:%%PORT_8081%%;
            }
        }

        # Only the mirror subrequest is inspected.
        location /mirrored {
            coraza off;
            mirror /mirror;
            proxy_pass http://127.0.0.1:%%PORT_8083%%;
        }

        location = /mirror {
            internal;
            proxy_pass http://127.0.0.1:%%PORT_8083%%/mirror$is_args$args;
        }

        # The error page is inspected again, without body access.  Posting
        # that pass to coraza_full would show as an overflow while it is held.
        location /missing {
            coraza_rules 'SecRequestBodyAccess Off';
            error_page 404 @missing;
            try_files /nonexistent =404;
        }

        location @missing {
            coraza_rules 'SecRequestBodyAccess Off';
            coraza_thread_pool coraza_full;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /healthy {
            return 200 "HEALTHY-OK";
        }
    }
}
EOF

my $testdir = $t->testdir();

$t->write_file('hold.sh', <<'EOF');
#!/bin/sh
# @inspectFile helper: hold phase 2 until the test releases this id.
dir=$(dirname "$0")
id=$1
: > "$dir/started-$id"
i=0
while [ ! -e "$dir/release-$id" ] && [ $i -lt 900 ]; do
    sleep 0.01
    i=$((i + 1))
done
echo 1
EOF
chmod 0755, "$testdir/hold.sh" or die "Can't chmod hold.sh: $!\n";

$t->run_daemon(\&mirror_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8083));
$t->plan(30);

###############################################################################

# --- (1) clean and blocked bodies through the pool ---------------------------

like(post('/body', 'x=GOOD BODY'), qr/^HTTP\S+ 200.*BACKEND-OK/s,
    'clean body passes through the pool');
like(post('/body', 'x=VERY BAD BODY'), qr/^HTTP\S+ 403/,
    'bad body is blocked through the pool');

like(post('/tempfile', 'x=GOOD BODY'), qr/^HTTP\S+ 200.*BACKEND-OK/s,
    'clean body in a temp file passes through the pool');
like(post('/tempfile', 'x=VERY BAD BODY'), qr/^HTTP\S+ 403/,
    'bad body in a temp file is blocked through the pool');

is(h2_post('x=GOOD BODY'), 200, 'HTTP/2 clean body passes through the pool');
is(h2_post('x=VERY BAD BODY'), 403, 'HTTP/2 bad body is blocked through the pool');

# --- (2) the worker serves other requests while a task is pending ------------

{
    my $s = start_post('/body', 'hold=busy');
    wait_for_marker('started-busy');

    like(http_get_healthy(), qr/HEALTHY-OK/,
        'worker serves another request while a pool task is pending');
    ok(!IO::Select->new($s)->can_read(0.2),
        'held request has no response yet');

    release_marker('release-busy');
    like(read_reply($s), qr/^HTTP\S+ 200.*BACKEND-OK/s,
        'held request completes after release');
    close $s;
}

# --- (3) client abort while a task is pending --------------------------------

{
    my $s = start_post('/body', 'hold=abort');
    wait_for_marker('started-abort');
    close $s;

    # Give nginx time to notice the closed connection while the task is still
    # pending, then let the task complete into the aborted request.
    sleep 0.3;
    release_marker('release-abort');
    sleep 0.3;
}

like(http_get_healthy(), qr/HEALTHY-OK/,
    'worker healthy after a client abort with a pending pool task');

# --- (4) reload while a task is pending ---------------------------------------

{
    my $s = start_post('/body', 'hold=reload');
    wait_for_marker('started-reload');

    my $log_offset = -s "$testdir/error.log";
    $t->reload();
    wait_for_log($log_offset, qr/gracefully shutting down/);

    # The old worker is now shutting down gracefully.  Without a timer on the
    # task it would see nothing left to do and exit, closing this connection.
    sleep 1;
    release_marker('release-reload');

    like(read_reply($s), qr/^HTTP\S+ 200.*BACKEND-OK/s,
        'pending pool task completes across a reload');
    close $s;
}

like(http_get_healthy(), qr/HEALTHY-OK/, 'worker healthy after the reload');

# --- (5) full queue: inline fallback -------------------------------------------

# coraza_full has one thread and max_queue=0.  nginx counts an idle thread as
# room in the queue, so hold that thread first: then the queue is full and
# the next bodies must be evaluated inline, in the worker.
{
    my $s = start_post('/full', 'hold=full');
    wait_for_marker('started-full');

    like(post('/full', 'x=GOOD BODY'), qr/^HTTP\S+ 200.*BACKEND-OK/s,
        'clean body passes with a full queue (inline fallback)');
    like(post('/full', 'x=VERY BAD BODY'), qr/^HTTP\S+ 403/,
        'bad body is blocked with a full queue (inline fallback)');
    like($t->read_file('error.log'),
        qr/thread pool "coraza_full" queue overflow/,
        'full queue is logged');

    my $overflows = () = $t->read_file('error.log') =~ /queue overflow/g;
    like(post('/missing', 'x=GOOD BODY'), qr/BACKEND-OK/,
        'error page without body access is served with a full queue');
    is(() = $t->read_file('error.log') =~ /queue overflow/g, $overflows,
        'error_page re-entry is not posted to the pool');

    release_marker('release-full');
    like(read_reply($s), qr/^HTTP\S+ 200.*BACKEND-OK/s,
        'held request in the full pool completes after release');
    close $s;
}

# --- (6) body limit actions -----------------------------------------------------

foreach my $case (['memory', ''], ['file', '/file']) {
    my ($name, $suffix) = @$case;
    my $pad = '&x=' . ('a' x 200);

    my $s = start_post("/partial$suffix", "hold=partial$name$pad");
    wait_for_marker("started-partial$name");
    like(http_get_healthy(), qr/HEALTHY-OK/,
        "worker serves another request during a partial body ($name)");
    release_marker("release-partial$name");
    like(read_reply($s), qr/^HTTP\S+ 200.*BACKEND-OK/s,
        "body over the ProcessPartial limit passes ($name)");
    close $s;

    like(post("/partial$suffix", "x=VERY BAD BODY$pad"), qr/^HTTP\S+ 403/,
        "bad body over the ProcessPartial limit is blocked ($name)");
    like(post("/reject$suffix", "x=GOOD BODY$pad"), qr/^HTTP\S+ 413/,
        "body over the Reject limit is refused ($name)");
}

# --- (7) client abort while a subrequest's task is pending ------------------------

SKIP: {
    skip 'subrequests are not posted before nginx 1.25.4', 2
        unless $t->has_version('1.25.4');

    # Control: without an abort the mirror does reach the backend.
    my $s = start_post('/mirrored?id=ctl', 'hold=ctl');
    wait_for_marker('started-ctl');
    wait_for_marker('main-ctl');
    release_marker('release-ctl');
    release_marker('answer-ctl');
    wait_for_marker('mirror-ctl');
    close $s;
    pass('mirror subrequest reaches the backend after the pool task');

    $s = start_post('/mirrored?id=gone', 'hold=gone');
    wait_for_marker('started-gone');
    wait_for_marker('main-gone');
    my $log_offset = -s "$testdir/error.log";
    close $s;

    # Wait in the log, not in the backend: hold.sh may have inherited the
    # upstream socket from the worker, which keeps it open until released.
    wait_for_log($log_offset, qr/client prematurely closed connection/);
    release_marker('release-gone');
    wait_for_marker('aborted-gone');
    sleep 0.5;
    http_get_healthy();
    ok(!-e "$testdir/mirror-gone",
        'mirror subrequest does not run on after the client abort');
}

# --- crash oracle ---------------------------------------------------------------

unlike($t->read_file('error.log'), qr/open socket #\d+ left in connection|aborting/,
    'no connection left open by an exiting worker');

coraza_crash_check::assert_no_crash($t,
    'no crash with coraza_thread_pool (abort, reload, fallback)');

undef $t;

###############################################################################

sub start_post {
    my ($uri, $body) = @_;

    my $s = IO::Socket::INET->new(
        Proto => 'tcp',
        PeerAddr => '127.0.0.1:' . port(8080),
    ) or die "Can't connect to nginx: $!\n";
    $s->autoflush(1);

    print $s "POST $uri HTTP/1.1" . CRLF
        . "Host: localhost" . CRLF
        . "Connection: close" . CRLF
        . "Content-Type: application/x-www-form-urlencoded" . CRLF
        . "Content-Length: " . length($body) . CRLF . CRLF
        . $body;

    return $s;
}

sub post {
    my $s = start_post(@_);
    my $reply = read_reply($s);
    close $s;
    return $reply;
}

sub h2_post {
    my ($body) = @_;

    my $s = Test::Nginx::HTTP2->new(port(8082));
    my $sid = $s->new_stream({ method => 'POST', path => '/body',
        body_more => 1 });
    $s->h2_body($body);
    my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
    my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
    return $frame->{headers}->{':status'};
}

sub http_get_healthy {
    my $s = IO::Socket::INET->new(
        Proto => 'tcp',
        PeerAddr => '127.0.0.1:' . port(8080),
    ) or die "Can't connect to nginx: $!\n";
    $s->autoflush(1);

    print $s "GET /healthy HTTP/1.1" . CRLF
        . "Host: localhost" . CRLF
        . "Connection: close" . CRLF . CRLF;

    my $reply = read_reply($s);
    close $s;

    return $reply;
}

sub read_reply {
    my ($s) = @_;

    local $SIG{ALRM} = sub { die "timeout\n" };
    my $reply = '';
    eval {
        alarm(8);
        local $/;
        $reply = $s->getline() // '';
        alarm(0);
    };
    my $err = $@;
    alarm(0);
    die $err if $err;

    return $reply;
}

# Backend for /mirrored and its mirror.  Marks each request it receives; holds
# the main one until "answer-<id>" appears or nginx closes the connection.
sub mirror_daemon {
    my $server = IO::Socket::INET->new(
        Proto => 'tcp',
        LocalHost => '127.0.0.1:' . port(8083),
        Listen => 5,
        Reuse => 1
    ) or die "Can't create listening socket: $!\n";

    local $SIG{PIPE} = 'IGNORE';

    while (my $client = $server->accept()) {
        $client->autoflush(1);

        my ($head, $len) = ('', 0);
        while (my $line = <$client>) {
            $head .= $line;
            $len = $1 if $line =~ /^Content-Length:\s*(\d+)/i;
            last if $line =~ /^\x0d?\x0a?$/;
        }
        read($client, my $body, $len) if $len;

        my ($kind, $id) = $head =~ m{^\S+ /(mirror(?:ed)?)\?id=(\w+)};
        if (!defined $id) {
            close $client;
            next;
        }

        if ($kind eq 'mirror') {
            release_marker("mirror-$id");

        } else {
            release_marker("main-$id");
            my $sel = IO::Select->new($client);
            for (1 .. 800) {
                last if -e "$testdir/answer-$id";
                if ($sel->can_read(0.01)) {
                    release_marker("aborted-$id");
                    last;
                }
            }
        }

        print $client "HTTP/1.1 200 OK" . CRLF
            . "Content-Length: 2" . CRLF
            . "Connection: close" . CRLF . CRLF . "OK";
        close $client;
    }
}

sub wait_for_marker {
    my ($name) = @_;
    my $marker = "$testdir/$name";

    for (1 .. 500) {
        return if -e $marker;
        sleep 0.01;
    }

    die "timeout waiting for marker $marker\n";
}

sub release_marker {
    my ($name) = @_;

    open my $fh, '>', "$testdir/$name"
        or die "Can't write release marker: $!\n";
    close $fh;
}

sub wait_for_log {
    my ($offset, $re) = @_;
    my $log = "$testdir/error.log";
    my $deadline = time() + 10;

    while (time() < $deadline) {
        open my $fh, '<', $log or die "Can't read $log: $!\n";
        seek $fh, $offset, 0 or die "Can't seek $log: $!\n";
        local $/;
        my $new_log = <$fh> // '';
        close $fh;

        return if $new_log =~ $re;
        sleep 0.05;
    }

    die "timeout waiting for $re in error.log\n";
}

###############################################################################
