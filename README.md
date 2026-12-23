[![Build&Test](https://github.com/corazawaf/coraza-nginx/actions/workflows/build-test.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/build-test.yml)
[![Security Scanners](https://github.com/corazawaf/coraza-nginx/actions/workflows/security-scanners.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/security-scanners.yml)
[![Fuzzing](https://github.com/corazawaf/coraza-nginx/actions/workflows/fuzzing.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/fuzzing.yml)
[![Valgrind](https://github.com/corazawaf/coraza-nginx/actions/workflows/valgrind.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/valgrind.yml)
[![CodeQL](https://github.com/corazawaf/coraza-nginx/actions/workflows/codeql.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/codeql.yml)
[![A/UBSan](https://github.com/corazawaf/coraza-nginx/actions/workflows/asan.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/asan.yml)
[![CI Deep](https://github.com/corazawaf/coraza-nginx/actions/workflows/ci-deep.yml/badge.svg)](https://github.com/corazawaf/coraza-nginx/actions/workflows/ci-deep.yml)

# Coraza NGINX Connector

The coraza-nginx connector is the connection point between nginx and libcoraza. The module simply serves as a layer of communication between nginx and Coraza.

# Install from PPA (Ubuntu)

Prebuilt packages are available from a Launchpad PPA:
https://launchpad.net/~pierrepomes/+archive/ubuntu/coraza-nginx

```shell
sudo add-apt-repository ppa:pierrepomes/coraza-nginx
sudo apt update
sudo apt install libnginx-mod-http-coraza
```

This pulls in libcoraza automatically. Built for Ubuntu 24.04 (noble), 26.04 (resolute) and 26.10 (stonking). Jammy (22.04) is not supported — its nginx packaging doesn't ship the `nginx-dev` / `dh-sequence-nginx` bits needed to build a dynamic module.

# Compilation

The former repository-root `build.sh` for Vagrant and nginx 1.18.0 has been
retired. Use the nginx source build below; the `./build.sh` command in the
libcoraza example runs from the libcoraza checkout.

If you have any doubts, please read the [GitHub build Action](https://github.com/corazawaf/coraza-nginx/blob/main/.github/workflows/build-test.yml) for additional information.

Before compiling this software make sure that you have libcoraza >= 1.8.0 installed.
You can download it from the [libcoraza git repository](https://github.com/corazawaf/libcoraza). For information pertaining to the compilation and installation of libcoraza please consult the documentation provided along with it.

To build libcoraza from source (requires Go 1.21+):

```sh
cd /path/to/libcoraza
./build.sh
./configure
make
sudo make install
sudo ldconfig
```

With libcoraza installed, you can proceed with the installation of the coraza-nginx connector, which follows the nginx third-party module installation procedure. From the nginx source directory:

```sh
./configure --add-module=/path/to/coraza-nginx
```

Or, to build a dynamic module:

```sh
./configure --add-dynamic-module=/path/to/coraza-nginx --with-compat
```

Note that when building a dynamic module, your nginx source version
needs to match the version of nginx you're compiling this for.

When building from source, pass `-Wno-unused-function`. The installed
`coraza/coraza.h` carries libcoraza's cgo preamble, whose `static` callback
shims are unused in any given translation unit, and nginx builds with `-Werror`:

```sh
./configure --add-dynamic-module=/path/to/coraza-nginx --with-compat \
    --with-cc-opt="-Wno-unused-function"
make modules
```

The Debian package build sets its own CFLAGS and does not need this flag.

If nginx is built with `--with-threads`, build the module with it too:
[coraza_thread_pool](#coraza_thread_pool) needs it. Such a module does not load
into an nginx built without `--with-threads`, even if the directive is not
used and both are built `--with-compat`: `load_module` fails with an undefined
symbol such as `ngx_thread_task_alloc`. `nginx -V` shows how nginx was built.

Further information about nginx third-party add-ons support are available here:
http://wiki.nginx.org/3rdPartyModules

## Platform support

The connector supports Linux, macOS and Windows. The platform-specific
shared library extension (`.so` on Linux, `.dylib` on macOS, `.dll` on Windows)
is detected automatically at compile time.

## Runtime library loading

libcoraza is loaded at runtime via `dlopen()` (or `LoadLibrary()` on Windows)
in each nginx worker process after fork, rather than being linked at build time.
This design is required because libcoraza is a Go shared library: when nginx
forks worker processes, Go's runtime threads are lost and the workers would
deadlock. By loading libcoraza in `init_process` (after fork), Go's runtime
initializes fresh in each worker.

As a result, `libcoraza.so` (or the platform equivalent) must be available in
the dynamic linker search path at runtime (e.g. `/usr/local/lib`), but you do
not need to pass `-lcoraza` to the nginx build. The `config` script already
sets `-ldl` for you on Linux/macOS.


# Usage

coraza for nginx extends your nginx configuration directives.
It adds six new directives:

coraza
------
**syntax:** *coraza on | off*

**context:** *http, server, location*

**default:** *off*

Turns on or off Coraza functionality.
Note that this configuration directive is no longer related to the SecRule state.
Instead, it now serves solely as an nginx flag to enable or disable the module.

coraza_rules_file
----------------------
**syntax:** *coraza_rules_file &lt;path to rules file&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies the location of the coraza configuration file, e.g.:

```nginx
server {
    coraza on;
    location / {
        root /var/www/html;
        coraza_rules_file /etc/my_coraza_rules.conf;
    }
}
```

A relative path is resolved against the configuration prefix, like other
nginx file directives.

`SecRemoteRules` is rejected at configuration time: the Coraza engine does not
implement it, so it would otherwise pass `nginx -t` and then make every worker
fail to start. Rules must come from local files or inline text. Every record of
`coraza_rules` text and of each `coraza_rules_file` is checked (backslash
continuations and backtick action lists are followed the way Coraza's parser
does); rules files are scanned at their top level only (`Include`d files are
not followed).

coraza_rules
-----------------
**syntax:** *coraza_rules &lt;coraza rule&gt;*

**context:** *http, server, location*

**default:** *no*

Allows for the direct inclusion of a coraza rule into the nginx configuration.
The following example is loading rules from a file and injecting specific configurations per directory/alias:

```nginx
server {
    coraza on;
    location / {
        root /var/www/html;
        coraza_rules_file /etc/my_coraza_rules.conf;
    }
    location /ops {
        root /var/www/html/opts;
        coraza_rules '
          SecRuleEngine On
          SecDebugLog /tmp/coraza_debug.log
          SecDebugLogLevel 9
          SecRuleRemoveById 10
        ';
    }
}
```

coraza_transaction_id
--------------------------
**syntax:** *coraza_transaction_id string*

**context:** *http, server, location*

**default:** *no*

Allows to pass transaction ID from nginx instead of generating it in the library.
This can be useful for tracing purposes, e.g. consider this configuration:

```nginx
log_format extended '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_id';

server {
    server_name host1;
    coraza on;
    coraza_transaction_id "host1-$request_id";
    access_log logs/host1-access.log extended;
    error_log logs/host1-error.log;
    location / {
        ...
    }
}

server {
    server_name host2;
    coraza on;
    coraza_transaction_id "host2-$request_id";
    access_log logs/host2-access.log extended;
    error_log logs/host2-error.log;
    location / {
        ...
    }
}
```

Using a combination of log_format and coraza_transaction_id you will
be able to find correlations between access log and error log entries
using the same unique identificator.

String can contain variables.

## coraza_delay_response_headers
**syntax:** *coraza_delay_response_headers on | off*

**context:** *http, server, location*

**default:** *on*

When enabled (the default), response headers are held back from the client
until phase-4 response body inspection completes, so a phase-4 rule can still
return a clean error page. The delay only applies when the body will actually
be inspected, that is `SecResponseBodyAccess On` and a Content-Type listed in
`SecResponseBodyMimeType`; otherwise phase 4 is finalised on the response
headers alone, before they are sent, and the response streams (a phase-4 rule
on `ARGS`, `TX` or the response headers still denies it cleanly). When
disabled, headers are sent as soon as they are ready, which means a late
phase-4 intervention can no longer replace a response whose headers have
already gone out. Operators whose ruleset has no phase-4 response rules can
turn this off to restore normal header streaming. Responses that carry no
content at all (`HEAD` requests, `204`, `304`, and responses a handler marks
header-only such as a WebDAV `PUT`) are never delayed: phase 4 runs on their
headers before they go out, in both modes of this directive, since no body
ever follows them.

## coraza_thread_pool
**syntax:** *coraza_thread_pool name*

**context:** *http, server, location*

**default:** *none*

Submits and evaluates the request body (phase 2) in the named nginx
[thread pool](https://nginx.org/en/docs/ngx_core_module.html#thread_pool)
instead of in the worker's event loop. Without it, the worker serves nothing
else while the rules evaluate a body, so every other request on that worker
waits; with large JSON or form bodies and CRS that can take tens of
milliseconds per request. With a pool, the worker keeps serving other
requests, and one worker can evaluate several bodies at once while all
threads share the worker's single copy of the rules. Requires nginx built with
`--with-threads`. Phase 1 and the response phases still run in the worker, as
do error pages and, before nginx 1.25.4, subrequests.

```nginx
thread_pool coraza threads=4 max_queue=16;

http {
    coraza on;
    coraza_rules_file /etc/nginx/coraza.conf;
    coraza_thread_pool coraza;
}
```

Set `max_queue` on the pool. nginx's default is 65536 waiting tasks, and every
queued request keeps its transaction and its body in memory. Under overload,
or when clients give up waiting, requests then pile up inside the worker
instead of in the kernel's listen backlog, as they would without the pool. With
a small `max_queue`, a request that finds the queue full is evaluated in the
worker as without the pool; nginx logs `thread pool "coraza" queue overflow`
at `error` level each time that happens. A queue of a few times the number of
threads is a reasonable start.

The pool's threads run on the worker's CPUs. If `worker_cpu_affinity` pins each
worker to a single CPU, the worker still stays responsive, but bodies are not
evaluated in parallel and take somewhat longer than without the pool. Give
each worker several CPUs, or leave the affinity unset, to gain throughput.

A worker that exits gracefully (`nginx -s reload` or `quit`) waits for its
pending evaluations to finish before it closes their connections.

## Response headers seen by phase 3

The connector hands response headers to Coraza after nginx's gzip, charset
and range filters have run, so phase-3 rules (and phase-4 rules that look at
`RESPONSE_HEADERS`) see the headers the client will actually receive: the
final `Content-Encoding` and `Vary` set by gzip, and for a Range request the
`206` status, `Content-Range` and the `Content-Length` of the slice. Values
nginx only adds when it writes the response, such as the `Server` header
selected by `server_tokens` and the `; charset=` suffix on `Content-Type`,
are computed by the connector the same way and passed to Coraza as well.
Earlier versions inspected the headers before those filters, so a rule
matching on `Content-Encoding` or `Content-Length` may now see different
values. The headers nginx strips from a `204` when it writes the response
(`Content-Type`, `Content-Length`, `Last-Modified`) are not shown to rules
either -- on HTTP/2 and HTTP/3 always, on HTTP/1 only when nginx builds the
status line itself, since a `204` proxied from an upstream keeps the headers
it arrived with -- and a computed `Last-Modified` is only shown on `200`,
`206` and `304`, as on the wire.

`RESPONSE_BODY` is unchanged: body inspection still runs before gzip, so
phase-4 rules continue to see the uncompressed response body.

## Disruptive actions and the audit log

`deny` serves a response. The status comes from `status:`, or is 403 when the
rule sets none. A `deny` whose status is below 300 (`deny,status:200`, for
instance) is also served as **403**, in every phase: nginx cannot put such a
status on the wire from a request phase (the request would finalize with
nothing written, on a connection left open for reuse), and a refusal that looks
like a success is not a useful block in a response phase either, so the
connector treats the rule the same way wherever it fires. 201 and 204 are
honoured, since nginx serves both as well-formed body-less responses. A redirect
action (`redirect:`, statuses 301, 302, 303, 307) serves a body-less response
carrying the `Location` header.

`drop` serves nothing: the connection is torn down and the client receives no
status line, headers or body. On HTTP/2 the teardown is per stream -- the
stream is reset with `RST_STREAM` while the HTTP/2 connection itself survives.

The nginx error log line and `RESPONSE_STATUS` (as seen by phase-5 rules) follow
the wire: a `deny,status:200` gives 403, and a `drop`, which has no wire status,
gives 444, nginx's own convention for "connection closed without response".

The status in the audit log record depends on the libcoraza version. Since
libcoraza 1.8.2 (coraza v3.8.2), it is the one the rule asked for: 200 for a
`deny,status:200`, and 403 for a `drop` without a `status:`. Older versions
record the same value as the error log line. The rule id and message in the
record identify which rule blocked in both cases.

`deny,status:444` and `drop` both give 444 in the error log line; tell them
apart by the rule id. On the wire the two differ by phase: in a request phase
(`phase:1`, `phase:2`) nginx's `ngx_http_finalize_request()` special-cases 444
(`NGX_HTTP_CLOSE`) and closes the connection exactly like `drop`; in a response
phase (`phase:3`, `phase:4`) the filter finalizes through
`ngx_http_special_response_handler()`, which has no such case, so nginx serves
a well-formed zero-body 444 and may keep the connection alive. Use `drop` when
the intent is to close the connection regardless of phase.

The status in the error log line matches what the client received whenever the
block lands before response headers are sent. If a phase-4 rule fires after the headers are
already on the wire (`coraza_delay_response_headers off`, SSE, or a body larger
than the delayed-body cap), the client has the origin's status line and the
connection is cut mid-body; the logs still show the blocking status.

## Configuration merging

Rules defined at a higher-level context (`http`, `server`) are automatically
inherited by all child contexts (`server`, `location`). When a child context
defines its own rules, the parent's rules are prepended — the child rules are
applied after the parent rules, allowing you to override or extend behavior per
location.

For example, the following configuration sets global rules at the `http` level
and overrides body-inspection behaviour in a specific location:

```nginx
http {
    coraza on;
    coraza_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyLimit 131072
        SecRule REQUEST_BODY "@rx bad" "id:1,phase:2,deny,status:403"
    ';

    server {
        listen 80;

        location / {
            # inherits the http-level rules above
            proxy_pass http://backend;
        }

        location /upload {
            # parent rules are prepended; this directive extends them
            coraza_rules '
                SecRequestBodyLimit 10485760
            ';
            proxy_pass http://backend;
        }
    }
}
```

Since libcoraza 1.8.2, `SecResponseBodyMimeType` adds to the types set by the
parent instead of replacing them. To set a new list in a location, put
`SecResponseBodyMimeTypesClear` before it. If the parent sets no type, the
first `SecResponseBodyMimeType` in the location replaces the default list
(`text/plain text/html`); list those types again to keep them inspected.

Because the parent's rules come first, a directive that Coraza applies while it
parses the rules only affects the rules that follow it. For example,
`SecRxPreFilter On` in a `location` has no effect on the rules inherited from
`http` or `server`. Put it at the top of the main rules file, before the rules
it should apply to (such as the CRS `Include` lines).

Locations that set `coraza off` will not process requests through the WAF,
regardless of rules inherited from parent contexts.

After a `rewrite ... last` moves a request to another location, the final
location's policy applies: its `coraza` flag, its rules and its
`coraza_transaction_id`. The rules of the location the request was rewritten
away from are not evaluated, just as nginx's own access-phase directives
(`allow`, `deny`, `auth_basic`) in that location are not.

A subrequest that is answered in the rewrite phase, for example an
`auth_request` location that uses `return`, finishes before the phase in
which a transaction is bound and is not inspected: `coraza on` and the rules
in that location have no effect on it, and only the main request's
transaction is evaluated and audited. Put the rules on the location that
issues the `auth_request` instead.


# Contributing

As an open source project we invite (and encourage) anyone from the community to contribute to our project. This may take the form of: new
functionality, bug fixes, bug reports, beginners user support, and anything else that you
are willing to help with. Thank you.


## Providing Patches

We prefer to have your patch within the GitHub infrastructure to facilitate our
review work, and our QA integration. GitHub provides an excellent
documentation on how to perform “Pull Requests”. More information available
here: https://help.github.com/articles/using-pull-requests/

Please respect the coding style in use. Pull requests can include various commits, so
provide one fix or one functionality per commit. Do not change anything outside
the scope of your target work (e.g. coding style in a function that you have
passed by). 

### Don’t know where to start?

Within our code there are various items marked as TODO or FIXME that may need
your attention. Check the list of items by performing a grep:

```
$ cd /path/to/coraza-nginx
$ egrep -Rin "TODO|FIXME" -R *
```

You may also take a look at recent bug reports and open issues to get an idea of what kind of help we are looking for.

### Testing your patch

Along with the manual testing, we strongly recommend that you use the nginx test
utility to make sure that your patch does not adversely affect the behavior or performance of nginx.

The nginx tests are available on: https://github.com/nginx/nginx-tests

To use those tests, make sure you have the Perl utility prove (part of Perl 5)
and proceed with the following commands:

```
$ wget https://github.com/nginx/nginx-tests/archive/refs/heads/master.tar.gz -O tip.tar.gz
$ tar xzf tip.tar.gz
$ cp /path/to/coraza-nginx/t/* nginx-tests-*/
$ cd nginx-tests-*
$ export TEST_NGINX_BINARY=/path/to/your/nginx
$ export TEST_NGINX_GLOBALS='load_module "/path/to/ngx_http_coraza_module.so";'
$ prove coraza*.t
```

If you are facing problems getting your added functionality to pass all the nginx tests, feel free to contact us or the nginx mailing list at: http://nginx.org/en/support.html

### Debugging

Nginx's `--with-debug` enables nginx debug logging. To also enable the
connector's `dd` messages, compile the module with `CORAZA_DDEBUG=1`
(for example, pass
`--with-cc-opt="-DCORAZA_DDEBUG=1 -Wno-unused-function"` to nginx's configure
script when building the module). Core dumps and crashes can be debugged
in the same fashion as nginx. For further information,
please check [nginx's debugging documentation](http://wiki.nginx.org/Debugging).


## Reporting Issues

If you are facing a configuration issue or if something is not working as you
expect it to be, please use coraza user’s mailing list. Issues on GitHub
are also welcome, but we prefer to have users question on the mailing list first,
where you can reach an entire community. Also don’t forget to look for an
existing issue before opening a new one.

Lastly, If you are planning to open an issue on GitHub, please don’t forget to tell us the
version of your libcoraza and the version of the nginx connector you are running.

### Security issue

Please do not publicly report any security issue. Instead, contact us at:
security@coraza.io to report the issue. Once the problem is fixed we will provide you with credit for the discovery.


## Feature Request

We would love to discuss any ideas that you may have for a new feature. Please keep in mind this is a community driven project so be sure to contact the community via the mailing list to get feedback first. Alternatively,
feel free to open GitHub issues requesting for new features. Before opening a new issue, please check if there is an existing feature request for the desired functionality.


## Packaging

Having our packages in distros on time is something we highly desire. Let us know if
there is anything we can do to facilitate your work as a packager.
