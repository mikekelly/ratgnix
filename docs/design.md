# ratgnix v0 design

This is the contract to build against. [Proof and test obligations](properties.md) track evidence separately, and the [build log](log.md) records what exists. Nothing here is implemented until the log says so.

ratgnix is a reverse proxy. It terminates HTTP from untrusted clients, picks a backend from a configured group, and relays the exchange over HTTP/1.1. It serves no files, caches no content and preserves the original path and query. It rewrites message framing and configured fields.

## Interface first

```text
ratgnix [-c FILE] [-t] [-v]
```

* `-c FILE` names the configuration. The default is `ratgnix.conf` in the working directory.
* `-t` validates the supported configuration and reports buffer, failure-window, idle-index and descriptor budgets. It opens no listener and exits 0 or 1. It does not reserve the budget or test port availability.
* `-v` prints the version.
* Exit status is 0 after a graceful stop and 1 for a configuration or startup error. A startup error serves nothing: every listener binds or none does.
* Errors go to standard error, one line each. The access log is off unless configured.
* `SIGTERM` and `SIGINT` start a graceful stop. There is no reload. Listeners use `SO_REUSEPORT`, so a replacement process can bind the same ports before the old one is told to stop. Connections queued on the old listeners at that moment can be reset unless the kernel migrates them (`net.ipv4.tcp_migrate_req`).

### Configuration

The file uses nginx's syntax and directive names: words, quoted strings, `#` comments, `;` terminators and `{}` blocks. The aim is that one file can drive both ratgnix and nginx in a differential test or a benchmark. ratgnix refuses anything it does not implement. An unknown directive, a duplicate, an out-of-range value or a trailing argument is a startup error with a line number. There is no `include`, no regular expression, and no variable outside the list below.

```nginx
worker_processes auto;
events { worker_connections 4096; }

http {
    upstream app {
        least_conn;
        server 127.0.0.1:9001 weight=3;
        server 127.0.0.1:9002 max_fails=2 fail_timeout=10s;
        server 127.0.0.1:9003 backup;
        keepalive 32;
    }

    server {
        listen 8080;
        listen 8443 ssl;
        listen 8443 quic;
        http2 on;
        server_name example.test *.example.test;
        ssl_certificate     cert.pem;
        ssl_certificate_key key.pem;
        add_header Alt-Svc 'h3=":8443"; ma=86400';

        location / {
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
        location = /healthz { return 200 "ok\n"; }
    }
}
```

| Context | Directive | Default | Meaning here |
| --- | --- | --- | --- |
| main | `worker_processes N \| auto` | 1 | Worker **threads**, 1–64. `auto` is one per available CPU. |
| main | `worker_shutdown_timeout T` | 30s | Longest a graceful stop waits for exchanges in flight. |
| events | `worker_connections N` | 512 | Connection slots per worker, client and upstream together, 16–65,536. Clients take at most half, so each has a slot for its backend. |
| http | `upstream NAME { … }` | | A named group of 1–64 backends. At most 64 groups. |
| upstream | `server IP:PORT [weight=N] [max_fails=N] [fail_timeout=T] [backup] [down]` | 1, 1, 10s | A backend by literal IPv4 or IPv6 address. Weight is 1–255. |
| upstream | `least_conn` | off | Pick the backend with the fewest exchanges in flight per unit of weight. Otherwise smooth weighted round robin. |
| upstream | `keepalive N` | 0 | Idle upstream connections kept per worker for this group, 0–1,024. |
| server | `listen [IP:]PORT [ssl \| quic] [default_server]` | | A TCP listener, a TLS listener, or a UDP listener for HTTP/3. `reuseport` is accepted and always on. At most 16 listeners. |
| server | `server_name NAME …` | | Exact names and `*.suffix` wildcards, matched without case. The first server on a listener is its default. |
| server | `http2 on \| off` | off | On a TLS listener, offer `h2` by ALPN when the server chosen by SNI (or the listener's default server) has `http2 on`, and serve HTTP/2 when the handshake agrees it. On a plain listener, serve a connection that opens with the HTTP/2 preface as HTTP/2 when the listener's default server has `http2 on`. |
| server | `ssl_certificate FILE`, `ssl_certificate_key FILE` | | A PEM chain, leaf first, and the leaf's private key, unencrypted: an ECDSA P-256 key as SEC1 (`EC PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`), with a chain of at most 15 KiB, or an ML-DSA-65 or ML-DSA-87 key as PKCS#8 (seed, expanded key or both, RFC 9881), with a chain of at most 24 KiB ([README](../README.md#post-quantum-tls)). A relative name is looked for beside the configuration file. Both are read and matched at startup and by `-t`, and not again. Required with `ssl` or `quic`. |
| server | `ssl_protocols TLSv1.3` | TLSv1.3 | Accepted only with this value. |
| server | `client_max_body_size SIZE` | 1m | Largest request body. 0 removes the limit. |
| server | `client_header_timeout T`, `client_body_timeout T`, `send_timeout T` | 60s | Whole request head; gap between body reads; gap between writes to the client. |
| server | `keepalive_timeout T`, `keepalive_requests N` | 75s, 1000 | Idle time and exchange count before a client connection is closed. |
| server | `access_log off \| FILE` | off | One line per exchange in a fixed format. |
| server, location | `add_header NAME VALUE` | | A literal response header, added to proxied and local responses. At most 8. |
| server | `location PREFIX { … }`, `location = PATH { … }` | | Use normalized literal paths up to 8192 bytes, without escapes, query or fragment. Longest prefix wins. An exact match beats any prefix. At most 64 per server. |
| location | `proxy_pass http://NAME \| http://IP:PORT` | | The backend group, or a single literal backend. No URI part. |
| location | `proxy_http_version 1.1` | 1.1 | Accepted only with this value. |
| location | `proxy_set_header NAME VALUE` | `Host $proxy_host` | A literal, the empty string to remove a header, or exactly one of `$host`, `$http_host`, `$proxy_host`, `$remote_addr`, `$proxy_add_x_forwarded_for`, `$scheme`. At most 16. `Connection` is the proxy's own and a setting for it is ignored. A backend gets exactly one `Host`. `$http_host` preserves the effective authority including its port, even in other fields. With no authority, omit empty variables and fall back to `$proxy_host` for `Host`. |
| location | `proxy_connect_timeout T`, `proxy_read_timeout T`, `proxy_send_timeout T` | 60s | Connecting; gap between reads from the backend; gap between writes to it. |
| location | `proxy_next_upstream error timeout \| off`, `proxy_next_upstream_tries N` | `error timeout`, 0 | Whether to try another backend, and how many in total. 0 allows every backend once, with the solo reconnect exception below. |
| location | `proxy_buffering off`, `proxy_request_buffering off` | off | Accepted only with `off`. ratgnix always streams. |
| location | `return CODE [TEXT \| URL]` | | A local response, 200–599. For `301`, `302`, `303`, `307` and `308`, the argument sets the `Location` header (literal URL, not expanded with `$host`); otherwise it is a literal body. |

Sizes take `k` and `m`. Times take `ms`, `s`, `m` and `h`, and a bare number is seconds. A shared benchmark configuration sets every directive explicitly, since nginx's own defaults differ in places (it buffers by default, for one).

## Protocols

| Side | Protocol | Scope |
| --- | --- | --- |
| Client | HTTP/1.1 and HTTP/1.0 ([RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)) | Cleartext and over TLS. Keep-alive, pipelining, chunked bodies, `Expect: 100-continue`. |
| Client | HTTP/2 ([RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541)) | Over TLS by ALPN `h2`, and cleartext by prior knowledge. No `Upgrade: h2c`, no server push. Priority signals are parsed and ignored. |
| Client | HTTP/3 ([RFC 9114](https://www.rfc-editor.org/rfc/rfc9114), [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204)) | Over QUIC version 1 ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000), [9001](https://www.rfc-editor.org/rfc/rfc9001), [9002](https://www.rfc-editor.org/rfc/rfc9002)). QPACK with a dynamic table capacity of 0. No 0-RTT, no migration, no datagrams, no push. |
| Client | TLS 1.3 ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)) | `TLS_CHACHA20_POLY1305_SHA256`, X25519 key exchange and ECDSA P-256 certificates (`ecdsa_secp256r1_sha256`), one of each. Over TCP and QUIC also the hybrids X25519MLKEM768 and then SecP384r1MLKEM1024, preferred when the client sends a share for one, and ML-DSA-65 and ML-DSA-87 certificates (`mldsa65`, `mldsa87`) ([README](../README.md#post-quantum-tls)). SNI and ALPN. No client certificates, resumption, early data or older versions. `TLS_AES_128_GCM_SHA256` and P-256 key exchange, which [RFC 8446 §9.1](https://www.rfc-editor.org/rfc/rfc8446#section-9.1) requires, are not offered: a client that offers neither X25519 nor ChaCha20-Poly1305 is refused with `handshake_failure`. Current browsers, curl, OpenSSL, Go and rustls offer both. AES-128-GCM itself is written, without tables, for QUIC's first packets. At about 80 MiB/s it is a tenth as fast as the other suite, which is why it is not offered yet. |
| Backend | HTTP/1.1 | Cleartext, persistent connections, one exchange at a time per connection. No TLS, HTTP/2 or name resolution towards backends. |

TLS is written in Rattle ([`crates/tls`](../crates/tls)), with no foreign code under it, and so is QUIC's transport ([`crates/quic`](../crates/quic)). HTTP/3's frames and QPACK are in [`crates/h3`](../crates/h3). Each is tested by itself, behind the worker's UDP listener, and against curl. Rattle makes no claim about timing or other side channels, so neither does ratgnix: the code that touches secrets is written without branches or table lookups that depend on them, and nothing checks that the compiler keeps it so. The post-quantum libraries are the exception: ML-DSA signing branches on secret data where [rattle-mldsa's README](https://github.com/mikekelly/rattle-mldsa/blob/f36032f396461e2c6e6f765230f46ea36685694d/README.md#constant-time) lists it, in its rejection loop, its hint check and its check of a key. See [the proof plan](properties.md#what-is-not-claimed).

Not in v0: `Upgrade` tunnelling (WebSocket), `CONNECT`, trailers (parsed and dropped, so no gRPC), 1xx responses from backends other than the proxy's own `100 Continue`, RSA certificates, active health checks, redirects with variables, and name resolution. WebSocket tunnelling is the first item after the milestones below.

### One request, every transport

Every transport reduces a request to the same structure: a method, a target, an authority, a list of validated fields and a body framing. The backend request is serialized from that structure. No request byte reaches a backend without passing the validator, and no client's framing is copied.

1. **Reject, never repair.** A request that could be read two ways gets `400` and the connection closes. The list in the next section is exhaustive for HTTP/1.
2. **Route.** Pick the server by the listener, then by the request's authority. Over TLS the name in the handshake picks the certificate and nothing else, as in nginx. Match the path as in [nginx location selection](https://nginx.org/en/docs/http/ngx_http_core_module.html#location). Split off the query first. Decode percent escapes once, including encoded slashes, resolve dot segments and merge slashes. Refuse malformed escapes, traversal above root, backslashes, C0 controls and DEL in that path. Forward the original path and query bytes as with [proxy_pass without a URI](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass). An absolute target with no path gets a slash. The origin has to agree on decoding and enforce its own access policy.
3. **Rewrite fields.** Drop `Connection` and every field it names, `Keep-Alive`, `Proxy-Connection`, proxy authentication fields, `TE`, `Transfer-Encoding`, `Upgrade` and `Expect`. Apply `proxy_set_header`. Emit exactly one of `Content-Length` or `Transfer-Encoding: chunked` when there is a body.
4. **Stream.** Bodies move through bounded buffers in both directions. When one side stops reading, the proxy stops reading the other.
5. **Answer.** The backend's status and fields pass through, minus hop-by-hop fields, re-framed for the client's transport. `Date` and `Server` pass through unchanged and are added only to local responses.

### HTTP/1 acceptance

| Element | Accepted | Otherwise |
| --- | --- | --- |
| Line endings | CRLF only. No bare LF, bare CR or NUL anywhere in the head. A bare LF is refused as soon as it arrives. | `400` |
| Request line | `METHOD SP target SP HTTP/1.x CRLF` with single spaces. A token method of at most 32 bytes. Version 1.0 or 1.1. | `400`, `505` for any other version |
| Target | Origin form, or absolute form with the `http` or `https` scheme. Bytes `0x21`–`0x7E` only, at most 8,192. | `400`, `414`, and `405` for `CONNECT` |
| Field line | `name: value` with a token name, no space before the colon, and a value of HTAB, SP, visible ASCII and `0x80`–`0xFF`. No line folding. | `400` |
| Head size | 16 KiB and 100 fields in total | `431` |
| `Host` | Exactly one in HTTP/1.1, with valid host and port syntax. An absolute-form target's authority replaces it. | `400` |
| `Content-Length` | One field, 1–19 decimal digits and nothing else | `400` |
| `Transfer-Encoding` | One field with the value `chunked`, HTTP/1.1 only, and no `Content-Length` beside it | `400`, or `501` for another coding |
| Chunks | A hexadecimal size of 1–16 digits, an optional extension of at most 64 visible bytes, and strict CRLF. Trailers follow the field rules and are dropped. | `400` |
| `Expect` | `100-continue`, answered by the proxy | `417` |
| Body | At most `client_max_body_size` | `413` |

A backend's response goes through the same field rules. Its body length follows [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3): none for `HEAD`, `204` and `304`, then chunked, then `Content-Length`, then read to close. A malformed backend response is a `502` if nothing has reached the client, and an aborted exchange after that.

An HTTP/1.0 client gets `Connection: close` and a body delimited by the close when the length is unknown.

A [205 response](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6) must carry zero payload bytes. Consume any empty chunk framing and reject a nonzero length or actual payload. A [304 response](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1) can describe a transfer coding for the corresponding representation. It ends at the head.

### HTTP/2 and HTTP/3 acceptance

A request must satisfy [RFC 9113 §8](https://www.rfc-editor.org/rfc/rfc9113#section-8) or [RFC 9114 §4](https://www.rfc-editor.org/rfc/rfc9114#section-4): pseudo-header fields first and exactly once each, lowercase names, no connection-specific fields, `te` only as `trailers`, and no CR, LF or NUL in any value. A malformed request resets its stream with a protocol error and never reaches a backend. `cookie` fields are joined with `; `. The body goes to the backend with `Content-Length` when one was declared, and chunked otherwise. A declared length is enforced while the stream is open: no byte past it is forwarded, and a body that ends short resets the stream and discards the backend connection, so the backend never takes a cut body for a whole one. Once the declared bytes have been forwarded and the response is complete, the stream is closed, with `NO_ERROR` if the client has not ended it, and later frames for it are discarded unexamined. Request trailers are checked and dropped.

### HTTP/2 connections

An HTTP/2 connection is one slot that reads and writes frames. Each stream is another client slot with no socket of its own. The stream's input buffer receives the request as an HTTP/1.1 head, written from the validated header list, followed by the body bytes from `DATA` frames. From there the exchange with a backend is the same code path as for an HTTP/1 client. A response is staged in the stream's output buffer and moved to the connection's output as whole frames, as far as the client's flow-control windows and the output buffer's free space allow.

- **Memory.** A connection holds a session of about 28 KiB (the HPACK table and a buffer for a header block that spans frames), touched on first use. A stream holds two 32 KiB buffers like any client. The stream window of 16 KiB is half a buffer, so the largest head and a full window fit together. This caps upload throughput per stream at one window per round trip, a known cost of the fixed buffers.
- **Order.** Frames are appended to the connection's output whole or not at all. Streams leave 4 KiB of the output free for frames that cannot wait: resets, acknowledgements and `GOAWAY`. No new frame is read while less than 2 KiB is free, so a client that does not read its answers stops being read.
- **Fairness.** Streams waiting for output space or for the connection's window are kept in a ring and woken one at a time, starting after the stream served last. One frame from the client buys at most one step of work.
- **Errors.** A connection error sends `GOAWAY`, drops every stream of the connection and closes once the frame is written. Frames for a stream that has already closed are counted against the connection's window and discarded. A stream that fails after part of its response has been sent is reset with `INTERNAL_ERROR`. A response that fails before any of it has left the stream's buffer is replaced by a `502` or `504`.
- **Timers.** The connection has a deadline for output the client does not read (`send_timeout`), for a preface, frame or header block that does not finish (`client_header_timeout`, not extended by partial progress), and for having no open stream (`keepalive_timeout`, not extended by `PING`). Each stream keeps the timers of an HTTP/1 exchange.
- **Stopping.** `SIGTERM` sends `GOAWAY` with `NO_ERROR`. Open streams finish, and the connection closes with the last of them.

Not done: priorities are read and ignored, request trailers are dropped, backend trailers are dropped, and there is no `Upgrade: h2c`, server push or extended `CONNECT`.

### TLS connections

A client of an `ssl` listener gets TLS state from a pool reserved at startup. The state is the session (keys, the transcript hash and counters) and two buffers: bytes read from the socket and not yet opened (one record, 16,896 bytes), and records sealed and not yet written (32,896 bytes, two records' worth). `fill` and `flush`, the two functions where a client's bytes meet its socket, read and write records around that state. Everything above them sees plaintext in the slot's buffers, whichever kind of listener the client came by.

- **Memory.** About 49 KiB for each TLS client, of which the two buffers are 49,792 bytes, reserved for half the slots when any listener is `ssl`, and touched on first use. A table of 60 KiB for signing is shared by all workers.
- **Handshake.** One round trip: the ClientHello is answered with everything the server has to say, and the client's `Finished` opens the connection. A client that sent no share for a group it listed and the server takes is asked once to start again, and its second hello must be its first again but for the share ([README](../README.md#post-quantum-tls)). The hello is put together in the slot's input buffer, so a handshake holds no memory of its own. It has `client_header_timeout` from the moment the connection is accepted, however the bytes are spread. Each handshake takes 176 bytes from the kernel's random number generator and makes one signature: an ECDSA one is deterministic ([RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)), and an ML-DSA one is hedged with 32 of those bytes.
- **Names.** The name in the ClientHello picks the server whose certificate is sent, by the rules that match a `Host`, and the listener's default server when no name matches or none is sent. An unknown name is not refused.
- **Protocol.** ALPN offers `h2` where the server chosen by SNI (or the listener's default server) has `http2 on`, and `http/1.1`. A connection that agreed on `h2` must open with the HTTP/2 preface, and is closed if it opens with anything else. One that did not agree on it is never read as HTTP/2. A client that offers only protocols this server lacks is refused with `no_application_protocol`.
- **Records.** Output is sealed in records of up to 16 KiB as the socket takes them, one at a time, so a client that does not read holds one sealed record and what is in the slot's output buffer. The handshake's flight is the exception: it is sealed at once, in two records when an ML-DSA chain makes it longer than one, and the sealed buffer holds both. A record is opened in place, and its plaintext waits in the read buffer if the slot's input is full.
- **Key updates.** The client may change its keys 8 times, and once more for each 1,024 records it has sent. An update that asks for one in return is answered. If answers pile up because the client does not read them, the proxy stops reading that client until it does.
- **Closing.** `close_notify` is sent after the last response of a connection, when an idle connection times out, and after `GOAWAY`. It is never sent after a response that was cut short, so a client can tell the two apart. The client's own `close_notify`, or the end of its socket, ends its sending side only, and a response in progress is still delivered. Any other alert from the client ends the connection.
- **Refusals.** What the handshake or a record gets wrong is answered with the alert RFC 8446 names for it, and the connection closes. The alert is not waited for: a client that is still sending when it is refused may see a reset in its place. A first byte that is not a TLS record, such as a request in the clear, is answered with `unexpected_message`.

Not done: RSA certificates, AES-GCM, P-256 key exchange, session tickets and resumption, early data (a client's is stepped over, up to 16 KiB, as the RFC allows), client certificates, OCSP stapling, reloading a certificate without a restart, and TLS towards backends.

### QUIC connections

[`crates/quic`](../crates/quic) is one QUIC connection as a server holds it, with no socket and no clock of its own. The worker gives it each datagram and the time, and asks it for datagrams to send and for when to be woken. [`tools/quiccheck`](../tools/quiccheck/src/main.rt) drives the same crate with neither, so that tests can lose, repeat and delay what they like and move the clock by hand. How the worker finds a datagram's connection is under [HTTP/3 in the worker](#http3-in-the-worker).

- **Who holds what.** A connection holds keys, packet numbers, limits, and a record of each packet sent that has not been heard of, for 256 packets. It holds no stream. The caller keeps each stream's state and bytes, is shown each stream frame once the connection has checked it against the limits, and is told which of its own frames were acknowledged or lost. A stream's output buffer is also what is sent again, so nothing is copied to be kept, and a stream has no more in flight than its buffer holds.
- **Nothing dropped is acknowledged.** A packet is acknowledged only when everything in it was kept. Stream bytes that come ahead of the ones they follow are not kept: their packet is treated as lost, and the client sends them again. That is the simplest thing that is right, and it makes an upload over a path that reorders or loses packets slower than it need be.
- **Handshake.** One round trip, in one datagram from the server when the certificate chain fits. The ClientHello may come in any number of pieces in any order, up to 8 KiB: a post-quantum one takes two Initial datagrams. An ML-DSA flight is larger than the server may send before the client's address is validated, and than the first congestion window, and takes one or two more round trips ([README](../README.md#post-quantum-tls)). A handshake's memory (the hello, the server's flight, the first two sets of keys and their packet records: 18 KiB and the room for the longest flight, which is the certificate chain and 512 bytes with an ECDSA key, or 5,120 with an ML-DSA one) is apart from the connection's. Once the hello is answered, the ServerHello, up to 1,723 bytes with a hybrid's share, is kept where the hello was and is given back when the client's `Finished` verifies. A connection itself is 23 KiB, nearly all of it the record of 256 packets. A handshake has `client_header_timeout`, and 10 seconds at most, whatever the client sends.
- **Before the client is known to be where it says.** It is sent at most three times what it sent, in whole datagrams, and the rest of a flight waits for more of the client's bytes, or for a Handshake packet from it. While it waits so, the server sets no probe timer: the client's own probe frees it (RFC 9002 section 6.2.2.1). Its first packets are read only from datagrams of at least 1,200 bytes. A worker with half its handshake memory in use answers a client that brings no token with `Retry`, which costs it no memory: the token is the time, the connection ID the client first wrote to, and 16 bytes of HMAC-SHA-256 over those, the client's address and the new connection ID, under a key made at startup. A token is good for 5 seconds and for that address only. The connection that follows has an ID of its own, apart from the one the `Retry` named, and its transport parameters name both for the client to check ([RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000#section-7.3)).
- **Loss and congestion** follow [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002): a packet is lost when one sent three packets later, or 9/8 of a round trip later, has been acknowledged. When no acknowledgment comes the two oldest packets' frames are sent again, after waits that double. The window is NewReno's, from ten datagrams, and is at most what 224 packets carry. It holds the handshake's packets too: CRYPTO data goes only while there is room for a datagram, and with none only probes, acknowledgments and padding do. Time is in milliseconds. Datagrams are 1,200 bytes and are not paced.
- **Limits a client can lean on.** Streams: `MAX_STREAMS` credit moves as streams finish, a frame for a stream more than 256 ahead of the oldest that has not opened waits, and three one-way streams. Connection IDs: one in use and one spare, and eight waiting to be retired. Keys: the client may change them once the server has acknowledged a packet under the ones it has, and 2^36 packets that fail to open end the connection. Acknowledgments name at most 16 ranges.
- **Closing.** An error is answered with `CONNECTION_CLOSE` once, in every kind of packet the client can then read, and the connection is forgotten. An idle connection ends without a word, at the shorter of the two sides' timeouts. One with requests in hand is not idle because its client has nothing to say: at half that time it is sent a `PING`, and the answer keeps it.

Not done: 0-RTT, migration and `preferred_address`, path MTU discovery, ECN, pacing, keeping stream bytes that come out of order, stateless reset, key updates of the server's own, and answering late packets of a closed connection.

### HTTP/3 syntax

[`crates/h3`](../crates/h3) is HTTP/3's frames and QPACK, with no IO: what the worker puts between a QUIC connection's streams and the code that carries an exchange. [`tools/h3check`](../tools/h3check/src/main.rt) and the `http` mode of `quiccheck serve` drive it without the worker.

- **A request is checked by the code that checks HTTP/2's.** A field section is written again as an HPACK block of literals, which `h2::hpack::decode` reads into the list that `h2::request::build` checks and writes as an HTTP/1.1 head. The two protocols have the same rules for a request, and here they cannot come to differ. A string keeps its coding on the way, since QPACK and HPACK share one Huffman code. The price is one more copy of each field.
- **No dynamic table.** The server leaves its table's capacity at zero, so every section is read by itself. A section that requires an entry, has a base below nothing, names the dynamic table, names an entry the static table has not, holds a string longer than itself or Huffman code that is no code is `QPACK_DECOMPRESSION_FAILED`, which ends the connection. On its encoder stream a client may say that the capacity is zero and nothing else. On its decoder stream it may say that it gave a stream up and nothing else, since no section the server writes has anything to acknowledge.
- **What is too large is refused and not fatal.** A section of more than 16,384 bytes, or of more than 128 fields, or whose list is larger than HTTP/2's may be, is answered with `431`. Nothing is lost by not reading it, where HTTP/2 must end the connection because its table is then out of step.
- **Request streams.** A field section, content, and perhaps trailers, which are checked and dropped. Frames of kinds unknown are passed over at any length without being kept. `DATA` before the fields, anything after trailers, a control stream's frames and the frame types that HTTP/2 had and HTTP/3 has not are `H3_FRAME_UNEXPECTED`. A stream that ends inside a frame is `H3_FRAME_ERROR`. One that ends before its field section is reset with `H3_REQUEST_INCOMPLETE`, and a malformed request with `H3_MESSAGE_ERROR`.
- **The client's other streams.** One control stream, one for each of QPACK's two, and none that is pushed: another is `H3_STREAM_CREATION_ERROR`, and the end of any of the three is `H3_CLOSED_CRITICAL_STREAM`. `SETTINGS` come first and once. The settings HTTP/2 had and one that comes twice are `H3_SETTINGS_ERROR`, and a frame holds at most 16. `GOAWAY` and `MAX_PUSH_ID` are checked and mean nothing to a server that pushes nothing, and `CANCEL_PUSH` is `H3_ID_ERROR`. A stream of a kind unknown is asked to stop.
- **Responses.** A field is the static table's entry if the table has it whole, the table's name and a literal value if it has the name, and a literal otherwise. Nothing is Huffman coded. `set-cookie` is marked as never to be indexed. What answers `HEAD` has no `DATA` frame.

Not done: the client's `SETTINGS_MAX_FIELD_SECTION_SIZE` is read and not yet kept to, priorities ([RFC 9218](https://www.rfc-editor.org/rfc/rfc9218)) are passed over, and there is no push, no extended `CONNECT` and no datagrams.

### HTTP/3 in the worker

[`src/worker/http3.rt`](../src/worker/http3.rt) is the UDP listener and what joins the two crates above to the exchange code. A request on a QUIC stream is carried by the same code as one on an HTTP/2 stream or an HTTP/1.1 connection: the same routing, backends, retries, timeouts and local responses.

- **Sockets.** Each worker has a UDP socket of its own for each `quic` listener, bound with `SO_REUSEPORT`, so the kernel gives every datagram from one client address to one worker. A worker reads at most 64 datagrams from a socket before it turns to its other work, and writes at most 32 for a connection before it lets the next have a turn.
- **Whose datagram it is.** The server's connection IDs are 8 bytes: the connection's slot number, combined with a number the worker made up at startup, and 4 random bytes. Finding the connection is one index and one comparison. Until a client has that ID it writes to one it made up, which is looked up with the client's address in a hash table keyed at startup. A datagram that names a connection and comes from another address than the handshake did is dropped: there is no migration, and knowing an ID is not enough to turn a connection's answers towards someone else. A long header with a version other than 1, in a datagram of at least 1,200 bytes, is answered with Version Negotiation. Anything else that belongs to no connection is dropped without an answer.
- **Slots.** A connection takes a client slot and no buffers. Each request stream takes a client slot too, with the two buffers every exchange has. A connection's own state, a handshake's, and the timers are reserved at startup like everything else: `-t` prints `quic_connections`, `quic_handshakes` and `quic_bytes`.
- **Requests.** A field section is gathered whole and then written as an HTTP/1.1 head by the code that does it for HTTP/2. Content goes to the stream's buffer, and the stream's window is 16 KiB past what has been passed to the backend, so a client is never ahead of the backend by more. The client is told of more window when half of it has been used.
- **Responses.** A stream's output buffer holds its response's frames until the client acknowledges them, so a stream has at most 32 KiB on its way at once. Content of a length known ahead goes in one `DATA` frame, and other content in a frame for each piece read from the backend.
- **No room.** When a stream would need a slot that the worker has not got, or comes after `GOAWAY`, the packet that opened it is not acknowledged. The client sends it again, as it would if it had been lost, and nothing is refused that might have been served a moment later.
- **A stream given up.** A request that is cancelled, malformed, late or failed has its stream reset, or is answered and asked to send no more, and its buffers and backend are let go at once. The slot is kept until the client has acknowledged that and ended its own side, so that the stream's place in the connection's limits is not given away twice. A client that holds on for 5 seconds loses the connection with `H3_EXCESSIVE_LOAD`.
- **What a client cannot keep doing.** A connection is kept for `keepalive_timeout` without a request and no longer, whatever else its client sends: a `PING` keeps a path open, and only requests keep a slot. A hundred streams may end for a fault of the client's or at its word, and two more for each exchange that completes, as for HTTP/2. Past that the connection is closed with `H3_EXCESSIVE_LOAD`, since each such stream may have cost a backend a request.
- **Timers.** Each connection has one time at which it next wants to be woken: for a lost packet, an acknowledgment owed, a `PING`, its end, or the end of its time without a request. They are kept in a wheel of 1,024 one-millisecond buckets and a list of those further off, which is looked through four times a second.
- **Ending.** At `keepalive_requests`, and when the proxy is told to stop, the client gets `GOAWAY` with the first stream that will not be taken. The streams before it finish, and then the connection is closed with `H3_NO_ERROR`.

Not done: a client's address may not change, a `listen` on every address answers from whichever address the route back picks, which on a host with several may not be the one the client wrote to, there is no stateless reset for a client whose connection the server has forgotten, a full worker says nothing where `H3_REQUEST_REJECTED` would say more, `Alt-Svc` is not added unless the configuration adds it, and nothing but curl has been tried against it. On a path with a long round trip one stream is slow, since 32 KiB at most is on its way at once and an upload's window is 16 KiB. Each datagram is one system call in either direction: there is no `sendmmsg`, `recvmmsg` or segmentation offload, which is where a download costs twice what it costs nginx with `quic_gso` ([measured](log.md#2026-12-19--http3-measured-against-nginx)).

## State and resource limits

One process runs `worker_processes` threads. Each owns an epoll instance, its own `SO_REUSEPORT` listeners, its connection slots, its buffer pool, its timers and its idle backend connections. Workers share immutable configuration, atomic startup and shutdown flags, and one mutex per upstream for its in-flight counts, failure histories, marks and probes. Socket IO occurs outside these locks. A QUIC connection stays on the worker that received its first packet, so a client whose address changes loses the connection.

All slots, relay buffer capacity, and the states of HTTP/2, TLS and QUIC connections are reserved before the first `accept`. An idle slot can return buffers to the pool. [P3](properties.md) still requires evidence that no request path allocates and stack use stays bounded.

| Limit | Value | When reached |
| --- | ---: | --- |
| Connections per worker | `worker_connections`, half of them clients. An HTTP/2 or QUIC connection is one client, and each of its request streams is another. | Stop accepting. New TCP connections wait in the kernel's backlog, and new QUIC handshakes are dropped. |
| Memory per worker | `worker_connections` × 64 KiB of relay buffers, about 28 KiB for each of `worker_connections` / 2 HTTP/2 sessions where a listener takes HTTP/2, about 49 KiB for each of `worker_connections` / 2 TLS states where a listener is `ssl`, and about 30 KiB for each of `worker_connections` / 2 QUIC connections where a listener is `quic`, which counts a handshake's memory for every fourth of them, plus metadata, stacks and runtime overhead. `-t` prints the totals. | — |
| File descriptors | The process's limit, which Rattle can neither read nor raise. Use the `-t` estimate plus headroom for inherited and temporary descriptors. | Stop accepting until a connection closes, or `503` when a backend socket can't be made |
| Request or response head | 16 KiB, 100 fields | `431` to a client, `502` for a backend |
| Buffers | Two of 32 KiB for each busy connection, one per direction | Stop reading the faster side |
| Interim responses from a backend | 8 per request | `502` |
| Declared lengths | Never an allocation size | — |
| Pipelined HTTP/1 requests | One in flight; later bytes wait in the head buffer | Stop reading the client |
| HTTP/2 concurrent streams | 128 for each connection. Each stream takes a client slot, so fewer when the worker is full. | `REFUSED_STREAM` |
| HTTP/2 request body held for a stream | 16 KiB, the stream's window, returned as the body moves to the backend | The client waits for window. Past its window, `FLOW_CONTROL_ERROR` on the stream. |
| HTTP/2 frame, HPACK table | 16,384 and 4,096 bytes | `FRAME_SIZE_ERROR` or `COMPRESSION_ERROR` on the connection |
| HTTP/2 header list and header block | 16 KiB and 128 fields decoded. 16 KiB and 64 frames across `HEADERS` and `CONTINUATION`. | `GOAWAY` with `ENHANCE_YOUR_CALM`, since a block that is not decoded to its end leaves the HPACK table out of step |
| HTTP/2 streams reset or malformed | 100, plus two for each exchange that completes | `GOAWAY` with `ENHANCE_YOUR_CALM` |
| HTTP/2 frames that carry no request data | Eight bytes received for each byte of header block or body in either direction, plus 512 KiB | `GOAWAY` with `ENHANCE_YOUR_CALM` |
| HTTP/2 `DATA` frames cut under 256 bytes by the client's window | 1,000, plus one for each KiB carried | `GOAWAY` with `ENHANCE_YOUR_CALM` |
| HTTP/2 requests per connection | `keepalive_requests` | `GOAWAY` with `NO_ERROR`. Open streams finish. |
| TLS handshake | `client_header_timeout` from accept. A ClientHello of at most 16 KiB with at most 64 extensions. | Close at the timeout. `decode_error` for the size and `handshake_failure` for the count. |
| TLS record | 16,384 bytes of plaintext, 16,640 sealed | `record_overflow` |
| TLS records that carry nothing | 32 empty records in a row. 4 `change_cipher_spec` records in a handshake. | `unexpected_message` |
| TLS key updates from the client | 8, and one more for each 1,024 records received | `unexpected_message` |
| TLS early data that was not accepted | 16 KiB stepped over, and only if the hello announced it | `bad_record_mac` |
| QUIC handshake | `client_header_timeout`, and at most 10 s, from the first packet. A ClientHello of at most 8 KiB. | Forget the connection at the deadline. `CRYPTO_BUFFER_EXCEEDED` for the size. |
| QUIC bytes sent to an unvalidated address | 3 × bytes received | Wait for the client |
| QUIC packets sent and not yet heard of | 256 for each connection, 32 of them kept for packets that carry no stream's bytes | Send no more until some are |
| QUIC handshakes in progress per worker | `worker_connections` / 8 + 1 | From half of them, `Retry` for a client that brings no token. At all of them, no answer. |
| QUIC connections per worker | `worker_connections` / 2 | No answer to a new client |
| QUIC streams, datagram size | 128 request streams at once and three of one way for each connection, 1,200 bytes. Each request stream takes a client slot, so fewer when the worker is full. | The client waits for stream credit, or for a slot: a packet that opens a stream there is no slot for is not acknowledged, and comes again. Past the limit, `STREAM_LIMIT_ERROR`. |
| HTTP/3 field section | 16,384 bytes and 128 fields, and a list of 16 KiB as for HTTP/2 | `431`, and the connection goes on, since no table is left out of step |
| HTTP/3 settings in the client's frame | 16 | `H3_EXCESSIVE_LOAD` |
| HTTP/3 request body held for a stream | 16 KiB, the stream's window, returned as the body moves to the backend | The client waits for window. Past its window, `FLOW_CONTROL_ERROR` on the connection. |
| HTTP/3 response bytes sent and not acknowledged | 32 KiB for each stream | Stop reading the backend |
| HTTP/3 requests per connection | `keepalive_requests` | `GOAWAY`. Open streams finish, then `CONNECTION_CLOSE` with `H3_NO_ERROR`. |
| HTTP/3 stream given up that the client does not let go of | 5 s | `H3_EXCESSIVE_LOAD` on the connection |
| HTTP/3 streams reset or malformed | 100, plus two for each exchange that completes | `H3_EXCESSIVE_LOAD` on the connection |
| HTTP/3 connection with no request in hand | `keepalive_timeout`, whatever else the client sends | `CONNECTION_CLOSE` with `H3_NO_ERROR`. Nothing, to a client that was silent that long. |
| Attempts per request | `proxy_next_upstream_tries` | `502` or `504` |
| Timers | Every connection has a deadline in every state | Close |

## Load balancing and retries

* **Selection.** Smooth weighted round robin by default, with the position kept per worker. `least_conn` uses the shared in-flight counts, scaled by weight, and breaks ties by round robin. A `backup` backend is used only when no primary is eligible. A `down` backend is never used.
* **Failure marks.** A failure is a refused or timed-out connect, or an error or timeout before a complete response head. After `max_fails` failures within `fail_timeout`, the backend is ineligible for `fail_timeout`. Then one request probes it. `max_fails=0` disables marking. If every backend is marked, the marks are cleared and the request is tried anyway, since a wrong guess about health is cheaper than refusing all traffic.
* **Retries.** A request moves to another backend only if no byte of the response has reached the client and no byte of the request body has been sent. After the request head has been sent, only `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE` without a body are retried. Failure on a reused idle connection before any response byte consumes an attempt without penalizing the backend. A group of one may reconnect once on a new socket when the replay rules and configured attempt limit allow it.
* **Idle connections.** A backend connection returns to the idle set only after a complete response with known framing, and only when the backend permits reuse and the request finished sending. Client connection closure is independent. Observed idle data or closure disqualifies that socket.

## Failures

| Event | Client sees | Proxy does |
| --- | --- | --- |
| Malformed or ambiguous request head | `400`-class response, then close (HTTP/1). Stream reset (HTTP/2, HTTP/3). | Forwards nothing |
| Invalid framing discovered while streaming a body | Error if still possible, otherwise abort | Discards the backend connection. Earlier bytes may already have reached the application. |
| Slow or stalled client | `408` if the head or the body is late and no response has started, otherwise close (HTTP/1) or a stream reset (HTTP/2, HTTP/3) | Releases the slot at the deadline |
| No location matches | `404` | — |
| Every backend is `down`, or every attempt failed to connect | `502` | Marks failures |
| Backend timed out before a response head | `504` | Marks a failure, retries if allowed |
| Backend fails after the response head was sent | Truncated HTTP/1 body and close, or a stream reset | Discards the backend connection |
| Client leaves mid-exchange | — | Discards the backend connection, since its state is unknown |
| Worker out of slots | Connection waits, or the handshake is dropped. An HTTP/2 stream is refused, and an HTTP/3 stream waits to be sent again. | Resumes accepting when a slot frees |
| Process out of descriptors, memory or ports | `503` for an exchange that needed a backend socket | Does not blame the backend. Stops accepting until a connection closes or 250 ms pass. |
| TLS or QUIC handshake fails | Alert or `CONNECTION_CLOSE` | Releases the slot |
| `SIGTERM` | `Connection: close`, `GOAWAY`, then orderly close | Closes listeners and idle connections, finishes exchanges up to `worker_shutdown_timeout`, exits 0 |
| Process abort: a panic, heap or stack exhaustion, or a kill | Every connection drops | Nothing. A supervisor must restart it. See below. |

In Rattle a panic aborts the whole process, and Rattle cannot start a child process, so there is no master to restart a worker. One reachable panic would be a remote kill switch for every client. The proof plan targets no reachable panic, no allocation after startup, no recursion over input, and fixed slot counts. See the [readiness review](readiness.md) for the remaining gaps.

## Trust

| Party | Trusted for | Not trusted for |
| --- | --- | --- |
| Clients | Nothing | Everything. Any byte sequence, any timing, any number of connections up to what the kernel admits. |
| Backends | Content and, when kept alive, sending one corresponding response per request. Disable reuse for untrusted peers. | Message syntax and lengths. Responses are validated independently. |
| Configuration, certificate and key files | Being what the operator meant | — |
| The kernel, the processor and the Rattle toolchain | See [Rattle's threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) | — |

ratgnix does not limit request rates, authenticate anyone or filter content. A client can still exhaust file descriptors, kernel memory or bandwidth, and a deployment needs the usual limits outside the process.
