# Building ratgnix

## 2026-12-18 · Starting from an empty directory

The goal is an nginx-like reverse proxy in [Anthropic's Rattle preview](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle): HTTP/1.1, HTTP/2 and HTTP/3 towards clients, load balancing over HTTP/1.1 backends, and no input that can take it down. It should end up faster than nginx on the same machine and configuration. Today none of that exists. This entry records what the toolchain offers and what will be measured, before any server code.

### The toolchain, following ratdis

[ratdis](https://github.com/mikolalysenko/ratdis) set up the same compiler a few hours earlier, and ratgnix copies its arrangement.

* **Source.** Rattle at revision `3237c1496b`, which targets x86-64 Linux with AVX2.
* **Compiler.** Building Rattle from source takes four to six hours and 32 GiB of memory. Like ratdis, start from an [unofficial bootstrap binary](https://github.com/aarondcarr/rattle-automata/releases/tag/build-3237c1496) for that revision, with SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. The hash detects a damaged download. It leaves trust in whoever built it, so the compiler and everything it builds run only inside a sandbox with no network and no capabilities.
* **Two kinds of build.** `rattle build --unproved` compiles in seconds and proves nothing. In plain Rattle it does not even check an index. It is for iteration and never for evidence or for exposure to untrusted input. A Bazel build proves every goal and gives the verdict.
* **Where each runs.** The development machine is ARM macOS, so compilation happens in an x86-64 Linux sandbox. That builder has 4 GiB of memory, which fits unproved builds. Proving Rattle's standard library alone needs more, so proof builds run in a hosted Linux job, as ratdis's do.

### What Rattle gives a proxy, and what it lacks

* **Present.** Nonblocking TCP and UDP sockets, `epoll`, `accept4`, `SO_REUSEPORT`, `splice`, `timerfd`, `signalfd`, threads, atomics, `getrandom` and a monotonic clock. Socket writes pass `MSG_NOSIGNAL`, so a reset peer cannot raise `SIGPIPE`.
* **Absent.** `io_uring`, `mmap`, `sendmsg`, `recvmmsg` and `writev` on raw descriptors. HTTP/3 will pay one system call per datagram, without segmentation offload.
* **No cryptography.** There is no TLS, no AEAD and no elliptic curve in the library. Calling C turns each foreign contract into an axiom and removes the executable's verdict. TLS 1.3 and QUIC therefore have to be written in Rattle. This is the largest part of the work and the part with the weakest guarantees, since Rattle says nothing about timing.
* **A panic aborts the process,** and a Rattle program cannot start another process. nginx survives a crashed worker because its master starts a new one. ratgnix cannot, so "never panics on any input" is the property that carries the reliability claim, and the [design](design.md#failures) keeps heap and stack use independent of input.
* **The Rust dialect is convenient and dangerous here.** Its arithmetic and indexing are checked at run time, and a failed check is a panic. Code that touches bytes from the network is plain Rattle, where each index is a proof goal instead.

### Before measuring

The reference is [nginx 1.30.9](https://nginx.org/en/download.html), today's stable release, built from source with its HTTP/2 and HTTP/3 modules against the system's OpenSSL. Record its hash and configure line when it is fetched. A second nginx instance on its own cores is the origin for both proxies, answering from memory. The load generator is `h2load` from [nghttp2 1.71.0](https://github.com/nghttp2/nghttp2/releases/tag/v1.71.0), which speaks all three protocols, so one tool covers every row.

Both proxies read the same configuration file, with every directive explicit. They get the same cores and the same worker count, and run on loopback. Run each workload with 1 worker and with 4. Take the median of at least five trials after warm-up, alternating which proxy goes first, and check that every reply is a success.

| Workload | Shape |
| --- | --- |
| W1 · HTTP/1.1 keep-alive | 64 connections, `GET`, 1 KiB response |
| W2 · HTTP/1.1 short connections | One request per connection, 1 KiB response |
| W3 · HTTP/2 over TLS | 16 connections × 32 concurrent streams, 1 KiB response |
| W4 · HTTP/3 | The shape of W3 |
| W5 · Large bodies | 1 MiB responses, then 1 MiB uploads, on the shape of W1 |
| W6 · TLS handshakes | One request per connection, full handshake, resumption off on both |

The target is a higher median request rate than nginx and a 99th-percentile latency no worse, on every row. Every row that loses gets published with the ones that win. W6 already favors ratgnix's feature set, since ratgnix has no session resumption and a real deployment of nginx would use it. Loopback hides the cost of a real network, and a shared builder adds noise, so the numbers will describe this machine and these workloads only.

Speed is half the claim. For the other half, both proxies face the same abuse suite: smuggling corpora, h2spec, slow clients, HTTP/2 floods and malformed QUIC. Record what each does, alongside which [properties](properties.md) are proved rather than tested.

### First design

The [design](design.md) fixes the command line, a configuration that is a strict subset of nginx's, the acceptance rules for each protocol, the resource limits and the failure model. Its main choices:

* **One request structure for every transport.** HTTP/1, HTTP/2 and HTTP/3 each validate into the same structure, and the backend request is serialized from it. A request that could be read two ways is refused, never repaired.
* **Threads, not processes.** One epoll loop per worker with its own `SO_REUSEPORT` listeners, and nothing shared on the request path except the backends' counters.
* **Fixed memory.** Every slot and buffer exists before the first `accept`.
* **A core that does no IO,** so that parsers and state machines can be total functions with contracts, and a thin shell that makes the system calls.

The [proof plan](properties.md) names fifteen properties and how each will be challenged. All of them are goals.

## 2026-12-18 · Scaffold

The repository now has a Bazel module that points at the pinned Rattle checkout, a `rattle_binary` rule with the optimizer on, a script that fetches the toolchain by hash, a sandbox wrapper, and a hosted job that proves and optimizes on each push. `src/main.rt` only parses the command line and refuses to start.

* **The unproved loop is fast.** Compiling the standard library and the program from source takes under a second on the builder. Iteration will not wait on the compiler.
* **The proof loop is slower and remote.** ratdis's first hosted run spent nine minutes checking the standard library, then 45 seconds once that was cached. Expect a few minutes per proof attempt.
* **The builder is too small for the benchmark as written.** It has two cores and 4 GiB, shared with ratdis's work. A proxy, an origin and a load generator cannot each have their own cores there, and a four-worker run means nothing on two. Single-worker comparisons on it will be indicative at best. The published numbers need a machine with at least eight cores, and the workload table stands until then.

## 2026-12-18 · HTTP/1.1 proxying

The proxy now forwards HTTP/1.1. This covers milestone 3 and most of milestone 4. The access log is the part of milestone 4 still missing, and a configuration that asks for one is refused at start.

* **`crates/http`** is the part that reads untrusted bytes and does no IO: the request and response head parsers, the body decoder, path normalization and the serializers. `tools/h1check` exposes it to tests.
* **`src/config.rt`** parses the nginx-syntax subset and refuses anything outside it with a line number.
* **`src/worker.rt`** is the event loop: one edge-triggered epoll instance per thread, a fixed table of connection slots, two 32 KiB buffers per busy connection, and deadlines checked every 250 ms. `src/balance.rt` picks backends and keeps the failure marks. `src/sys.rt` holds every system call.

A request head stays in the client's buffer until the backend's response head arrives. A retry parses and serializes it again, so no second copy of the request is kept. The request body is streamed and never stored, which is why a request with a body is retried only if nothing was sent.

### What the checked build means so far

The hosted job proves and optimizes the whole program, and it is green. That proves less than it sounds like. This code is in Rattle's Rust dialect, where an out-of-range index or an overflow panics, and nothing yet carries the contract that it never panics. Today's green build shows memory safety and that every system call's precondition holds. It does not show that no input can stop the process. Every property in the [proof plan](properties.md) stays a goal.

The first attempt failed on four system calls. `bind` and `connect` require the address slice's length to equal the length passed with it, and the prover could not see that through an address type with a runtime length. `epoll_wait` requires the buffer to be exactly twelve bytes per event. `setsockopt` needed a literal option. Each fix made a size constant: an address is now both fixed-size forms with a flag, and the event buffer is a fixed array.

### Tests

`make test` runs 68 tests in about 15 seconds: clients on raw sockets, the proxy, and scripted origins that can cut a response short, answer early, stall, reset or send malformed heads. The hosted job runs them against the checked executable.

* A table of 49 requests that must be refused, each with the status it gets, and each followed by a second request that must not be answered or forwarded.
* Every one-byte change to a seed request, about 21,000 inputs, and 60,000 random mutations of seven seeds, through the parser and serializer. Each accepted input must come out as a head that an independent strict parser reads the same way, with one `Host`, one framing field that matches what was parsed, no hop-by-hop field, and no field that was not in the request.
* 1,500 mutated requests through the running proxy. The origin parses strictly and counts anything malformed that reaches it. The count stays zero.
* Chunked bodies with random chunk sizes, extensions and trailers, fed in six fragment sizes, must decode to the same bytes and stop at the same offset.
* 200 clients against 64 client slots, 48 slow readers of 1.5 MB each, uploads to a slow origin, pipelining, clients that leave mid-transfer, and graceful stop with a request in flight.

### What the tests and a review found

The first run of the suite failed 11 of 52 tests, from five defects:

* A request that timed out on its last backend was answered `502`, not `504`.
* An HTTP/1.0 request without `Host` was forwarded with no `Host` at all when the configuration set `Host $host`. The backend now gets the upstream's name.
* `HTTP/1.2` was accepted as HTTP/1.1. Only 1.0 and 1.1 are accepted now.
* A head with bare LF line endings waited for the header timeout and got `408`. It is now refused with `400` as soon as the bare LF arrives.
* A response that started before `SIGTERM` did not say `Connection: close`.

A later test found that the trailer limit counted only name and value bytes, so many short trailer lines could exceed it.

A review of the event loop before the suite existed found two defects that the tests would have shown only as rare stalls:

* **Lost wakeups.** The queue of connections with work to do could fill, and a full queue dropped the entry. With edge-triggered epoll that connection would never run again. There are now two queues that swap each pass, and a flag that keeps each slot in the queue at most once.
* **Token collision.** Epoll tokens used bit 63 for listeners and bits 32–63 for a slot's generation. After about a billion connections on one slot, its events would have been taken for a listener's. Generations are now 31 bits.

It also found that running out of file descriptors was charged to a backend's health, that a failing `accept` would spin, and that an endless stream of interim responses from a backend could hold a worker. All three are fixed, and none of them has a test yet.

### Known gaps

* **No access log.** `SIGHUP` is not handled, so there is no reload.
* **Memory is `worker_connections` × 64 KiB per worker, reserved at start.** That is 256 MiB of address space per worker at 4,096 connections. Pages count as resident only once a buffer is used: see the measurement below.
* **Rattle's standard library has no call to read or raise the descriptor limit.** The operator has to set `ulimit -n`.
* **A client that half-closes is served.** A client that vanishes without a reset holds its backend until the read timeout.
* **`src/worker.rt` is 1,700 lines.** It has to be split before its proofs start.
* **No comparison with nginx yet,** for behavior or for speed.

## 2026-12-18 · First measurement, and an early-response fix

### The reference and the tools

`tools/reference.sh` builds nginx 1.30.9 from its release archive with PCRE2 10.50, both pinned by SHA-256. The nginx archive's signature was checked once by hand against the keys on nginx.org. The flags are `--with-cc-opt=-O2 --without-http_gzip_module --with-http_ssl_module --with-http_v2_module --with-http_v3_module`, against the builder's OpenSSL 3.5.7.

The builder has no load generator and no way to install one, so `tools/loadgen` is a single-threaded epoll client written for this: a fixed number of connections, one request at a time on each, latencies counted per microsecond. `tools/bench.py` starts an nginx origin, both proxies on the same configuration file, and runs each workload three times against each in turn.

### What the benchmark found before any number

The first upload run failed 4,369 requests on ratgnix and none on nginx. The origin answered before reading the body, and ratgnix passed the answer on and then closed the client's connection, as the design allowed. That is legal and unfriendly: a client in the middle of an upload sees its connection end. Now the backend is sent the rest of the body while it keeps its connection open, and otherwise the proxy reads the rest and drops it. Either way the client's connection carries the next request. Four tests cover it.

### Indicative numbers

These describe one small shared machine and should not be quoted as a result. The builder has two cores. The load generator, the proxy and the origin share them with each other and with another project's builds, so the request rates mostly measure the machine. The proxy's own processor time per request, read from `/proc`, is the steadier figure. Each proxy has one worker. Each cell is the median of three 5-second runs.

ratgnix is the checked executable from the hosted job for commit `c90efdc`, SHA-256 `a221cc6c…dbf7a`. "nginx, unbuffered" adds `proxy_buffering off` and `proxy_request_buffering off`, which is how ratgnix always works.

| Workload | Through | Requests/s | p50 ms | p99 ms | Proxy CPU µs/request | Proxy RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| W1 keep-alive, 1 KiB, 64 connections | direct to origin | 68,414 | 0.90 | 1.86 | — | — |
| | ratgnix | 42,689 | 1.61 | 2.46 | 15.6 | 4 |
| | nginx | 40,388 | 1.57 | 2.71 | 21.8 | 14 |
| | nginx, unbuffered | 42,041 | 1.57 | 2.56 | 21.4 | 14 |
| W2 one request per connection, 1 KiB | direct to origin | 27,198 | 2.24 | 4.06 | — | — |
| | ratgnix | 19,429 | 3.25 | 5.44 | 30.8 | 4 |
| | nginx | 17,805 | 3.82 | 6.74 | 38.2 | 14 |
| | nginx, unbuffered | 18,426 | 3.59 | 5.66 | 38.7 | 14 |
| W5 download, 1 MiB, 16 connections | direct to origin | 2,816 | 5.62 | 6.80 | — | — |
| | ratgnix | 1,527 | 10.35 | 23.72 | 567 | 6 |
| | nginx | 1,024 | 15.98 | 24.90 | 941 | 14 |
| | nginx, unbuffered | 588 | 22.00 | 90.24 | 1,649 | 14 |
| W5 upload, 1 MiB, 16 connections | direct to origin | 1,319 | 11.72 | 16.84 | — | — |
| | ratgnix | 1,215 | 12.89 | 19.19 | 650 | 6 |
| | nginx | 564 | 19.66 | 77.16 | 1,569 | 14 |
| | nginx, unbuffered | 855 | 17.54 | 38.82 | 939 | 14 |

No request failed in any run.

* **Per request, ratgnix used less processor time than nginx on every row:** about 28% less on W1, 20% less on W2, 40% to 66% less on downloads and 31% to 59% less on uploads, depending on which nginx.
* **The request rates on W1 and W2 are within noise of each other.** On W1 ratgnix's median latency is slightly worse than nginx's and its 99th percentile slightly better. With three processes on two cores, neither says much.
* **nginx's default upload path writes the body to a temporary file** before passing it on, because the body is larger than its buffer. That is its documented default, and it is most of the gap on that row.
* **ratgnix's resident memory stayed at 4 to 6 MiB.** The 256 MiB of buffers it reserves at start are untouched pages until a connection uses them.

What this does not show: more than one worker, more than 64 connections, a real network, or a standard load generator. The workload table above still needs a machine with cores to spare.

### A first no-panic contract

The two functions that search a buffer for the end of a head now carry `#[never_panics]` on a side branch. The default tactic proved both once the loop was given one line of invariant, that the scan limit plus three is the buffer's length. Writing the limit that way removed an addition that could have overflowed for a caller-supplied starting index.

A planted fault confirms the contract is checked. With the limit off by one, the proof job fails with the goal `check_bound-allowed` at the line of the index. A crate-wide contract for the HTTP/1 core is the next experiment.

## 2026-12-18 · HTTP/2 on plain listeners

### How a stream is held

A stream is a client slot without a socket. Its connection decodes the header block, `h2::request` checks the list against RFC 9113 §8 and writes it as an HTTP/1.1 head into the stream's input buffer, and the exchange with a backend then runs through the code that serves HTTP/1 clients: routing, retries, timeouts, body relay and failure marks are shared, not copied. Body bytes from `DATA` frames are appended to the same buffer. A response is staged in the stream's output buffer and moved to the connection's output as whole frames.

The worker gained two slot kinds and about twenty small branches where a client's bytes meet a socket (`fill`, `flush`, `close`, local responses, the response head). The frame handling is one new module, [`src/worker/http2.rt`](../src/worker/http2.rt).

The cost of this shape is that each stream takes a slot and two 32 KiB buffers while it is open, and that a stream's receive window is 16 KiB. The benefit is that there is one exchange state machine to get right.

### Limits a client can lean on

- Streams that wait for output space or for the connection's window are woken one at a time. An earlier draft woke every waiting stream when the output drained or a `WINDOW_UPDATE` came, which let one 13-byte frame buy 128 steps of work.
- Window updates that arrive together are served together, so a burst of one-byte updates produces one frame. A client that paces them to force a frame per byte is cut off after 1,000 such frames beyond one for each KiB carried.
- Resets and malformed streams are counted against completed exchanges, and frames that carry no request data against bytes that do.

### What review and the first runs found

- `DATA` frames holding only padding spent the stream's window and never got it back, because the stream was only given a turn when body bytes came. Found by review with a 64-frame reproducer. Padding now gives the stream a turn.
- A body sent again to a second backend after a stale connection was credited to the client twice. Credit now follows the furthest point the body has reached.
- The test client assumed the default 65,535-byte window for every new stream. The proxy answered with `FLOW_CONTROL_ERROR`, which was correct.

### Evidence

- 40 tests drive the listener with a client that sends exactly the frames a test names: bodies of both framings up to 300 KB, 120 concurrent streams, flow control in both directions, 25 connection errors, stream errors that leave the connection usable, failing backends, each flood limit, timeouts and `SIGTERM`. curl uploads and downloads through it with `--http2-prior-knowledge`.
- [`tools/h2fuzz.py`](../tools/h2fuzz.py) sends frame sequences that are mostly well formed with faults mixed in. The test measures how many streams fit at once before the run and requires the same number afterwards, so one slot that never came back fails it. 1,800 connections over three seeds, at the commit that includes the reviewed reset and `SETTINGS` changes, left the proxy answering with its capacity unchanged. This shows no crash or leak was found, not that none exists.
- The proof build passed with the listener linked in ([run 50422587202](https://github.com/mikolalysenko/ratgnix/actions/runs/50422587202)). The worker and the HTTP/2 crate do not yet carry a no-panic contract, so for them that run is a build and a test run on checked executables, nothing more.

### Known gaps

- No TLS yet, so no browser can reach the HTTP/2 listener. That is the next milestone.
- `h2spec --strict` still flags a handful of cases, which are being compared with RFC 9113 one by one.
- Upload throughput per stream is one 16 KiB window per round trip.
- Request and response trailers are dropped, so gRPC does not work.

## 2026-12-18 · TLS 1.3 on the listeners

### What was built

[`crates/tls`](../crates/tls) is TLS 1.3 for a server in about 2,900 lines of Rattle with nothing foreign under it: SHA-256, HMAC and HKDF, ChaCha20-Poly1305, X25519, ECDSA signing over P-256 with RFC 6979 nonces, the record layer, a ClientHello parser, the handshake as a state machine over bytes, and a reader for PEM certificates and keys. It does no IO. [`src/worker/secure.rt`](../src/worker/secure.rt) puts it under the two functions where a client's bytes meet its socket, so the exchange code and the HTTP/2 code are the same as on a plain listener.

### Choices and what they cost

- **One suite, one group, one signature scheme**: ChaCha20-Poly1305, X25519 and ECDSA P-256. That is the smallest set that browsers, curl, OpenSSL, Go and rustls all offer and that public authorities issue certificates for. It is less than RFC 8446 §9.1 requires (AES-128-GCM and P-256 key exchange are mandatory), a client restricted to those is refused, and an RSA certificate cannot be used.
- **No tickets**, so every connection pays a full handshake.
- **Field arithmetic wraps** instead of trapping. A wrong bound there would give one client a failed handshake and not every client a dead process. The results are checked against the RFCs' vectors and against OpenSSL, and are not yet proved.
- **Nothing is claimed about timing.** The code that handles secrets has no branch or table index that depends on them, and nothing checks what the compiler made of it.

### What review and the tests found

- The handshake waited for more bytes when a 5-byte record came where the client's `Finished` was due. It now checks the message header as it arrives.
- A record that had been read from the socket while the slot's input was exactly full was left behind if the request then ended, because nothing said that more input was at hand. Found by review before the first run. The first test written for it passed against a build with the fault put back, and was rewritten until it failed there.
- `flush` could return with a sealed record not yet offered to the socket, and `close_notify` could follow output that had been dropped, telling the client that a cut response was whole. Both found by review.
- Two hosted runs failed on tests and not on the code. OpenSSL 3.0 there words one line of `s_client` output differently from 3.5 here. And a test sent a whole over-long record and expected the alert for it, when the server refuses such a record from its header and closes with the rest unread, which resets the connection and can take the alert with it. The test now sends the header alone, and the design says that an alert is not waited for.

Four builds with one fault each (a held record forgotten, a TLS state not given back, a goodbye after a cut response, a refusal in place of waiting when key-update answers pile up) each fail the test written for that fault.

### Evidence

- 108 tests in three files. The primitives against RFC vectors and OpenSSL. The handshake core driven as a process on a socket. The proxy itself behind an `ssl` listener: curl in HTTP/1.1 and HTTP/2 with certificate verification, 3 MB downloads and 2.5 MB uploads through an origin that reads slowly, `openssl s_client`, certificate selection by name, handshakes in pieces and stalled at each stage, key updates, every ending, a pool of seven TLS states surviving 60 abandoned connections, and a check that clients which only wait cost the proxy no processor time.
- 400,000 damaged hellos through the parser, and 1,800 connections of random records over three seeds at the proxy, after which it served at full capacity. No crash or leak was found, which is not to say there is none.
- The whole suite is 339 tests.
- `crates/tls` and the worker carry no no-panic contract yet. For them the hosted run is a build and a test run on checked executables.

### Measured

One worker each, on the two-core builder that also runs the client and the origin, so these compare the two proxies under the same conditions and say little about either alone. Proxy time is the processor time of the proxy's own process.

| | ratgnix | nginx 1.30.9, same suite | nginx, its default suite |
| --- | ---: | ---: | ---: |
| Full handshakes, proxy time each | 280 µs | 440–480 µs | 510–520 µs |
| 256 MiB download, proxy time per GiB | 4.4 s | 3.8 s | 2.9 s |
| 256 MiB download, rate | 155 MiB/s | 257 MiB/s | 332 MiB/s |

The same download through ratgnix without TLS takes 0.5 s of proxy time per GiB, so nearly all of the 4.4 s is the cipher, which is written one block at a time. A handshake's two expensive steps measure 58 µs for X25519 (OpenSSL: 62 µs) and 85 µs for the signature (OpenSSL: 37 µs).

### Known gaps

- Bulk transfer over TLS is slower than nginx. The cipher is the next thing to speed up.
- AES-128-GCM, P-256 key exchange and RSA certificates. HTTP/3 needs the first of these for its initial packets.
- No proofs yet for the primitives or the state machine (P12 and P13 in the [proof plan](properties.md)).
- A certificate is read once, at startup.

## 2026-12-18 · A faster cipher

The first TLS measurements had bulk transfer costing more than nginx's, nearly all of it in ChaCha20-Poly1305. The disassembly showed nothing wasted: `mulx` for the wide products, rotations as byte shuffles. The time was in doing one block after another, so the change is to do several at once.

- **ChaCha20** makes eight blocks of key stream together, one in each lane of a `Simd<u32, 8>`, then turns the sixteen vectors about so that each holds half a block as the data lies, and mixes them in 32 bytes at a time. Shorter runs and tails go one block at a time as before.
- **Poly1305** keeps its sum in three limbs of 44 bits where it had five of 26, and from eight blocks on takes four at a time: `(h + a)·r⁴ + b·r³ + c·r² + d·r`, four products that do not wait for one another, with one carry after them.

Two things that did not help: keeping the cipher's sixteen words in variables of their own, and reading the data a word at a time. The compiler had already done both.

Speeds in one process on 16 KiB, in MiB/s, on the builder, with OpenSSL 3.5.7 on the same machine. The first two columns are `tlscheck time`, which [`tools/tlsbench.py`](../tools/tlsbench.py) runs when given `--tlscheck`, and the last is `openssl speed`:

| | before | after | OpenSSL |
| --- | ---: | ---: | ---: |
| ChaCha20 | 449 | 1,227 | 1,433 |
| Poly1305 | 1,026 | 2,305 | |
| ChaCha20-Poly1305, sealing | 312 | 791 | 921 |
| AES-256-GCM | | | 4,360 |

Through the proxy, from the same script: one worker each, seven rounds in turn, medians, on the two-core builder that also runs the client and the origin.

| | handshakes/s | proxy time each | download MiB/s | proxy time per GiB |
| --- | ---: | ---: | ---: | ---: |
| ratgnix | 1,028 | 277 µs | 463 | 2.16 s |
| nginx 1.30.9 unbuffered, same suite | | | 261 | 3.88 s |
| nginx unbuffered, its suite | | | 340 | 2.96 s |
| nginx, same suite | 970 | 401 µs | 470 | 2.12 s |
| nginx, its suite | 912 | 435 µs | 819 | 1.20 s |
| ratgnix, no TLS | | | 2,013 | 0.44 s |

What this says and does not say:

- A full handshake costs ratgnix about two thirds of what it costs nginx.
- On the one suite both can speak, a download costs the two the same. Before this change it cost ratgnix 4.4 s a GiB.
- nginx told not to buffer, which is the only way ratgnix works, pays more for each GiB than ratgnix does, with either suite.
- nginx as it comes, with the suite it prefers, AES-256-GCM, carries a GiB for a little over half the processor time. OpenSSL does AES and its authenticator with the processor's own instructions for them, at more than four times the speed of ChaCha20-Poly1305. Rattle code reaches such instructions only through an `asm fn`, whose machine code has to be proved to meet its contract and which an unproved build does not run. That is what closing this gap would take. Until then bulk transfer over TLS is slower than a stock nginx.
- These are one small machine's numbers. Two runs of the script while the machine was quiet agreed to within 0.05 s a GiB. Runs while it was busy with other work came out up to a fifth dearer for every proxy alike, and the rates moved by a factor of two.

The new paths are tested against the Python reference at the lengths around eight blocks of the cipher and four of the authenticator, with block numbers that wrap around inside a group of eight, and with keys and blocks of all ones, which make every carry as large as it gets. The timing mode is tested too: the byte it prints has to be the real result's.

**A test that passed by luck.** The first run of the whole suite with the new cipher failed `test_keys_changed_while_nothing_is_read`, and it then failed once in 24 runs alone. The fault was the test's. It stops a download, asks sixteen times for new keys without reading, and expected the proxy to stop reading for lack of room to hold another answer. The answers go in what is left of the buffer that holds the record the proxy was stopped in. After a full record that is room for exactly sixteen. After a shorter one there is room to spare, and the proxy is right to read on. Which record it is stopped in is up to the kernel: about half the records of an HTTP/2 download are short, and the stop fell in one of them three times in 145 tries. The test now reads on to the answers, takes the length of the record before them from its header, and holds the proxy to what that length allows, either way. It repeats until it has seen the proxy wait. 120 runs passed, one of which met a short record of 12,310 bytes first.

## 2026-12-19 · QUIC, before any socket

### What was built

[`crates/quic`](../crates/quic) is QUIC version 1 for a server in about 4,400 lines of Rattle: variable-length integers, packets and their protection, frames, transport parameters, the ranges of packets received, loss recovery and congestion control, the two halves of a stream, the handshake carried in `CRYPTO` frames, tokens for `Retry`, and one connection as a state machine. Like `crates/tls`, which it uses for the handshake and the ciphers, it does no IO, and it knows nothing of HTTP. Two commits before it made room: AES-128-GCM for the first packets, and the TLS handshake split from the record layer so that the same code runs under both.

`quiccheck serve` is that connection with standard input for a socket and for a clock: a datagram or the time goes in, and datagrams, events and the time it next wants to be woken come out. Each stream is answered by its first line (an echo, so many bytes of a pattern, or a count of what followed), or by a canned HTTP/3 response. The tests' own QUIC client talks to it through a pipe and owns the clock, so a test says exactly when a retransmission is due, runs the same way every time and never sleeps. A relay with a real socket and the real clock puts curl in front of the same process.

### How a connection is held

- **The caller owns the streams.** The connection checks a stream frame against the limits and hands it over. It is told what the caller put in each packet, as an offset and a length, and says later whether that was acknowledged or lost. So a stream slot's output buffer is the only copy of what is in flight, and HTTP/3 can be put on the worker's existing slots.
- **Acknowledging is the caller's decision too.** A packet is acknowledged when everything in it was kept. If the caller cannot keep a frame (bytes ahead of their turn, or no slot for a new stream) it says so and the packet goes unacknowledged, which is all QUIC needs for the client to send it again.
- **Handshake memory is apart**: 18 KiB and the certificate chain, which is needed for one round trip and would nearly double the 23 KiB that a connection holds for as long as it lives. A worker will keep fewer handshakes than connections, and answer with `Retry` when it has none left.
- **Packets sent are a ring** indexed by packet number, each with up to three things to tell the caller of. A packet that only acknowledges is done with as it goes, since nothing follows from what becomes of it.

### What review and the tests found

- A final frame that came again told the caller a second time that the stream had ended. The loss test saw a count answered twice.
- When a handshake's wait ran out, the count of waits went up once for each kind of packet in flight, so the second flight was split over two datagrams and the third came at the wrong time. Found by the test that states the times.
- A packet that only acknowledged kept its place in the ring until the client acknowledged it, which a client need never do. A client that sent nothing but `PING` would have filled the ring and then heard nothing more. Found by review before the first run.
- The first rule for the client's key updates asked whether the client had acknowledged one of the server's packets under the current keys. A client whose acknowledgment was lost would have been closed for obeying the RFC. The rule is now the one a client can be held to: the server has acknowledged a packet under those keys.
- The list of connection IDs to retire was never emptied, so a client's ninth new ID closed the connection. A test now changes them 39 times.
- [RFC 9001 §8.4](https://www.rfc-editor.org/rfc/rfc9001#section-8.4) makes a ClientHello that asks to resume a session a QUIC error and not a TLS alert. The check moved from the handshake to the transport.
- Three faults were the test client's: it lost its place in the handshake's bytes after reading a message, it made a datagram of 1,199 bytes where it meant 1,200 (which the server was right not to read), and it could not read two packets in one datagram before it had the keys for the second.

### Evidence

- 56 tests in `tests/test_quic.py`. The client against RFC 9001's vectors and against nginx. The codec against the client. The connection: a hello in pieces in any order, a second hello after `HelloRetryRequest`, 14 hellos refused with the error the RFCs name, `Retry` and seven ways a token is wrong, version negotiation, the three-times limit and a client that lifts it, loss with the time of each retransmission stated, both windows in both directions, stream limits, connection IDs, key updates, and every ending.
- Loss, repetition and reordering by seed: of packets both ways once a connection is open, and of the server's packets during the handshake, since the test client sends its part of a handshake once. Acknowledgments by seed: true ones of any part of what came, in any order and repeated, after which everything must still arrive, and ones of packets still on their way or never sent.
- A client that says in no order what a client may say (streams, bytes in turn, early and again, resets, limits) is never closed. With a fault now and then it is closed only with one of eight errors the RFC has for what was sent.
- The same tests run larger, outside the suite: 1,500 such clients, 160 connections of acknowledgments and 240 handshakes with them, 150 seeds of loss, 3,000 handshakes of random and damaged pieces, 150,000 random and damaged datagrams to a server that knows nobody and as many to one with a connection, and for the codec 300,000 damaged payloads and 30,000 damaged packets. The process ended in none of them, as it would at a panic. That is a search and not a proof.
- curl 8.14 with `--http3-only` and certificate verification gets a 200 and a body of 300 kB. That curl's QUIC is OpenSSL 3.5's, so the handshake, the transport parameters and the stream rules agree with one implementation that is not this project's, besides nginx's for the test client.
- The whole suite is 407 tests.
- No contract yet (P14 in the [proof plan](properties.md)). The hosted run builds the crate with the checked toolchain and runs these tests on that executable.

### Known gaps

- Nothing listens yet. The UDP listener, the connection tables, HTTP/3 and QPACK are the next stage, and `listen ... quic` is refused until then.
- A stream has no more in flight than its buffer holds. On the worker's 32 KiB buffers that will be 32 KiB each round trip, which over a long path is slow for one stream.
- Bytes that come out of order are not kept.
- No pacing, no path MTU discovery, no ECN, no 0-RTT, no migration, no stateless reset.


## 2026-12-19 · HTTP/3's syntax, before any socket

### What was built

[`crates/h3`](../crates/h3) is HTTP/3's frames and QPACK in about 950 lines of Rattle, and 400 more that [`tools/gen-qpack.py`](../tools/gen-qpack.py) writes from the text of RFC 9204: the frames of a request stream and the order they may come in, the client's control stream and its settings, the two streams QPACK has, field sections read and written with the static table alone, a request's section as an HTTP/1.1 head, and a response's head as a `HEADERS` frame. It does no IO and knows nothing of QUIC.

[`tools/h3check`](../tools/h3check/src/main.rt) runs each part on bytes from standard input. `quiccheck serve` has a new mode, `http`, which is HTTP/3 on the connection of the last entry: a request is answered with the request as the proxy would send it to a backend, so a test or curl sees exactly what a backend would.

### Decisions

- **One set of rules for a request.** HTTP/2 and HTTP/3 ask the same of a request's fields, and `crates/h2` already checks them and writes the HTTP/1.1 head. So a QPACK section is not decoded here. It is written again as an HPACK block in which every field is a literal, and HTTP/2's decoder and checker do the rest. A literal's string is copied as it is, coded or not, because the two share one Huffman code. A field of the static table is written out, which is why the block can be longer than the section: at most 128 fields of at most 76 bytes, and the scratch it is written in is sized for that.
- **No dynamic table**, as for the responses of HTTP/2. A section then depends on nothing but itself, a stream is never blocked on another, and the client's encoder and decoder streams have almost nothing they may say.
- **What is too large is refused, not fatal.** With no table to fall out of step, a section the server will not read costs the client a `431` and not its connection.
- **Parsers keep their place.** A stream's bytes come in pieces of any size. The frame reader and the control stream reader are told the bytes as they come and hold a few words between them, so nothing waits in a buffer to be whole but a request's field section.

### What the tests found

- Nothing in the crate, so far. Every failure on the first runs was in the tests: a model of the control stream that gave up where it should have waited, a prefix one byte short, a line count. That is less comforting than it sounds, since the tests' own codec and the crate were written from one reading of the RFCs, and a shared misreading would not show.
- curl is the check that does not share it, and it found a fault in the harness: a `HEAD` request was answered with a `DATA` frame, which nghttp3 refuses as malformed. The worker must not do that either, and the harness now shows how.
- The tests read the static table from the crate's source, so a wrong row would be wrong in both. One test now has curl read every row the server can write, and write every row back. With `deny` misspelled in the table, a row no test names, that test fails and the other 44 in the file pass.

### Evidence

- 45 tests in `tests/test_h3.py`. Requests however each field is written, 4,000 of them compared with what HTTP/2 makes of the same fields. Sections that are not sections, and 6,000 with bytes changed, compared with a decoder written apart. The frames of request and control streams against models, cut at every byte and at random. The request and control columns of [RFC 9114's table](https://www.rfc-editor.org/rfc/rfc9114#section-7.2) of which frame may be where. The server pushes nothing, so the third column has no stream to be about. Response heads compared with HTTP/2's for the same backend head.
- Over a connection: requests, content, trailers, each refusal and each reset, the client's three other streams and every way they end the connection, more requests than the first stream limit, loss, and connections of streams at random.
- curl 8.14 with `--http3-only`: a request whose head comes back as sent, 1.5 MB uploaded two ways, 3 MB downloaded, `HEAD`, all 74 rows of the static table that are fields with their values in each direction, each name with another value, and the 12 final statuses the table has. The hosted run's curl has no HTTP/3 and skips these, so they have run on the unproved build only.
- The generated tests once at many times their usual size, in 306 s: 60,000 requests against HTTP/2's reading, 200,000 changed sections, 20,000 cuttings of streams, 60 patterns of loss and 1,500 connections of streams at random. Nothing failed.
- The whole suite is 452 tests and passes on the unproved build in 203 s.

### Known gaps

- Not behind a listener yet: the worker is the next stage.
- The client's `SETTINGS_MAX_FIELD_SECTION_SIZE` is read and not kept to.
- Each request field is copied once more than HTTP/2's is.
- curl is the only client that was not written here, and only on the unproved build. No browser has been tried.


## 2026-12-19 · HTTP/3 behind a UDP listener

### What was built

`listen ... quic` is served. [`src/worker/http3.rt`](../src/worker/http3.rt), about 2,250 lines, is the UDP sockets, the tables that find a datagram's connection, the timers, and what joins [`crates/quic`](../crates/quic) and [`crates/h3`](../crates/h3) to the code that already carries an exchange for HTTP/1.1 and HTTP/2. The exchange code learned nothing new but where a stream's bytes go: `flush`, `respond`, `pump`, `close` and the timeout each ask whether the stream's parent is a QUIC connection. [The design](design.md#http3-in-the-worker) says what it does.

### Decisions

- **A stream is a slot, as for HTTP/2.** A QUIC connection is a client slot with no buffers and no socket of its own, and each request stream is another slot with the two buffers of any exchange. Routing, backends, retries, `100 Continue`, timeouts and local responses are then the same code for three transports, and `worker_connections` bounds all three at once.
- **The buffer is the retransmit store.** A response's frames stay in the stream's output buffer until they are acknowledged, so nothing is copied to be kept and nothing is allocated. The cost is 32 KiB on its way for each stream.
- **A connection ID names its slot.** Finding a connection is an index and a comparison, with no table to fill. The slot number is combined with a number made up at startup, and half the ID is random, so IDs are not in any order. Nothing rests on their being secret: a packet must also come from the connection's address and open under its keys.
- **A connection stays at its address.** What names a connection and comes from elsewhere is dropped. That is no migration, which was not planned, and it also means that no one can turn a connection's answers towards a victim by learning its ID.
- **No room is not an error.** A packet that opens a stream the worker has no slot for is not acknowledged, and the client sends it again. HTTP/2 must refuse such a stream, because TCP has already taken its bytes. QUIC can simply not have heard it.
- **A stream given up keeps its slot until the client lets go.** The buffers and the backend go at once. The slot waits for the client to acknowledge the reset and to end its side, for 5 seconds. Without that wait a client could open streams, have each given up, and so hold many more than 128 places in the connection's state.
- **Only requests keep a connection.** QUIC's own idle time is reset by anything a client sends, so a client could hold a slot for ever with a `PING` a minute. A connection with no request in hand for `keepalive_timeout` is closed, as an HTTP/2 connection is. And a client may have a hundred streams end for its own fault or at its word, and two more for each exchange that completes, which is HTTP/2's budget against streams that are opened to be reset.
- **Half the handshake memory is for clients with a token.** A worker has memory for `worker_connections` / 8 + 1 handshakes. From half of them in use, a first packet without a token gets `Retry` and costs nothing more. Clients that only say hello can then hold half the memory at most, and for `client_header_timeout` at most.

### What the tests found

- **A client back from `Retry` was not heard.** After a `Retry` a client writes to the ID that the `Retry` named until it has the server's own. The connection read first packets addressed to its own ID or to the client's first one, and so dropped these. The harness for `crates/quic` had hidden it by taking the `Retry`'s ID as the connection's own, which the worker cannot do, since its IDs name slots. curl failed with a protocol error, and the test client timed out. The connection now knows the ID that sent its client away, and the harness uses an ID apart from it like the worker.
- **A field section as long as the settings allow could not arrive.** The longest section and the start of its frame are three bytes more than a stream's window, and the window only moved as content was passed on. The window now also moves when everything that came has been read and the client is near its limit. Found while writing the test for the longest section.
- **The rest were the tests' faults**: a client written here that sends past its window when the proxy's does not let it, a clock that the test pipe moved on while a test read from it, and two counts of what a worker of 16 slots has room for.

### Evidence

- 51 tests in [`tests/test_h3_proxy.py`](../tests/test_h3_proxy.py), against the proxy on a real UDP socket with a backend behind it. Requests and bodies of every framing in both directions up to 300 KB. 120 streams at once, and 300 requests on a connection whose first limit is 128. Every refusal, reset and connection error of the earlier stages again, now with backends that fail in each way. Both windows in both directions, for content of a known length and of none. A full worker, `keepalive_requests`, a client that pings and asks for nothing, one that gives up more streams than it may, `Retry` under pressure with each wrong token, a handshake pool that fills and comes back. Idle and keep-alive, late heads and bodies, a silent backend, `SIGTERM`. Version negotiation, packets from another address, 300 datagrams of noise, two workers, and loss, repetition and reordering of a tenth of the datagrams each way.
- A connection of streams at random, 60 times, after which the worker must have room for exactly as many requests as before. Six more seeds of 150 connections each, and twelve seeds of loss, passed.
- curl 8.14 with `--http3-only`, on the builder only: 3 MB down, 900 KB up three ways, `HEAD`, several requests on one connection, and a request that is sent away with `Retry` first.
- `tests/test_quic.py` has the keep-alive and the `Retry` ID. The whole suite is 504 tests and passes on the unproved build in 284 s. The hosted job proves the build and runs the suite on the checked executable, without the two tests that need curl's HTTP/3.

### Known gaps

- Nothing has measured it properly. The benchmark has no HTTP/3 client yet. A first reading with curl, which does half the work on the builder's same two cores: one stream over loopback moves 50 MB/s down and 41 MB/s up, where cleartext HTTP/1.1 through the same proxy to the same origin moves 900 MB/s down and 146 MB/s up.
- Only curl has been tried, and the hosted job's curl has no HTTP/3, so there only the clients written here run.
- One stream is slow over a long path: 32 KiB on its way at once, a 16 KiB window for uploads, and bytes that come out of order are not kept.
- A client whose address changes loses its connection, and a NAT that forgets a quiet client does that to it. There is no stateless reset to tell it so.
- A full worker lets a client wait where `H3_REQUEST_REJECTED` would let it try elsewhere.
- Each worker has a socket of its own and the kernel shares datagrams out by the client's address. Nothing steers by connection ID.
- Finding a stream walks its connection's streams, 128 at most.


## 2026-12-19 · HTTP/3 measured against nginx

### What was built

[`tools/h3bench.py`](../tools/h3bench.py) runs ratgnix and nginx 1.30.9 as HTTP/3 proxies in turn, one worker each, on loopback, in front of the same nginx origin, with curl 8.14 as the client. curl is the only HTTP/3 client the builder has. Its QUIC is OpenSSL 3.5's and its HTTP/3 is nghttp3.

This is not W4 as it was [declared before measuring](#before-measuring). W4 is 16 connections of 32 streams each from `h2load`, with a 99th-percentile latency, on cores of its own. The builder cannot build `h2load` and has two cores for everything. What follows is what curl can do there, and W4 stands unmeasured.

There are seven workloads, each run five times with the median reported:

- one download and one upload of 256 MiB;
- 256 downloads of 1 MiB on one connection, four at a time and sixteen at a time;
- 5,000 requests for 1 KiB on one connection, 64 at a time and one at a time;
- 1,000 connections that carry one request each, 32 at a time.

nginx is run four ways, because it differs from ratgnix in two things that say nothing about how either is written. ratgnix has one cipher suite, ChaCha20-Poly1305, and passes bodies on as they arrive. nginx and curl prefer AES-256-GCM, and nginx buffers. The rows are:

- **nginx unbuffered, same suite**: ratgnix's suite and no buffering, which is the like-for-like row;
- **nginx, same suite**: ratgnix's suite and nginx's default buffering;
- **nginx, its suite**: what nginx does when left alone;
- **nginx, its suite, quic_gso**: the same with `quic_gso on`, which hands the kernel many datagrams in one call.

At startup the tool checks that each row is on the suite it claims: a client that offers only AES-256-GCM must be refused by the first two and served by the last two. A run counts only if every transfer in it was HTTP/3, was answered 200, carried exactly the bytes expected and used as many connections as the workload says.

### What the benchmark found before any number

- **A rate here is the whole machine's.** Client, proxy and origin share two cores. On a download curl spends about as much processor time as the proxy and the two fill both cores. On small requests curl spends about four times what the proxy does. So a rate is what this one client got on this machine, and not what a proxy can carry. The figure that compares two proxies is the proxy's own processor time for each GiB, request or connection, read from `/proc`.
- **curl slows down against nginx as a connection ages.** Its own processor time for a request was 296 µs over 5,000 requests on one connection to nginx, 530 µs over 20,000 and 1,125 µs over 40,000. Against ratgnix it was about 200 µs at every length. The workloads make 5,000 requests so that this does not decide a row. The cause was not looked for.
- **An origin that answers before it has read an upload measures nothing.** ratgnix passes the early answer on and curl stops sending, and unbuffered nginx gives curl an error. The origin now reads every upload to its end.
- **Sixteen downloads at once lose datagrams, and then curl and nginx can stop.** The machine's socket buffers are left as they are. In that workload the kernel threw datagrams away for want of room: by the thousand at curl's socket when it faced nginx and at nginx's own in some rows, a few dozen at curl's when it faced ratgnix, and none at ratgnix's. The counts are below. After such loss some transfers never finished: unbuffered nginx reset three or four of 256 streams when its 60 s `send_timeout` ran out, and one buffered run sat for eleven minutes with curl in `poll` and nginx idle. Which of the two is at fault was not determined. The first such run was taken for ratgnix's, until the stuck client's socket was matched to nginx's port in `/proc`. The tool now gives every transfer 30 seconds, counts a run with a stalled transfer as failed, and counts the datagrams dropped at each socket.
- **One request at a time, curl sometimes waits a second against ratgnix.** The rate for that workload swung between 843 and 2,937 requests a second from round to round against ratgnix, and stayed near 2,000 against nginx. A build of ratgnix that logs every datagram with its time, over 20,000 requests, showed the proxy answering in 92 µs at the median, 375 µs at the 99th percentile and 5.3 ms at worst, from the request's datagram in to the response's out. curl sends an acknowledgment by itself after every second response. About once in 2,500 of those its next request comes 1.001 to 1.006 s later, which is curl's own 1,000 ms `poll` timeout, and nothing is owed to it meanwhile: the proxy has sent everything, and its connection to the backend was reused with nothing on it sent twice. Against nginx there were no such waits. So the wait is in the client, and something in how ratgnix's packets are spaced brings it on. What that is was not found. The tool now reports the median time to the first byte and counts the transfers that waited more than half a second, since the rate of that workload says more about the client than about the proxy.
- **The first reading does not stand.** The entry before this one gave 50 MB/s down and 41 MB/s up for one stream. The same download now reads 156 MiB/s when the builder starts out idle and 46 MiB/s when other jobs fill its two cores, which is likely what the first reading caught.

### Measured

The builder is a virtual machine with two cores of an i5-12600H and Linux 7.0, shared with other jobs. Everything is on loopback with the kernel's default socket buffers. `worker_processes 1` and `worker_connections 4096` for both proxies.

There were two runs of five rounds. The first began with the builder idle and ended with other jobs on it, on the build of `8dc5b46`. The second ran while other jobs filled both cores throughout, on the build of `f8bd289`, which is the same proxy with four faults fixed. Rates in the second run are a third to two thirds of the first, but for ratgnix with one request at a time, which had no one-second waits in the second run and went from 1,283 to 1,356 a second. The processor time for each unit of work moved by less than a tenth between the runs in 24 of the 35 cells and by 26% at most, so both are given, the first run before the stroke.

Proxy processor time for each GiB, request or connection:

| Workload | ratgnix | nginx unbuffered, same suite | nginx, same suite | nginx, its suite | nginx, its suite, `quic_gso` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Download, one stream, s a GiB | 5.68 / 5.96 | 7.80 / 6.52 | 7.68 / 7.04 | 6.24 / 5.56 | 2.92 / 2.92 |
| Upload, one stream, s a GiB | 6.44 / 6.00 | 17.88 / 15.48 | 9.64 / 9.68 | 8.08 / 8.08 | 8.04 / 8.00 |
| Downloads of 1 MiB, 4 at a time, s a GiB | 6.16 / 6.08 | 6.60 / 6.68 | 7.44 / 7.28 | 5.96 / 5.84 | 3.40 / 3.36 |
| Downloads of 1 MiB, 16 at a time, s a GiB | 8.60 / 8.40 | 7.44 / 6.56 | 8.04 / 7.08 | 5.92 / 5.76 | 3.32 / 3.24 |
| Requests for 1 KiB, 64 at a time, µs each | 48 / 38 | 66 / 58 | 68 / 56 | 66 / 56 | 68 / 50 |
| Requests for 1 KiB, one at a time, µs each | 66 / 64 | 92 / 94 | 92 / 98 | 92 / 94 | 92 / 92 |
| A connection for each request, µs each | 530 / 470 | 920 / 940 | 920 / 940 | 1,000 / 960 | 980 / 980 |

About half of either proxy's time is inside the kernel on the first six workloads: 37% to 59% of ratgnix's and 44% to 66% of nginx's. A connection with its handshake is mostly outside it: 26% for ratgnix and 11% to 18% for nginx.

The rate curl got in the first run, which is the one that started on an idle machine:

| Workload | ratgnix | nginx unbuffered, same suite | nginx, same suite | nginx, its suite | nginx, its suite, `quic_gso` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Download, one stream, MiB/s | 156 | 126 | 124 | 139 | 223 |
| Upload, one stream, MiB/s | 42 | 26 | 45 | 57 | 57 |
| Downloads of 1 MiB, 4 at a time, MiB/s | 75 | 68 | 63 | 79 | 121 |
| Downloads of 1 MiB, 16 at a time, MiB/s | 52 | 58 | 60 | 76 | 116 |
| Requests for 1 KiB, 64 at a time, a second | 3,396 | 2,250 | 2,616 | 2,674 | 2,734 |
| Requests for 1 KiB, one at a time, a second | 1,283 | 2,027 | 1,993 | 2,092 | 1,940 |
| A connection for each request, a second | 469 | 529 | 484 | 346 | 487 |

curl's own processor time in the same run, since a proxy can make the same client work harder:

| Workload | ratgnix | nginx unbuffered, same suite | nginx, same suite | nginx, its suite | nginx, its suite, `quic_gso` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Download, one stream, s a GiB | 6.11 | 7.86 | 7.25 | 5.75 | 3.87 |
| Upload, one stream, s a GiB | 14.42 | 17.74 | 10.25 | 8.60 | 8.49 |
| Downloads of 1 MiB, 4 at a time, s a GiB | 7.20 | 7.88 | 8.40 | 6.74 | 4.55 |
| Downloads of 1 MiB, 16 at a time, s a GiB | 11.94 | 11.92 | 10.10 | 7.73 | 4.75 |
| Requests for 1 KiB, 64 at a time, µs each | 197 | 300 | 290 | 290 | 289 |
| Requests for 1 KiB, one at a time, µs each | 241 | 350 | 343 | 338 | 342 |
| A connection for each request, µs each | 1,722 | 1,791 | 1,782 | 1,845 | 1,843 |

- **Runs that failed.** One of 175 in the first run: unbuffered nginx with sixteen downloads at once, where a transfer stopped at 924,170 of 1,048,576 bytes and ran into the 30 s limit. None in the second.
- **Datagrams the kernel dropped.** At ratgnix's socket, none in either run. At nginx's, in the first run, 3,649, 5, 851 and 0 in its four rows with sixteen downloads at once, and 2 to 63 with a connection for each request, and none in the second run. At curl's socket, with four and sixteen downloads at once, 52 to 64 when it faced ratgnix and 1,196 to 5,960 when it faced nginx.
- **Time to the first byte**, by curl's clock, in the second run. One request at a time, the median was 177 µs through ratgnix and 326 to 352 µs through nginx. With 64 at a time it was 7.7 ms and 9.8 to 14 ms. No request waited half a second in that run. The one-second waits of the earlier runs did not come back under load.
- **Resident memory at its largest.** ratgnix 112 MiB and 100 MiB in the two runs. nginx 55 to 59 MiB and 49 to 55 MiB, and 18 to 19 MiB when it only carries single streams or small requests.

### What this says and does not say

- **Small requests and new connections cost ratgnix less.** A request costs it a quarter to a third less processor time than any nginx row, and a connection with its handshake about half. Both hold in both runs.
- **An upload costs ratgnix less and its client more.** ratgnix spends 6.0 to 6.4 s on a GiB where nginx spends 8.0 at best. curl spends 14.4 s against ratgnix and 8.5 to 10.3 s against buffering nginx, and gets 42 MiB/s where nginx with its own suite gives it 57. ratgnix's window for an upload is 16 KiB, so the client is told to go on, and has to hear it, far more often.
- **One download costs about what nginx's does, and twice what nginx with `quic_gso` does.** ratgnix is 9% to 27% under nginx on the same suite, level with nginx on its own suite, and at 5.7 to 6.0 s a GiB against 2.9 for nginx with `quic_gso`. ratgnix makes one system call for each datagram in either direction.
- **Many streams at once cost ratgnix more.** From four downloads at a time to sixteen its cost for a GiB goes from 6.1 to 8.5 s, and nginx's hardly moves. At sixteen it is the dearest row in both runs, and no row makes the client work harder. A stream has 32 KiB on its way at most, so sixteen of them are sixteen small bursts, and finding a stream walks its connection's streams. Which of these it is has not been measured.
- **ratgnix holds twice the memory.** Every table for every connection it could ever have is written at startup. nginx's memory grows with use.
- **None of this is a capacity, and none of it is W4.** No rate above is a proxy's limit. Nothing here has more than 32 connections at once, a round trip longer than loopback's, a lost datagram that the kernel did not drop for want of room, more than one worker, or a latency percentile. The target declared for W4 is a higher request rate than nginx and a 99th percentile no worse, and this says nothing of either. What it does say is where the processor time goes on one core, and there a download through `quic_gso` and sixteen streams at once go to nginx.

### Evidence

- The tables above are the figures `tools/h3bench.py` printed for the two runs, turned so that the proxies stand side by side.
- The first run took 10 minutes and the second 20. Before them: single runs of each workload to find the faults in the method listed above, a run of seven rounds of the one-at-a-time workload, and four runs of 5,000 requests through a build that logs each datagram, which is not kept.
- The proxy measured in the second run was built without proofs from the same source that the hosted job proved and ran 508 tests against, seven of them skipped there. On the builder one of the 508 failed once, under load, for a race in the test itself, and passed fifteen times of fifteen after.

### Known gaps

- W4 is not measured. That needs `h2load`, which wants libraries the builder lacks, and a machine with cores for a client, a proxy and an origin each. Until then there are no latency percentiles and nothing about many connections at once.
- curl's one-second waits against ratgnix are not explained. They are the client's timer, they came once in a few thousand requests when the machine was quiet and not at all when it was busy, and they came against ratgnix only.
- Whose fault the stalls between curl and nginx after loss are was not determined.
- ratgnix makes a system call for each datagram. `sendmmsg`, `recvmmsg` and segmentation offload are not used, and that is where nginx with `quic_gso` is twice as cheap on a download.
- The 16 KiB upload window and the 32 KiB a stream may have on its way were chosen for memory, and the upload and sixteen-stream rows are what they cost on loopback. On a path with a real round trip they will cost more.
- Memory is written at startup and not as it is used. That fails early when there is not enough, and it is why an idle ratgnix is larger than a busy nginx. Whether to keep it is a decision that has not been made.
- The hosted job cannot run this benchmark: its curl has no HTTP/3.

## 2026-12-19 · A review of TLS, QUIC and HTTP/3, checked

### What was done

The second agent reviewed `main` at `8dc5b46` and listed fourteen faults as serious: five where the worker joins the protocols, five in `crates/quic`, one in `crates/tls` and three in HTTP/1 and health marking. Each of the first eleven was read against the code before anything was changed, and where a fault could be reached from outside, a test was written that fails on the old code.

### What held up and was fixed

- **A stream could forget bytes it still owed.** A stream's account of what it sent keeps eight runs of lost bytes. When an acknowledgment fell inside a run and there was no room for the two runs that leaves, the upper one was dropped. Bytes that no packet in flight carried were then never sent again, and the stream stopped for good. The run is now left whole, which sends some bytes twice. Runs joined for want of room could also hold bytes below the base, which the worker has let go of and cannot send, and those are now cut away as the base moves. This needs more than eight gaps at once and so a path that loses a good deal, which loopback never does.
- **An early answer waited behind a body nobody wanted.** An HTTP/2 connection stops reading while a frame of a request body waits for room in its stream. If the backend then answered and the stream went on to flush the answer, nothing told the connection to read on, so the `WINDOW_UPDATE` that a large answer needs was never read, and the answer waited for `send_timeout`. The stream now lets its connection read on when it gives the backend up. A backend that answers, keeps its connection and reads no more held the connection the same way: it is now given up as soon as a frame waits on it. Both hold only for an answer the proxy has read to its end, which is one it can hold: 32 KiB and what the client's window lets through. A larger one is still open, below.
- **Bytes of a ClientHello could be replaced.** A `CRYPTO` frame that brought again a place that had already come overwrote it. First packets are under keys that anyone who sees them can make. What came first is now kept.
- **A handshake that failed late left half a record.** If the rest of a TLS flight could not be made, the start of a protected record stayed in front of the alert. Nothing outside reaches that, so there is no test for it.

### What did not hold up, or is rated lower

- **A Retry token is not signed over the address without the port.** It is signed over the whole socket address. A test now takes one client's token to another port and is sent away. That no table of used tokens is needed follows from this by reasoning, not by test: the same token from the same address and port finds the same handshake.
- **Forged first packets that push the packet-number floor up, and a probe that counts its two oldest packets as lost.** Anyone who can forge a first packet can end the handshake with a `CONNECTION_CLOSE`, which QUIC does not defend against, so the first adds nothing. The second is a simplification that costs a spurious retransmission at each probe.
- **Key updates.** A packet that opens under the next keys is the peer's, since nothing else has them. Packets of the phase before that arrive late are dropped and counted as forgeries, which is harsher than it need be and no more.
- **Two connections of 128 streams fill a worker of 512.** They do. A stream is a slot, as the design says, and nginx spends a connection on each proxied stream too. It is a limit to size against and not a fault.

### What held up and is open

- **Memory is written at startup**, about 30 KiB for each QUIC connection there could be. The benchmark above shows what that costs. Whether to write it only as it is used is undecided.
- **`http2` is taken from a listener's first server**, where nginx takes it from the server the handshake names. Changing it changes what a worker reserves, which belongs with the startup checks.
- **Before a client has acknowledged the proxy's settings it may send a stream 65,535 bytes**, twice what a stream holds. A frame that does not fit holds the connection's reading until the backend takes the body or a timer ends the wait. It takes a backend whose socket has no room for the 33 KiB over, which in practice is one that is still being connected to, and after the acknowledgment a frame always fits.
- **An early answer too large to hold still waits behind a held frame.** With 200,000 bytes in place of 5,000, both tests above time out: the proxy cannot read the answer to its end while the client's window is shut, the update that opens the window is behind the frame, and so the stream waits for `send_timeout` and the client's other streams with it. The client can only do this to its own connection, and only before it has acknowledged settings. Reading control frames past a held frame, or room for 65,535 bytes in a stream until then, would end it. Neither is done.
- **A backend that answers early and reads no more, while its client stays inside its window, has not been tried.** Before the second change above, such a backend with a frame waiting on it ran into `proxy_send_timeout`, and the stream was then reset with 1,000 of 5,000 bytes delivered though the proxy had the rest. With the change the answer arrives whole at once. Where no frame waits, the timer still ends the exchange, and what the client has by then was not looked at.
- The three faults in HTTP/1 and health marking, and the review's longer list of lesser ones, have not been gone through here.

### Evidence

- `quiccheck sends` drives a stream's account from a script. `Codec.test_what_a_stream_sent_is_all_acknowledged_in_the_end` runs 151 scripts beside an account of its own: every byte must go until it is acknowledged, and none below the base may go again. On the old code a stream stops at 17,661 of 40,624 bytes.
- `Faults.test_an_early_answer_while_the_body_is_held_back` and `test_an_early_answer_from_a_backend_that_keeps_its_connection` in `tests/test_h2_proxy.py` hold a frame back the way a client can before it acknowledges settings. Each timed out on the code before its fix.
- `Served.test_bytes_of_a_hello_that_come_again_change_nothing` failed on the old code with a decode error.
- `Limits.test_handshakes_under_pressure` has the token from another port. It passed before any change, which is the point.
- `Served.test_more_gaps_than_are_remembered` loses every other packet of a flight through the whole server. It passed before the fix too, and is kept for what it covers.

### Two of the lesser ones

- **A client that says it speaks HTTP/2 only after the proxy was told to stop** was served until `worker_shutdown_timeout`: it had not been a connection of that kind when the others were told to go. It is now told as its preface is read, and takes no stream. `Limits.test_a_preface_that_comes_as_the_proxy_stops` got no `GOAWAY` on the code before.
- **An empty datagram ended a worker's turn at its socket**, and the datagrams behind it waited for the next turn. Anyone can send one. It is now stepped over. Nothing was lost before, only slowed, so no test tells the two apart: `Datagrams.test_what_is_not_a_client_s_first_datagram` already had an empty datagram among its others.
- Looked at and left as they are:
  - A datagram the kernel would not take is counted as sent and then as lost, as if the path had dropped it.
  - A certificate chain of more than about 2.6 KiB waits for the client's next packet, since a server may send three times what it has received before it knows the address. Clients send again.
  - Bytes of datagrams that do not open still count towards that limit. RFC 9000, section 8.1, says they must.
  - A client that leaves a stream number out and never uses it stops being heard 256 streams later, where RFC 9000 has the lower streams count as opened. No client tried here does that.

## 2026-12-19 · All five protocol crates proved `#![never_panics]`, parity fixes, and CI benchmarks

### What was proved and fixed

- **All five library crates prove `#![never_panics]`** (`crates/http`, `crates/h2`, `crates/h3`, `crates/tls`, `crates/quic`), verified with Bazel, the verdict gate, the full test suite, and `tools/check_proof_faults.py` (run `50518723375` passed on `ee04e80` in 9m36s).
  - Proof support files added in `crates/h2/proofs/Invariants.antt`, `crates/h3/proofs/Lib.antt`, `crates/h3/proofs/Invariants.antt`, and `crates/quic/proofs/Lib.antt`, along with explicit bounds/overflow guards across `h2`, `h3`, `tls`, and `quic`.
- **Correctness, security, and parity fixes:**
  - Per-vhost TLS `http2 on/off`; `return 301/302/303/307/308 URL` emits a validated `Location` header (checked against H2's `HEAD_BLOCK`); `303`/`307`/`308` reason phrases; `204`/`205`/`304` omit `Content-Type` and deduplicate overridden `Content-Type`; `status >= 200` guards.
  - `h2`: `frame::setting` overflow guard, `Table::insert` room guard, non-banking `noise` leaky bucket, closed-stream `RST_STREAM` counted under `h2_misuse`, locally refused streams excluded from `completed` reset credits.
  - `h3`: `control::SETTINGS` limit `16 -> 64`, `Decoder::take` overflow/length checks, `frame::open` rejects `kind >= 64`, `qpack::put_status` rejects `101`/`> 599`, `request::scratch` `saturating_add`, `GOAWAY` emitted in `quic_opened` if `quic_stop` fired mid-handshake (and connection failed instead of silently dropping if `WORDS` overflows).
  - `tls`: `hello` requires `pre_shared_key` (ext 41) when `early_data` (ext 42) is present; `flight` validates `ClientHello2` (`self.retried`, rejects `early_data`, checks transport/ALPN/session length); `identity` parses X.509 `SubjectPublicKeyInfo` instead of substring matching, validates trailing elements in SEC1/PKCS#8, rejects trailing non-whitespace in `chain()`, caps `CHAIN` at `16384 - FLIGHT - 8`; `server` adds alert-length checks and clears read/write keys on failure/end.
  - `quic`: `conn` handles `idle == 0`, clamps `take()` and `streams_limit`, `stream::Recv::abandon` bounds, `ranges`/`packet`/`recovery`/`shake` guards.
- **Performance changes kept:**
  - P-256 specialized `FIELD.invert` (12 muls vs 159), `ORDER.invert` (`x32` + 4-bit fixed window), precomputed `B3`, complete mixed addition `add_mixed`, precomputed `Key::private_mont`, precomputed `DERIVED_EMPTY`, 64-byte stack fast path in `expand_label`.
  - 8-way Poly1305 (`r^1..r^8`).
  - `http3`: lazy `PACKETS = 512`, `WAKE_ROOM = 8192` ACK wakeup batching, accurate `conn.writable`, single `quic_wants` pass, branch-based `Sent::slot`, `stream::Send::peek` avoiding duplicate `next()` calls, 4-byte `last_stream` MRU cache in `h3_find`, O(1) idle exits in `quic_wait()` and `worker::sweep()`, direct `remote_text`, skipping duplicate `request::parse` on first `connect()`.
- **Performance change reverted after measurement:**
  - Stitched 512-byte `chacha20::wide` + `Poly1305` inside `aead::seal()` regressed `chacha20` (`2,976 -> 2,862 MiB/s`) and `seal` (`1,583 -> 1,565 MiB/s`) on `ubuntu-24.04` because 16 KiB already fits in L1D while 32 chunked `mac.update()` calls added overhead. Reverted while keeping 8-way Poly1305.

### Measured on `ubuntu-24.04` AVX2 (`nginx 1.24.0`, `OpenSSL 3.0.13`, disposable runner)

- **ECDSA P-256 `ecdsa::sign` (identical 1,000-round signature verified, run `50519953112`):** `453e408` **55.3 µs/sign** → `ee04e80` **47.5 µs/sign** (−14.1%; OpenSSL 3.0.13 asm: 18.8 µs/sign).
- **TLS 1.3 full handshakes (`tools/tlsbench.py`, 3 rounds, 128 MiB, run `50519953112`):** `ratgnix` `453e408` `1,390 hs/s, 186 µs` → `ee04e80` **1,394 hs/s, 180 µs** proxy CPU/hs, vs `nginx` `1,344 hs/s, 237 µs` (same suite) / `1,322 hs/s, 242 µs` (its suite) (−24% to −26% CPU).
- **TLS 1.3 128 MiB download (run `50519953112`):** `ratgnix` `803 MiB/s, 1.28 s/GiB` vs `nginx unbuffered, same suite` `519 MiB/s, 1.92 s/GiB` (−33% CPU) and `nginx unbuffered, its suite` `648 MiB/s, 1.52 s/GiB`; buffered `nginx` is faster (`1,056 / 1,406 MiB/s`, `0.96 / 0.72 s/GiB`).
- **Crypto primitives, 16 KiB, unstitched `seal` + 8-way Poly1305 (run `50520636230`):**

| Primitive | `453e408` MiB/s | `11c8a84` MiB/s |
| --- | ---: | ---: |
| `chacha20` | 2,941 | 2,952 |
| `poly1305` | 3,471 | 3,693 (+6.4%) |
| `seal` | 1,577 | 1,609 (+2.0%) |
| `open` | 1,559 | 1,604 (+2.9%) |
| `sha256` | 323 | 304 |

- **HTTP/1.1 (`tools/bench.py`, 3 rounds × 3 s, run `50520636230`):**

| Workload | Through | Requests/s | p50 ms | p99 ms | Proxy CPU µs/req | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| W1 keep-alive, 1 KiB | ratgnix (`11c8a84`) | 110,047 | 0.57 | 0.75 | 9.1 | 43 |
| W1 keep-alive, 1 KiB | nginx / unbuffered | 88,488 / 90,932 | 0.69 / 0.68 | 0.87 / 0.86 | 11.3 / 11.0 | 12 |
| W2 one req/conn, 1 KiB | ratgnix (`11c8a84`) | 41,638 | 1.54 | 1.76 | 21.8 | 43 |
| W2 one req/conn, 1 KiB | nginx / unbuffered | 41,564 / 42,607 | 1.57 / 1.52 | 1.75 / 1.74 | 21.7 / 21.4 | 12 |
| W5 download, 1 MiB | ratgnix (`11c8a84`) | 2,402 | 26.11 | 38.49 | 416.9 | 43 |
| W5 download, 1 MiB | nginx / unbuffered | 1,411 / 834 | 47.80 / 83.31 | 65.78 / 90.67 | 709.6 / 1,197.8 | 12 |

### Open gaps

- **Root crate `#![never_panics]` (`P2` on `main`):** enabling `#![never_panics]` on `src/main.rt` (run `50520604003`) surfaced unproved obligations across ~100+ functions in `main`, `config`, `balance`, `idle`, `worker`, `worker/http2`, `worker/http3`, and `worker/secure` (including `std::env::args().skip(1)` and unchecked `self.conns`/`self.sessions`/`self.quic.links` indexing). Reverted for now; `docs/properties.md` marks `P2` as partial.
- **Full specification proofs (`P3–P15`):** counting-allocator proof (`P3`), AnTT protocol/crypto functional specs beyond existing contracts (`P4–P14`), and timeout liveness (`P15`) remain open.
- **HTTP/3 re-benchmark:** `ubuntu-24.04`'s `curl 8.5.0` has no HTTP/3 support; Rattle's stdlib lacks `sendmmsg`, `recvmmsg`, and `quic_gso`, so buffered/GSO nginx remains faster on bulk HTTP/3 downloads.
- **HTTP/1.1 W5 upload on CI:** packaged `nginx 1.24.0` failed with `open() "/var/lib/nginx/body/..." failed (13: Permission denied)` under the unprivileged runner.
- **Other known limits:** pre-allocated startup pools hold higher RSS than nginx (43 vs 12 MiB on HTTP/1.1; 100–112 vs 18–59 MiB in prior HTTP/3 runs); buffered nginx leads TLS 1.3 downloads (1,056–1,406 vs 803 MiB/s); OpenSSL asm P-256 signing is faster (18.8 vs 47.5 µs); pre-ACK early HTTP/2 answers larger than `send_window` remain open; no constant-time/side-channel claim; preview Rattle compiler and machine model remain unaudited.

## 2026-12-19 · Root crate `#[never_panics]`, ECDSA 5-bit signed table, and HTTP/1.1 W5 upload

### What was proved and changed

- **Root crate `src/` bounds/overflow guards and `#[never_panics]` (`5cd94b9`, CI run `50526388247`, green in 8m57s):**
  - Added explicit bounds checks, overflow-safe arithmetic, and post-call re-checks across `src/main.rt`, `src/balance.rt`, `src/idle.rt`, `src/config.rt`, `src/worker.rt`, `src/worker/http2.rt`, `src/worker/http3.rt`, and `src/worker/secure.rt`, replaced derived `Transport` equality with `#[never_panics]` helpers, and replaced `.any`/`.position` closures in `config::parse`/`server` with plain loops.
  - Under crate-level `#![never_panics]` (run `50525118980`), all local obligations in `src/` discharged; only 5 functions remained unproved due to 4 `@rattle//library/std` preconditions: `main` (`env::Args::next`, non-UTF-8 argv), `serve` (`thread::Builder::spawn`, `thread::JoinHandle::join`), and `balance::{Health::responded, Health::finish, pick}` (`sync::Mutex::lock`).
  - Replaced crate-level `#![never_panics]` with explicit `#[never_panics]` annotations on all **224/282** root functions that do not transitively call those 4 stdlib APIs (`212` `#[never_panics]`, `12` `#[total]`: `config` 32/32, `idle` 7/7, `sys` 29/29, `worker/secure` 12/12, `balance` 6/9, `main` 5/7, `worker` 54/70, `worker/http2` 29/48, `worker/http3` 50/68). All 511 tests passed (`OK, skipped=7`), the verdict gate passed, and all 9 deliberate proof faults were rejected.
- **`crates/tls` ECDSA/P-256 speedup (`4d8ef4c`):**
  - Deferred RFC 6979's two "next candidate" HMAC-SHA256 calls in `crates/tls/src/ecdsa.rt` into a `retry()` helper called only when a candidate nonce is rejected.
  - Switched `crates/tls/src/p256.rt`'s fixed base-point table from 4-bit unsigned (`WINDOWS = 64, EACH = 15`, 60 KiB) to branchless 5-bit signed (`WINDOWS = 52, EACH = 16`, 52 KiB), cutting `add_mixed` calls from 64 to 52 and table-scan entries from 960 to 832.
- **Benchmark harness fix (`tools/bench.py`):**
  - Created per-prefix `body/` directories and injected `client_body_temp_path` solely for nginx proxy configs (not `ratgnix`'s config), fixing `Permission denied` on `/var/lib/nginx/body/` for W5 upload.

### Measured on `ubuntu-24.04` AVX2 (`nginx/1.24.0`, `OpenSSL 3.0.13`, disposable run `50527484549`)

This runner was slower overall than run `50520636230` (baseline `chacha20` `2,751` vs `2,952 MiB/s`), so all comparisons below are same-runner head-to-head.

- **ECDSA P-256 `ecdsa::sign` (identical 1,000-round signature verified):** `0b37fae` **56.2 µs/sign** → `4d8ef4c` **48.0 µs/sign** (−14.6%; OpenSSL 3.0.13 asm: `52,404.4 sign/s`).
- **TLS 1.3 full handshakes (`tools/tlsbench.py`, 3 rounds, 128 MiB):** `0b37fae` `1,115 hs/s, 236 µs` → `4d8ef4c` **1,128 hs/s, 228 µs** proxy CPU/hs, vs `nginx` `1,090 / 297 µs` (same suite, −23.2% CPU) and `1,060 / 314 µs` (its suite, −27.4% CPU).
- **TLS 1.3 128 MiB download:** `ratgnix` (`4d8ef4c`) **529 MiB/s, 1.92 s/GiB**, vs `nginx unbuffered, same suite` `307 MiB/s, 3.28 s/GiB` (−41.5% CPU) and `nginx unbuffered, its suite` `360 MiB/s, 2.88 s/GiB` (−33.3% CPU); buffered `nginx` is faster (`688 / 841 MiB/s`, `1.52 / 1.20 s/GiB`).
- **TLS unit tests on `4d8ef4c`:** `Ran 121 tests in 55.120s — OK`.
- **HTTP/1.1 (`tools/bench.py`, 3 rounds × 3 s, 0 failures):**

| Workload | Through | Requests/s | p50 ms | p99 ms | Proxy CPU µs/req | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| W1 keep-alive, 1 KiB | ratgnix (`4d8ef4c`) | 54,540 | 1.11 | 1.47 | 17.4 | 43 |
| W1 keep-alive, 1 KiB | nginx / unbuffered | 54,362 / 56,001 | 1.11 / 1.09 | 1.78 / 1.67 | 18.4 / 17.8 | 12 |
| W2 one req/conn, 1 KiB | ratgnix (`4d8ef4c`) | 22,371 | 2.80 | 3.96 | 43.8 | 43 |
| W2 one req/conn, 1 KiB | nginx / unbuffered | 16,481 / 16,464 | 3.96 / 3.96 | 4.29 / 4.28 | 47.7 / 49.6 | 12 |
| W5 download, 1 MiB | ratgnix (`4d8ef4c`) | 1,642 | 38.84 | 53.34 | 607.8 | 43 |
| W5 download, 1 MiB | nginx / unbuffered | 749 / 413 | 85.55 / 154.83 | 133.37 / 171.25 | 1,330.1 / 2,421.9 | 12 |
| W5 upload, 1 MiB | ratgnix (`4d8ef4c`) | 1,303 | 46.94 | 66.42 | 649.2 | 43 |
| W5 upload, 1 MiB | nginx / unbuffered | 490 / 802 | 122.17 / 63.92 | 245.71 / 157.25 | 2,015.8 / 1,238.2 | 12 |

### Remaining open gaps

- **58 root `src/` functions not marked `#[never_panics]`:** `main`, `serve`, `balance::{responded,finish,pick}`, and their 53 transitive callers in `worker`/`http2`/`http3` depend on opaque `@rattle//library/std` preconditions for `env::Args::next`, `thread::Builder::spawn`, `thread::JoinHandle::join`, and `sync::Mutex::lock`.
- **Full specification proofs (`P3–P15`):** counting-allocator proof (`P3`), AnTT protocol/crypto functional specs beyond existing contracts (`P4–P14`), and timeout liveness (`P15`) remain open.
- **HTTP/3 re-benchmark & batching:** `ubuntu-24.04`'s `curl 8.5.0` has no HTTP/3 support; Rattle's stdlib lacks `sendmmsg`, `recvmmsg`, and `quic_gso`.
- **Other known limits:** pre-allocated startup pools hold higher RSS than nginx (43 vs 12 MiB on HTTP/1.1; 100–112 vs 18–59 MiB in prior HTTP/3 runs); buffered nginx leads TLS 1.3 downloads due to OpenSSL asm + buffering; OpenSSL asm P-256 signing remains faster than pure-Rattle P-256; pre-ACK early HTTP/2 answers larger than `send_window` remain open; no constant-time/side-channel claim; preview Rattle compiler and machine model remain unaudited.

## 2026-12-19 · Zero-copy TLS `seal_into` and 2-record outgoing coalescing

### What changed

- **Zero-copy TLS 1.3 record sealing (`f750b5e`):**
  - Added `chacha20::apply_tail_to` (reading `src` directly into `dst` and encrypting the record content-type byte in the same pass, sharing `blocks()` with `wide()`), `aead::seal_to`, `record::Direction::seal_into`, and `server::Session::{receive_open, send_into, alert_into}`.
  - Added `Secure::sealed_len` in `src/worker/secure.rt` so `sealed` stays permanently sized to `SEALED` instead of clearing/pushing per record, and used 64-byte stack buffers (`server::REPLY`) for open-connection `KeyUpdate` replies and alerts.
- **2-record outgoing TLS coalescing (`c0ecb34`, test update `2356243`):**
  - Raised `Secure::sealed` from `RAW = 16896` to `SEALED = 32896` (keeping `raw` at `16896`), matching `BUFFER = 32768` so `tls_flush` seals up to two full 16 KiB records (`32812` bytes) per `sys::write` call while retaining room for `server::REPLY` (`64` bytes). Updated `worker::secure_storage` accordingly.
  - Updated `test_keys_changed_while_nothing_is_read` in `tests/test_tls_proxy.py` for `SEALED = 32896` (verifying HTTP/2 keeps reading when `28716` bytes leave `4180` bytes free, and HTTP/1.1 rotates keys and drains cleanly across an 8 MiB download after two `KeyUpdate(1)` requests).
- **Reverted TLS crypto experiments:**
  - Radix-2^64 Poly1305 (`perf/poly1305-64`, run `50529511746`): passed TLS unit tests but regressed `poly1305` `5,093.4 → 3,859.0 MiB/s` (−24.2%), `seal` `1,860.2 → 1,666.9 MiB/s`, and TLS download `777 → 634 MiB/s`. Reverted.
  - Explicit register rematerialization in `chacha20::blocks` (`perf/chacha20-regs`, run `50530003990`): `chacha20` was flat (`2,976.2 → 2,975.8 MiB/s`, `525.0` vs `525.1 ms`; LLVM already rematerializes `s0..s15`). Reverted.
- **Verification (`proof/tls-coalesce` at `2356243`, CI run `50538455433`, 8m54s):** `Check Rattle proofs` passed with all 6 executables verified, `verdict.json: OK`, `Ran 511 tests in 231.858s — OK (skipped=7)`, and all 9 deliberate proof faults rejected (`can_replay, can_attempt, gap, round_robin, event_at, milliseconds, find_end, impl-Decoder-next, response_body`). `crates/tls` keeps `#![never_panics]` and `src/worker/secure.rt` keeps `12/12` `#[never_panics]`.

### Measured on `ubuntu-24.04` AVX2 (`nginx/1.24.0`, `OpenSSL 3.0.13`, 5 rounds × 128 MiB)

Head-to-head same-runner comparison (disposable run `50535477470`, `tools/tlsbench.py`):

| Variant | `ratgnix` hs/s | `ratgnix` CPU/hs | `ratgnix` download | `ratgnix` CPU/GiB | `nginx unbuf, same suite` | `nginx, same suite` | `nginx, its suite` | `ratgnix, no TLS` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `main` (`36d073f`) | 1,430 | 171 µs | 799 MiB/s | 1.28 s | 530 MiB/s (1.92 s) | 1,093 MiB/s (0.88 s) | 1,485 MiB/s (0.72 s) | 2,629 MiB/s (0.40 s) |
| `seal_into` (`f750b5e`) | 1,415 | 172 µs | 849 MiB/s | 1.20 s | 535 MiB/s (1.92 s) | 1,073 MiB/s (0.96 s) | 1,453 MiB/s (0.72 s) | 2,651 MiB/s (0.40 s) |
| `seal_into` + coalesce (`c0ecb34`) | 1,419 | 174 µs | **890 MiB/s** | **1.12 s** | 517 MiB/s (1.92 s) | 1,074 MiB/s (0.96 s) | 1,469 MiB/s (0.72 s) | 2,595 MiB/s (0.40 s) |

Combined change on TLS 1.3 128 MiB downloads: **+11.4% throughput** (`799 → 890 MiB/s`), **−12.5% proxy CPU/GiB** (`1.28 → 1.12 s/GiB`), **1.72×** faster than `nginx unbuffered, same suite`, and within **160 ms/GiB** of buffered `nginx, same suite` (`0.96 s/GiB`).

*(Separate earlier run `50533890319` confirmed `seal_into` alone on a slightly slower runner: `695 → 718 MiB/s`, `ratgnix / no TLS` `0.296× → 0.319×`, `121/121` TLS tests in `48.564s`.)*

### Remaining open gaps

- **58 root `src/` functions not marked `#[never_panics]`:** `main`, `serve`, `balance::{responded,finish,pick}`, and their 53 transitive callers remain blocked on opaque `@rattle//library/std` preconditions (`env::Args::next`, `thread::Builder::spawn`, `thread::JoinHandle::join`, `sync::Mutex::lock`).
- **Full specification proofs (`P3–P15`):** counting-allocator test (`P3`), AnTT protocol/crypto functional specs beyond existing contracts (`P4–P14`), and timeout liveness (`P15`) remain open.
- **Performance limits tied to runtime/stdlib/asm:** buffered `nginx` still leads TLS 1.3 128 MiB downloads (`1,074 / 1,469` vs `890 MiB/s`, `0.96 / 0.72` vs `1.12 s/GiB`) and OpenSSL asm P-256 signing (`52,404 sign/s` vs pure-Rattle `48.0 µs`); `ubuntu-24.04`'s `curl 8.5.0` lacks HTTP/3 so HTTP/3 cannot be re-benchmarked on CI; Rattle's stdlib lacks `sendmmsg`/`recvmmsg`/`quic_gso`; startup pool/runtime RSS stays higher than nginx (`43` vs `12 MiB` on HTTP/1.1).
- **Other open items:** pre-ACK early HTTP/2 answers larger than `send_window` remain open; no constant-time/side-channel claim; preview Rattle compiler and machine model remain unaudited.

## 2026-12-19 · 4-way AVX2 `u64x4` Poly1305

### What changed

- **4-way AVX2 `u64x4` radix-2^26 Poly1305 (`crates/tls/src/poly1305.rt`, `114b864`):**
  - Replaced the scalar 8-way radix-2^44 inner loop with a 4-way AVX2 `u64x4` radix-2^26 loop (`LONG = 4`, `load26_4`, `mul26_lane_v`, parallelized `carry26_4`, `to26_from_44`, `to44_from_26`), shrank `Poly1305::powers` from 7 to 3 entries, and removed the unused `sum` helper.
  - Lowering fix diagnosed via `objdump -d` across disposable `bench-tmp` runs:
    - Unmasked 8-way `u64x4` (`86669fa`, run `50541910845`, `AMD EPYC 7763`): `318` `vpmuludq`s; `poly1305` `2,517.9 → 1,972.0 MiB/s` (`0.783×`), `ratgnix` `553 → 520 MiB/s`.
    - `M32`-masked `splat` 8-way `u64x4` (`e483e41`, run `50542938242`, `Intel Xeon Platinum 8573C`): `185` `vpmuludq`s; `poly1305` `2,976.6 → 2,563.6 MiB/s` (`0.861×`), `ratgnix` `655 → 609 MiB/s`.
    - `M32`-masked `splat` 4-way `u64x4` (`a1b0fb9`, run `50543951586`, `Intel Xeon 6975P-C`): `81` `vpmuludq`s (`mul26_lane_v` emitted 1 `vpmuludq`/mul with 0 `vpsllq $0x20`, while `mul26_4` emitted 50 `vpmuludq`s + 25 `vpsllq $0x20` and spilled 18 YMMs because masking before `u64x4::splat` lost known-zero upper 32 bits); `poly1305` `3,743.1 → 3,367.6 MiB/s` (`0.900×`), `ratgnix` `887 → 871 MiB/s`.
    - Routing loop multiplies through `mul26_lane_v` (masking both `u64x4` operands to 32 bits as vectors, computing `5 * b` as `((b << 2) + b) & m32`, and parallelizing `carry26_4`) eliminated all `vpsllq $0x20` instructions and dropped `blocks` to **50 `vpmuludq`s** (25 in loop + 25 in lane fold) and `215` `(%rsp)` refs (vs `447` scalar, `407` 8-way).
- **Dropped experiment:** direct TLS record experiment (`perf/tls-direct` `8892efb`, run `50540895803`, `AMD EPYC 9V74`) was flat/noise (`656` vs `672 MiB/s`, `1.52 s/GiB` both; `no TLS` `1,615` vs `1,682 MiB/s`) and was discarded.
- **Verification (`proof/poly1305-simd` at `114b864`, CI run `50546112873`, 8m20s):** `Check Rattle proofs` passed with `verdict.json: OK`, `Ran 511 tests in 227.642s — OK (skipped=7)`, and all 9 deliberate proof faults rejected (`can_replay, can_attempt, gap, round_robin, event_at, milliseconds, find_end, impl-Decoder-next, response_body`). `crates/tls` keeps `#![never_panics]`.

### Measured on `ubuntu-24.04` AVX2 (`tools/tlscheck` `-O3 --whole-program` and `tools/tlsbench.py`, 5 rounds × 128 MiB)

Head-to-head same-runner comparison (disposable run `50544979735`, **`AMD EPYC 9V74 80-Core Processor`**):

| Variant | `blocks` `vpmuludq` / `vpsllq` / `rsp` | `poly1305` | `seal` | `open` *(seal+open)* | `chacha20` | `ratgnix` hs/s (CPU) | `ratgnix` download | `nginx unbuf, same` | `nginx, same` | `nginx, its` | `no TLS` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `main` (`e2d4108`, scalar 8-way 2^44) | 0 / 0 / 447 (1,925 lines) | 2,862.7 MiB/s (545.8 ms) | 1,376.0 MiB/s (567.8 ms) | 687.0 MiB/s *(~1,374 open)* | 2,740.5 MiB/s | 1,111 (230 µs) | 654 MiB/s (1.52 s) | 326 MiB/s (3.12 s) | 731 MiB/s (1.36 s) | 860 MiB/s (1.20 s) | 1,741 MiB/s (0.56 s) |
| **4-way `u64x4` (`772e358`, merged as `114b864`)** | **50 / 0 / 215 (1,307 lines)** | **4,951.0 MiB/s (315.6 ms)** | **1,733.1 MiB/s (450.8 ms)** | **866.2 MiB/s *(~1,732 open)*** | 2,742.4 MiB/s | **1,114 (230 µs)** | **721 MiB/s (1.44 s)** | 330 MiB/s (3.12 s) | 716 MiB/s (1.44 s) | 784 MiB/s (1.28 s) | 1,737 MiB/s (0.56 s) |
| 8-way `u64x4` (`2551ca3`, not merged) | 50 / 0 / 407 (2,012 lines) | 4,517.5 MiB/s (345.9 ms) | 1,673.9 MiB/s (466.7 ms) | 835.8 MiB/s *(~1,672 open)* | 2,742.9 MiB/s | 1,119 (228 µs) | 740 MiB/s (1.36 s) | 329 MiB/s (3.12 s) | 696 MiB/s (1.44 s) | 813 MiB/s (1.20 s) | 1,723 MiB/s (0.64 s) |

On `AMD EPYC 9V74`, 4-way AVX2 `u64x4` gained **+72.9%** on `poly1305` (`−42.2%` CPU time), **+26.0%** on `seal`, **+26.1%** on `open`, and **+10.2%** end-to-end TLS 1.3 download (`2.18×` `nginx unbuffered, same suite`, edging buffered `nginx, same suite` at `721` vs `716 MiB/s` and `1,114 hs/s / 230 µs` vs `1,080 hs/s / 299 µs`). Both `test_tls.py` runs passed (`42/42` each). *(The inline timing script in `50544979735` omitted `tlsbench.py`'s `2×` factor for `open`, which seals before opening; run `50549125291` below uses `tlsbench.py --tlscheck` directly.)*

Post-merge verification and cross-runner measurements on `main` (`9091d6c`):
- **`Check Rattle proofs` on `main` (`9091d6c`, run `50547025632`, 8m27s):** green (`Ran 511 tests in 234.024s — OK (skipped=7)`, all 9 deliberate proof faults rejected, `verdict.json: OK`).
- **`AMD EPYC 9V74` (`50547084906`):** `chacha20 2,739.7`, `poly1305 4,953.7`, `seal 1,730.2`, `sha256 273.2 MiB/s`; `tlsbench`: `ratgnix 1,112 hs/s (228 µs)`, `695 MiB/s (1.44 s)` vs `nginx unbuf, same` `317 (3.20 s)`, `nginx, same` `1,070 (310 µs) / 717 (1.44 s)`, `nginx, its` `1,045 (321 µs) / 848 (1.20 s)`, `no TLS` `1,776 (0.56 s)`.
- **`AMD EPYC 7763` (`50549125291`, `tools/tlsbench.py --tlscheck`, 2×5 rounds × 128 MiB, 0 errors across 60 downloads):** `chacha20 1,924`, **`poly1305 4,334`** (up from `2,518` on `e2d4108`, **+72.1%**), **`seal 1,302`** (up from `1,076`, **+21.0%**), **`open 1,313`** (true `2×` rate), `sha256 230 MiB/s`; `tlsbench` run 1 / run 2:
  - `ratgnix`: **`872 / 878 hs/s (278 / 279 µs)`**, **`606 / 609 MiB/s (1.76 / 1.68 s)`** (up from `553 MiB/s / 1.84 s` on `e2d4108`)
  - `nginx unbuf, same`: `209 / 216 (4.88 / 4.72 s)` (`ratgnix` **2.90× / 2.82×**)
  - `nginx unbuf, its`: `234 / 232 (4.32 / 4.40 s)` (`ratgnix` **2.59× / 2.63×**)
  - `nginx, same`: `843 / 832 (396 / 405 µs)`, `417 / 399 (2.40 / 2.48 s)` (`ratgnix` **1.45× / 1.53×**)
  - `nginx, its`: `818 / 823 (420 / 413 µs)`, `398 / 428 (2.48 / 2.40 s)` (`ratgnix` **1.52× / 1.42×**)
  - `ratgnix, no TLS`: `1,435 / 1,627 (0.72 / 0.64 s)`
- **Reverted horizontal ChaCha20 (`perf/chacha20-horiz` `817f172`, `perf/chacha20-horiz-6` `5d8d9e2`, run `50547818432`, `AMD EPYC 9V45`):** vertical 8-way `u32x8` `blocks` (`476` lines, `80` `rsp-ops`/512 B) hit `chacha20 2,802.3`, `poly1305 5,507.4`, `seal 1,837.7 MiB/s`; horizontal `blocks4` (`553` lines, `127` `rsp-ops`/256 B) dropped to `1,006.6 MiB/s` and `blocks6` (`1,028` lines, `293` `rsp-ops`/384 B) dropped to `1,064.4 MiB/s`. Both were discarded. *(In that same run, `tlsbench.py` hit one unattributed `curl: (18) transfer closed with 21758210 bytes remaining to read` because `tlsbench.py` did not print which proxy failed; run `50549125291` completed 60/60 downloads with no errors, and that single close was not reproduced.)*

*(Earlier baseline `e2d4108` on `AMD EPYC 7763`, run `50541910845`, already led buffered `nginx` on both suites: `553 MiB/s (1.84 s)` vs `nginx, same` `389 (2.56 s)` and `nginx, its` `456 (2.24 s)`, `877 hs/s (283 µs)` vs `832 (407 µs)` / `820 (416 µs)`. On `Intel Xeon Platinum 8573C` (`50542938242`) and `Intel Xeon 6975P-C` (`50543951586`), `e2d4108` was `655 vs 796/928` and `887 vs 1,126/1,392 MiB/s`; the new 4-way `u64x4` code has not yet been re-measured on an Intel runner.)*

### Remaining open gaps

- **58 root `src/` functions not marked `#[never_panics]`:** `main`, `serve`, `balance::{responded,finish,pick}`, and their 53 transitive callers remain blocked on opaque `@rattle//library/std` preconditions (`env::Args::next`, `thread::Builder::spawn`, `thread::JoinHandle::join`, `sync::Mutex::lock`).
- **Full specification proofs (`P3–P15`):** counting-allocator test (`P3`), AnTT protocol/crypto functional specs beyond existing contracts (`P4–P14`), and timeout liveness (`P15`) remain open.
- **Performance limits tied to runtime/stdlib/asm/hardware:** `chacha20` (`~2.74 GiB/s` on `EPYC 9V74`) is now the majority of TLS record encryption time (`~64%` of `seal`); OpenSSL asm P-256 signing remains faster than pure-Rattle P-256; Intel runner TLS 1.3 gap with the new 4-way Poly1305 has not yet been measured; `ubuntu-24.04`'s `curl 8.5.0` lacks HTTP/3 so HTTP/3 cannot be re-benchmarked on CI; Rattle's stdlib lacks `sendmmsg`/`recvmmsg`/`quic_gso`; startup pool/runtime RSS stays higher than nginx (`43` vs `12 MiB` on HTTP/1.1).
- **Other open items:** pre-ACK early HTTP/2 answers larger than `send_window` remain open; no constant-time/side-channel claim; preview Rattle compiler and machine model remain unaudited.

## 2026-12-19 · Config read cap, `tlsbench` error attribution, and `/proc` memory stability test

### What changed

- **Config read cap (`src/main.rt`, `0f64ace`):** replaced unbounded `std::fs::read(&config)` with `read_capped(&config, MAX_CONFIG)` (`1 MiB`), rejecting non-regular files and oversized configs before parsing. Covered by `Startup.test_oversized_or_non_regular_config_is_rejected` in `tests/test_startup.py`.
- **`tlsbench.py` failure attribution (`tools/tlsbench.py`):** included proxy `name` and process exit status when `curl` fails or returns a short download.
- **Request-path memory stability (`tests/test_no_alloc.py`):**
  - Source audit confirmed no `Vec::new`, `String::`, `format!`, `Box::`, or `.reserve()` calls on the post-startup request path across `crates/` and `src/worker*.rt` (every `.resize()` fills pre-reserved `try_reserve_exact` capacity).
  - An initial `LD_PRELOAD` counting-allocator test (`50550997617`) included a startup positive control and skipped honestly because Rattle's runtime allocator does not route through libc `malloc`/`calloc`/`realloc`.
  - Replaced it with a Linux `/proc/<pid>/status` + `/proc/<pid>/maps` test running 20 rounds each of HTTP/1.1, HTTP/2, and TLS 1.3 (including full handshakes) after warm-up, verifying identical `VmSize`, `VmData`, and mapping count and flat `VmRSS` (`<= +256 KiB`). Updated `P3` in `docs/properties.md` to Partial with this caveat.
- **Verification (`proof/config-cap-and-p3` at `68e280b`, CI run `50553046637`):** `Check Rattle proofs` passed with `verdict.json: OK`, `Ran 513 tests in 266.543s — OK (skipped=7)` (both new tests `ok`), and all 9 deliberate proof faults rejected (`can_replay, can_attempt, gap, round_robin, event_at, milliseconds, find_end, impl-Decoder-next, response_body`). `main` (`67e961e`) passed the same suite in run `50554187679`.

## 2026-12-19 · Unblock HTTP/2 connections on large pre-ACK early answers

### What changed

- **Fixed large pre-ACK early HTTP/2 answer deadlock (`src/worker.rt`, `src/worker/http2.rt`, `d19ef8a`):**
  - Added `Conn::drop_body` (reset in `Conn::new()` and `begin()`). When a backend starts answering early (`response_head`) while an HTTP/2 connection is blocked on a held body frame (`stream_holds(c)`), `pump()` sets `drop_body = true`, `reusable = false`, `request_done = true`, clears `input`, and calls `stream_unblock(c)` so `WINDOW_UPDATE` frames and other streams proceed immediately without waiting for `send_timeout`.
  - `h2_data` skips buffering body bytes when `drop_body` is set, and transitions straight into `drop_body` instead of blocking if `response_head` is already true when `!stream_fits(s, count)`. Once `drop_body` is set, `pump()` skips `flush(b)`, `backend_send`, and `client_body` timers, and closes the backend socket instead of pooling it after the response finishes.
  - Preserves fixed `O(1)` per-connection memory (`P8`).
- **Tests (`tests/test_h2_proxy.py`):** parameterized `early_answer(fields, size=5000)` to send stream `0` `WINDOW_UPDATE` as well, and added `test_a_large_early_answer_while_the_body_is_held_back` and `test_a_large_early_answer_from_a_backend_that_keeps_its_connection` (`200,000` bytes).
- **Verification (`proof/h2-early-large` at `d19ef8a`, CI run `50555562216`):** `Check Rattle proofs` passed with `verdict.json: OK`, `Ran 515 tests in 248.805s — OK (skipped=7)` (all four `early_answer` tests `ok`), and all 9 deliberate proof faults rejected (`can_replay, can_attempt, gap, round_robin, event_at, milliseconds, find_end, impl-Decoder-next, response_body`).

## 2026-12-20 · Post-quantum TLS on TCP (`pq-tls` branch)

Built on upstream `174e10f`. The README's [Post-quantum TLS](../README.md#post-quantum-tls) section says what was added and what is claimed. This entry records how, and what it cost.

- **Dependencies.** `MODULE.bazel` pins rattle-x25519mlkem768 `0d2f618` and rattle-mldsa `f36032f` with `git_override`, repeats rattle-mlkem `5160682` and rattle-x25519 `4999802` (only the root module's overrides count), and pins rattle-sha3 at `74185fa` for the whole graph, where both libraries pin older commits. Nothing broke: every crate's theorem checks against that one SHA-3. `crates/tls` depends on `x25519mlkem768` and `mldsa` only.
- **Code.**
  - `hello.rt` reads the X25519MLKEM768 share (an offset into the hello, of exactly 1,216 bytes) and records which of the two groups and two schemes were listed. `hello::group` and `hello::wanted` choose: the hybrid if listed with a share, X25519 if it has a share, else a retry for the hybrid if listed, else for X25519. Over QUIC only X25519 and ECDSA count.
  - `flight.rt`: `Identity` now holds a `Signer` (ECDSA, or ML-DSA-65 from a seed or an expanded key). `server_hello` writes any group's share with three-byte and two-byte lengths. `hello` runs `server_respond` and turns a failed outcome into `alert(outcome)`. `rest` signs CertificateVerify with ML-DSA-65 when the key is one.
  - `schedule::handshake` takes the shared secret as a slice. `record::seal_all` protects a flight longer than one record in place: pieces move back to front to make room for headers and tags, then each is sealed. `identity.rt` reads RFC 9881 keys and matches them to the certificate's ML-DSA-65 key.
  - `sys::handshake_random` draws 128 bytes per handshake, and `main.rt` refuses an ML-DSA-65 certificate on a `quic` listener.
- **What upstream's code had to give.** Four changes reach past `crates/tls`:
  - `Identity.key` became `Identity.signer`.
  - The 64 random bytes that `answer` took are now `flight::RANDOM` = 128, through QUIC's `conn::answer` and `shake::answer` too.
  - `server::FLIGHT`, the room `answer` asks for besides the chain, grew from 712 to 5,400 bytes. It still fits `secure::SEALED`, which did not change.
  - `tools/verify_verdict.py` maps the external crates to their Bazel paths and requires their theorems in every program that links `tls`. Without that it refuses the verdict ("unexpected output").
  - QUIC's own sizes (`flight::FLIGHT`, `flight::HELLO`) are as they were: the ML-DSA and hybrid sizes are separate constants (`LONG_FLIGHT`, `LONG_HELLO`). A first attempt that raised the shared ones grew each QUIC handshake by about 5.7 KiB, and the preflight test of `quic_bytes` caught it. What is left is 56 bytes per TLS state and 75 per QUIC handshake, for the new fields.
- **Tests.**
  - Two upstream tests changed. The browser-like hello in `test_tls_server.py` sent 1,216 random bytes as its X25519MLKEM768 share, which this server now takes and refuses as an invalid ML-KEM key. It now sends a real share and completes over the hybrid. `random_hello` made hybrid shares of any size, which are now refused, and makes them 1,216 bytes.
  - `tlslib` gets the client half of X25519MLKEM768 from OpenSSL's libcrypto through ctypes, and reads an ML-DSA-65 CertificateVerify.
  - The new `tests/test_pq_tls.py` covers curl and s_client on both groups, the retry, every key form, mismatched keys, a 3-certificate chain in several records, refused shares and the QUIC refusal.
  - `tests/test_verdict.py` covers the external crates' paths and linkage.
  - All twelve new tests fail against upstream's executable.
- **Verification on this host** (AMD Ryzen 9 9950X, cores 24–31 of 32, `nice -n 19`, Bazel `--jobs=8`; not CI):
  - `bazel build` of all six executables passes: every crate's theorem and every program's verdict check.
  - The first build in a fresh output base took 4 min 32 s with the new dependencies, most of it the standard library's and the libraries' proofs. A rebuild after changing `crates/tls` takes 17 to 40 s.
  - `tools/verify_verdict.py` on the build's `aquery` accepts it. No axioms and no unproved modules beyond the standard library's twelve omissions, and the verdict of `ratgnix` links the theorems of all ten library crates.
  - The whole suite on the checked executables passes: 528 tests, OK, with 7 skipped, the same 7 that upstream's CI skips (no curl with HTTP/3, no reference nginx). It took 213 s.
  - `tools/pq-demo.sh` on the checked `ratgnix` printed the following. curl answered `status=200 http_version=2` and `status=200 http_version=1.1`. `s_client` printed `Negotiated TLS1.3 group: X25519MLKEM768`, `Peer signature type: mldsa65` and `Verification: OK`. With `-groups X25519` it printed `Peer Temp Key: X25519, 253 bits`.
- **Open.**
  - QUIC stays classical.
  - The handshake's new logic is tested, not proved.
  - No independent review of this branch yet.

## 2026-12-20 · SecP384r1MLKEM1024 and ML-DSA-87, the optional pair (`pq-tls` branch)

- **Dependencies.** Added rattle-secp384r1mlkem1024 `e0d4b5f` and rattle-p384 `fb8bf19`. rattle-secp384r1mlkem1024 pins rattle-mlkem at `da3d2c7` and rattle-x25519mlkem768 at `5160682`. One root override has to serve both, so `MODULE.bazel` now gives `da3d2c7`. The three commits between them change documentation only: `git diff 5160682 da3d2c7 -- mlkem fips203` is empty, and Bazel's action cache reused the ML-KEM theorems unchanged.
- **Code.**
  - `hello.rt` reads a 1,665-byte SecP384r1MLKEM1024 share and `mldsa87`. The choice is X25519MLKEM768, then SecP384r1MLKEM1024, then X25519, each needing a share, with the retry asking in the same order.
  - `flight.rt` calls `secp384r1mlkem1024::server_respond` with 48 more random bytes (`RANDOM` is 176), takes its 80-byte secret, and signs with ML-DSA-87. `LONG_HELLO` is 1,760 bytes and `LONG_FLIGHT` 5,120.
  - `identity.rt` reads ML-DSA-87 keys and certificates as it reads ML-DSA-65 ones.
  - `server::FLIGHT` is 6,968 bytes. With the 24 KiB chain limit that is 31,544 bytes, under `secure::SEALED` (32,896).
  - QUIC's sizes are still unchanged.
- **Verification.**
  - `bazel build` of all six executables passes, every theorem and verdict, and so does `tools/verify_verdict.py`, now also requiring `secp384r1mlkem1024`, `p384` and `p384spec`. rattle-p384's `RcbLaws` and `GroupLaws` are hypotheses in its theorems, not axioms, and no `--axiom` reaches the build.
  - `tests/test_pq_tls.py` runs its ML-DSA-65 tests again on an ML-DSA-87 chain (class `Level5`) and adds the P-384 hybrid: curl and s_client, the retry, the preference for X25519MLKEM768 when both shares come, and refused shares. That is 27 tests.
  - On this host (cores 24–31, `nice -n 19`, `--jobs=8`), a build of all six executables after `bazel clean`, with the libraries already fetched, took 6 min 3 s. It made the same `ratgnix` byte for byte as the incremental build, SHA-256 `f33e3291782bb7156415a12e22cb4a086dd76e73951c9432447841fb4689d35f`.
  - The whole suite on the checked executables passes: 543 tests, OK, with the usual 7 skipped. It took 222 s.

## 2026-12-20 · Acting on an independent review (`pq-tls` branch)

An independent review of `174e10f..71529d0` found the branch publishable after corrections: one blocking finding, eight to fix, and nits. Commit `1ddf3f9` acts on all of them.

- **B1, blocking.** X25519 could be chosen on a share alone, without being in supported_groups, against RFC 8446 section 4.2.8. Upstream's parser had made that impossible by requiring X25519 to be listed, and the hybrids removed that guard. Now one rule, `hello::group`, takes a group only if it is both listed and shared, for all three groups.
- **S1, retries.** The second ClientHello after a HelloRetryRequest must hold exactly one share, of the group asked for. It must also match the first in a SHA-256 fingerprint that `hello::parse` takes: the fields before the extensions, and every extension but key_share, early_data, cookie, pre_shared_key and padding. RFC 8446 section 4.1.2 puts that on the client; the server now checks it.
- **S2.** ML-DSA-87 now gets the larger flight room in `rest()`.
- **S3, RFC 5958.** publicKey is `[1] IMPLICIT BIT STRING` (0x81, where the parser looked for 0xa1). It must be present exactly in v2, and match the certificate's key.
- **S4, KeyUsage.** A leaf whose KeyUsage lacks digitalSignature is refused at startup, for every key type. The README lists what stays with the operator.
- **S5–S8.**
  - The README's proof table is qualified: ML-KEM's results appear only existentially, and `RcbLaws` and `GroupLaws` are named.
  - `docs/design.md` and the crate comments match the code.
  - `RATGNIX_REQUIRE_PQ=1` makes the PQ tests run, and fail, where OpenSSL 3.5 or curl is missing; without them they would otherwise skip.
  - `tlslib` requires ECDSA again whenever it is given an ECDSA key.
- **Tests.**
  - Eight new tests: groups taken only if listed, ten mutations of a second hello, v2 keys, and a leaf that may not sign. Each runs at both ML-DSA levels.
  - Against the previous build they fail as they should, except the two second-hello cases that build already refused: a share of another group, and changed ALPN.
- **Verification on this host** (cores 24–31, `nice -n 19`, `--jobs=8`):
  - A build of all six executables after `bazel clean` passes, every theorem and verdict, in 3 min 59 s. `ratgnix` has SHA-256 `b4b919e9921bb6d885848571990a3dfb2ab86c0c3ba068da2dfbf28e3c3926eb`.
  - `tools/verify_verdict.py` accepts the build: 26 theorems linked, and the same 12 standard-library omissions.
  - With `RATGNIX_REQUIRE_PQ=1` the whole suite passes: 551 tests, OK, 7 skipped. All 35 PQ tests ran; the 7 skipped are upstream's HTTP/3-curl and reference-nginx ones. It took 245 s.
  - `tools/pq-demo.sh` printed 200 over h2 and HTTP/1.1, `Verification: OK`, and the expected groups and signatures for both pairs.
  - Upstream's `tools/check_proof_faults.py` still sees Rattle reject all nine planted faults, now with the post-quantum crates in the graph.

## 2026-12-20 · Post-quantum TLS over QUIC (`pq-tls` branch)

QUIC (HTTP/3) now takes the hybrids and ML-DSA certificates on the same terms as TCP. [arXiv:2612.10400](https://arxiv.org/abs/2612.10400) (Rahul, Hanawal, Kulkarni and Reddy) studied the same limit, with a three-certificate ML-DSA-44 chain in aioquic, and put it as "the key share sets the budget". What follows was measured on ratgnix's own QUIC with ML-DSA-65 and ML-DSA-87.

- **Less to do than feared.** Upstream's QUIC already gathered a ClientHello of up to 8 KiB from CRYPTO frames in any order, and counted every datagram's bytes against RFC 9000 section 8.1's 3× limit.
  - It sends only whole datagrams within that limit.
  - It counts a Handshake packet from the client, or a Retry token, as validating the address.
  - It sets no probe timer it may not act on.
  - The work was to stop the TLS crate refusing the hybrids and ML-DSA over QUIC (`hello.rt`, `flight.rt`), to let the larger messages through, and to remove the startup refusal.
- **Memory.**
  - `tls::flight::room(identity)` is the room a flight needs: the chain, and 512 or 5,120 bytes by key. QUIC's handshake slots reserve the largest room among the configured identities, so ML-DSA's room is reserved only where an ML-DSA certificate is configured.
  - A hybrid's ServerHello is up to 1,723 bytes over QUIC, where the session ID is empty. It would not fit the old 320-byte reply buffer, so once the hello is answered the reply, and any HelloRetryRequest before it, moves to the start of the ClientHello buffer, which is spent by then.
  - A first version grew every slot by 1,600 bytes, which took `quic_bytes` in the preflight test to seven digits. With the move it is exactly as before for ECDSA (995,808 for the test's configuration).
  - An ML-DSA-65 leaf-and-CA chain costs 15,342 bytes more per slot than a small ECDSA one.
- **Tests (`tests/test_quic_pq.py`, 16).** These drive `quiccheck serve`, whose clock the test moves:
  - a client that answers each server flight at once, checking the 3× limit after every datagram until it sends its first Handshake packet;
  - one more round trip after an X25519MLKEM768, SecP384r1MLKEM1024 or X25519 hello, for ML-DSA-65 and ML-DSA-87, leaf alone and with the CA;
  - none after a Retry (as first written; corrected below: an ML-DSA-87 leaf-and-CA flight took one, held by the ring of sent packets, and with the congestion window applied any flight over 12,000 bytes takes one);
  - a lost datagram before and after validation;
  - a HelloRetryRequest that asks for the hybrid.

  Against the proxy:
  - an HTTP/3 GET gets 200 over each group;
  - OpenSSL 3.5.5's `s_client -quic -alpn h3` completes with every group, prints `Peer signature type: mldsa65`/`mldsa87` and `Verification: OK`, and its trace shows the hybrid in the ServerHello.

  The test client emulates RFC 9002 section 6.2.2.1: when nothing comes, it sends a padded Initial probe after its own timeout. Without that, a lost datagram left the server blocked by the limit, as the RFC intends, until its 10 s handshake deadline.
- **Measured** (bytes are UDP payloads). After a hybrid hello, the client sent 3,600 bytes before validation: two hello datagrams and a padded acknowledgment. The server sent up to 10,771 in that time. After an X25519 hello the figures were 2,400 and 7,145.

  | Flight | Server bytes until it was whole |
  | --- | --- |
  | ML-DSA-65 leaf | 9,625–11,362 |
  | ML-DSA-65 leaf and CA | 15,377–17,165 |
  | ML-DSA-87 leaf | 13,006–14,794 |
  | ML-DSA-87 leaf and CA | 20,877–22,613 |

  Every case took one round trip more than an ECDSA handshake.
- **Planted bugs**, each against a quick `make quiccheck` build, then reverted:
  - an `allowance` that ignores the limit fails 9 of the 12 amplification tests, 13 subtests in all, on the assertion that the server sent at most 3×. (First written as 10; a review counted 9.) The three that pass have nothing the limit holds back: both Retry tests, and the ML-DSA-65 retry request, whose flight and HelloRetryRequest come to 11,964 bytes, under its 14,400-byte budget.
  - a server that drops CRYPTO data past the first Initial packet fails 10 of the 12, 14 subtests. The two that pass have a one-datagram X25519 hello.
- **Not done.**
  - No client but this suite's and OpenSSL's was tried.
  - Measurements are on a pipe with no delay, pacing or competing traffic.
  - The QUIC handshake's correctness and the limit are tested, not proved.
- **Verification on this host** (cores 24–31, `nice -n 19`, `--jobs=8`):
  - A build of all six executables after `bazel clean` passes, every theorem and verdict, in 3 min 56 s. `ratgnix` has SHA-256 `3b2227dab1ea9d69604c41a0aba431cc5a974ed114af2031283238d468aa6e6c`.
  - `tools/verify_verdict.py` accepts the build: 26 theorems linked, and the same 12 omissions.
  - With `RATGNIX_REQUIRE_PQ=1` the whole suite passes: 567 tests, OK, 7 skipped. All 16 QUIC and 35 TCP post-quantum tests ran; the 7 skipped are upstream's HTTP/3-curl and reference-nginx ones. It took 216 s.
  - `tools/pq-demo.sh` printed the following for both pairs. Over QUIC: `Protocol: QUICv1`, `ALPN protocol: h3`, `Peer signature type: mldsa65`/`mldsa87`, `Verification: OK`, and the ServerHello key_share `X25519MLKEM768 (4588)` or `SecP384r1MLKEM1024 (4589)`.
  - Upstream's `tools/check_proof_faults.py` still sees Rattle reject all nine planted faults.

## 2026-12-20 · The congestion window in the QUIC handshake, and a review's other findings (`pq-tls` branch)

An independent review of the QUIC work found it ready after corrections. It confirmed the group and scheme rules, the ServerHello buffer reuse, the `room` sizing, the 3× budget, the RFC 9001 details and the proof discipline, and reproduced the measurements.

- **Must fix: the congestion window.** Upstream's `Conn::begin` sent handshake packets checking only the 3× allowance and the ring of sent packets, though they count in flight. That breaks RFC 9002 section 7, and with no pacing (section 7.7) it bursts.
  - Only large flights show it. After a Retry an ML-DSA-87 leaf went out at up to 14,736 bytes before any acknowledgment, against a window of 12,000.
  - Now `begin` computes `open`: room in the window for a datagram, or a probe due. `early` sends new or repeated CRYPTO data only when it is set, while acknowledgments and padding still go.
  - A client's acknowledgment frees room and wakes `begin`, as before. A lost acknowledgment is the probe timer's to answer.
- **Tests.**
  - Every run that loses nothing tracks the server's unacknowledged ack-eliciting bytes from the packets' own lengths. It asserts that they never pass 12,000 plus what has been acknowledged, which is what slow start can grow the window to.
  - The Retry test now has both bounds, more than the 3× limit would allow and at most 12,000 before the first acknowledgment, and it covers the chain.
  - New:
    - exact round trips for two-certificate chains;
    - the longest chain, three certificates, 21–30 KB;
    - client-side loss: the second hello datagram, the first answer, or both, the case of RFC 9002 section 6.2.2.1;
    - ECDSA and ML-DSA on one QUIC listener, chosen by name.
  - The test client's probe is now a Handshake PING once it has Handshake keys, and otherwise its hello again, as a client resends unacknowledged CRYPTO data.
  - `tests/test_quic_pq.py` has 22 tests.
- **Measured** after the fix (README table).
  - Without a Retry: one extra round trip up to about 17 KB of flight, and two beyond, up to the chain limit.
  - With a Retry: none up to 12,000 bytes, one beyond, and two for the longest ML-DSA-87 chain.
  - Before the first acknowledgment, at most 11,912 bytes were in flight.
- **The rest.**
  - The ServerHello moves into the spent ClientHello buffer only once `rest` succeeds.
  - The QUIC estimate counts a handshake's 512 bytes of spare room, which upstream's estimate left out: 999,872 bytes for the preflight test's configuration, for the same memory as before. The preflight test now pins its fixed part, 996,680 bytes, beside the chain.
  - The README states arXiv:2612.10400's relation to this work more modestly, and corrects the Retry and window claims.
- **Planted bugs** (`make quiccheck` builds, against the 12 amplification tests at both levels, 16 in all):
  - the 3× limit ignored: 12 fail;
  - the window ignored: 6 fail, among them both Retry tests and both longest-chain tests;
  - the ServerHello written over a HelloRetryRequest in the moved buffer: 2 fail, both retry-request tests, the only ones where a HelloRetryRequest is there to be overwritten;
  - `room` without ML-DSA's spare: all 16 fail.
- **Verification on this host** (cores 24–31, `nice -n 19`, `--jobs=8`):
  - A build of all six executables after `bazel clean` passes, every theorem and verdict, in 4 min 3 s. `ratgnix` has SHA-256 `5cd70cc2b38a22fd3ba6a8786aafe8a8ba049ab35c4f3b87a57edc9ab5b5927f`.
  - `tools/verify_verdict.py` accepts the build: 26 theorems, 12 omissions.
  - With `RATGNIX_REQUIRE_PQ=1` the whole suite passes: 573 tests, OK, 7 skipped. All 22 QUIC and 35 TCP post-quantum tests ran; the 7 skipped are upstream's HTTP/3-curl and reference-nginx ones.
  - `tools/pq-demo.sh` gives the expected TCP and QUIC lines for both pairs.
  - `tools/check_proof_faults.py` still sees Rattle reject all nine planted faults.
