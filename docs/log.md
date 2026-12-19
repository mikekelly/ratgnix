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

