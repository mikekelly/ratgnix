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
