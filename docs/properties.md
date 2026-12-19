# Proof and test obligations

A property is a goal until it has evidence. A successful Rattle build checks precisely its contracts under the [preview's assumptions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md). A test can falsify a claim but cannot prove it. A throughput measurement is specific to its workload and machine. The table describes the complete goals. The [readiness review](readiness.md) separates partial contracts, manual arguments, tests and missing evidence.

## Target structure

* **A core that does no IO.** Parsers, serializers, protocol state machines, the load balancer and the cryptography are plain Rattle functions over byte slices and fixed tables. They are `#[total]` where they can be and `#[never_panics]` otherwise.
* **A thin shell.** Only the shell makes system calls. It owns sockets, epoll and timers, and it passes bytes to the core and writes what the core returns. It must also reach `#[never_panics]`. A panic there is fatal.
* **A plain version first.** Each fast path gets the same contract as a simpler function that follows the RFC text, and tests compare the two before any proof is attempted.

## Properties

| ID | Statement to establish | Planned evidence | Status |
| --- | --- | --- | --- |
| P1 | The deployed executable is a verified build: no undefined behavior for any input or schedule, with no project axioms, no foreign code and no unproved module used at runtime. | Rebuild the optimized executable under Bazel and read its verdict. Plant faults and confirm rejection. | Goal |
| P2 | `main` never panics. No byte sequence from a client or a backend, in any order or timing, aborts the process by a panic. | `#[never_panics]` on `main` and everything below it. Until that closes, the same claim per module, plus fuzzing of each core entry point. | Partial (`crates/{http,h2,h3,tls,quic}` prove `#![never_panics]`; 224/282 root `src/` functions prove `#[never_panics]`/`#[total]`; 58 remaining functions are `main`, `serve`, `balance::{responded,finish,pick}`, and their 53 transitive callers blocked on `@rattle//library/std` `env::Args::next`, `thread::Builder::spawn`, `thread::JoinHandle::join`, and `sync::Mutex::lock`) |
| P3 | After startup the request path allocates nothing, recursion depth does not depend on input, and every table has a fixed size. | A counting allocator in tests that fails on any allocation after the first `accept`. Review for recursion. Rattle cannot yet prove the absence of heap or stack exhaustion. | Partial (source audit found no `Vec::new`, `String::`, `format!`, `Box::`, or `.reserve()` on the request path; `tests/test_no_alloc.py` confirms identical `VmSize`, `VmData`, and `/proc/<pid>/maps` count plus flat `VmRSS` across HTTP/1.1, HTTP/2, and TLS 1.3 bursts; Rattle's runtime allocator does not route through libc `malloc`/`calloc`/`realloc`, so an allocator-level counting hook remains open) |
| P4 | The HTTP/1 parser accepts exactly the grammar in [the design](design.md#http1-acceptance). A successful parse consumes one whole head. Fragmentation does not change the result. An incomplete or rejected head forwards nothing. | A specification of the grammar in AnTT and a contract against it. All split points of a corpus, random partitions, and a differential run against nginx and a second parser. | Goal |
| P5 | Message length is decided as [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3) says, and every case the RFC calls ambiguous is rejected. | A total decision function with a contract over the parsed fields. Smuggling corpora: `CL.TE`, `TE.CL`, `TE.TE`, duplicate and list-valued lengths, folded and padded field names. | Goal |
| P6 | A serialized backend request re-parses to the request it was built from. Every field name is a token, no value holds CR, LF or NUL, and exactly one framing field is present when there is a body. This holds whichever transport the request arrived on. | A round-trip contract, `parse (serialize r) ≡ r`, and the character-set invariants on the validated type. | Goal |
| P7 | The chunked decoder and encoder are inverse on valid input. Decoded bytes never exceed the declared sizes, and sizes cannot overflow. | Contracts over a specification of chunked coding. All split points. | Goal |
| P8 | A connection's memory is fixed when it is accepted. No buffer grows from a declared length. Work per wake-up is bounded, so one connection cannot starve the rest of its worker. | Byte budgets derived from the implementation. Slow readers, slow writers, pipelined floods and many idle connections under a memory limit. | Goal |
| P9 | The balancer returns only a configured backend that is not `down`. On each worker, count first attempts with all enabled primaries eligible. For smooth weighted round robin, each primary gets exactly its weight in every window of total primary weight in this sequence. See the [argument and counterexamples](readiness.md#p9-by-hand-with-the-required-quantifiers). `least_conn` returns a minimum of in-flight count over weight. In-flight counts never underflow, and each exchange is counted once in and once out. | Total selection functions with these contracts. A model test against a reference implementation under random failure schedules. | Goal |
| P10 | HPACK and QPACK integers, strings and Huffman codes decode without overflow or over-read. The dynamic table never exceeds its negotiated size. `decode (encode h) ≡ h`. | Contracts over the RFC's definitions. The RFC 7541 Appendix C vectors, and decompression-bomb inputs. | Goal |
| P11 | HTTP/2 stream states follow [RFC 9113 §5.1](https://www.rfc-editor.org/rfc/rfc9113#section-5.1). Flow-control windows stay within their 31-bit range, and the proxy never sends past a peer's window. Open streams never exceed the advertised limit. Control frames cannot queue unbounded output. | A total transition function and window arithmetic with contracts. h2spec. Rapid reset, `CONTINUATION`, `SETTINGS` and `PING` floods, and zero-window stalls. | Goal |
| P12 | Each cryptographic primitive computes its specification: SHA-256, HMAC, HKDF, ChaCha20-Poly1305, AES-128-GCM, X25519, and P-256 ECDH and ECDSA. An AEAD nonce is never used twice under one key, and a connection closes before a counter wraps. | Contracts against AnTT specifications where the arithmetic allows, starting with the field arithmetic. RFC and Wycheproof vectors for all of them. Interoperation with OpenSSL, BoringSSL and rustls clients. | Goal |
| P13 | The TLS 1.3 state machine sends application data only after it has verified the client's `Finished`, accepts handshake messages only in the RFC's order, and derives its keys from the full transcript. | A total transition function. Handshake transcripts from RFC 8448. A TLS fuzzer and tlsfuzzer-style negative tests. | Goal |
| P14 | QUIC variable-length integers and packet numbers decode as [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) Appendix A says. Bytes sent to an unvalidated address never exceed three times the bytes received from it. Stream and connection flow-control limits are never exceeded in either direction. Acknowledgement ranges are processed in bounded work. | Counter invariants and total decoders with contracts. Interoperation with at least two independent QUIC clients, and the RFC 9001 Appendix A vectors. | Goal |
| P15 | Every connection has a deadline in every state, and one that makes no progress is closed within its timeout plus the timer's granularity. A graceful stop exits within `worker_shutdown_timeout`. | Tests only. Rattle proves termination, not liveness or elapsed time. | Goal |

## What is not claimed

* **Side channels.** Rattle makes no claim about timing, and its optimizer is free to introduce data-dependent branches. Any future cryptographic code needs independent review for timing and other leakage. Do not use ratgnix where a network attacker measuring timing is in scope.
* **Liveness and elapsed time.** There is no proved bound on how long a request takes. A stalled disk, an unscheduled thread or a peer that stops reading has no finite wall-clock bound beyond the timers, which are tested.
* **Exhaustion from outside.** The kernel can kill the process when its control group runs out of memory, and a client can exhaust descriptors or bandwidth.
* **The trusted base.** The preview's front end, proof checker and machine model are unaudited. A verdict means what [Rattle's threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) says it means.
* **nginx's correctness.** "More reliable than nginx" is a claim about classes of evidence: a property proved here against one tested there, and behavior on a shared abuse suite. It is not a claim that nginx has a particular bug.

## Target cost model

For an exchange with a head of H bytes, a body of B bytes, L locations on its server and S backends in its group, count inspected bytes, copies and system calls.

* **Work.** O(H + B + L + S). Each head byte is inspected a bounded number of times, including when the head arrives in fragments. Each body byte is copied at most once in user space on each direction.
* **Space.** One head buffer and two relay buffers per active exchange. Nothing while idle.
* **System calls.** O(1) per readiness event, plus O(B ÷ buffer size).
* **No scan** of all connections, all streams or all timers on any per-request path.

These targets are unproved. The current worker scans all slots on a periodic timer, can scan the pool index on eviction and can move buffered bytes during compaction. Include these costs in measurements.

## Milestones

1. Freeze the [interface, limits and failure model](design.md).
2. Bring up the toolchain, a pinned nginx as the reference, an origin server and a load generator. Record [the workloads](log.md) before any tuning.
3. HTTP/1.1 proxying on one worker: the strict parser, streaming bodies, backend keep-alive, local error responses and timeouts.
4. Load balancing, failure marks and retries. Many workers. Graceful stop and the access log.
5. HTTP/2 by prior knowledge: HPACK, streams, flow control and flood limits.
6. TLS 1.3: the primitives against published vectors, then the handshake and ALPN. HTTPS for HTTP/1.1 and HTTP/2.
7. QUIC and HTTP/3.
8. Close the Rattle goals, challenge each claim with planted faults, then measure the verified executable. Publish losses and remaining gaps beside the results.

Each milestone lands tested before it is proved, because an edit renames a function's goals. A module's proofs start once its design holds still, and the status column above changes only when the build that checks them is green.
