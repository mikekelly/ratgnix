# Production readiness review

**Decision — hold public deployment.** This review starts at `9cc4404` and covers the HTTP/1 server and HTTP/2 translation through `4accbd5`. Treat the [design](design.md) as a target. A complete release needs evidence for the exact commit, executable, machine and configuration going into service.

## Release blockers

| Priority | Unresolved claim or assumption | Evidence needed to close it |
| --- | --- | --- |
| P0 | A failed assertion can abort all workers. Core parser safety does not cover startup, the event loop or the complete path from untrusted input to a syscall. | Close the no-panic obligation at `main` under the pinned checker, and plant a reachable panic below it to check that the build fails. Preserve a separate stack, heap and descriptor budget. |
| P0 | A verified executable still depends on a third-party compiler binary, an unaudited checker and machine model, a trusted build host and the runtime environment. | Independently bootstrap and compare the compiler, verify the source and dependency pins, reproduce the release with a clean cache, and check the deployment against the [pinned threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md). |
| P0 | HTTP parser agreement and stream lifecycle have partial test coverage. A route selected on decoded bytes is forwarded as an original target. The application may interpret those bytes differently. | Lock the accepted grammar and route semantics down with the actual origin. Exercise independent parsers, every boundary split, simultaneous close and write, truncation, and cancellation at each phase. Never use a location as the sole authorization check. |
| P0 | The HTTP/2 codec is not evidence for a working listener. At the reviewed commit there is no complete HTTP/2 server, TLS or HTTP/3. | Keep unavailable features disabled. For each enabled transport require interoperability, resource accounting, state-machine tests, and conformance evidence on the server binary. TLS also requires independent implementation and side-channel review. |
| P1 | A successful configuration check can still precede an unstartable or overloaded process. Timer, fairness and shutdown bounds are unproved. | Budget resident and virtual memory separately, test hard limits on the production kernel, collect tail latency, and exercise overload and drain for a full deployment cycle. Ensure the supervisor observes a failed worker. |
| P1 | Operability and speed claims lack release evidence. The reviewed server has no access log. | Demonstrate usable diagnostics without credentials, readiness and failure detection, service isolation, a tested rollback, and the [predeclared comparisons](log.md#before-measuring) on dedicated cores. Publish negative results. |

## Reproduced defects and regression coverage

These findings refer to the implementation **before** the corresponding fixes. Each row names a way to challenge the fix again.

| Finding | Evidence and guard |
| --- | --- |
| Configuration overflow aborted `-t`. An exhausted descriptor limit could leave startup waiting forever. | [Startup tests](../tests/test_startup.py) and [configuration tests](../tests/test_config.py) exercise oversized units, contradictory settings, listener limits, allocation failure and low descriptor limits. Workers now prepare resources before accepting. |
| An idle backend pool could starve new clients. Progress from an origin could indefinitely refresh a stalled upload. | [Worker tests](../tests/test_worker.py) fill a 16-slot worker and exercise both directions separately. Idle sockets are evictable. Each active gap timer now tracks its own IO, including [proxy_send_timeout](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_send_timeout). |
| A valid early response queued before an upstream write failure was discarded or truncated. Conversely a reset could be mistaken for complete close framing. | The same suite forces both events into one poll batch. It checks complete, partial and close-delimited responses. A buffered response can still be replaced with an error before any final byte is sent. |
| A stale pooled connection bypassed `off` and a one-attempt limit. A retry skewed future healthy selections. Concurrent selection used inconsistent counters. | [Balance tests](../tests/test_balance.py) count origin requests and compare a reference schedule. The retry budget includes a stale attempt. A solo peer permits one fresh reconnect only when replay and the configured budget allow it. Selection and reservation now share a group lock. |
| Incorrect body framing, proxy credential forwarding and contradictory authority selection crossed the proxy boundary. | [HTTP/1 tests](../tests/test_h1.py) and [socket tests](../tests/test_proxy.py) cover local no-content responses, absolute form, hop-specific credentials, and malformed origin responses. See [RFC 9112 §3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) and [RFC 9110 §11.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.7). |
| An HTTP/2 absolute `:path` could replace the validated authority in the HTTP/1 translation. | [Translation tests](../tests/test_h2.py) reparse accepted translations through the HTTP/1 parser. [Table tests](../tests/test_generated.py) check all 4,096 Huffman transitions and independent RFC table digests. See [RFC 9113 §8.3.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1). |
| The benchmark removed the given work directory and could hide incomplete or slow requests. | [Benchmark tests](../tests/test_bench.py) guard caller files and check the generator's handling of completion, errors and deadlines. A two-core shared builder can expose a broken test. It cannot establish the planned performance comparison. |

The [checked run](https://github.com/mikolalysenko/ratgnix/actions/runs/50419117210) covers the worker fixes before the latest HTTP/2 translation changes. Use the run for the actual deployment commit when checking a release.

## What the proofs buy

* **P1.** Inspect the executable verdict, the project and library theorem actions, all omitted modules and the actual compiler digest. See [Rattle's reference](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/REFERENCE.md). The pin declares 12 standard-library omissions. A program requiring an omitted runtime definition cannot get the corresponding verdict. A compiler digest proves identity relative to the pin. The checker and bootstrap remain trusted.
* **P2–P3.** The HTTP/1 crate carries a no-panic annotation. That establishes a partial correctness property under its contracts. It does not establish termination, valid output, or the absence of allocation. An invalid span can become an empty slice. Require semantic postconditions, bounded stack evidence and allocator instrumentation through the last worker shutdown.
* **P4–P7.** A syntactically valid head does not guarantee the rest of the message. In a streaming proxy a malformed final chunk can arrive after bytes have reached an origin. The only safe promise then is to abort that exchange and exclude the socket from reuse. A round trip using the same parser can repeat the same mistake. Retain independent oracles for field multiplicity, target bytes, framing, and exactly how much of the next message remains.
* **P8 and P15.** `gap` is total with an exact update rule. Its callers still have to identify progress correctly. The event loop scans all slots every 250 ms and samples time once per batch. There is no proof of a 250 ms upper bound on scheduling delay. Queueing, lock acquisition and IO can delay a sweep.
* **P9.** `round_robin` and `least_loaded` are total. The former's result bound follows from the [loop invariants](../proofs/Invariants.antt). This leaves membership, proportionality and the reservation protocol to prove. `can_attempt` and `can_replay` have exact Boolean contracts. They depend on the caller classifying the request, sent bytes and retained head correctly.
* **P10–P14.** Codec tests and generated-table checks do not verify stream transitions, flow control, decompression work, handshake state, or UDP behavior. Track them separately for each enabled transport.

[Negative controls](../tools/check_proof_faults.py) alter real policy branches in a throwaway copy and require the matching theorem to fail. They check the sensitivity of selected contracts. They cannot establish that a contract describes the intended policy.

### P9 by hand, with the required quantifiers

Consider one worker's subsequence of **first choices with the entire fixed primary set eligible**, using smooth weighted round robin. Count choices, including those whose subsequent exchange fails. Give each of the `S` primaries a positive integer weight `wᵢ`. Write `W = Σwᵢ`. Initialize all normal credits at zero. After `t` such choices,

```
cᵢ(t) = t·wᵢ − W·nᵢ(t)       Σcᵢ(t) = 0
```

where `nᵢ` counts wins. Each choice adds the weights, making the sum `W > 0`. The winner therefore has positive credit before paying `W`. By induction every resulting credit is strictly greater than `−W`. Since they sum to zero, each is at most `(S−1)W`. Even before payment each is at most `S·W`. With `S ≤ 64` and `wᵢ ≤ 255`, neither saturating operation can clamp a normal credit.

At `t = W` each credit is a multiple of `W` strictly above `−W`, hence nonnegative. Their sum forces every credit to zero. Each peer has won exactly its weight. The fixed tie rule makes the sequence repeat, so any contiguous window of `W` choices **in this subsequence** has the same counts.

Two stronger versions are false.

1. With equal A and B, the first two choices in the process can both be A when different workers choose first. Process-wide exact fairness would require shared scheduling.
2. With equal A, B and C, the old single credit vector chose A, then retried on B with A excluded. The resulting credits were `(−2, 0, 2)`. The next three healthy choices were C, B, C. Separate normal and alternate credits preserve the induction. The proof says nothing about alternate choices, backup service or `least_conn`.

For `least_conn`, positive weights allow exact cross multiplication. Two unsigned 32-bit factors fit in an unsigned 64-bit product. The group lock protects the entire snapshot and increment. At most `64 × 32768` HTTP/1 clients can hold one reservation each under the slot invariant. Revisit this bound with multiplexing. Consuming a reservation prevents duplicate use of that value, but the language permits dropping it. Audit every error, retry, cancellation and worker exit for exactly one release. Recovery additionally assumes monotonic samples, no epoch wrap during a live exchange and a deliberate fail-open policy when all enabled peers are marked.

## Before starting even a canary

1. Use a disposable, restricted x86-64-v3 Linux host matching the model. Supply valid standard descriptors and a trusted, bounded regular configuration file. Keep the compiler and development builds isolated. The [hosted job](../.github/workflows/check.yml) and [local sandbox](../tools/sandbox.sh) have different isolation boundaries.
2. Verify the selected run's commit and artifact digest through a trusted channel. Verify the extracted manifest with `sha256sum --strict -c SHA256SUMS` and compare the server digest with `verdict.json`. A manifest shipped with its own binary offers no independent authenticity. Never substitute a development binary.
3. Run the checked binary with `-t -c conf/http1.conf` using the intended configuration. The reported buffer, failure-history and idle-index sizes exclude allocator overhead, thread stacks, kernel queues, code and slot metadata. The descriptor count assumes no inherited extras. Test startup, peak load and shutdown against actual limits. Linux overcommit can allow reservations and kill the process when pages are touched.
4. Keep backend reuse disabled for origins that cannot guarantee one matching response per request. A preflight read can detect already queued bytes. No HTTP/1 client can rule out a later unsolicited response on the same idle connection. Authenticate the origin network externally and strip or replace client-supplied identity fields at the trust boundary.
5. Independently check worker failure, timeout, saturation, drain, rollback and origin observability. Re-run the full checked suite after any code, compiler, proof or configuration change. A local `make test` alone builds unproved code.
