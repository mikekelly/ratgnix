# ratgnix

<img src="ratgnix-logo.jpg" alt="ratgnix: we have nginx at home" width="320">

A minimal nginx-like HTTP reverse proxy and load balancer in [Rattle](https://github.com/anthropics/rattle), for x86-64-v3 Linux. Research experiment.

The target is a proxy that accepts HTTP/1.1, HTTP/2 and HTTP/3 from untrusted clients and balances them over HTTP/1.1 backends, with a configuration that nginx can read too. It should be faster than nginx on a workload fixed in advance, and no input should be able to crash it, which in Rattle means proving that `main` never panics.

* [Interface, limits and failure model](docs/design.md) defines the command line, the configuration, what each protocol accepts and what happens when something fails.
* [Proof plan](docs/properties.md) separates what Rattle is to prove from what tests and measurements can show, and says what is not claimed.
* [Readiness review](docs/readiness.md) gives the release decision, reproduced defects, proof limits and operational checks.
* [Build log](docs/log.md) records the work as it happens, including the benchmark workloads chosen before tuning.

**Status.** This is a research prototype. The HTTP/1.1 proxy streams bodies in both directions and supports keep-alive, weighted round robin, `least_conn`, failure marks, retries, timeouts, multiple workers and graceful stop. HTTP/2 is served with streams mapped onto the same exchange code, flow control in both directions and limits on resets, empty frames and dribbled windows: over TLS by ALPN, and on plain listeners by prior knowledge. TLS 1.3 is written in Rattle with one cipher suite (ChaCha20-Poly1305), one key exchange (X25519) and ECDSA P-256 certificates, which is what current browsers and curl need and less than the RFC requires. HTTP/3 is served on `listen ... quic`, over a QUIC transport that is also written in Rattle: each request stream runs the same exchange code, with `Retry` when handshakes pile up, flow control in both directions, loss recovery and graceful stop. Of clients not written here only curl has been tried against it, a connection is lost when its client's address changes, and one stream is slow over a long path. There is no access logging. The checked build covers specific contracts, including no panics in the HTTP/1 core. The server-wide no-panic goal is open. The [build log](docs/log.md) records preliminary measurements.

## Building

The compiler runs on x86-64-v3 Linux. It is a third-party build of an unaudited preview, so keep it in a sandbox.

```sh
tools/preview-toolchain.sh ../rattle     # pinned Rattle source and compiler, checked by hash
make dev RATTLE=../rattle/rattle         # seconds, proves nothing: for iteration only
make test RATTLE=../rattle/rattle        # the test suite, against the unproved build
make check                               # Bazel: prove every goal, then optimize
build/ratgnix-dev -c conf/http1.conf     # proxy :8080 to two backends on :9001 and :9002
```

`tools/sandbox.sh` runs a command beside the compiler with no network, no capabilities and a memory limit. The [hosted job](.github/workflows/check.yml) runs `make check`'s build on each push, runs the test suite against the checked executable and keeps it.

**Keep this out of production.** The [readiness review](docs/readiness.md) lists the open safety, interoperability and operations requirements.
