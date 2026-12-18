# ratgnix

<img src="ratgnix-logo.jpg" alt="ratgnix: we have nginx at home" width="320">

A minimal nginx-like HTTP reverse proxy and load balancer in [Rattle](https://github.com/anthropics/rattle), for x86-64 Linux with AVX2. Research experiment.

The target is a proxy that accepts HTTP/1.1, HTTP/2 and HTTP/3 from untrusted clients and balances them over HTTP/1.1 backends, with a configuration that nginx can read too. It should be faster than nginx on a workload fixed in advance, and no input should be able to crash it, which in Rattle means proving that `main` never panics.

* [Interface, limits and failure model](docs/design.md) defines the command line, the configuration, what each protocol accepts and what happens when something fails.
* [Proof plan](docs/properties.md) separates what Rattle is to prove from what tests and measurements can show, and says what is not claimed.
* [Build log](docs/log.md) records the work as it happens, including the benchmark workloads chosen before tuning.

**Status.** HTTP/1.1 proxying works: strict request and response parsing, streaming bodies in both directions, keep-alive to clients and backends, round robin and `least_conn`, failure marks, retries, timeouts, many workers and graceful stop. HTTP/2, TLS and HTTP/3 are not written yet, and neither is the access log. The checked build proves memory safety and the system calls' preconditions, and not yet that no input can panic it. There is no speed measurement. See the [build log](docs/log.md).

## Building

The compiler runs on x86-64 Linux with AVX2. It is a third-party build of an unaudited preview, so keep it in a sandbox.

```sh
tools/preview-toolchain.sh ../rattle     # pinned Rattle source and compiler, checked by hash
make dev RATTLE=../rattle/rattle         # seconds, proves nothing: for iteration only
make test RATTLE=../rattle/rattle        # the test suite, against the unproved build
make check                               # Bazel: prove every goal, then optimize
build/ratgnix-dev -c conf/http1.conf     # proxy :8080 to two backends on :9001 and :9002
```

`tools/sandbox.sh` runs a command beside the compiler with no network, no capabilities and a memory limit. The [hosted job](.github/workflows/check.yml) runs `make check`'s build on each push, runs the test suite against the checked executable and keeps it.

TLS and QUIC are written in Rattle, with no side-channel guarantees. Do not put this in front of anything that matters.
