# ratgnix

<img src="ratgnix-logo.jpg" alt="ratgnix: we have nginx at home" width="320">

A minimal nginx-like HTTP reverse proxy and load balancer in [Rattle](https://github.com/anthropics/rattle), for x86-64 Linux with AVX2. Research experiment.

The target is a proxy that accepts HTTP/1.1, HTTP/2 and HTTP/3 from untrusted clients and balances them over HTTP/1.1 backends, with a configuration that nginx can read too. It should be faster than nginx on a workload fixed in advance, and no input should be able to crash it, which in Rattle means proving that `main` never panics.

* [Interface, limits and failure model](docs/design.md) defines the command line, the configuration, what each protocol accepts and what happens when something fails.
* [Proof plan](docs/properties.md) separates what Rattle is to prove from what tests and measurements can show, and says what is not claimed.
* [Build log](docs/log.md) records the work as it happens, including the benchmark workloads chosen before tuning.

Design stage. There is no working server yet, and no proof or speed claim.

TLS and QUIC are written in Rattle, with no side-channel guarantees. Do not put this in front of anything that matters.
