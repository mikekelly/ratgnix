# ratgnix

<img src="ratgnix-logo.jpg" alt="ratgnix: we have nginx at home" width="320">

A minimal nginx-like HTTP reverse proxy and load balancer in [Rattle](https://github.com/anthropics/rattle), for x86-64-v3 Linux. Research experiment.

The target is a proxy that accepts HTTP/1.1, HTTP/2 and HTTP/3 from untrusted clients and balances them over HTTP/1.1 backends, with a configuration that nginx can read too. It should be faster than nginx on a workload fixed in advance, and no input should be able to crash it, which in Rattle means proving that `main` never panics.

* [Interface, limits and failure model](docs/design.md) defines the command line, the configuration, what each protocol accepts and what happens when something fails.
* [Proof plan](docs/properties.md) separates what Rattle is to prove from what tests and measurements can show, and says what is not claimed.
* [Readiness review](docs/readiness.md) gives the release decision, reproduced defects, proof limits and operational checks.
* [Build log](docs/log.md) records the work as it happens, including the benchmark workloads chosen before tuning.

**Status.** This is a research prototype. The HTTP/1.1 proxy streams bodies in both directions and supports keep-alive, weighted round robin, `least_conn`, failure marks, retries, timeouts, multiple workers and graceful stop. HTTP/2 is served with streams mapped onto the same exchange code, flow control in both directions and limits on resets, empty frames and dribbled windows: over TLS by ALPN, and on plain listeners by prior knowledge. TLS 1.3 is written in Rattle with one cipher suite (ChaCha20-Poly1305), one key exchange (X25519) and ECDSA P-256 certificates, which is what current browsers and curl need and less than the RFC requires. On TCP this branch adds the hybrid key exchanges X25519MLKEM768 and SecP384r1MLKEM1024, and ML-DSA-65 and ML-DSA-87 certificates, from separate Rattle libraries ([Post-quantum TLS](#post-quantum-tls)). HTTP/3 is served on `listen ... quic`, over a QUIC transport that is also written in Rattle: each request stream runs the same exchange code, with `Retry` when handshakes pile up, flow control in both directions, loss recovery and graceful stop. Of clients not written here only curl has been tried against it, a connection is lost when its client's address changes, and one stream is slow over a long path. There is no access logging. The checked build covers specific contracts, including no panics in the HTTP/1 core. The server-wide no-panic goal is open. The [build log](docs/log.md) records preliminary measurements.

## Post-quantum TLS

This section describes the `pq-tls` branch. It builds on [mikolalysenko/ratgnix](https://github.com/mikolalysenko/ratgnix) at `174e10f`: the proxy, its TLS 1.3 and QUIC, its proofs and its tests are upstream's work, and the branch adds to them only what is listed here.

**What was added.** TLS on TCP listeners (HTTP/1.1, and HTTP/2 by ALPN) now speaks:

* **The hybrid key exchange X25519MLKEM768** (NamedGroup `0x11EC`, [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). It is chosen when the client lists it and sends a 1,216-byte share for it. A client that lists it without a share, and sent no X25519 share either, gets a HelloRetryRequest that asks for it. Otherwise X25519 is used as before. The server draws 32 fresh bytes for ML-KEM-768's encapsulation and 32 for its X25519 secret from `getrandom`, separately for each handshake, and answers with a 1,120-byte share. A share of the wrong size, or an exchange that ends in anything but `Success`, ends the handshake with the alert that the library's `alert` gives (`illegal_parameter`). The 64-byte shared secret goes whole into HKDF-Extract (`crates/tls/src/schedule.rt`).
* **ML-DSA-65 certificates**, with the signature scheme `mldsa65` (`0x0905`, [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)). CertificateVerify is pure ML-DSA-65 over TLS 1.3's signed content (64 spaces, the context string, a zero byte and the transcript hash) with an empty ML-DSA context, hedged with 32 fresh random bytes. The scheme follows the certificate's key, and a client that does not list it gets `handshake_failure`. ECDSA P-256 certificates work as before, with any group.
* **ML-DSA-65 private keys in PKCS #8** as [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and `openssl genpkey -algorithm ML-DSA-65` write them: the seed, the expanded key, or both. A seed signs through `sign_from_seed`, and an expanded key alone through `sign`. At startup a seed must expand to the first certificate's public key, and to the expanded key if that is present too. An expanded key alone must make a signature that the certificate's key verifies. Any other key is refused, with a reason.
* **The optional pair, SecP384r1MLKEM1024 with ML-DSA-87.** The group SecP384r1MLKEM1024 (`0x11ED`, RFC 10024) is taken on the same terms when the client sent no X25519MLKEM768 share, and a retry asks for it when it is listed and X25519MLKEM768 is not. The server's P-384 secret is 48 fresh random bytes. If they are not below the group's order, which happens with probability about 2^-190, the library refuses them and the handshake ends with `internal_error`. ML-DSA-87 certificates sign with `mldsa87` (`0x0906`) in the same way as ML-DSA-65, from keys in the same three forms. Either signature goes with either group, and with X25519.
* **Longer chains.** A chain with an ML-DSA key may be up to 24 KiB as its Certificate message. ECDSA chains keep their limit of about 15.5 KiB. The server's flight after the ServerHello is protected in place as several records of at most 16 KiB when it is longer than one, as an ML-DSA-65 chain of three certificates is, or an ML-DSA-87 chain of two (`seal_all` in `crates/tls/src/record.rt`).

`tools/pq-demo.sh` makes an ML-DSA-65 CA and leaf, serves them on a free port of 127.0.0.1, and shows what curl and `openssl s_client` report. `ALGORITHM=ML-DSA-87 GROUP=SecP384r1MLKEM1024` runs it on the optional pair. `tests/test_pq_tls.py` holds the same checks and more, at both levels: the retries, every key form, keys that do not belong, long chains record by record, refused shares, the preference between the hybrids, and an ECDSA certificate with every group. Its client side of the hybrids is OpenSSL's, through ctypes, so it needs OpenSSL 3.5 or later.

**Where it comes from.** The cryptography is in our published Rattle libraries, pinned by commit in `MODULE.bazel`. What their READMEs claim is all that is claimed for them here.

| Library | Gives ratgnix | Verified | Tested |
| --- | --- | --- | --- |
| [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768/blob/0d2f618c121f35fc06f8be172bfea60168e63bb7/README.md) `0d2f618` | `server_respond` and `alert` | Proved: the layout of the shares and of the secret, the X25519 halves against an RFC 7748 specification, each outcome, all-zero outputs on failure, and no panics | The ML-KEM-768 half, which has no functional contract: NIST ACVP, Wycheproof and C2SP CCTV vectors, and OpenSSL 3.5 interoperability |
| [rattle-secp384r1mlkem1024](https://github.com/mikekelly/rattle-secp384r1mlkem1024/blob/e0d4b5f71fe1c7d8672b518a911d74f3bbe6a101/README.md) `e0d4b5f` | `server_respond` and `alert` for SecP384r1MLKEM1024 | Proved: the layout, the outcomes, all-zero outputs on failure, no panics, and the P-384 parts as rattle-p384's code computes them. That those are SP 800-56A's ECDH is proved only given rattle-p384's hypothesis `RcbLaws`, which is not proved | The ML-KEM-1024 half, which has no functional contract: vectors and OpenSSL 3.5 interoperability, as its README lists |
| [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem) `da3d2c7`, [rattle-x25519](https://github.com/mikekelly/rattle-x25519) `4999802` and [rattle-p384](https://github.com/mikekelly/rattle-p384) `fb8bf19` | ML-KEM-768 and ML-KEM-1024, X25519 and P-384 inside the above | As their READMEs say. rattle-x25519mlkem768 pins rattle-mlkem at `5160682`. The root module can give one commit, and `da3d2c7` is three commits later with the same `mlkem/` and `fips203/` sources, so the code is the same | As their READMEs say |
| [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa/blob/f36032f396461e2c6e6f765230f46ea36685694d/README.md) `f36032f` | ML-DSA-65 and ML-DSA-87 `sign`, `sign_from_seed`, `generate_key_pair` and `verify` | Proved: no panics, every index in bounds, no overflow, the coefficient bounds, and functional contracts for the arithmetic and encoding kernels. Termination of the rejection samplers is not proved. The public functions have no functional contract | Key generation, signing and verification: NIST ACVP, Wycheproof, C2SP CCTV, and byte-exact agreement with OpenSSL 3.5 |
| [rattle-sha3](https://github.com/mikekelly/rattle-sha3) `74185fa` | SHA-3 and SHAKE for both, at one commit for the whole graph | As its README says | As its README says |

**What is proved, and what is only tested.**

* **Proved, by the checked build.** `bazel build //:ratgnix` passes, so the executable's verdict holds as before: the whole program has no undefined behavior for any input, and each library's preconditions hold at every call ratgnix makes into it. `crates/tls` keeps `#![never_panics]`, and that now covers the new code too: reading the hybrid share and the schemes, the ServerHello of any group, the key schedule's longer input, the record splitting, and reading ML-DSA keys and certificates. The new code adds no axiom, no `unproved` and no raised limit, and no contract was weakened.
* **Tested only.** That the handshake is right: the choice of group and scheme, the retry, the transcript, the record splitting and the mapping of outcomes to alerts have no functional contract. They are tested by `tests/test_pq_tls.py` against curl 8.18 and OpenSSL 3.5.5, and the earlier TLS, HTTP/2 and proxy tests still pass. So are the parts of the libraries that their READMEs list as tested only, chiefly that ML-KEM-768's half and ML-DSA's signatures are FIPS 203's and FIPS 204's.
* **Not claimed.** The server-wide no-panic goal stays open, as above. Nothing is claimed about timing. Wiping secrets is attempted where this code holds them, but Rattle makes no claim that a wipe survives optimization, and the libraries keep copies of secrets in their own stack frames, as their READMEs say. Nothing here is FIPS validated.

**Not supported.**

* **QUIC and HTTP/3 are unchanged:** X25519 and ECDSA P-256 only. Post-quantum QUIC was not attempted. An ML-DSA flight, about 9 KB with a leaf certificate alone, is more than twice what a server may send in answer to a 1,200-byte Initial datagram before the client's address is validated (three times what it received, RFC 9000 section 8.1), and the hybrid's ServerHello alone is longer than a minimum-size Initial datagram. Both would lean on parts of ratgnix's QUIC that no test here exercises. A server whose certificate is ML-DSA therefore cannot have a `quic` listener: startup refuses it. Over QUIC a hybrid share is ignored, unless its size is wrong, which is refused there too.
* One certificate per server, as before. A server with an ML-DSA certificate cannot be reached by a client that does not take its scheme, which today includes the common browsers. An ECDSA certificate with X25519MLKEM768 reaches them.
* SecP256r1MLKEM768, pure ML-KEM groups, ML-DSA-44, HashML-DSA, composite signatures, encrypted keys and client certificates.

## Building

The compiler runs on x86-64-v3 Linux. It is a third-party build of an unaudited preview, so keep it in a sandbox.

```sh
tools/preview-toolchain.sh ../rattle     # pinned Rattle source and compiler, checked by hash
make dev RATTLE=../rattle/rattle         # seconds, proves nothing: for iteration only
make test RATTLE=../rattle/rattle        # the test suite, against the unproved build
make check                               # Bazel: prove every goal, then optimize
build/ratgnix-dev -c conf/http1.conf     # proxy :8080 to two backends on :9001 and :9002
```

The unproved builds read the post-quantum libraries from Bazel's copies of them, so run `bazel fetch //:ratgnix` once before `make dev` or `make test`.

`tools/sandbox.sh` runs a command beside the compiler with no network, no capabilities and a memory limit. The [hosted job](.github/workflows/check.yml) runs `make check`'s build on each push, runs the test suite against the checked executable and keeps it.

**Keep this out of production.** The [readiness review](docs/readiness.md) lists the open safety, interoperability and operations requirements.
