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

* **Two hybrid key exchanges** of [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html): X25519MLKEM768 (`0x11EC`) and, optionally, SecP384r1MLKEM1024 (`0x11ED`), beside X25519.
  * A group can be chosen only if the client lists it in supported_groups and sends a share for it. Of those, the server takes X25519MLKEM768, then SecP384r1MLKEM1024, then X25519.
  * If none can be chosen, a HelloRetryRequest asks for the first that the client listed, in the same order.
  * The second ClientHello must then hold one share, of that group, and be the first again in everything else that RFC 8446 section 4.1.2 does not let change: the random, the session ID, the suites and every other extension, padding aside. That is the client's obligation, but the server checks it.
  * For each handshake the server draws 176 bytes from `getrandom`: 32 for the server random, 32 for the X25519 secret, 32 for ML-KEM's encapsulation, 32 for an ML-DSA signature and 48 for the P-384 secret.
  * A share of the wrong size (1,216 bytes for X25519MLKEM768, 1,665 for SecP384r1MLKEM1024), or an exchange that ends in anything but `Success`, ends the handshake with the alert the library's `alert` gives. That is `illegal_parameter` for the peer's faults, and `internal_error` for a P-384 secret the library refuses. A secret is refused if it is zero or not below the group's order, which happens with probability about 2^-194.
  * The whole shared secret goes into HKDF-Extract (`crates/tls/src/schedule.rt`): 64 bytes for X25519MLKEM768, 80 for SecP384r1MLKEM1024.
* **ML-DSA-65 and ML-DSA-87 certificates**, with the signature schemes `mldsa65` (`0x0905`) and `mldsa87` (`0x0906`) of [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/).
  * CertificateVerify is pure ML-DSA over TLS 1.3's signed content (64 spaces, the context string, a zero byte and the transcript hash), with an empty ML-DSA context, hedged with 32 fresh random bytes.
  * The scheme follows the certificate's key, and a client that does not list it gets `handshake_failure`.
  * ECDSA P-256 certificates work as before, with every group.
* **ML-DSA private keys in PKCS #8** as [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and `openssl genpkey` write them: the seed, the expanded key, or both. RFC 5958's v2 form, with the public key after the private key, is read too. A seed signs through `sign_from_seed`, and an expanded key alone through `sign`.
* **Checks at startup.**
  * A seed must expand to the first certificate's public key, and to the expanded key if that is present too.
  * An expanded key alone must make a signature that the certificate's key verifies.
  * A v2 public key must be the certificate's.
  * If the first certificate has a KeyUsage, it must allow digitalSignature (RFC 8446 section 4.4.2.2). This now holds for ECDSA certificates too.
  * Any other key or certificate is refused, with a reason.
  * Nothing else in the certificates is checked, as upstream: validity dates, names, extended key usage, the chain's order and signatures, and revocation are the operator's to get right.
* **Longer chains.** A chain with an ML-DSA key may be up to 24 KiB as its Certificate message. ECDSA chains keep their limit of about 15.5 KiB. When the server's flight after the ServerHello is longer than one record, it is protected in place as several records of at most 16 KiB, as an ML-DSA-65 chain of three certificates needs, or an ML-DSA-87 chain of two (`seal_all` in `crates/tls/src/record.rt`).

`tools/pq-demo.sh` makes an ML-DSA-65 CA and leaf, serves them on a free port of 127.0.0.1, and shows what curl and `openssl s_client` report. `ALGORITHM=ML-DSA-87 GROUP=SecP384r1MLKEM1024 tools/pq-demo.sh` does the same for the optional pair.

`tests/test_pq_tls.py` holds the same checks and more, at both levels:

* the group rules, the retries, and second hellos that change what they may not;
* every key form, and keys and certificates that do not belong or may not sign;
* long chains, record by record;
* refused shares;
* an ECDSA certificate with every group.

Its client side of the hybrids is OpenSSL's, through ctypes, so it needs OpenSSL 3.5 or later. Without that the tests skip, and with `RATGNIX_REQUIRE_PQ=1` they run anyway and fail.

**Continuous integration.** Upstream's hosted job (`.github/workflows/check.yml`) runs only on pushes to `main`, `try` and `proof/**`, on GitHub's ubuntu-24.04, so not on this branch. That image's OpenSSL 3.0 has neither ML-DSA nor the hybrids, so the post-quantum tests would be skipped there. They were run on a separate host, with OpenSSL 3.5.5, curl 8.18 and `RATGNIX_REQUIRE_PQ=1` ([build log](docs/log.md)).

**Where it comes from.** The cryptography is in our published Rattle libraries, pinned by commit in `MODULE.bazel`. What their READMEs claim is all that is claimed for them here.

| Library | Gives ratgnix | Verified | Tested |
| --- | --- | --- | --- |
| [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768/blob/0d2f618c121f35fc06f8be172bfea60168e63bb7/README.md#what-is-proved-and-what-is-only-tested) `0d2f618` | `server_respond` and `alert` | Proved: the layout of the shares and of the secret, the X25519 halves against an RFC 7748 specification, all-zero outputs on failure, no panics, and the outcome as a function of the X25519 result and of ML-KEM-768's. Those ML-KEM-768 values (ciphertext, secret and whether it accepted the key) appear only existentially. The contracts do not say they are ML-KEM-768's, nor that a valid exchange succeeds | The ML-KEM-768 half, which has no functional contract: NIST ACVP, Wycheproof and C2SP CCTV vectors, and OpenSSL 3.5 interoperability |
| [rattle-secp384r1mlkem1024](https://github.com/mikekelly/rattle-secp384r1mlkem1024/blob/e0d4b5f71fe1c7d8672b518a911d74f3bbe6a101/README.md#what-is-proved-and-what-is-only-tested) `e0d4b5f` | `server_respond` and `alert` for SecP384r1MLKEM1024 | Proved: the layout, all-zero outputs on failure, no panics, and the outcome and the P-384 parts as functions of rattle-p384's code, with ML-KEM-1024's values existential as above. Two hypotheses carry the rest, and neither is proved in that repository or here, nor is either a build axiom. `RcbLaws` makes those P-384 parts SP 800-56A's ECDH: the implemented formulas compute the affine group law. `GroupLaws` makes the specification's window SEC 1's dQ: closure and associativity of affine addition | The ML-KEM-1024 half, which has no functional contract: vectors and OpenSSL 3.5 interoperability, as its README lists |
| [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem/blob/da3d2c75fd55c10c835331e4d2ad5212e61929d0/README.md) `da3d2c7`, [rattle-x25519](https://github.com/mikekelly/rattle-x25519/blob/49998022bca3ce25831544485374f5f0ecf722de/README.md) `4999802` and [rattle-p384](https://github.com/mikekelly/rattle-p384/blob/fb8bf193092aea6d0dfe030a34562bc57e93e6c1/README.md) `fb8bf19` | ML-KEM-768 and ML-KEM-1024, X25519 and P-384 inside the above | As their READMEs say. rattle-x25519mlkem768 pins rattle-mlkem at `5160682`. The root module can give one commit, and `da3d2c7` is three commits later with the same `mlkem/` and `fips203/` sources, so the code is the same | As their READMEs say |
| [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa/blob/f36032f396461e2c6e6f765230f46ea36685694d/README.md) `f36032f` | ML-DSA-65 and ML-DSA-87 `sign`, `sign_from_seed`, `generate_key_pair` and `verify` | Proved: no panics, every index in bounds, no overflow, the coefficient bounds, and functional contracts for the arithmetic and encoding kernels. Termination of the rejection samplers is not proved. The public functions have no functional contract | Key generation, signing and verification: NIST ACVP, Wycheproof, C2SP CCTV, and byte-exact agreement with OpenSSL 3.5 |
| [rattle-sha3](https://github.com/mikekelly/rattle-sha3/blob/74185faa48d67e42f3b32d1404e2fdb7fa183626/README.md) `74185fa` | SHA-3 and SHAKE for both, at one commit for the whole graph | As its README says | As its README says |

**What is proved, and what is only tested.**

* **Proved, by the checked build.** `bazel build //:ratgnix` passes, so the executable's verdict holds as before: the whole program has no undefined behavior for any input, and each library's preconditions hold at every call ratgnix makes into it. `crates/tls` keeps `#![never_panics]`, and that now covers the new code too: reading the hybrid shares and the schemes, the retry checks, the ServerHello of any group, the key schedule's longer input, the record splitting, and reading ML-DSA keys and certificates. The new code adds no axiom, no `unproved` and no raised limit, and no contract was weakened.
* **Tested only.** That the handshake is right: the choice of group and scheme, the retry and its checks, the transcript, the record splitting, the startup checks and the mapping of outcomes to alerts have no functional contract. They are tested by `tests/test_pq_tls.py` against curl 8.18 and OpenSSL 3.5.5, and the earlier TLS, HTTP/2 and proxy tests still pass. So are the parts of the libraries that their READMEs list as tested only, chiefly that the ML-KEM halves and ML-DSA's signatures are FIPS 203's and FIPS 204's.
* **Not claimed.** The server-wide no-panic goal stays open, as above. Nothing is claimed about timing. `crates/tls` avoids branches on secrets in its own code, but rattle-mldsa's signing branches on secret data in places its README lists ("Constant time"). Wiping secrets is attempted where this code holds them, but Rattle makes no claim that a wipe survives optimization, and the libraries keep copies of secrets in their own stack frames, as their READMEs say. Nothing here is FIPS validated.

**Not supported.**

* **QUIC and HTTP/3 are unchanged:** X25519 and ECDSA P-256 only. Post-quantum QUIC was not attempted.
  * An ML-DSA-65 flight with a leaf certificate alone is about 9 KB, and an ML-DSA-87 one about 12 KB. That is more than a server may send before the client's address is validated: three times what the client sent (RFC 9000 section 8.1), 3,600 bytes for one 1,200-byte Initial datagram. Getting through would take a Retry, or waiting for the client's acknowledgements, with flights this large.
  * The hybrids' hellos are larger too. A client's ClientHello spans two Initial datagrams, and the X25519MLKEM768 ServerHello alone is 1,178 bytes.
  * No test here exercises ratgnix's QUIC under those conditions. A server whose certificate is ML-DSA therefore cannot have a `quic` listener: startup refuses it. Over QUIC a hybrid share is ignored, unless its size is wrong, which is refused there too.
* One certificate per server, as before. A server with an ML-DSA certificate cannot be reached by a client that does not offer its scheme. Browsers were not tried. An ECDSA certificate with either hybrid was tested with curl, OpenSSL and a synthetic browser-like hello.
* SecP256r1MLKEM768, pure ML-KEM groups, ML-DSA-44, HashML-DSA, composite signatures, encrypted keys and client certificates.

## Building

The compiler runs on x86-64-v3 Linux. It is a third-party build of an unaudited preview, so keep it in a sandbox.

```sh
tools/preview-toolchain.sh ../rattle     # pinned Rattle source and compiler, checked by hash
bazel fetch //:ratgnix                   # the pinned post-quantum libraries, which make dev reads too
make dev RATTLE=../rattle/rattle         # seconds, proves nothing: for iteration only
make test RATTLE=../rattle/rattle        # the test suite, against the unproved build
make check                               # Bazel: prove every goal, then optimize
build/ratgnix-dev -c conf/http1.conf     # proxy :8080 to two backends on :9001 and :9002
```

`tools/sandbox.sh` runs a command beside the compiler with no network, no capabilities and a memory limit. The [hosted job](.github/workflows/check.yml) runs `make check`'s build on each push to `main`, `try` and `proof/**`, runs the test suite against the checked executable and keeps it. It does not run on `pq-tls`, and could not run the post-quantum tests if it did ([above](#post-quantum-tls)).

**Keep this out of production.** The [readiness review](docs/readiness.md) lists the open safety, interoperability and operations requirements.
