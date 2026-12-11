# PQC Auth Lab

**Will your Spring Security API accept a post-quantum JWT?**

Send real RS256 and ML-DSA-65 tokens through two Spring Security configurations. See which requests succeed, why others are rejected, and what must change when the signature algorithm changes.

[Recorded results preview](https://nowhappy.github.io/pqc-auth-lab/) · [한국어](README.ko.md) · [Verification](docs/verification.md) · [Contribute](CONTRIBUTING.md)

The preview displays a saved run. It does **not** execute cryptography in your browser. Run the lab locally to generate fresh keys, tokens, TLS connections, and HTTP results.

| Valid token | Existing RSA configuration | Explicit PQC extension |
| --- | --- | --- |
| RS256 | **200** — authenticated | **200** — authenticated |
| ML-DSA-65 | **401** — unsupported algorithm | **200** — authenticated |

The PQC column uses a **custom lab decoder** backed by the JDK's ML-DSA implementation. It is not a claim that Spring Security or Nimbus supports this configuration out of the box.

![PQC Auth Lab showing recorded Spring Security compatibility results](docs/assets/demo.png)

## Quick start

Requirements: **Rust stable/Cargo**, a C compiler, CMake and Perl, **JDK 25**, and **OpenSSL 3.5+ with ML-DSA available**. The Gradle build selects a Java 25 toolchain; having only a later JDK is not sufficient. Initial builds download dependencies. The experiments themselves run on loopback.

```sh
git clone https://github.com/NowHappy/pqc-auth-lab.git
cd pqc-auth-lab
./run-demo.sh
```

Open **http://127.0.0.1:8769** and run the Spring compatibility experiment. Download the result as JSON from the page. Stop the server with `Ctrl+C`.

The launcher builds the Java consumer, then starts the Rust dashboard. It does not install tools or change your shell configuration. To choose your tools explicitly:

```sh
JAVA_HOME=/path/to/jdk-25 \
OPENSSL_BIN=/path/to/openssl \
./run-demo.sh
```

For a report without the dashboard:

```sh
./run-demo.sh --interop-report > interop-report.json
```

This command exits nonzero if the consumer cannot run or its HTTP results differ from the expected status, reason, or authenticated subject. `JAVA_BIN` selects the Java executable; `PQC_LAB_PORT` selects the dashboard port. The server binds only to `127.0.0.1`.

## What the experiment proves

The Rust/OpenSSL producer generates ephemeral signing keys and fictional JWTs. An independent Java process starts a real Spring Security filter chain, calls its protected endpoints over HTTP, and returns a report. Signing private keys are removed before Java receives the fixtures; Java receives public keys and tokens only.

The suite sends **27 cases through 2 configurations = 54 HTTP requests**. It checks successful authentication as well as signature and payload tampering, a different signing key, expiry, issuer/audience, future timestamps, key ID, unsupported headers, and missing tokens. A 401 counts as expected only when its rejection reason also matches. Rust independently checks the returned results for missing or duplicate cases and mismatched verdicts.

The [recorded baseline](docs/verification.md) passed **54/54 HTTP outcomes**, **5 Rust tests**, and **4 Java tests** on 2026-12-11. These are results for the pinned versions and this lab's policies, not a certification of every Spring deployment. [GitHub Actions](https://github.com/NowHappy/pqc-auth-lab/actions) reports subsequent runs separately.

## Three different PQC questions

| Experiment | What actually runs | Boundary |
| --- | --- | --- |
| Spring JWT interoperability | OpenSSL signs; stock Nimbus RSA or a custom JDK ML-DSA decoder verifies through Spring Security | Real local HTTP; no OIDC login or JWKS discovery |
| TLS key exchange | Separate Rust TLS 1.3 loopback connections using X25519 and X25519MLKEM768 | Both certificates use classical ECDSA P-256 signatures |
| Token size and rejection policies | OpenSSL Ed25519 and ML-DSA-65 signatures, plus 22 combined TLS/token checks | Fixed fictional profiles; independent of the Spring HTTP harness |

The TLS connection is a separate experiment. It does not protect the browser dashboard or Spring harness. Hybrid key exchange does not make the certificate, token, or entire application post-quantum secure. JWT payloads are not encrypted.

This is an interoperability lab, not a production authentication server, Keycloak replacement, pure-Rust cryptographic implementation, or FIPS-validated product. It uses `rustls`/`aws-lc-rs`, OpenSSL CLI, and Java cryptography. See [architecture and limits](docs/architecture.md).

## Check a change

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
./spring-consumer/gradlew -p spring-consumer --no-daemon test bootJar
./run-demo.sh --interop-report > interop-report.json
```

With the dashboard running in another terminal:

```sh
python3 scripts/smoke.py
python3 scripts/interop-smoke.py
```

The optional `node scripts/browser-smoke.mjs` checks the page and JSON downloads with Node 22+ and Chrome in a separate temporary profile. It stores local artifacts under `evidence/`.

## Help test the next boundary

Useful contributions include a reproducible report from another platform, another explicitly configured JWT consumer, or a test that distinguishes a signature failure from a claims-policy failure. Read the [contribution guide](CONTRIBUTING.md) and [roadmap](docs/roadmap.md).

If you want to follow new compatibility results, star the repository or watch releases. Reproduction reports are especially useful: include the versions and the exact result that differed.

## License and provenance

Original project code is [MIT licensed](LICENSE). The bundled Gradle Wrapper retains its [Apache-2.0 license and attribution](docs/third-party/README.md); downloaded dependencies keep their own licenses. The code and documentation were developed with assistance from OpenAI Codex.
