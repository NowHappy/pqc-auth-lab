# What was verified

Baseline recorded on **2026-12-11 (Asia/Seoul)** on macOS arm64. These are measured local results; they are not a claim that the initial remote CI or all platforms passed. New CI results are available in the repository's Actions tab.

## Spring interoperability

[Recorded JSON](recorded-spring-report.json) preserves the run's versions, expected outcomes, observations and summary. Tokens and private keys are not included. A saved report is evidence of that run, not a fresh verification.

| Valid token | Existing RSA profile | Custom PQC profile |
| --- | --- | --- |
| RS256 | 200 / authenticated | 200 / authenticated |
| ML-DSA-65 | 401 / unsupported_algorithm | 200 / authenticated |

There are 13 cases for each algorithm plus a missing-token case. All 27 are sent to both profiles: **54/54 expected HTTP outcomes**. Successful responses identify `fictional-demo-user`. Rejection cases check the status, Bearer challenge and expected reason. Provider, startup and transport failures must not count as successful token rejection.

The RSA profile intentionally does not verify ML-DSA signatures. Its rejection shows an algorithm-policy boundary, not successful examination of the token's signature or claims. The custom PQC profile exercises the JDK verifier and shared claims policy.

| Runtime component | Recorded version |
| --- | --- |
| Spring Boot | 4.2.0 |
| Spring Security | 7.2.0 |
| Nimbus JOSE + JWT | 10.9.1 |
| Java / ML-DSA provider | 25.0.4.1 / SUN |
| OpenSSL producer | 4.1.0 |

These are runtime observations for the saved baseline. The Gradle lockfile and checksum verification metadata constrain Java dependencies; `Cargo.lock` constrains Rust dependencies. Different installed providers can change availability, which is reported by the experiment.

## Other checks in the baseline

| Check | Recorded result |
| --- | --- |
| Rust unit/integration tests | 5 passed |
| Java decoder tests with real RSA and ML-DSA signatures | 4 passed |
| Separate TLS/token suite | 22/22 expected outcomes |
| Chrome dashboard | Spring status table, both JSON downloads, token selection and mobile overflow checks passed |
| Launcher | JSON-only stdout for `--interop-report`; incompatible shell Java replaced with installed JDK 25 for the process |
| Failure injection | Missing JAR and missing Java executable return failure; no new lab scratch directories remained after those runs |

The Java regression suite includes duplicate JSON members and trailing JSON content, as well as altered signatures and correctly signed invalid claims. The Rust side independently checks result identities, expected status/reason, successful subject, and missing or duplicate outcomes.

## Reproduce

Install the requirements in the [README](../README.md), then run:

```sh
cargo fmt -- --check
cargo test --locked
./spring-consumer/gradlew -p spring-consumer --no-daemon test bootJar
./run-demo.sh --interop-report > interop-report.json
```

Start `./run-demo.sh` separately for HTTP checks:

```sh
python3 scripts/smoke.py
python3 scripts/interop-smoke.py
node scripts/browser-smoke.mjs  # optional; Node 22+ and Chrome
```

`./run.sh --report` records the separate TLS/token experiment as JSON and exits nonzero when a provider is unavailable, a TLS round trip fails, or any expected rejection/token check fails. Inspect the report for the specific failure; HTTP smoke checks additionally exercise the local server boundary.

## Interpreting sizes and timings

The [recorded TLS/token JSON](recorded-crypto-report.json) includes signature sizes and local measurements. The saved fictional token strings were omitted from this public copy; measured sizes and verdicts are preserved. In that sample Ed25519 signatures were 64 bytes and ML-DSA-65 signatures were 3,309 bytes; the complete sample JWTs were 326 and 4,657 bytes respectively. JWT sizes also include the headers, claims and Base64url encoding.

Single-run token timings include subprocess startup and file I/O. They are not isolated cryptographic benchmarks or production-throughput measurements. No security audit, FIPS validation, external-service scan, OIDC flow or production deployment is represented by this report.
