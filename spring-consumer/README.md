# Spring Security interoperability consumer

This executable starts a real Spring Boot server on an ephemeral `127.0.0.1` port, makes HTTP requests through Spring Security's bearer-token filter, writes a result report, and closes the server. All keys and JWTs come from the Rust lab's fresh fictional fixtures. The Java process receives only public keys; it never loads the signing private keys.

Two deliberately bounded profiles are compared:

| Endpoint | Signature verification | Shared lab policy |
| --- | --- | --- |
| `/legacy` | Stock `NimbusJwtDecoder.withPublicKey` for RS256 | Pinned algorithm and key ID, `typ=JWT`, no `crit` or `b64`, fixed issuer/audience, required expiry/issued-at/subject, optional not-before, no clock skew |
| `/pqc` | Same Nimbus RSA decoder plus an explicit custom `JwtDecoder` using JDK `Signature("ML-DSA-65")` | Identical claims/header policy |

The PQC implementation is **custom lab integration**, not native ML-DSA support in the selected Spring Security/Nimbus version. ML-DSA uses the default empty context required for this JOSE profile. This app is not an OIDC identity provider or a production verifier library.

## Run

JDK 25 is required. From this directory:

```sh
./gradlew --no-daemon --max-workers=2 test bootJar
java -jar build/libs/spring-consumer.jar \
  --lab.fixtures=/absolute/path/to/fixtures.json \
  --lab.report=/absolute/path/to/report.json
```

Generate fresh fixtures immediately before running the executable. They expire after five minutes. The parent project's launcher handles fixture generation, private-key cleanup, process time limits, and the web UI.

The executable accepts only the two local file arguments. Server binding and request URLs are fixed to loopback. There is no endpoint for replacing trusted keys or accepting remote key URLs. Its HTTP transport is separate from the Rust TLS experiment.

## Result checks

A passing case requires all of these:

- The actual HTTP status equals the expected status.
- A successful response identifies the fictional authenticated user.
- A rejected response has a Bearer challenge and the exact expected rejection reason.

Legacy-profile ML-DSA cases are expected to fail at the algorithm policy boundary. Those cases do not establish that the legacy verifier examined the PQC signature or claims. Upgraded-profile cases exercise actual JCA signature verification and subsequent claims policy.

Unexpected provider/configuration failures must not count as successful 401 rejection checks. A failed scenario remains in the JSON report, and the executable exits nonzero. A startup or transport error aborts the harness and is reported by the parent launcher as an unavailable experiment.

The four Java tests cover actual RSA and ML-DSA signatures, algorithm pinning, signature and payload tampering, a different signing key, correctly signed invalid claims, key/header policy, duplicate JSON members, null headers, and correctly signed JSON with trailing content. The separate HTTP harness verifies the complete filter-chain path using OpenSSL-generated fixtures from Rust.

Dependency versions are pinned by the Spring Boot 4.2.0 BOM and the Gradle lockfile. Reports read Spring Boot, Spring Security, Nimbus and Java versions from the actual runtime.
