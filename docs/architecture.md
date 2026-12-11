# Architecture and experiment boundaries

```mermaid
flowchart LR
  UI[Local dashboard] --> Rust[Rust experiment runner]
  Rust --> OpenSSL[OpenSSL: fresh keys and signed fictional tokens]
  OpenSSL --> Fixtures[Public keys and token fixtures]
  Fixtures --> Java[Independent Java process]
  Java --> RSA[Spring /legacy: Nimbus RSA decoder]
  Java --> PQC[Spring /pqc: RSA plus custom JDK ML-DSA decoder]
  RSA --> Report[Observed HTTP status, reason and subject]
  PQC --> Report
  Report --> Check[Rust independently checks expected results]
  Check --> UI
```

The Java process receives public keys and fictional tokens, not signing private keys. Its protected API is a real Spring Boot server bound to an ephemeral loopback port. The dashboard and Java HTTP harness use local HTTP. A separate TLS experiment opens separate Rust client/server connections.

## Components

| Path | Responsibility |
| --- | --- |
| `src/main.rs` | Local HTTP boundary, experiment endpoints and report CLI |
| `src/interop_lab.rs` | Consumer process lifetime, private scratch directory and independent report validation |
| `src/token_lab.rs` | OpenSSL subprocesses, fresh keys, bounded token profiles and fixtures |
| `src/tls_lab.rs` | Actual loopback TLS, negotiated group, traffic measurements and rejection checks |
| `spring-consumer/` | Real Spring filter chain, explicit ML-DSA decoder and HTTP harness |
| `web/` | Local experiment interface |
| `docs/demo/` | Static recorded-results preview; no live cryptography |

## Decoder policy

Both profiles enforce the lab's fixed issuer/audience, allowed algorithms and key IDs, required claims, time rules and header policy. `/legacy` uses `NimbusJwtDecoder.withPublicKey` for RSA. `/pqc` adds an explicit custom `JwtDecoder` using JDK `Signature("ML-DSA-65")`. Keys are pinned by the fixture; neither path resolves arbitrary key URLs from token headers.

ML-DSA uses pure mode and an empty context for the JOSE profile. The OpenSSL-to-Java fixture carries an X.509 SubjectPublicKeyInfo public key, not an AKP JWK. Therefore this experiment does not demonstrate JWK/JWKS discovery, rotation or interoperability. See [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) and [Java 25 security algorithm names and encodings](https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html).

OpenSSL supplies the signing implementation; Java supplies the independent verification implementation. ML-DSA availability depends on the installed provider. See the [OpenSSL ML-DSA provider documentation](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/).

## Key and process handling

Each run creates new keys. TLS keys stay in process memory. OpenSSL scratch directories and files use Unix modes `0700` and `0600`; cleanup is attempted on normal and error exits. A forced process termination or system failure can prevent cleanup. File deletion is not a guarantee of secure disk erasure. API reports do not contain private keys.

OpenSSL commands have a 10-second limit, TLS sockets a 5-second limit, and the Java consumer a 45-second limit. Local HTTP execution endpoints validate Host, Origin and the experiment header. They do not accept external tokens, keys, arbitrary destinations or arbitrary file paths from HTTP clients.

## Separate security properties

The TLS suite compares X25519 with X25519MLKEM768. Both cases use an ECDSA P-256/SHA-256 certificate, so hybrid key exchange does not imply PQC server authentication. Token signatures are a separate layer, and JWT claims remain readable. ML-KEM and ML-DSA serve different purposes; see [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

The project has no user directory, SSO, MFA, session store, SAML, LDAP, OIDC discovery, login flow, JWKS endpoint, key rotation or production key store. It is not a production IAM service, a Keycloak replacement, or a FIPS-validated product.
