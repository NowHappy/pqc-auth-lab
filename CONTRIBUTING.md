# Contributing

A useful contribution makes a compatibility claim reproducible. Start with a small bug fix, a new rejection regression, an installation clarification, or a concrete consumer/version proposal.

## Before changing code

Search existing issues and pull requests. For another consumer, a new trust model, OIDC/JWKS support or a major dependency change, open an issue describing the expected behavior and how it will be measured. A minimal reproduction should use fictional tokens and disposable keys.

## Development

Use the requirements and launcher in the [README](README.md). Run the checks relevant to your change:

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
./spring-consumer/gradlew -p spring-consumer --no-daemon test bootJar
./run-demo.sh --interop-report > interop-report.json
```

For HTTP or UI changes, start the dashboard and run the smoke scripts. Do not replace recorded evidence with a claimed fresh result unless you actually reran it. Identify the commit, platform, versions and exact commands in your PR.

## Tests and reports

A rejection is useful only when the expected reason matches. Preserve positive controls, pinned algorithms/keys and the shared claims policy. Provider failures, missing executables and startup errors are infrastructure failures, not successful security checks. Do not broaden a claim from one configured decoder to all Spring or JWT implementations.

Keep build outputs, local logs, private keys, credentials, real tokens and personal paths out of commits. Fresh fictional public-key fixtures may be useful in tests, but never publish live signing material. Preserve Cargo/Gradle locks and dependency verification checksums; explain any dependency update.

## Pull requests

Explain the concrete behavior before and after the change, link the issue when applicable, and report the tests actually run. Mention material limitations. Keep unrelated refactors separate. AI assistance is welcome when disclosed and reviewed; contributors remain responsible for correctness and must be able to explain the change.

By submitting original contributions, you agree to license them under the project's MIT license. Keep third-party licensing and attribution intact. Treat other contributors respectfully and discuss technical disagreements with concrete examples.
