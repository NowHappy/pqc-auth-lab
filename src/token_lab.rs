//! Local JWS experiment. Cryptography is delegated to the OpenSSL CLI;
//! this is not a general-purpose JWT verifier or an OIDC identity provider.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ISSUER: &str = "https://issuer.pqc-lab.invalid";
const AUDIENCE: &str = "pqc-lab-demo";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    fn new() -> Result<Self, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        for _ in 0..10 {
            let path = std::env::temp_dir().join(format!(
                "pqc-auth-jws-{}-{stamp}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Cannot create private key directory: {e}")),
            }
        }
        Err("Cannot allocate a private key directory".into())
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        let path = self.file(name);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&path).map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        Ok(path)
    }

    fn cleanup(self) -> Result<(), String> {
        fs::remove_dir_all(&self.0).map_err(|e| format!("Temporary key cleanup failed: {e}"))
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Provider {
    executable: OsString,
    version: String,
}

impl Provider {
    fn discover() -> Result<Self, String> {
        let executable = if let Some(explicit) = std::env::var_os("OPENSSL_BIN") {
            explicit
        } else if Path::new("/opt/homebrew/bin/openssl").is_file() {
            "/opt/homebrew/bin/openssl".into()
        } else if Path::new("/usr/local/bin/openssl").is_file() {
            "/usr/local/bin/openssl".into()
        } else {
            "openssl".into()
        };
        let mut provider = Self {
            executable,
            version: String::new(),
        };
        let output = provider.success(&["version".into()])?;
        provider.version = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(provider)
    }

    fn execute(&self, args: &[OsString]) -> Result<Output, String> {
        // Never use a shell: algorithm names and file paths are separate arguments.
        let mut child = Command::new(&self.executable)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Cannot start OpenSSL (set OPENSSL_BIN): {e}"))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return child.wait_with_output().map_err(|e| e.to_string()),
                Ok(None) if started.elapsed() < COMMAND_TIMEOUT => {
                    thread::sleep(Duration::from_millis(2));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("OpenSSL command exceeded the 10-second timeout".into());
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Cannot wait for OpenSSL: {e}"));
                }
            }
        }
    }

    fn success(&self, args: &[OsString]) -> Result<Output, String> {
        let output = self.execute(args)?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(format!("OpenSSL command failed: {}", diagnostic(&output)))
        }
    }
}

fn diagnostic(output: &Output) -> String {
    // Commands never print private keys; retain bounded provider diagnostics.
    format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .chars()
    .take(600)
    .collect()
}

fn signing_input(algorithm: &str, claims: &Value) -> String {
    let header = json!({"alg": algorithm, "typ": "JWT", "kid": format!("ephemeral-{algorithm}")});
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn sign(provider: &Provider, directory: &PrivateDirectory, input: &str) -> Result<Vec<u8>, String> {
    let input_path = directory.write("sign-input", input.as_bytes())?;
    let signature_path = directory.write("signature", &[])?;
    // The provider's ML-DSA defaults are pure ML-DSA with the empty context;
    // no prehash, external-mu, or test-only message-encoding override is used.
    provider.success(&[
        "pkeyutl".into(),
        "-sign".into(),
        "-rawin".into(),
        "-inkey".into(),
        directory.file("private.pem").into_os_string(),
        "-in".into(),
        input_path.into_os_string(),
        "-out".into(),
        signature_path.clone().into_os_string(),
    ])?;
    fs::read(signature_path).map_err(|e| e.to_string())
}

fn token(
    provider: &Provider,
    directory: &PrivateDirectory,
    algorithm: &str,
    claims: &Value,
) -> Result<String, String> {
    let input = signing_input(algorithm, claims);
    let signature = sign(provider, directory, &input)?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Rejected(&'static str),
}

fn validate_claims(claims: &Value, now: u64) -> Verdict {
    if claims.get("iss").and_then(Value::as_str) != Some(ISSUER) {
        return Verdict::Rejected("issuer");
    }
    // This intentionally small lab profile uses one fixed string audience.
    if claims.get("aud").and_then(Value::as_str) != Some(AUDIENCE) {
        return Verdict::Rejected("audience");
    }
    if !claims
        .get("exp")
        .and_then(Value::as_u64)
        .is_some_and(|expiry| now < expiry)
    {
        return Verdict::Rejected("expiry");
    }
    if !claims
        .get("iat")
        .and_then(Value::as_u64)
        .is_some_and(|issued| issued <= now)
    {
        return Verdict::Rejected("issued_at");
    }
    if claims
        .get("sub")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Verdict::Rejected("subject");
    }
    Verdict::Accepted
}

fn verify(
    provider: &Provider,
    directory: &PrivateDirectory,
    compact: &str,
    pinned_algorithm: &str,
    supported_algorithms: &[&str],
    now: u64,
) -> Result<Verdict, String> {
    if compact.len() > 16_384 {
        return Ok(Verdict::Rejected("format"));
    }
    let parts: Vec<_> = compact.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Ok(Verdict::Rejected("format"));
    }
    let parse = |part: &str| -> Option<Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let Some(header) = parse(parts[0]) else {
        return Ok(Verdict::Rejected("format"));
    };
    let Some(algorithm) = header.get("alg").and_then(Value::as_str) else {
        return Ok(Verdict::Rejected("algorithm"));
    };
    if algorithm != pinned_algorithm || !supported_algorithms.contains(&algorithm) {
        return Ok(Verdict::Rejected("algorithm"));
    }
    if header.get("typ").and_then(Value::as_str) != Some("JWT")
        || header.get("kid").and_then(Value::as_str)
            != Some(format!("ephemeral-{pinned_algorithm}").as_str())
        || header.get("crit").is_some()
        || header.get("b64").is_some()
    {
        return Ok(Verdict::Rejected("header"));
    }
    let Some(claims) = parse(parts[1]) else {
        return Ok(Verdict::Rejected("format"));
    };
    let Ok(signature) = URL_SAFE_NO_PAD.decode(parts[2]) else {
        return Ok(Verdict::Rejected("format"));
    };
    let input_path = directory.write(
        "verify-input",
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
    )?;
    let signature_path = directory.write("verify-signature", &signature)?;
    let output = provider.execute(&[
        "pkeyutl".into(),
        "-verify".into(),
        "-rawin".into(),
        "-pubin".into(),
        "-inkey".into(),
        directory.file("public.pem").into_os_string(),
        "-in".into(),
        input_path.into_os_string(),
        "-sigfile".into(),
        signature_path.into_os_string(),
    ])?;
    if !output.status.success() {
        if diagnostic(&output)
            .to_ascii_lowercase()
            .contains("signature verification failure")
        {
            return Ok(Verdict::Rejected("signature"));
        }
        // An unavailable or broken provider must not make rejection checks pass.
        return Err(format!(
            "OpenSSL verifier execution failed: {}",
            diagnostic(&output)
        ));
    }
    Ok(validate_claims(&claims, now))
}

fn check(name: &str, actual: Verdict, expected: Verdict) -> Value {
    json!({"name": name, "passed": actual == expected, "detail": format!("{actual:?}; expected {expected:?}")})
}

fn exercise(
    provider: &Provider,
    algorithm: &str,
    openssl_algorithm: &str,
    now: u64,
) -> Result<Value, String> {
    let directory = PrivateDirectory::new()?;
    let private_path = directory.write("private.pem", &[])?;
    let keygen_start = Instant::now();
    provider.success(&[
        "genpkey".into(),
        "-algorithm".into(),
        openssl_algorithm.into(),
        "-out".into(),
        private_path.clone().into_os_string(),
    ])?;
    let keygen_ms = keygen_start.elapsed().as_secs_f64() * 1000.0;
    for (name, format) in [("public.pem", "PEM"), ("public.der", "DER")] {
        let public_path = directory.write(name, &[])?;
        provider.success(&[
            "pkey".into(),
            "-in".into(),
            private_path.clone().into_os_string(),
            "-pubout".into(),
            "-outform".into(),
            format.into(),
            "-out".into(),
            public_path.into_os_string(),
        ])?;
    }
    let claims = json!({"iss": ISSUER, "aud": AUDIENCE, "sub": "fictional-demo-user", "iat": now, "exp": now + 300});
    let sign_start = Instant::now();
    let valid_token = token(provider, &directory, algorithm, &claims)?;
    let sign_ms = sign_start.elapsed().as_secs_f64() * 1000.0;
    let verify_start = Instant::now();
    let valid = verify(
        provider,
        &directory,
        &valid_token,
        algorithm,
        &[algorithm],
        now,
    )?;
    let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.0;
    if valid != Verdict::Accepted {
        return Err(format!("Baseline verification failed: {valid:?}"));
    }
    let mut checks = vec![check(
        "valid_signature_and_claims",
        valid,
        Verdict::Accepted,
    )];
    let parts: Vec<_> = valid_token.split('.').collect();
    let mut signature = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| e.to_string())?;
    let signature_bytes = signature.len();
    signature[0] ^= 1;
    let signature_tamper = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode(signature)
    );
    checks.push(check(
        "signature_tamper_rejected",
        verify(
            provider,
            &directory,
            &signature_tamper,
            algorithm,
            &[algorithm],
            now,
        )?,
        Verdict::Rejected("signature"),
    ));
    let mut changed_claims = claims.clone();
    changed_claims["sub"] = json!("fictional-attacker");
    let payload_tamper = format!("{}.{}", signing_input(algorithm, &changed_claims), parts[2]);
    checks.push(check(
        "payload_tamper_rejected",
        verify(
            provider,
            &directory,
            &payload_tamper,
            algorithm,
            &[algorithm],
            now,
        )?,
        Verdict::Rejected("signature"),
    ));
    for (name, field, replacement, reason) in [
        ("expired_token_rejected", "exp", json!(now), "expiry"),
        (
            "wrong_issuer_rejected",
            "iss",
            json!("https://other.invalid"),
            "issuer",
        ),
        (
            "wrong_audience_rejected",
            "aud",
            json!("another-client"),
            "audience",
        ),
        (
            "future_issued_at_rejected",
            "iat",
            json!(now + 60),
            "issued_at",
        ),
    ] {
        let mut altered = claims.clone();
        altered[field] = replacement;
        // These tokens have valid signatures, so they exercise claim policy.
        let signed = token(provider, &directory, algorithm, &altered)?;
        checks.push(check(
            name,
            verify(provider, &directory, &signed, algorithm, &[algorithm], now)?,
            Verdict::Rejected(reason),
        ));
    }
    checks.push(check(
        "unsupported_algorithm_rejected",
        verify(
            provider,
            &directory,
            &valid_token,
            algorithm,
            &["RS256"],
            now,
        )?,
        Verdict::Rejected("algorithm"),
    ));
    let none_header = URL_SAFE_NO_PAD.encode(json!({"alg":"none", "typ":"JWT"}).to_string());
    let none_token = format!("{none_header}.{}.{}", parts[1], parts[2]);
    checks.push(check(
        "none_algorithm_rejected",
        verify(
            provider,
            &directory,
            &none_token,
            algorithm,
            &[algorithm],
            now,
        )?,
        Verdict::Rejected("algorithm"),
    ));
    let classical = verify(
        provider,
        &directory,
        &valid_token,
        algorithm,
        &["Ed25519"],
        now,
    )?;
    let expected_classical = if algorithm == "Ed25519" {
        Verdict::Accepted
    } else {
        Verdict::Rejected("algorithm")
    };
    checks.push(check(
        "classical_only_client_policy",
        classical,
        expected_classical,
    ));
    let public_key_der_bytes = fs::metadata(directory.file("public.der"))
        .map_err(|e| e.to_string())?
        .len();
    let all_checks_passed = checks.iter().all(|item| item["passed"] == true);
    let result = json!({
        "algorithm": algorithm, "available": true, "all_checks_passed": all_checks_passed,
        "jwt_bytes": valid_token.len(), "signature_bytes": signature_bytes,
        "public_key_der_bytes": public_key_der_bytes,
        "keygen_ms": keygen_ms, "sign_ms": sign_ms, "verify_ms": verify_ms,
        "sample_token": valid_token, "claims": claims, "checks": checks,
        "classical_only_client_accepts": algorithm == "Ed25519",
        "key_lifecycle": "Ephemeral per run; private directory and files; removed before returning."
    });
    directory.cleanup()?;
    Ok(result)
}

pub fn run() -> Result<Value, String> {
    let provider = Provider::discover()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let algorithms: Vec<_> = [("Ed25519", "ED25519"), ("ML-DSA-65", "ML-DSA-65")]
        .into_iter().map(|(algorithm, openssl_algorithm)| {
            exercise(&provider, algorithm, openssl_algorithm, now).unwrap_or_else(|error| {
                json!({"algorithm": algorithm, "available": false, "all_checks_passed": false, "error": error})
            })
        }).collect();
    Ok(json!({
        "provider": provider.version,
        "provider_kind": "External OpenSSL CLI, default configured provider",
        "timing_note": "One local sample including process startup and file I/O. Not a cryptographic benchmark.",
        "limitations": [
            "Experimental JWS lab with pinned ephemeral local keys, not a production JWT verifier or complete OIDC server.",
            "Signatures authenticate data; JWT payloads are visible and are not encrypted.",
            "ML-DSA support is an explicit verifier capability. Legacy consumers do not become compatible automatically.",
            "No FIPS module certification, security audit, interoperability certification, or end-to-end quantum safety is claimed."
        ],
        "sources": [
            "https://www.rfc-editor.org/rfc/rfc9964.html",
            "https://www.rfc-editor.org/rfc/rfc9864.html",
            "https://docs.openssl.org/4.0/man7/EVP_SIGNATURE-ML-DSA/"
        ],
        "algorithms": algorithms
    }))
}

/// Signed, fictional inputs for an independent Java/Spring consumer.
/// Only public keys and disposable sample tokens leave this module.
pub fn interop_fixtures() -> Result<Value, String> {
    use base64::engine::general_purpose::STANDARD;
    let provider = Provider::discover()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let mut keys = Vec::new();
    let mut cases = Vec::new();
    for algorithm in ["RS256", "ML-DSA-65"] {
        let directory = interop_key(&provider, algorithm)?;
        let alternate = interop_key(&provider, algorithm)?;
        let public_path = directory.write("public.der", &[])?;
        provider.success(&[
            "pkey".into(),
            "-in".into(),
            directory.file("private.pem").into_os_string(),
            "-pubout".into(),
            "-outform".into(),
            "DER".into(),
            "-out".into(),
            public_path.clone().into_os_string(),
        ])?;
        keys.push(json!({"algorithm": algorithm, "kid": format!("ephemeral-{algorithm}"),
            "public_key_der_base64": STANDARD.encode(fs::read(public_path).map_err(|e| e.to_string())?)}));
        let header = json!({"alg":algorithm, "typ":"JWT", "kid":format!("ephemeral-{algorithm}")});
        let claims = json!({"iss":ISSUER,"aud":AUDIENCE,"sub":"fictional-demo-user",
            "scope":"demo.read","iat":now,"exp":now + 300});
        let valid = interop_token(&provider, &directory, algorithm, &header, &claims)?;
        let parts: Vec<_> = valid.split('.').collect();
        let mut signature = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|e| e.to_string())?;
        signature[0] ^= 1;
        let signature_tamper = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            URL_SAFE_NO_PAD.encode(signature)
        );
        let mut altered = claims.clone();
        altered["sub"] = json!("fictional-attacker");
        let payload_tamper = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(altered.to_string()),
            parts[2]
        );
        let wrong_key = interop_token(&provider, &alternate, algorithm, &header, &claims)?;
        let mut samples = vec![
            ("valid", valid.clone()),
            ("signature_tamper", signature_tamper),
            ("payload_tamper", payload_tamper),
            ("wrong_key", wrong_key),
        ];
        for (scenario, field, replacement) in [
            ("expired", "exp", json!(now - 3600)),
            ("wrong_issuer", "iss", json!("https://other.invalid")),
            ("wrong_audience", "aud", json!("another-client")),
            ("future_issued_at", "iat", json!(now + 3600)),
            ("future_not_before", "nbf", json!(now + 3600)),
        ] {
            let mut modified = claims.clone();
            modified[field] = replacement;
            // Reach the intended time validator with an internally coherent lifetime.
            if scenario == "expired" {
                modified["iat"] = json!(now - 7200);
            }
            if scenario == "future_issued_at" || scenario == "future_not_before" {
                modified["exp"] = json!(now + 7200);
            }
            samples.push((
                scenario,
                interop_token(&provider, &directory, algorithm, &header, &modified)?,
            ));
        }
        let mut no_expiry = claims.clone();
        no_expiry.as_object_mut().unwrap().remove("exp");
        samples.push((
            "missing_expiry",
            interop_token(&provider, &directory, algorithm, &header, &no_expiry)?,
        ));
        for (scenario, field, replacement) in [
            ("wrong_kid", "kid", json!("untrusted-key")),
            ("unknown_critical_header", "crit", json!(["lab-extension"])),
        ] {
            let mut modified = header.clone();
            modified[field] = replacement;
            if scenario == "unknown_critical_header" {
                modified["lab-extension"] = json!(true);
            }
            samples.push((
                scenario,
                interop_token(&provider, &directory, algorithm, &modified, &claims)?,
            ));
        }
        let none_header =
            json!({"alg":"none", "typ":"JWT", "kid":format!("ephemeral-{algorithm}")});
        samples.push((
            "none_algorithm",
            format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(none_header.to_string()),
                parts[1]
            ),
        ));
        for (scenario, token) in samples {
            cases.push(
                json!({"id":format!("{algorithm}_{scenario}"),"algorithm":algorithm,
                "scenario":scenario,"token":token,
                "expected_legacy":if scenario == "valid" && algorithm == "RS256" {200} else {401},
                "expected_pqc":if scenario == "valid" {200} else {401},
                "expected_reason_legacy":interop_reason(algorithm, scenario, false),
                "expected_reason_pqc":interop_reason(algorithm, scenario, true)}),
            );
        }
        alternate.cleanup()?;
        directory.cleanup()?;
    }
    cases.push(
        json!({"id":"missing_token","algorithm":"none","scenario":"missing_token",
        "token":"","expected_legacy":401,"expected_pqc":401,
        "expected_reason_legacy":"missing_or_invalid_bearer","expected_reason_pqc":"missing_or_invalid_bearer"}),
    );
    Ok(
        json!({"schema_version":1,"generated_at":now,"issuer":ISSUER,"audience":AUDIENCE,
        "producer":provider.version,"keys":keys,"cases":cases}),
    )
}

fn interop_reason(algorithm: &str, scenario: &str, pqc: bool) -> &'static str {
    if scenario == "none_algorithm" || (algorithm == "ML-DSA-65" && !pqc) {
        return "unsupported_algorithm";
    }
    match scenario {
        "valid" => "authenticated",
        "signature_tamper" | "payload_tamper" | "wrong_key" => {
            if algorithm == "RS256" {
                "signature_or_format"
            } else {
                "signature"
            }
        }
        "expired" => "expired",
        "wrong_issuer" => "issuer",
        "wrong_audience" => "audience",
        "future_issued_at" => "future_issued_at",
        "future_not_before" => "not_yet_valid",
        "wrong_kid" => "unknown_key_id",
        "unknown_critical_header" => "header_policy",
        "missing_expiry" => "invalid_exp",
        _ => "unknown_scenario",
    }
}

fn interop_key(provider: &Provider, algorithm: &str) -> Result<PrivateDirectory, String> {
    let directory = PrivateDirectory::new()?;
    let key_path = directory.write("private.pem", &[])?;
    let mut args: Vec<OsString> = vec![
        "genpkey".into(),
        "-algorithm".into(),
        if algorithm == "RS256" {
            "RSA"
        } else {
            "ML-DSA-65"
        }
        .into(),
        "-out".into(),
        key_path.into_os_string(),
    ];
    if algorithm == "RS256" {
        args.extend(["-pkeyopt".into(), "rsa_keygen_bits:2048".into()]);
    }
    provider.success(&args)?;
    Ok(directory)
}

fn interop_token(
    provider: &Provider,
    directory: &PrivateDirectory,
    algorithm: &str,
    header: &Value,
    claims: &Value,
) -> Result<String, String> {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let input_path = directory.write("sign-input", input.as_bytes())?;
    let output_path = directory.write("signature", &[])?;
    let mut args: Vec<OsString> = vec![
        "pkeyutl".into(),
        "-sign".into(),
        "-rawin".into(),
        "-inkey".into(),
        directory.file("private.pem").into_os_string(),
        "-in".into(),
        input_path.into_os_string(),
        "-out".into(),
        output_path.clone().into_os_string(),
    ];
    if algorithm == "RS256" {
        args.extend([
            "-digest".into(),
            "sha256".into(),
            "-pkeyopt".into(),
            "rsa_padding_mode:pkcs1".into(),
        ]);
    }
    provider.success(&args)?;
    let signature = fs::read(output_path).map_err(|e| e.to_string())?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_crypto_roundtrips_and_rejects_tampering_and_policy_violations() {
        let report = run().expect("OpenSSL must be available for the crypto integration test");
        for algorithm in report["algorithms"].as_array().unwrap() {
            assert_eq!(algorithm["available"], true, "{algorithm}");
            assert_eq!(algorithm["all_checks_passed"], true, "{algorithm}");
            let expected = if algorithm["algorithm"] == "Ed25519" {
                64
            } else {
                3309
            };
            assert_eq!(algorithm["signature_bytes"], expected);
            assert!(
                algorithm["sample_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .count()
                    == 3
            );
        }
    }

    #[test]
    fn missing_expiry_and_expiry_boundary_fail_closed() {
        let mut claims = json!({"iss": ISSUER, "aud": AUDIENCE, "sub": "demo", "iat": 10});
        assert_eq!(validate_claims(&claims, 10), Verdict::Rejected("expiry"));
        claims["exp"] = json!(10);
        assert_eq!(validate_claims(&claims, 10), Verdict::Rejected("expiry"));
        claims["exp"] = json!(11);
        assert_eq!(validate_claims(&claims, 10), Verdict::Accepted);
    }

    #[test]
    fn temporary_material_is_private_and_removed() {
        let directory = PrivateDirectory::new().unwrap();
        let location = directory.0.clone();
        let key = directory.write("test-key", b"fictional").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&location).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(directory);
        assert!(!location.exists());
    }
}
