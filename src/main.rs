mod interop_lab;
mod tls_lab;
mod token_lab;

use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server, StatusCode};

fn experiment() -> Value {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tls = tls_lab::run().unwrap_or_else(|error| json!({"error": error}));
    let tokens = token_lab::run().unwrap_or_else(|error| json!({"error": error}));
    json!({"schema_version":1, "timestamp_unix":started, "tls":tls, "tokens":tokens,
        "scope":"Local loopback TLS and independent sample JWT verification. Not an OIDC provider, end-to-end login, production IAM or FIPS-certified product."})
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name, value).expect("static valid header")
}

fn crypto_report_passed(report: &Value) -> bool {
    let Some(cases) = report["tls"]["cases"].as_array() else {
        return false;
    };
    let Some(negative_tests) = report["tls"]["negative_tests"].as_array() else {
        return false;
    };
    let Some(algorithms) = report["tokens"]["algorithms"].as_array() else {
        return false;
    };
    report["tls"].get("error").is_none()
        && report["tokens"].get("error").is_none()
        && cases.len() == 2
        && cases
            .iter()
            .all(|case| case["request_round_trip_verified"] == true)
        && negative_tests.len() == 2
        && negative_tests.iter().all(|check| check["passed"] == true)
        && algorithms.len() == 2
        && algorithms.iter().all(|algorithm| {
            algorithm["available"] == true
                && algorithm["checks"].as_array().is_some_and(|checks| {
                    checks.len() == 10 && checks.iter().all(|check| check["passed"] == true)
                })
        })
}

fn main() {
    if std::env::args().any(|arg| arg == "--interop-fixtures" || arg == "--interop-report") {
        let result = if std::env::args().any(|arg| arg == "--interop-fixtures") {
            token_lab::interop_fixtures()
        } else {
            interop_lab::run()
        };
        match result {
            Ok(value) => {
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                if value.get("summary").is_some()
                    && value["summary"]["passed"] != value["summary"]["total"]
                {
                    std::process::exit(1);
                }
            }
            Err(error) => {
                println!("{}", json!({"error":error}));
                std::process::exit(1);
            }
        }
        return;
    }
    if std::env::args().any(|arg| arg == "--report") {
        let report = experiment();
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        if !crypto_report_passed(&report) {
            std::process::exit(1);
        }
        return;
    }
    let port = std::env::var("PQC_LAB_PORT").unwrap_or_else(|_| "8769".into());
    let port: u16 = port.parse().expect("PQC_LAB_PORT must be a port number");
    let host = format!("127.0.0.1:{port}");
    let local_origin = format!("http://{host}");
    let server = Server::http(&host).expect("Cannot bind local lab port");
    eprintln!("PQC Auth Lab → {local_origin} (Ctrl+C to stop)");
    for request in server.incoming_requests() {
        let find_header = |name: &str| {
            request
                .headers()
                .iter()
                .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
                .map(|h| h.value.as_str())
        };
        // This lab has no remote client API. Keep browser requests on the local origin.
        let host_ok = find_header("host") == Some(host.as_str());
        let origin_ok = find_header("origin")
            .map(|v| v == local_origin)
            .unwrap_or(true);
        let authorized_run = find_header("x-pqc-lab") == Some("local");
        let (code, content_type, body) = if !host_ok || !origin_ok {
            (
                403,
                "application/json",
                json!({"error":"Local origin required"}).to_string(),
            )
        } else {
            match (request.method(), request.url()) {
                (&Method::Get, "/") => (
                    200,
                    "text/html; charset=utf-8",
                    include_str!("../web/index.html").into(),
                ),
                (&Method::Get, "/app.js") => (
                    200,
                    "text/javascript; charset=utf-8",
                    include_str!("../web/app.js").into(),
                ),
                (&Method::Get, "/style.css") => (
                    200,
                    "text/css; charset=utf-8",
                    include_str!("../web/style.css").into(),
                ),
                (&Method::Get, "/api/health") => (
                    200,
                    "application/json",
                    json!({"status":"ready","version":env!("CARGO_PKG_VERSION")}).to_string(),
                ),
                (&Method::Post, "/api/run") if authorized_run => {
                    (200, "application/json", experiment().to_string())
                }
                (&Method::Post, "/api/interop") if authorized_run => match interop_lab::run() {
                    Ok(report) => (200, "application/json", report.to_string()),
                    Err(error) => (503, "application/json", json!({"error":error}).to_string()),
                },
                (&Method::Post, "/api/interop") => (
                    403,
                    "application/json",
                    json!({"error":"Local request header required"}).to_string(),
                ),
                (&Method::Post, "/api/run") => (
                    403,
                    "application/json",
                    json!({"error":"Local request header required"}).to_string(),
                ),
                _ => (
                    404,
                    "application/json",
                    json!({"error":"Not found"}).to_string(),
                ),
            }
        };
        let response = Response::from_string(body).with_status_code(StatusCode(code))
            .with_header(header("Content-Type", content_type))
            .with_header(header("Cache-Control", "no-store"))
            .with_header(header("X-Content-Type-Options", "nosniff"))
            .with_header(header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
        if let Err(error) = request.respond(response) {
            eprintln!("Response error: {error}");
        }
    }
}
