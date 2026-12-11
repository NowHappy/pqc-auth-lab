//! Actual loopback TLS 1.3 connections, with explicit trust and fixed key-exchange policies.
//! The certificate and handshake authentication remain classical ECDSA in both cases.
use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST: &[u8; 12] = b"lab-login-ok";
const RESPONSE: &[u8; 12] = b"lab-reply-ok";

struct CountedSocket {
    socket: TcpStream,
    sent: usize,
    received: usize,
}

impl Read for CountedSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.socket.read(buf)?;
        self.received += n;
        Ok(n)
    }
}

impl Write for CountedSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.socket.write(buf)?;
        self.sent += n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}

fn provider(group: &'static dyn SupportedKxGroup) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    Arc::new(provider)
}

fn socket_options(socket: &TcpStream) -> Result<(), String> {
    // Accepted sockets can inherit the listener's nonblocking flag (e.g. on macOS).
    socket.set_nonblocking(false).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    socket.set_nodelay(true).map_err(|e| e.to_string())
}

fn exchange(
    server_group: &'static dyn SupportedKxGroup,
    client_group: &'static dyn SupportedKxGroup,
    hostname: &'static str,
    certificate: &rustls::pki_types::CertificateDer<'static>,
    key_der: &[u8],
) -> Result<Value, String> {
    let server_config = ServerConfig::builder_with_provider(provider(server_group))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(key_der.to_vec()).into(),
        )
        .map_err(|e| e.to_string())?;
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).map_err(|e| e.to_string())?;
    let client_config = ClientConfig::builder_with_provider(provider(client_group))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    // A failed local connect must not strand a server thread in accept().
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let server = thread::spawn(move || -> Result<(), String> {
        let deadline = Instant::now() + TIMEOUT;
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("local accept timeout".into());
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        socket_options(&socket)?;
        let mut connection =
            ServerConnection::new(Arc::new(server_config)).map_err(|e| e.to_string())?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(|e| e.to_string())?;
        }
        let mut stream = rustls::StreamOwned::new(connection, socket);
        let mut input = [0_u8; REQUEST.len()];
        stream.read_exact(&mut input).map_err(|e| e.to_string())?;
        if &input != REQUEST {
            return Err("unexpected application request".into());
        }
        stream.write_all(RESPONSE).map_err(|e| e.to_string())?;
        stream.conn.send_close_notify();
        stream.flush().map_err(|e| e.to_string())?;
        Ok(())
    });
    let client_result = (|| -> Result<Value, String> {
        let socket = TcpStream::connect_timeout(&address, TIMEOUT).map_err(|e| e.to_string())?;
        socket_options(&socket)?;
        let mut counted = CountedSocket {
            socket,
            sent: 0,
            received: 0,
        };
        let mut connection = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from(hostname).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let started = Instant::now();
        while connection.is_handshaking() {
            connection
                .complete_io(&mut counted)
                .map_err(|e| e.to_string())?;
        }
        let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
        let group = connection
            .negotiated_key_exchange_group()
            .ok_or("no negotiated group")?;
        let mut result = json!({
            "negotiated_group": format!("{:?}", group.name()),
            "protocol": format!("{:?}", connection.protocol_version().ok_or("no TLS version")?),
            "cipher_suite": format!("{:?}", connection.negotiated_cipher_suite().ok_or("no cipher suite")?.suite()),
            "handshake_ms": handshake_ms,
            "client_handshake_bytes_sent": counted.sent,
            "client_handshake_bytes_received": counted.received,
            "request_round_trip_verified": false
        });
        let mut stream = rustls::StreamOwned::new(connection, counted);
        stream.write_all(REQUEST).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut reply = [0_u8; RESPONSE.len()];
        stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
        if &reply != RESPONSE {
            return Err("unexpected application reply".into());
        }
        result["request_round_trip_verified"] = json!(true);
        Ok(result)
    })();
    let server_result = server
        .join()
        .map_err(|_| "TLS server thread panicked".to_string())?;
    match client_result {
        Ok(result) => {
            server_result?;
            Ok(result)
        }
        Err(error) => match server_result {
            Ok(()) => Err(error),
            Err(server_error) => Err(format!("client: {error}; server: {server_error}")),
        },
    }
}

pub fn run() -> Result<Value, String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let params =
        rcgen::CertificateParams::new(vec!["localhost".into()]).map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let key_der = key.serialize_der();
    let classical = aws_lc_rs::kx_group::X25519;
    let hybrid = aws_lc_rs::kx_group::X25519MLKEM768;
    let mut first = exchange(classical, classical, "localhost", cert.der(), &key_der)
        .map_err(|e| format!("classical TLS exchange: {e}"))?;
    first["id"] = json!("classical");
    let mut second = exchange(hybrid, hybrid, "localhost", cert.der(), &key_der)
        .map_err(|e| format!("hybrid TLS exchange: {e}"))?;
    second["id"] = json!("hybrid");
    let mismatch = exchange(hybrid, classical, "localhost", cert.der(), &key_der);
    let wrong_name = exchange(hybrid, hybrid, "wrong-host.invalid", cert.der(), &key_der);
    // Only expected TLS protocol errors count as successful rejection tests. Socket failures do not.
    let mismatch_error = mismatch.err().unwrap_or_default();
    let hostname_error = wrong_name.err().unwrap_or_default();
    let mismatch_passed = mismatch_error.contains("HandshakeFailure");
    let hostname_passed =
        hostname_error.contains("invalid peer certificate: certificate not valid for name");
    if !mismatch_passed || !hostname_passed {
        return Err(format!("Negative TLS tests did not produce expected rejections: groups={mismatch_error}; hostname={hostname_error}"));
    }
    Ok(json!({
        "engine": "rustls / aws-lc-rs",
        "transport": "actual TCP on 127.0.0.1, ephemeral ports",
        "certificate_algorithm": "ECDSA P-256 / SHA-256 (classical)",
        "certificate_validation": "Explicit ephemeral localhost trust root; hostname verified by rustls",
        "cases": [first, second],
        "negative_tests": [
            {"id": "no_shared_group", "passed": mismatch_passed, "error": mismatch_error},
            {"id": "hostname_mismatch", "passed": hostname_passed, "error": hostname_error}
        ],
        "limitation": "PQC key exchange only. Certificate signatures remain classical. Single loopback measurements include scheduling and are not production benchmarks. No client certificate authentication or real identity login is performed."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn real_tls_negotiates_both_groups_and_rejects_invalid_peers() {
        let result = run().expect("actual local TLS experiment");
        assert_eq!(result["cases"][0]["negotiated_group"], "X25519");
        assert_eq!(result["cases"][1]["negotiated_group"], "X25519MLKEM768");
        for case in result["cases"].as_array().unwrap() {
            assert_eq!(case["request_round_trip_verified"], true);
            assert_eq!(case["protocol"], "TLSv1_3");
            assert!(case["client_handshake_bytes_sent"].as_u64().unwrap() > 0);
            assert!(case["client_handshake_bytes_received"].as_u64().unwrap() > 0);
        }
        for case in result["negative_tests"].as_array().unwrap() {
            assert_eq!(case["passed"], true);
        }
    }
}
