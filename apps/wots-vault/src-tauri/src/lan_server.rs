//! Built-in LAN HTTPS server that serves the embedded Mobile Guard web page (`dist/`) directly
//! from the desktop app so a phone can open it by scanning one QR code — no user self-hosting.
//!
//! Why HTTPS (self-signed local cert) instead of plain `http://192.168.x.x`:
//! Mobile browsers only expose `getUserMedia` (camera QR scanning), `crypto.subtle` (WebCrypto)
//! and `navigator.locks` (cross-tab Web Locks mutex required for fail-closed code issuance) in
//! secure contexts. Plain HTTP LAN URLs disable all three. A locally generated self-signed cert
//! over LAN HTTPS gives a real secure context once the user accepts the local certificate prompt.
//!
//! Security boundaries:
//! - Serves ONLY static frontend bundle files (public code) and, solely while a PAIR session is
//!   active and unconfirmed, the already-encrypted base `.woov` envelope at `/guard-pair-base.json`
//!   (phone verifies its SHA-256 digest against the scanned PAIR QR before using it).
//! - Never exposes keystore secrets, Tauri IPC, or any mutation endpoint. GET/HEAD only.
//! - No CORS headers (`Cross-Origin-Resource-Policy: same-origin`) so other websites cannot read
//!   the pairing envelope cross-origin.

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
/// Preferred fixed LAN HTTPS ports (below OS ephemeral port ranges on macOS 49152+ and
/// Linux 32768+ so outbound client sockets don't collide; stable port keeps phone localStorage
/// origin stable across desktop restarts).
const PREFERRED_PORT_START: u16 = 17820;
const PREFERRED_PORT_END: u16 = 17829;
pub const PAIR_BASE_PATH: &str = "/guard-pair-base.json";

include!(concat!(env!("OUT_DIR"), "/embedded_guard_assets.rs"));

pub fn build_pair_base_json(env: &crate::keystore::EncryptedEnvelope) -> Result<String, String> {
    serde_json::to_string(env).map_err(|e| format!("failed serializing base .woov envelope: {e}"))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardLanInfo {
    pub running: bool,
    pub port: u16,
    pub primary_url: String,
    pub candidate_urls: Vec<String>,
    pub error: Option<String>,
}

pub struct LanGuardServer {
    running: bool,
    port: u16,
    startup_error: Option<String>,
    pair_base_json: Arc<Mutex<Option<String>>>,
}

impl LanGuardServer {
    /// Starts the LAN HTTPS server on `0.0.0.0` (non-fatal on failure: returns `running = false`).
    pub fn start(woov_dir: &Path) -> Self {
        let pair_base_json: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        match Self::start_inner(woov_dir) {
            Ok((port, listener, config)) => {
                spawn_accept_loop(
                    listener,
                    config,
                    pair_base_json.clone(),
                    EMBEDDED_GUARD_ASSETS,
                );
                Self {
                    running: true,
                    port,
                    startup_error: None,
                    pair_base_json,
                }
            }
            Err(err) => Self {
                running: false,
                port: 0,
                startup_error: Some(err),
                pair_base_json,
            },
        }
    }

    fn start_inner(woov_dir: &Path) -> Result<(u16, TcpListener, Arc<ServerConfig>), String> {
        let key_pair = load_or_create_key_pair(woov_dir)?;
        let config = Arc::new(build_server_config(&key_pair)?);
        let listener = bind_lan_listener()?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed reading LAN listener port: {e}"))?
            .port();
        Ok((port, listener, config))
    }

    pub fn info(&self) -> GuardLanInfo {
        if !self.running {
            return GuardLanInfo {
                running: false,
                port: self.port,
                primary_url: String::new(),
                candidate_urls: Vec::new(),
                error: self
                    .startup_error
                    .clone()
                    .or_else(|| Some("LAN HTTPS server failed to start".to_string())),
            };
        }
        let ips = detect_lan_ipv4_addrs();
        let candidate_urls: Vec<String> = ips
            .iter()
            .map(|ip| format!("https://{}:{}/?mode=guard", ip, self.port))
            .collect();
        let primary_url = candidate_urls.first().cloned().unwrap_or_default();
        let has_candidates = !candidate_urls.is_empty();
        GuardLanInfo {
            running: true,
            port: self.port,
            primary_url,
            candidate_urls,
            error: if !has_candidates {
                Some(
                    "No non-loopback LAN IPv4 address found (is Wi-Fi or Ethernet connected?)"
                        .into(),
                )
            } else {
                None
            },
        }
    }

    pub fn set_pair_base(&self, json: String) {
        let mut guard = self
            .pair_base_json
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(json);
    }

    pub fn clear_pair_base(&self) {
        let mut guard = self
            .pair_base_json
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }
}

fn bind_lan_listener() -> Result<TcpListener, String> {
    for port in PREFERRED_PORT_START..=PREFERRED_PORT_END {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
            return Ok(listener);
        }
    }
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("failed binding LAN HTTPS socket: {e}"))
}

fn load_or_create_key_pair(woov_dir: &Path) -> Result<KeyPair, String> {
    let key_path = woov_dir.join("guard-lan-key.pem");
    if let Ok(pem) = fs::read_to_string(&key_path)
        && let Ok(kp) = KeyPair::from_pem(&pem)
    {
        return Ok(kp);
    }

    if let Err(e) = fs::create_dir_all(woov_dir) {
        return Err(format!("failed creating {}: {e}", woov_dir.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(woov_dir, fs::Permissions::from_mode(0o700));
    }

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("failed generating LAN TLS key pair: {e}"))?;
    let pem = key_pair.serialize_pem();
    let tmp_path = woov_dir.join("guard-lan-key.pem.tmp");
    fs::write(&tmp_path, pem.as_bytes()).map_err(|e| format!("failed writing LAN TLS key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, &key_path).map_err(|e| format!("failed saving LAN TLS key: {e}"))?;
    Ok(key_pair)
}

/// Converts unix seconds to `(year, month, day)` (UTC) without external date crates
/// (Howard Hinnant's civil-from-days algorithm).
fn unix_to_ymd(unix_secs: i64) -> (i32, u8, u8) {
    let days = unix_secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (if m <= 2 { y + 1 } else { y }) as i32;
    (year, m as u8, d as u8)
}

// ring provider avoids heavy `aws-lc-sys` C/CMake builds; PQ KEM is not needed for local
// self-signed HTTPS serving public static assets over LAN.
#[allow(deprecated)]
fn build_server_config(key_pair: &KeyPair) -> Result<ServerConfig, String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_700_000_000);

    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for ip in detect_lan_ipv4_addrs() {
        sans.push(ip.to_string());
    }

    let mut params =
        CertificateParams::new(sans).map_err(|e| format!("failed building SAN params: {e}"))?;
    // 2-day clock-skew margin before today; 365-day validity (avoids long-validity warnings).
    let (by, bm, bd) = unix_to_ymd(now_secs - 2 * 86_400);
    let (ey, em, ed) = unix_to_ymd(now_secs + 365 * 86_400);
    params.not_before = date_time_ymd(by, bm, bd);
    params.not_after = date_time_ymd(ey, em, ed);
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "WOOV Local Guard LAN Server (Self-Signed)",
    );

    let cert = params
        .self_signed(key_pair)
        .map_err(|e| format!("failed self-signing LAN cert: {e}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed setting TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .map_err(|e| format!("failed configuring TLS certificate: {e}"))
}

fn detect_lan_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut ips = detect_interface_ipv4s();
    ips.sort_by_key(|ip| {
        let tier = if ip.is_private() && !ip.is_link_local() {
            0
        } else if !ip.is_link_local() {
            1
        } else {
            2
        };
        (tier, ip.octets())
    });
    let mut seen = HashSet::new();
    ips.retain(|ip| !ip.is_loopback() && seen.insert(*ip));
    ips
}

#[cfg(unix)]
fn detect_interface_ipv4s() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                && (*ifa.ifa_addr).sa_family == libc::AF_INET as libc::sa_family_t
                && (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0
            {
                let sin = ifa.ifa_addr as *const libc::sockaddr_in;
                let ip = Ipv4Addr::from((*sin).sin_addr.s_addr.to_ne_bytes());
                if !ip.is_loopback() {
                    out.push(ip);
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(not(unix))]
fn detect_interface_ipv4s() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for probe in ["192.168.1.1:80", "10.0.0.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(std::net::SocketAddr::V4(sa)) = sock.local_addr() {
                    if !sa.ip().is_loopback() {
                        out.push(*sa.ip());
                    }
                }
            }
        }
    }
    out
}

struct ConnPermit(Arc<AtomicUsize>);

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    pair_base_json: Arc<Mutex<Option<String>>>,
    assets: &'static [(&'static str, &'static str, &'static [u8])],
) {
    let active = Arc::new(AtomicUsize::new(0));
    let spawn_res = std::thread::Builder::new()
        .name("woov-lan-guard-accept".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let current = active.fetch_add(1, Ordering::SeqCst);
                if current >= MAX_CONCURRENT_CONNS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let permit = ConnPermit(active.clone());
                let cfg = config.clone();
                let pair_base = pair_base_json.clone();
                let _ = std::thread::Builder::new()
                    .name("woov-lan-guard-conn".into())
                    .spawn(move || {
                        let _permit = permit;
                        let _ = handle_tls_connection(stream, cfg, assets, &pair_base);
                    });
            }
        });
    if let Err(e) = spawn_res {
        eprintln!("failed to spawn LAN Guard accept thread: {e}");
    }
}

fn handle_tls_connection(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    assets: &[(&str, &str, &[u8])],
    pair_base_json: &Mutex<Option<String>>,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    let conn = ServerConnection::new(config)
        .map_err(|e| io::Error::other(format!("TLS config error: {e}")))?;
    let mut tls = StreamOwned::new(conn, stream);

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > MAX_HEADER_BYTES {
            let _ = write_response(
                &mut tls,
                431,
                "Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"headers too large",
                false,
                &[],
            );
            return Ok(());
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        match tls.read(&mut tmp) {
            Ok(0) => return Ok(()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    };

    let first_line_end = buf[..header_end]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(header_end);
    let req_line = std::str::from_utf8(&buf[..first_line_end])
        .unwrap_or("")
        .trim_end_matches('\r');
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        let _ = write_response(
            &mut tls,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed",
            false,
            &[("Allow", "GET, HEAD")],
        );
        return Ok(());
    }
    let is_head = method == "HEAD";
    if !version.starts_with("HTTP/1.") || target.is_empty() || !target.starts_with('/') {
        let _ = write_response(
            &mut tls,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad request",
            is_head,
            &[],
        );
        return Ok(());
    }

    let path = target.split('?').next().unwrap_or("/");
    if path.contains("..") || path.contains('\\') || path.chars().any(|c| c.is_control()) {
        let _ = write_response(
            &mut tls,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad path",
            is_head,
            &[],
        );
        return Ok(());
    }

    if path == PAIR_BASE_PATH {
        let body = pair_base_json
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match body {
            Some(json) => {
                let _ = write_response(
                    &mut tls,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    json.as_bytes(),
                    is_head,
                    &[],
                );
            }
            None => {
                let _ = write_response(
                    &mut tls,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"no pending pairing base envelope available\"}",
                    is_head,
                    &[],
                );
            }
        }
    } else {
        let (status, reason, mime, body) = resolve_static_response(path, assets);
        let _ = write_response(&mut tls, status, reason, mime, body, is_head, &[]);
    }

    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

/// Pure routing logic for embedded frontend assets. Unknown non-asset paths without a file
/// extension fall back to `index.html` (SPA-style); `/assets/*` misses return 404.
fn resolve_static_response<'a>(
    path: &str,
    assets: &[(&'a str, &'a str, &'a [u8])],
) -> (u16, &'static str, &'a str, &'a [u8]) {
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };

    if let Some((_, mime, bytes)) = assets.iter().find(|(key, _, _)| *key == rel) {
        return (200, "OK", mime, bytes);
    }

    let last_seg = path.rsplit('/').next().unwrap_or("");
    if !path.starts_with("/assets/")
        && !last_seg.contains('.')
        && let Some((_, mime, bytes)) = assets.iter().find(|(key, _, _)| *key == "index.html")
    {
        return (200, "OK", mime, bytes);
    }

    (404, "Not Found", "text/plain; charset=utf-8", b"not found")
}

fn write_response(
    w: &mut impl Write,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())?;
    if !head_only {
        w.write_all(body)?;
    }
    w.flush()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAnyCertVerifier {
        schemes: Vec<SignatureScheme>,
    }

    impl ServerCertVerifier for AcceptAnyCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.schemes.clone()
        }
    }

    static TEST_ASSETS: &[(&str, &str, &[u8])] = &[
        (
            "index.html",
            "text/html; charset=utf-8",
            b"<html>guard-page</html>",
        ),
        (
            "assets/app.js",
            "application/javascript; charset=utf-8",
            b"console.log('guard')",
        ),
    ];

    fn spawn_test_server(tmp_dir: &Path) -> (u16, Arc<Mutex<Option<String>>>) {
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let key_pem_path = tmp_dir.join("test-key.pem");
        fs::write(&key_pem_path, kp.serialize_pem()).unwrap();
        let loaded = KeyPair::from_pem(&kp.serialize_pem()).unwrap();
        assert_eq!(loaded.serialize_der(), kp.serialize_der());

        let config = Arc::new(build_server_config(&loaded).unwrap());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let pair_base = Arc::new(Mutex::new(None::<String>));
        spawn_accept_loop(listener, config, pair_base.clone(), TEST_ASSETS);
        (port, pair_base)
    }

    #[allow(deprecated)]
    fn https_request(port: u16, method: &str, path_and_query: &str, extra_header: &str) -> String {
        let provider = rustls::crypto::ring::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier { schemes }))
            .with_no_client_auth();
        let server_name: ServerName<'static> = ServerName::try_from("127.0.0.1").unwrap();
        let conn = ClientConnection::new(Arc::new(client_config), server_name).unwrap();
        let sock = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{extra_header}\r\n"
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(ref e)
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        || e.kind() == io::ErrorKind::WouldBlock =>
                {
                    break;
                }
                Err(e) => panic!("TLS read failed: {e}"),
            }
        }
        String::from_utf8_lossy(&out).to_string()
    }

    #[test]
    fn test_lan_https_server_serves_assets_and_gates_pair_base() {
        let tmp = std::env::temp_dir().join(format!("woov-lan-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let (port, pair_base) = spawn_test_server(&tmp);

        // 1. Root + ?mode=guard serves index.html over real TLS.
        let resp = https_request(port, "GET", "/?mode=guard", "");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected status: {resp}"
        );
        assert!(resp.contains("text/html; charset=utf-8"));
        assert!(resp.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(!resp.contains("Access-Control-Allow-Origin"));
        assert!(resp.ends_with("<html>guard-page</html>"));

        // 2. Asset exact path served with JS MIME.
        let js = https_request(port, "GET", "/assets/app.js", "");
        assert!(js.starts_with("HTTP/1.1 200 OK"));
        assert!(js.contains("application/javascript"));
        assert!(js.ends_with("console.log('guard')"));

        // 3. SPA fallback for non-extension route, 404 for missing /assets/ and traversal.
        let spa = https_request(port, "GET", "/guard", "");
        assert!(spa.ends_with("<html>guard-page</html>"));
        let missing_js = https_request(port, "GET", "/assets/missing.js", "");
        assert!(missing_js.starts_with("HTTP/1.1 404"));
        let traversal = https_request(port, "GET", "/../secret", "");
        assert!(traversal.starts_with("HTTP/1.1 400"));

        // 4. POST rejected with 405.
        let post = https_request(port, "POST", "/", "Content-Length: 0\r\n");
        assert!(post.starts_with("HTTP/1.1 405"));

        // 5. Pair base endpoint 404 until explicitly populated, then serves exact encrypted JSON,
        //    then 404 again after cleared (pairing confirmed / keystore locked).
        let no_base = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(no_base.starts_with("HTTP/1.1 404"));
        *pair_base.lock().unwrap() = Some("{\"format\":\"woov-keystore\",\"enc\":true}".into());
        let with_base = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(with_base.starts_with("HTTP/1.1 200"));
        assert!(with_base.ends_with("{\"format\":\"woov-keystore\",\"enc\":true}"));
        *pair_base.lock().unwrap() = None;
        let cleared = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(cleared.starts_with("HTTP/1.1 404"));

        // 6. HEAD returns headers with Content-Length and no body.
        let head = https_request(port, "HEAD", "/", "");
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains("Content-Length: 23"));
        assert!(head.ends_with("\r\n\r\n"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_lost_phone_recovery_base_served_over_lan_matches_pair_digest_and_revision() {
        use crate::guard::{
            DeviceGuardState, GuardPairPayload, compute_keystore_digest_hex, decode_guard_uri,
        };
        use crate::keystore::{EncryptedEnvelope, UnlockedKeystore};

        let tmp = std::env::temp_dir().join(format!(
            "woov-lan-lostphone-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let ks_path = tmp.join("keystore.enc");
        let dev_path = tmp.join("device.json");
        let mut ks = UnlockedKeystore::create_new(&ks_path, "lost-phone-lan-pass", 1_700_000_000).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();

        // Initial pairing confirmed (PC is paired at revision >= 1).
        let env0 = ks
            .read_or_seal_envelope(&ks_path, Some(guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_001)))
            .unwrap();
        let s0 = guard.begin_pairing(&dev_path, &env0, 1_700_000_001).unwrap();
        let p0: GuardPairPayload = decode_guard_uri(&s0.uri, "pair").unwrap();
        let c0 = crate::guard::compute_guard_code6(
            &p0.pairing_secret_hex, "PAIR", &p0.device_id, "pair", &p0.keystore_digest_hex,
        ).unwrap();
        guard.confirm_pairing(&dev_path, &c0, ks.kdf_salt_b64(), 1_700_000_002).unwrap();

        // Mirror `reset_guard_for_lost_phone` Tauri command wiring in lib.rs.
        let now = 1_700_000_100;
        let next_rev = guard.revision.saturating_add(1);
        ks.set_guard_binding(true, next_rev, Some(guard.device_id.clone()));
        let mut meta = guard.build_envelope_meta(ks.total_vault_count(), now);
        meta.revision = next_rev;
        meta.guard_enabled = true;
        ks.save_durable_with_meta(&ks_path, Some(meta)).unwrap();
        let env = ks.read_or_seal_envelope(&ks_path, None).unwrap();
        let pair_base_json = build_pair_base_json(&env).unwrap();
        let session = guard.reset_for_lost_phone(&dev_path, &env, now).unwrap();

        // Revision saved into encrypted keystore plaintext/meta must equal PAIR session & device.json revision.
        assert_eq!(guard.revision, next_rev);
        assert_eq!(session.revision, next_rev);
        assert_eq!(ks.guard_revision(), next_rev);

        let (port, pair_base) = spawn_test_server(&tmp);
        // Mount AFTER reset (the fixed lib.rs behavior), not clear_pair_base.
        *pair_base.lock().unwrap() = Some(pair_base_json);
        let resp = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let body = resp.split("\r\n\r\n").nth(1).expect("HTTP body");
        let fetched: EncryptedEnvelope = serde_json::from_str(body).expect("valid base envelope JSON");
        assert_eq!(compute_keystore_digest_hex(&fetched), session.digest_hex);
        assert_eq!(compute_keystore_digest_hex(&fetched), compute_keystore_digest_hex(&env));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_unix_to_ymd_and_static_resolution() {
        assert_eq!(unix_to_ymd(0), (1970, 1, 1));
        assert_eq!(unix_to_ymd(1_700_000_000), (2023, 11, 14));
        // Leap day 2024-02-29
        assert_eq!(unix_to_ymd(1_709_164_800), (2024, 2, 29));

        let (s404, _, _, _) = resolve_static_response("/assets/nope.js", TEST_ASSETS);
        assert_eq!(s404, 404);
        let (s200, _, _, body) = resolve_static_response("/index.html", TEST_ASSETS);
        assert_eq!(s200, 200);
        assert_eq!(body, b"<html>guard-page</html>");
    }
}
