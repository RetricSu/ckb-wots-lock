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
//! - Starts on-demand (`new_on_demand`) so no LAN port is bound until the user explicitly opens it.
//! - Persists the self-signed certificate & SAN metadata so phones aren't surprised by changing
//!   fingerprints across restarts; exposes the SHA-256 certificate fingerprint in `GuardLanInfo`
//!   and `?mode=guard&fp=<64hex>` for native mobile TLS pinning.
//! - Serves ONLY static frontend bundle files (public code) and, solely while a PAIR session is
//!   active, unexpired (5-min TTL), and authenticated via `?token=<hex>`, the already-encrypted
//!   base `.woov` envelope at `/guard-pair-base.json`.
//! - Never exposes keystore secrets, Tauri IPC, or any mutation endpoint. GET/HEAD only.
//! - No CORS headers (`Cross-Origin-Resource-Policy: same-origin`) so other websites cannot read
//!   the pairing envelope cross-origin.

use base64::Engine;
use rand::RngCore;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
/// Preferred fixed LAN HTTPS ports (below OS ephemeral port ranges on macOS 49152+ and
/// Linux 32768+ so outbound client sockets don't collide; stable port keeps phone localStorage
/// origin stable across desktop restarts).
const PREFERRED_PORT_START: u16 = 17820;
const PREFERRED_PORT_END: u16 = 17829;
pub const PAIR_BASE_PATH: &str = "/guard-pair-base.json";
pub const PAIR_BASE_TTL_SECS: u64 = 300;
const CERT_VALIDITY_SECS: i64 = 365 * 86_400;
const CERT_RENEW_MARGIN_SECS: i64 = 30 * 86_400;
const LAN_CERT_FILE: &str = "guard-lan-cert.pem";
const LAN_CERT_META_FILE: &str = "guard-lan-cert.meta.json";
const LAN_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob: mediastream:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

include!(concat!(env!("OUT_DIR"), "/embedded_guard_assets.rs"));

pub fn build_pair_base_json(env: &crate::keystore::EncryptedEnvelope) -> Result<String, String> {
    serde_json::to_string(env).map_err(|e| format!("failed serializing base .woov envelope: {e}"))
}

fn normalize_0x_lower(raw: &str) -> String {
    let t = raw.trim().to_lowercase();
    if t.starts_with("0x") {
        t
    } else {
        format!("0x{t}")
    }
}

/// Computes the deterministic SHA-256 token required on `GET /guard-pair-base.json?token=<hex>`.
pub fn compute_lan_pair_base_token_hex(pairing_secret_hex: &str, keystore_digest_hex: &str) -> String {
    let s = normalize_0x_lower(pairing_secret_hex);
    let d = normalize_0x_lower(keystore_digest_hex);
    let digest = Sha256::digest(format!("woov-lan-pair-base-v1|{s}|{d}").as_bytes());
    hex::encode(digest)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardLanInfo {
    pub running: bool,
    pub port: u16,
    pub primary_url: String,
    pub candidate_urls: Vec<String>,
    pub cert_fingerprint_sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuardLanCertMeta {
    expires_at_unix: i64,
    sans: Vec<String>,
}

struct PendingPairBase {
    json: String,
    token_hex: String,
    expires_at_unix: u64,
}

struct LanServerInner {
    running: bool,
    port: u16,
    cert_fingerprint_sha256: Option<String>,
    startup_error: Option<String>,
    stop_flag: Option<Arc<AtomicBool>>,
    accept_thread: Option<JoinHandle<()>>,
}

pub struct LanGuardServer {
    woov_dir: Option<PathBuf>,
    disabled: bool,
    inner: Mutex<LanServerInner>,
    pair_base: Arc<Mutex<Option<PendingPairBase>>>,
}

impl LanGuardServer {
    /// Creates an on-demand LAN HTTPS server that starts **stopped** (zero ports bound).
    pub fn new_on_demand(woov_dir: PathBuf) -> Self {
        Self {
            woov_dir: Some(woov_dir),
            disabled: false,
            inner: Mutex::new(LanServerInner {
                running: false,
                port: 0,
                cert_fingerprint_sha256: None,
                startup_error: None,
                stop_flag: None,
                accept_thread: None,
            }),
            pair_base: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates a permanently disabled server handle (for iOS/Android mobile builds).
    pub fn disabled() -> Self {
        Self {
            woov_dir: None,
            disabled: true,
            inner: Mutex::new(LanServerInner {
                running: false,
                port: 0,
                cert_fingerprint_sha256: None,
                startup_error: Some("LAN HTTPS server is disabled on mobile platforms".to_string()),
                stop_flag: None,
                accept_thread: None,
            }),
            pair_base: Arc::new(Mutex::new(None)),
        }
    }

    /// Starts the LAN HTTPS server immediately on `0.0.0.0` (non-fatal on failure).
    pub fn start(woov_dir: &Path) -> Self {
        let server = Self::new_on_demand(woov_dir.to_path_buf());
        let _ = server.ensure_started();
        server
    }

    /// Starts the LAN listener and accept loop if stopped; idempotent if already running.
    pub fn ensure_started(&self) -> Result<GuardLanInfo, String> {
        if self.disabled {
            let msg = "LAN HTTPS server is disabled on mobile platforms".to_string();
            return Err(msg);
        }
        let woov_dir = self
            .woov_dir
            .as_deref()
            .ok_or_else(|| "LAN HTTPS server directory not configured".to_string())?;

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.running {
            return Ok(build_lan_info(
                true,
                inner.port,
                inner.cert_fingerprint_sha256.clone(),
                None,
            ));
        }

        match Self::start_inner(woov_dir) {
            Ok((port, listener, config, cert_fp)) => {
                let stop_flag = Arc::new(AtomicBool::new(false));
                let thread = spawn_accept_loop(
                    listener,
                    config,
                    self.pair_base.clone(),
                    EMBEDDED_GUARD_ASSETS,
                    stop_flag.clone(),
                );
                inner.running = true;
                inner.port = port;
                inner.cert_fingerprint_sha256 = Some(cert_fp.clone());
                inner.startup_error = None;
                inner.stop_flag = Some(stop_flag);
                inner.accept_thread = thread;
                Ok(build_lan_info(true, port, Some(cert_fp), None))
            }
            Err(err) => {
                inner.running = false;
                inner.port = 0;
                inner.cert_fingerprint_sha256 = None;
                inner.startup_error = Some(err.clone());
                inner.stop_flag = None;
                inner.accept_thread = None;
                Err(err)
            }
        }
    }

    /// Stops the LAN listener cleanly, wakes `listener.incoming()`, and clears any pending pair base.
    pub fn stop(&self) {
        self.clear_pair_base();
        let (port, stop_flag, thread) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !inner.running {
                return;
            }
            inner.running = false;
            let p = inner.port;
            inner.port = 0;
            let flag = inner.stop_flag.take();
            let handle = inner.accept_thread.take();
            (p, flag, handle)
        };

        if let Some(flag) = stop_flag {
            flag.store(true, Ordering::SeqCst);
        }
        // Best-effort loopback wake in case listener is blocking; accept loop is also non-blocking.
        if port > 0 {
            let _ = TcpStream::connect_timeout(
                &(Ipv4Addr::LOCALHOST, port).into(),
                Duration::from_millis(150),
            );
        }
        if let Some(handle) = thread {
            let _ = handle.join();
        }
    }

    fn start_inner(
        woov_dir: &Path,
    ) -> Result<(u16, TcpListener, Arc<ServerConfig>, String), String> {
        let key_pair = load_or_create_key_pair(woov_dir)?;
        let (config, cert_fp) = build_or_load_server_config(woov_dir, &key_pair)?;
        let listener = bind_lan_listener()?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed reading LAN listener port: {e}"))?
            .port();
        Ok((port, listener, Arc::new(config), cert_fp))
    }

    pub fn info(&self) -> GuardLanInfo {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !inner.running {
            return GuardLanInfo {
                running: false,
                port: inner.port,
                primary_url: String::new(),
                candidate_urls: Vec::new(),
                cert_fingerprint_sha256: inner.cert_fingerprint_sha256.clone(),
                error: inner.startup_error.clone(),
            };
        }
        build_lan_info(
            true,
            inner.port,
            inner.cert_fingerprint_sha256.clone(),
            None,
        )
    }

    pub fn set_pair_base_with_token(&self, json: String, token_hex: String, ttl_secs: u64) {
        let expires_at_unix = now_unix().saturating_add(ttl_secs);
        let mut guard = self
            .pair_base
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(PendingPairBase {
            json,
            token_hex: token_hex.trim().to_ascii_lowercase(),
            expires_at_unix,
        });
    }

    /// Legacy compatibility shim until callers switch to `set_pair_base_with_token`.
    /// Generates a random non-empty token so `/guard-pair-base.json` is never unauthenticated.
    #[deprecated(note = "Use set_pair_base_with_token with compute_lan_pair_base_token_hex")]
    pub fn set_pair_base(&self, json: String) {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        self.set_pair_base_with_token(json, token, PAIR_BASE_TTL_SECS);
    }

    pub fn clear_pair_base(&self) {
        let mut guard = self
            .pair_base
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }
}

impl Drop for LanGuardServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_lan_info(
    running: bool,
    port: u16,
    cert_fingerprint_sha256: Option<String>,
    startup_error: Option<String>,
) -> GuardLanInfo {
    let ips = detect_lan_ipv4_addrs();
    let fp_suffix = cert_fingerprint_sha256
        .as_deref()
        .map(|fp| format!("&fp={fp}"))
        .unwrap_or_default();
    let candidate_urls: Vec<String> = ips
        .iter()
        .map(|ip| format!("https://{}:{}/?mode=guard{}", ip, port, fp_suffix))
        .collect();
    let primary_url = candidate_urls.first().cloned().unwrap_or_default();
    let has_candidates = !candidate_urls.is_empty();
    GuardLanInfo {
        running,
        port,
        primary_url,
        candidate_urls,
        cert_fingerprint_sha256,
        error: startup_error.or_else(|| {
            if !has_candidates {
                Some(
                    "No non-loopback LAN IPv4 address found (is Wi-Fi or Ethernet connected?)"
                        .into(),
                )
            } else {
                None
            }
        }),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

fn write_private_file(woov_dir: &Path, file_name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = woov_dir.join(file_name);
    let tmp_path = woov_dir.join(format!("{file_name}.tmp"));
    fs::write(&tmp_path, bytes).map_err(|e| format!("failed writing {file_name}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed saving {file_name}: {e}")
    })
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
    write_private_file(woov_dir, "guard-lan-key.pem", pem.as_bytes())?;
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

fn parse_pem_certificate_der(pem: &str) -> Option<CertificateDer<'static>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let end = pem[start..].find(END)? + start;
    let b64: String = pem[start..end].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if der.is_empty() {
        return None;
    }
    Some(CertificateDer::from(der))
}

fn try_load_persisted_cert(
    woov_dir: &Path,
    required_sans: &[String],
    now_secs: i64,
) -> Option<CertificateDer<'static>> {
    let meta_raw = fs::read_to_string(woov_dir.join(LAN_CERT_META_FILE)).ok()?;
    let meta: GuardLanCertMeta = serde_json::from_str(&meta_raw).ok()?;
    if meta.expires_at_unix <= now_secs + CERT_RENEW_MARGIN_SECS {
        return None;
    }
    let san_set: HashSet<&str> = meta.sans.iter().map(String::as_str).collect();
    if !required_sans.iter().all(|s| san_set.contains(s.as_str())) {
        return None;
    }
    let pem = fs::read_to_string(woov_dir.join(LAN_CERT_FILE)).ok()?;
    parse_pem_certificate_der(&pem)
}

#[allow(deprecated)]
fn build_server_config_from_der(
    cert_der: CertificateDer<'static>,
    key_pair: &KeyPair,
) -> Result<(ServerConfig, String), String> {
    let fingerprint = hex::encode(Sha256::digest(cert_der.as_ref()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed setting TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("failed configuring TLS certificate: {e}"))?;
    Ok((cfg, fingerprint))
}

// ring provider avoids heavy `aws-lc-sys` C/CMake builds; PQ KEM is not needed for local
// self-signed HTTPS serving public static assets over LAN.
#[allow(deprecated)]
fn build_or_load_server_config(
    woov_dir: &Path,
    key_pair: &KeyPair,
) -> Result<(ServerConfig, String), String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_700_000_000);

    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for ip in detect_lan_ipv4_addrs() {
        sans.push(ip.to_string());
    }

    if let Some(cached_der) = try_load_persisted_cert(woov_dir, &sans, now_secs)
        && let Ok(res) = build_server_config_from_der(cached_der, key_pair)
    {
        return Ok(res);
    }

    let expires_at_unix = now_secs + CERT_VALIDITY_SECS;
    let mut params = CertificateParams::new(sans.clone())
        .map_err(|e| format!("failed building SAN params: {e}"))?;
    // 2-day clock-skew margin before today; 365-day validity (avoids long-validity warnings).
    let (by, bm, bd) = unix_to_ymd(now_secs - 2 * 86_400);
    let (ey, em, ed) = unix_to_ymd(expires_at_unix);
    params.not_before = date_time_ymd(by, bm, bd);
    params.not_after = date_time_ymd(ey, em, ed);
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "WOOV Local Guard LAN Server (Self-Signed)",
    );

    let cert = params
        .self_signed(key_pair)
        .map_err(|e| format!("failed self-signing LAN cert: {e}"))?;
    let cert_der = cert.der().clone();

    let res = build_server_config_from_der(cert_der, key_pair)?;

    // Persist cert + metadata so restarts keep the same certificate fingerprint when valid.
    let _ = fs::create_dir_all(woov_dir);
    let _ = write_private_file(woov_dir, LAN_CERT_FILE, cert.pem().as_bytes());
    if let Ok(meta_json) = serde_json::to_vec(&GuardLanCertMeta {
        expires_at_unix,
        sans,
    }) {
        let _ = write_private_file(woov_dir, LAN_CERT_META_FILE, &meta_json);
    }

    Ok(res)
}

#[cfg(test)]
#[allow(deprecated)]
fn build_server_config(key_pair: &KeyPair) -> Result<ServerConfig, String> {
    let dir = std::env::temp_dir().join(format!(
        "woov-lan-cfg-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let (cfg, _) = build_or_load_server_config(&dir, key_pair)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(cfg)
}

fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const VIRTUAL_PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "docker",
        "veth",
        "bridge",
        "vmnet",
        "lo",
        "awdl",
        "llw",
        "anpi",
        "gif",
        "stf",
        "ipsec",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_physical_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PHYSICAL_PREFIXES: &[&str] = &["en", "eth", "wlan", "wl"];
    PHYSICAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn interface_ipv4_sort_key(name: &str, ip: Ipv4Addr) -> (u8, u8, u8, u8, [u8; 4]) {
    let link_local = u8::from(ip.is_link_local());
    let iface_tier = if is_physical_interface_name(name) {
        0
    } else if is_virtual_interface_name(name) {
        2
    } else {
        1
    };
    let oct = ip.octets();
    let is_192 = oct[0] == 192 && oct[1] == 168;
    let is_172 = oct[0] == 172 && (16..=31).contains(&oct[1]);
    let is_10 = oct[0] == 10;
    let (ip_tier, ip_subtier) = if is_192 {
        (0, 0)
    } else if is_172 {
        (0, 1)
    } else if is_10 {
        (0, 2)
    } else if !ip.is_link_local() {
        (1, 0)
    } else {
        (2, 0)
    };
    (link_local, iface_tier, ip_tier, ip_subtier, oct)
}

fn sort_and_dedup_interface_ipv4s(mut entries: Vec<(String, Ipv4Addr)>) -> Vec<Ipv4Addr> {
    entries.sort_by_key(|(name, ip)| interface_ipv4_sort_key(name, *ip));
    let mut seen = HashSet::new();
    entries
        .into_iter()
        .map(|(_, ip)| ip)
        .filter(|ip| !ip.is_loopback() && seen.insert(*ip))
        .collect()
}

fn detect_lan_ipv4_addrs() -> Vec<Ipv4Addr> {
    sort_and_dedup_interface_ipv4s(detect_interface_ipv4s())
}

#[cfg(unix)]
fn detect_interface_ipv4s() -> Vec<(String, Ipv4Addr)> {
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
                    let name = if ifa.ifa_name.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(ifa.ifa_name)
                            .to_string_lossy()
                            .into_owned()
                    };
                    out.push((name, ip));
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(not(unix))]
fn detect_interface_ipv4s() -> Vec<(String, Ipv4Addr)> {
    let mut out = Vec::new();
    for probe in ["192.168.1.1:80", "10.0.0.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(std::net::SocketAddr::V4(sa)) = sock.local_addr() {
                    if !sa.ip().is_loopback() {
                        out.push(("wlan0".to_string(), *sa.ip()));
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
    pair_base: Arc<Mutex<Option<PendingPairBase>>>,
    assets: &'static [(&'static str, &'static str, &'static [u8])],
    stop_flag: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let _ = listener.set_nonblocking(true);
    let active = Arc::new(AtomicUsize::new(0));
    match std::thread::Builder::new()
        .name("woov-lan-guard-accept".into())
        .spawn(move || {
            loop {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let stream = match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        stream
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    Err(_) => {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                if stop_flag.load(Ordering::SeqCst) {
                    drop(stream);
                    break;
                }
                let current = active.fetch_add(1, Ordering::SeqCst);
                if current >= MAX_CONCURRENT_CONNS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let permit = ConnPermit(active.clone());
                let cfg = config.clone();
                let pair_base_ref = pair_base.clone();
                let _ = std::thread::Builder::new()
                    .name("woov-lan-guard-conn".into())
                    .spawn(move || {
                        let _permit = permit;
                        let _ = handle_tls_connection(stream, cfg, assets, &pair_base_ref);
                    });
            }
        }) {
        Ok(handle) => Some(handle),
        Err(e) => {
            eprintln!("failed to spawn LAN Guard accept thread: {e}");
            None
        }
    }
}

fn parse_query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn constant_time_str_eq_ascii_ci(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = (ab.len() ^ bb.len()) as u8;
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let ca = if i < ab.len() {
            ab[i].to_ascii_lowercase()
        } else {
            0
        };
        let cb = if i < bb.len() {
            bb[i].to_ascii_lowercase()
        } else {
            0
        };
        diff |= ca ^ cb;
    }
    diff == 0 && !ab.is_empty()
}

fn handle_tls_connection(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    assets: &[(&str, &str, &[u8])],
    pair_base: &Mutex<Option<PendingPairBase>>,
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
        let provided_token = parse_query_param(target, "token").unwrap_or("");
        let result = {
            let mut guard = pair_base
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                None => Err((404u16, "Not Found", b"{\"error\":\"no pending pairing base envelope available\"}".as_slice())),
                Some(entry) if now_unix() > entry.expires_at_unix => {
                    *guard = None;
                    Err((404u16, "Not Found", b"{\"error\":\"pairing base envelope expired\"}".as_slice()))
                }
                Some(entry) if !constant_time_str_eq_ascii_ci(provided_token, &entry.token_hex) => {
                    Err((403u16, "Forbidden", b"{\"error\":\"missing or invalid pairing token\"}".as_slice()))
                }
                Some(entry) => Ok(entry.json.clone()),
            }
        };
        match result {
            Ok(json) => {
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
            Err((status, reason, body)) => {
                let _ = write_response(
                    &mut tls,
                    status,
                    reason,
                    "application/json; charset=utf-8",
                    body,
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
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: {LAN_CSP_HEADER}\r\nConnection: close\r\n",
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

    fn spawn_test_server(
        tmp_dir: &Path,
    ) -> (u16, Arc<Mutex<Option<PendingPairBase>>>, Arc<AtomicBool>) {
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let key_pem_path = tmp_dir.join("test-key.pem");
        fs::write(&key_pem_path, kp.serialize_pem()).unwrap();
        let loaded = KeyPair::from_pem(&kp.serialize_pem()).unwrap();
        assert_eq!(loaded.serialize_der(), kp.serialize_der());

        let config = Arc::new(build_server_config(&loaded).unwrap());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let pair_base = Arc::new(Mutex::new(None::<PendingPairBase>));
        let stop_flag = Arc::new(AtomicBool::new(false));
        spawn_accept_loop(
            listener,
            config,
            pair_base.clone(),
            TEST_ASSETS,
            stop_flag.clone(),
        );
        (port, pair_base, stop_flag)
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
    fn test_lan_https_server_serves_assets_and_gates_pair_base_with_token_and_ttl() {
        let tmp = std::env::temp_dir().join(format!("woov-lan-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let (port, pair_base, stop_flag) = spawn_test_server(&tmp);

        // 1. Root + ?mode=guard serves index.html over real TLS with CSP.
        let resp = https_request(port, "GET", "/?mode=guard", "");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected status: {resp}"
        );
        assert!(resp.contains("text/html; charset=utf-8"));
        assert!(resp.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(resp.contains("Content-Security-Policy: default-src 'self'"));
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

        // 5. Pair base endpoint: 404 when unset -> 403 without/wrong token -> 200 with valid token
        //    -> 404 after expiry -> 404 after cleared.
        let no_base = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(no_base.starts_with("HTTP/1.1 404"));

        let token = compute_lan_pair_base_token_hex(
            &format!("0x{}", "11".repeat(32)),
            &format!("0x{}", "22".repeat(32)),
        );
        assert_eq!(token.len(), 64);

        *pair_base.lock().unwrap() = Some(PendingPairBase {
            json: "{\"format\":\"woov-keystore\",\"enc\":true}".into(),
            token_hex: token.clone(),
            expires_at_unix: now_unix() + PAIR_BASE_TTL_SECS,
        });

        let missing_tok = https_request(port, "GET", PAIR_BASE_PATH, "");
        assert!(missing_tok.starts_with("HTTP/1.1 403"));
        let wrong_tok = https_request(port, "GET", &format!("{PAIR_BASE_PATH}?token=deadbeef"), "");
        assert!(wrong_tok.starts_with("HTTP/1.1 403"));

        let with_tok = https_request(port, "GET", &format!("{PAIR_BASE_PATH}?token={token}"), "");
        assert!(with_tok.starts_with("HTTP/1.1 200"));
        assert!(with_tok.ends_with("{\"format\":\"woov-keystore\",\"enc\":true}"));

        // Expired entry returns 404 and clears itself.
        *pair_base.lock().unwrap() = Some(PendingPairBase {
            json: "{\"format\":\"woov-keystore\",\"enc\":true}".into(),
            token_hex: token.clone(),
            expires_at_unix: now_unix().saturating_sub(1),
        });
        let expired = https_request(port, "GET", &format!("{PAIR_BASE_PATH}?token={token}"), "");
        assert!(expired.starts_with("HTTP/1.1 404"));
        assert!(pair_base.lock().unwrap().is_none());

        // 6. HEAD returns headers with Content-Length and no body.
        let head = https_request(port, "HEAD", "/", "");
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains("Content-Length: 23"));
        assert!(head.ends_with("\r\n\r\n"));

        stop_flag.store(true, Ordering::SeqCst);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_on_demand_start_stop_and_persistent_cert_fingerprint_reuse() {
        let tmp = std::env::temp_dir().join(format!(
            "woov-lan-ondemand-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let server = LanGuardServer::new_on_demand(tmp.clone());
        let initial = server.info();
        assert!(!initial.running);
        assert_eq!(initial.port, 0);
        assert!(initial.cert_fingerprint_sha256.is_none());

        let started1 = server.ensure_started().unwrap();
        assert!(started1.running);
        assert!(started1.port > 0);
        let fp1 = started1.cert_fingerprint_sha256.clone().unwrap();
        assert_eq!(fp1.len(), 64);
        assert!(tmp.join(LAN_CERT_FILE).exists());
        assert!(tmp.join(LAN_CERT_META_FILE).exists());

        // Calling ensure_started while running is idempotent.
        let started_again = server.ensure_started().unwrap();
        assert_eq!(started_again.port, started1.port);
        assert_eq!(started_again.cert_fingerprint_sha256.as_deref(), Some(fp1.as_str()));

        server.stop();
        assert!(!server.info().running);

        // New instance on same directory reuses persisted certificate & fingerprint.
        let server2 = LanGuardServer::new_on_demand(tmp.clone());
        let started2 = server2.ensure_started().unwrap();
        assert_eq!(started2.cert_fingerprint_sha256.as_deref(), Some(fp1.as_str()));
        server2.stop();

        // Disabled server refuses to start.
        let disabled = LanGuardServer::disabled();
        assert!(!disabled.info().running);
        assert!(disabled.ensure_started().is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_interface_ipv4_sorting_prefers_physical_and_192_168() {
        let sorted = sort_and_dedup_interface_ipv4s(vec![
            ("utun3".into(), Ipv4Addr::new(10, 8, 0, 2)),
            ("docker0".into(), Ipv4Addr::new(172, 17, 0, 1)),
            ("en0".into(), Ipv4Addr::new(10, 0, 1, 5)),
            ("en1".into(), Ipv4Addr::new(192, 168, 1, 42)),
            ("en2".into(), Ipv4Addr::new(172, 16, 4, 9)),
            ("en3".into(), Ipv4Addr::new(169, 254, 1, 2)),
            ("lo0".into(), Ipv4Addr::new(127, 0, 0, 1)),
        ]);
        assert_eq!(
            sorted,
            vec![
                Ipv4Addr::new(192, 168, 1, 42),
                Ipv4Addr::new(172, 16, 4, 9),
                Ipv4Addr::new(10, 0, 1, 5),
                Ipv4Addr::new(172, 17, 0, 1),
                Ipv4Addr::new(10, 8, 0, 2),
                Ipv4Addr::new(169, 254, 1, 2),
            ]
        );
    }

    #[test]
    fn test_lost_phone_recovery_base_served_over_lan_matches_pair_digest_and_revision() {
        use crate::guard::{
            DeviceGuardState, GuardPairPayload, compute_guard_code6, compute_keystore_digest_hex,
            decode_guard_uri,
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
        let mut ks =
            UnlockedKeystore::create_new(&ks_path, "lost-phone-lan-pass", 1_700_000_000).unwrap();
        let mut guard = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();

        // Initial pairing confirmed (PC is paired at revision >= 1).
        let env0 = ks
            .read_or_seal_envelope(
                &ks_path,
                Some(guard.build_envelope_meta(ks.total_vault_count(), 1_700_000_001)),
            )
            .unwrap();
        let s0 = guard
            .begin_pairing(&dev_path, &env0, 1_700_000_001)
            .unwrap();
        let p0: GuardPairPayload = decode_guard_uri(&s0.uri, "pair").unwrap();
        let c0 = compute_guard_code6(
            &p0.pairing_secret_hex,
            "PAIR",
            &p0.device_id,
            "pair",
            &p0.keystore_digest_hex,
        )
        .unwrap();
        guard
            .confirm_pairing(&dev_path, &c0, ks.kdf_salt_b64(), 1_700_000_002)
            .unwrap();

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
        let pp: GuardPairPayload = decode_guard_uri(&session.uri, "pair").unwrap();
        let token = compute_lan_pair_base_token_hex(&pp.pairing_secret_hex, &session.digest_hex);

        // Revision saved into encrypted keystore plaintext/meta must equal PAIR session & device.json revision.
        assert_eq!(guard.revision, next_rev);
        assert_eq!(session.revision, next_rev);
        assert_eq!(ks.guard_revision(), next_rev);

        let (port, pair_base, stop_flag) = spawn_test_server(&tmp);
        *pair_base.lock().unwrap() = Some(PendingPairBase {
            json: pair_base_json,
            token_hex: token.clone(),
            expires_at_unix: now_unix() + PAIR_BASE_TTL_SECS,
        });
        let resp = https_request(port, "GET", &format!("{PAIR_BASE_PATH}?token={token}"), "");
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let body = resp.split("\r\n\r\n").nth(1).expect("HTTP body");
        let fetched: EncryptedEnvelope =
            serde_json::from_str(body).expect("valid base envelope JSON");
        assert_eq!(compute_keystore_digest_hex(&fetched), session.digest_hex);
        assert_eq!(
            compute_keystore_digest_hex(&fetched),
            compute_keystore_digest_hex(&env)
        );

        stop_flag.store(true, Ordering::SeqCst);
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
