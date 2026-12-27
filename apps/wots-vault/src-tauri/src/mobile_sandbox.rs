//! Native Tauri v2 mobile/desktop file sandbox persistence for Mobile Guard.
//!
//! Eliminates browser `localStorage` 5 MiB quota limits, iOS 7-day ITP eviction,
//! and DHCP origin drift by storing guard state durably in the OS app-private
//! data directory with atomic temp-file + fsync + rename writes, rolling `.prev`
//! backups, and an anti-double-sign monotonic ledger check.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    StreamOwned,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const SANDBOX_STATE_FILE: &str = "mobile_guard_state.json";
pub const SANDBOX_PREV_FILE: &str = "mobile_guard_state.prev.json";
pub const SANDBOX_EXPORTS_DIR: &str = "exports";
const SANDBOX_LOCK_FILE: &str = ".guard-sandbox.lock";
const MAX_FETCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileGuardRuntimeInfo {
    pub is_native_mobile: bool,
    pub sandbox_backend: String,
    pub sandbox_dir: String,
    pub state_file_exists: bool,
    pub state_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileGuardSaveResult {
    pub saved_bytes: u64,
    pub state_path: String,
    pub backup_path: Option<String>,
}

pub struct MobileGuardSandbox {
    sandbox_dir: PathBuf,
    is_native_mobile: bool,
    write_mutex: Mutex<()>,
}

impl MobileGuardSandbox {
    pub fn new(sandbox_dir: PathBuf, is_native_mobile: bool) -> Self {
        Self {
            sandbox_dir,
            is_native_mobile,
            write_mutex: Mutex::new(()),
        }
    }

    pub fn sandbox_dir(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn runtime_info(&self) -> MobileGuardRuntimeInfo {
        let state_path = self.sandbox_dir.join(SANDBOX_STATE_FILE);
        let (state_file_exists, state_bytes) = match fs::metadata(&state_path) {
            Ok(meta) => (meta.is_file(), meta.len()),
            Err(_) => (false, 0),
        };
        let sandbox_backend = if self.is_native_mobile {
            "tauri-mobile-fs-sandbox".to_string()
        } else {
            "tauri-desktop-fs-sandbox".to_string()
        };
        MobileGuardRuntimeInfo {
            is_native_mobile: self.is_native_mobile,
            sandbox_backend,
            sandbox_dir: self.sandbox_dir.display().to_string(),
            state_file_exists,
            state_bytes,
        }
    }

    /// Loads persisted guard state JSON.
    /// Returns `Ok(None)` only when the state file does not exist.
    /// Fails closed (`Err`) on unreadable or corrupted state files — never silently wipes state.
    pub fn load_state(&self) -> Result<Option<String>, String> {
        let _guard = self
            .write_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state_path = self.sandbox_dir.join(SANDBOX_STATE_FILE);
        if !state_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&state_path).map_err(|e| {
            format!(
                "Failed reading native guard state {}: {e}",
                state_path.display()
            )
        })?;
        validate_guard_state_json(&raw).map_err(|e| {
            format!(
                "Corrupt native guard state {} (refusing to wipe): {e}",
                state_path.display()
            )
        })?;
        Ok(Some(raw))
    }

    /// Durably saves guard state JSON into the sandbox using a mutex, Unix `flock`,
    /// rolling `.prev.json` backup, atomic temp-file write, `sync_all()`, and rename.
    ///
    /// Enforces the anti-double-sign monotonic ledger invariant unless
    /// `allow_destructive_replace` is explicitly `true`.
    pub fn save_state(
        &self,
        state_json: &str,
        allow_destructive_replace: bool,
    ) -> Result<MobileGuardSaveResult, String> {
        let _guard = self
            .write_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        ensure_private_dir(&self.sandbox_dir)?;
        let _flock = acquire_sandbox_flock(&self.sandbox_dir)?;

        let incoming_val = validate_guard_state_json(state_json)?;
        let state_path = self.sandbox_dir.join(SANDBOX_STATE_FILE);
        let prev_path = self.sandbox_dir.join(SANDBOX_PREV_FILE);

        let mut backup_path: Option<String> = None;
        if state_path.exists() {
            let existing_raw = fs::read_to_string(&state_path).map_err(|e| {
                format!(
                    "Failed reading existing native guard state {}: {e}",
                    state_path.display()
                )
            })?;
            if !allow_destructive_replace {
                let existing_val = validate_guard_state_json(&existing_raw).map_err(|e| {
                    format!(
                        "Existing native guard state {} is corrupt (refusing overwrite): {e}",
                        state_path.display()
                    )
                })?;
                verify_approved_vaults_monotonic(&existing_val, &incoming_val)?;
            }

            let prev_tmp = self
                .sandbox_dir
                .join(format!("{SANDBOX_PREV_FILE}.tmp"));
            atomic_write_private_file(&prev_tmp, &prev_path, existing_raw.as_bytes())?;
            backup_path = Some(prev_path.display().to_string());
        }

        let state_tmp = self
            .sandbox_dir
            .join(format!("{SANDBOX_STATE_FILE}.tmp"));
        let bytes = state_json.as_bytes();
        atomic_write_private_file(&state_tmp, &state_path, bytes)?;
        sync_dir_if_unix(&self.sandbox_dir);

        Ok(MobileGuardSaveResult {
            saved_bytes: bytes.len() as u64,
            state_path: state_path.display().to_string(),
            backup_path,
        })
    }

    /// Exports a snapshot (e.g. `.woov` shadow backup or guard state JSON) into
    /// `<sandbox_dir>/exports/<safe_name>` with `0600` permissions and returns its path.
    pub fn export_snapshot(&self, file_name: &str, content: &str) -> Result<String, String> {
        let safe_name = sanitize_export_filename(file_name)?;
        let _guard = self
            .write_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        ensure_private_dir(&self.sandbox_dir)?;
        let exports_dir = self.sandbox_dir.join(SANDBOX_EXPORTS_DIR);
        ensure_private_dir(&exports_dir)?;

        let dest = exports_dir.join(&safe_name);
        let tmp = exports_dir.join(format!(".{safe_name}.tmp"));
        atomic_write_private_file(&tmp, &dest, content.as_bytes())?;
        sync_dir_if_unix(&exports_dir);
        Ok(dest.display().to_string())
    }

    /// Fetches `/guard-pair-base.json?token=<token_hex>` over TLS from a desktop LAN server,
    /// enforcing optional SHA-256 certificate pinning and verifying `format`, `kdf.saltB64`,
    /// and the keystore digest via `digest_fn`.
    pub fn fetch_lan_pair_base_verified(
        &self,
        url: &str,
        token_hex: &str,
        expected_cert_sha256: Option<&str>,
        expected_kdf_salt_b64: &str,
        expected_keystore_digest_hex: &str,
        digest_fn: impl FnOnce(&Value) -> Result<String, String>,
    ) -> Result<String, String> {
        let (host, port, host_header) = parse_https_origin(url)?;
        let clean_token = validate_token_hex(token_hex)?;
        let normalized_pin = normalize_optional_cert_pin(expected_cert_sha256)?;

        let target = format!("/guard-pair-base.json?token={clean_token}");
        let response_bytes = https_get_bytes(
            &host,
            port,
            &host_header,
            &target,
            normalized_pin,
        )?;

        let (status, headers, body) = parse_http_response(&response_bytes)?;
        match status {
            200 => {}
            403 => {
                return Err(
                    "Pairing server rejected the request (403 Forbidden): invalid or missing pairing token. Re-scan the latest PAIR QR from your PC."
                        .to_string(),
                );
            }
            404 => {
                return Err(
                    "No active pairing base envelope found on PC (404 Not Found): the 5-minute pairing window may have expired or been closed. Re-open the PAIR QR on your PC."
                        .to_string(),
                );
            }
            other => {
                return Err(format!("Unexpected HTTP status {other} fetching pairing base envelope from PC"));
            }
        }

        if let Some(ct) = headers.get("content-type")
            && !ct.to_ascii_lowercase().contains("application/json")
        {
            return Err(format!(
                "Pairing server returned unexpected Content-Type '{ct}' (expected application/json)"
            ));
        }

        let body_str = String::from_utf8(body)
            .map_err(|_| "Pairing base envelope response is not valid UTF-8".to_string())?;
        let val: Value = serde_json::from_str(&body_str)
            .map_err(|e| format!("Pairing base envelope is not valid JSON: {e}"))?;

        let format = val.get("format").and_then(Value::as_str).unwrap_or("");
        if format != "woov-keystore" {
            return Err(format!(
                "Invalid pairing base envelope format '{format}' (expected 'woov-keystore')"
            ));
        }

        let actual_salt = val
            .get("kdf")
            .and_then(|k| k.get("saltB64"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if actual_salt != expected_kdf_salt_b64 {
            return Err(
                "Pairing base envelope KDF salt does not match the scanned PAIR QR".to_string(),
            );
        }

        let actual_digest = digest_fn(&val)?;
        if normalize_digest_hex(&actual_digest) != normalize_digest_hex(expected_keystore_digest_hex)
        {
            return Err(
                "Pairing base envelope digest does not match the scanned PAIR QR".to_string(),
            );
        }

        Ok(body_str)
    }
}

fn validate_guard_state_json(raw: &str) -> Result<Value, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "guard state root must be a JSON object".to_string())?;
    let version = obj.get("version").and_then(Value::as_u64);
    if version != Some(1) {
        return Err("unsupported guard state version (expected 1)".to_string());
    }
    for key in ["incrementalPatches", "approvedVaults", "publicBurnReceipts"] {
        match obj.get(key) {
            Some(v) if v.is_object() => {}
            _ => {
                return Err(format!(
                    "guard state field '{key}' must be present and a JSON object"
                ));
            }
        }
    }
    Ok(val)
}

fn verify_approved_vaults_monotonic(existing: &Value, incoming: &Value) -> Result<(), String> {
    let existing_map = existing
        .get("approvedVaults")
        .and_then(Value::as_object)
        .ok_or_else(|| "existing approvedVaults is not an object".to_string())?;
    let incoming_map = incoming
        .get("approvedVaults")
        .and_then(Value::as_object)
        .ok_or_else(|| "incoming approvedVaults is not an object".to_string())?;

    let mut incoming_lower: HashMap<String, &Value> = HashMap::with_capacity(incoming_map.len());
    for (k, v) in incoming_map {
        let lower = k.to_ascii_lowercase();
        if incoming_lower.insert(lower, v).is_some() {
            return Err(
                "Native sandbox anti-double-sign invariant violated: duplicate case-insensitive key in approvedVaults"
                    .to_string(),
            );
        }
    }

    for (lock_args_key, prev_entry) in existing_map {
        let prev_digest = prev_entry
            .get("sighashDigestHex")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "Native sandbox anti-double-sign invariant violated: existing approvedVaults entry '{lock_args_key}' is missing sighashDigestHex"
                )
            })?;
        let next_entry = incoming_map
            .get(lock_args_key)
            .or_else(|| incoming_lower.get(&lock_args_key.to_ascii_lowercase()).copied());
        let next_digest = next_entry
            .and_then(|e| e.get("sighashDigestHex"))
            .and_then(Value::as_str);
        match next_digest {
            Some(d) if d.eq_ignore_ascii_case(prev_digest) => {}
            _ => {
                return Err(
                    "Native sandbox anti-double-sign invariant violated: refusing to drop or overwrite an already-approved vault digest"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

fn sanitize_export_filename(file_name: &str) -> Result<String, String> {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return Err("Export filename cannot be empty".to_string());
    }
    if trimmed == "." || trimmed == ".." {
        return Err("Invalid export filename".to_string());
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(
            "Invalid export filename: path separators, '..', and control characters are forbidden"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed creating sandbox directory {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn atomic_write_private_file(tmp_path: &Path, dest_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(tmp_path)
        .map_err(|e| format!("Failed creating temp file {}: {e}", tmp_path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("Failed writing temp file {}: {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    f.sync_all()
        .map_err(|e| format!("Failed fsyncing temp file {}: {e}", tmp_path.display()))?;
    drop(f);
    fs::rename(tmp_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(tmp_path);
        format!(
            "Failed atomically replacing {} with {}: {e}",
            dest_path.display(),
            tmp_path.display()
        )
    })?;
    Ok(())
}

fn sync_dir_if_unix(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn acquire_sandbox_flock(sandbox_dir: &Path) -> Result<File, String> {
    let lock_path = sandbox_dir.join(SANDBOX_LOCK_FILE);
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("Failed opening sandbox lock {}: {e}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` owns a valid open fd; blocking exclusive flock released when `file` drops.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "Failed acquiring exclusive lock on {}: {}",
                lock_path.display(),
                io::Error::last_os_error()
            ));
        }
    }
    Ok(file)
}

fn parse_https_origin(url: &str) -> Result<(String, u16, String), String> {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("URL contains control characters".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "LAN pairing URL must use https://".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("LAN pairing URL is missing host".to_string());
    }
    if authority.contains('@') {
        return Err("LAN pairing URL must not contain embedded credentials".to_string());
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .ok_or_else(|| "Invalid IPv6 host in LAN pairing URL".to_string())?;
        let h = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let p = if tail.is_empty() {
            443u16
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| "Invalid port in LAN pairing URL".to_string())?
        } else {
            return Err("Invalid host/port syntax in LAN pairing URL".to_string());
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if port_str.is_empty() || h.contains(':') {
            return Err("Invalid host/port syntax in LAN pairing URL".to_string());
        }
        let p = port_str
            .parse::<u16>()
            .map_err(|_| "Invalid port in LAN pairing URL".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443u16)
    };

    if host.is_empty() || port == 0 {
        return Err("Invalid host or port in LAN pairing URL".to_string());
    }
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((host, port, host_header))
}

fn validate_token_hex(token_hex: &str) -> Result<String, String> {
    let clean = token_hex.trim().to_ascii_lowercase();
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Pairing token must be non-empty hexadecimal".to_string());
    }
    Ok(clean)
}

fn normalize_optional_cert_pin(pin: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    let Some(raw) = pin else {
        return Ok(None);
    };
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Ok(None);
    }
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "expectedCertSha256 must be a 64-character lowercase SHA-256 hex fingerprint"
                .to_string(),
        );
    }
    let decoded = hex::decode(&clean)
        .map_err(|e| format!("Invalid expectedCertSha256 hex fingerprint: {e}"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    Ok(Some(arr))
}

fn normalize_digest_hex(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    t.strip_prefix("0x").unwrap_or(&t).to_string()
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug)]
struct PinnedOrLocalCertVerifier {
    expected_fp: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedOrLocalCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Some(expected) = &self.expected_fp {
            let actual_digest = Sha256::digest(end_entity.as_ref());
            let mut actual = [0u8; 32];
            actual.copy_from_slice(&actual_digest);
            if !constant_time_eq_32(&actual, expected) {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "LAN TLS certificate fingerprint mismatch (expected {}, got {})",
                                hex::encode(expected),
                                hex::encode(actual)
                            ),
                        ),
                    ))),
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn https_get_bytes(
    host: &str,
    port: u16,
    host_header: &str,
    target: &str,
    expected_fp: Option<[u8; 32]>,
) -> Result<Vec<u8>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedOrLocalCertVerifier {
        expected_fp,
        provider: provider.clone(),
    });
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name: ServerName<'static> = ServerName::try_from(host.to_string())
        .map_err(|e| format!("Invalid TLS server name '{host}': {e}"))?;

    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Failed resolving {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No socket addresses resolved for {host}:{port}"));
    }

    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(6)) {
            Ok(sock) => {
                connected = Some(sock);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let sock = connected.ok_or_else(|| {
        format!(
            "Failed connecting to PC LAN server {host}:{port}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection failed".to_string())
        )
    })?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(12)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(12)));
    let _ = sock.set_nodelay(true);

    let conn = ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, sock);

    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("TLS handshake/write failed: {e}"))?;
    tls.flush()
        .map_err(|e| format!("TLS flush failed: {e}"))?;

    let mut out = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > MAX_FETCH_BYTES + MAX_HEADER_BYTES {
                    return Err("Pairing base response exceeded 16 MiB limit".to_string());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("TLS read failed: {e}")),
        }
    }
    Ok(out)
}

type ParsedHttpResponse = (u16, HashMap<String, String>, Vec<u8>);

fn parse_http_response(raw: &[u8]) -> Result<ParsedHttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from PC LAN server".to_string())?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Malformed UTF-8 HTTP headers from PC LAN server".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP status line".to_string())?;
    let status_str = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("Invalid HTTP status line: {status_line}"))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid HTTP status code: {status_str}"))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)?
    } else if let Some(cl_str) = headers.get("content-length") {
        let cl = cl_str
            .parse::<usize>()
            .map_err(|_| format!("Invalid Content-Length header: {cl_str}"))?;
        if cl > MAX_FETCH_BYTES {
            return Err("Pairing base response Content-Length exceeded 16 MiB limit".to_string());
        }
        if raw_body.len() < cl {
            return Err(format!(
                "Truncated HTTP body (got {} of {cl} bytes)",
                raw_body.len()
            ));
        }
        raw_body[..cl].to_vec()
    } else {
        if raw_body.len() > MAX_FETCH_BYTES {
            return Err("Pairing base response exceeded 16 MiB limit".to_string());
        }
        raw_body.to_vec()
    };

    Ok((status, headers, body))
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "Malformed chunked HTTP body".to_string())?;
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| "Invalid chunk size encoding".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid chunk size '{hex_part}'"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if out.len() + size > MAX_FETCH_BYTES {
            return Err("Chunked pairing base response exceeded 16 MiB limit".to_string());
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err("Truncated chunked HTTP payload".to_string());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan_server::{LanGuardServer, PAIR_BASE_TTL_SECS};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "woov-mobile-sandbox-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_state(approvals: serde_json::Value) -> String {
        serde_json::json!({
            "version": 1,
            "paired": true,
            "activeDeviceId": "dev_0123456789abcdef0123456789abcdef",
            "activeDeviceName": "Test PC",
            "pairingSecretHex": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "revision": 2,
            "kdfSaltB64": "AAAA",
            "baseEnvelope": null,
            "incrementalPatches": {},
            "approvedVaults": approvals,
            "publicBurnReceipts": {},
            "unsavedChanges": 0,
            "lastSavedAtUnix": null,
            "updatedAtUnix": 1700000000
        })
        .to_string()
    }

    #[test]
    fn test_sandbox_round_trip_backup_and_corrupt_fail_closed() {
        let dir = unique_tmp_dir("roundtrip");
        let sb = MobileGuardSandbox::new(dir.clone(), true);

        assert!(sb.load_state().unwrap().is_none());
        let info0 = sb.runtime_info();
        assert!(info0.is_native_mobile);
        assert!(!info0.state_file_exists);
        assert_eq!(info0.state_bytes, 0);

        let s1 = sample_state(serde_json::json!({}));
        let r1 = sb.save_state(&s1, false).unwrap();
        assert_eq!(r1.saved_bytes, s1.len() as u64);
        assert!(r1.backup_path.is_none());
        assert_eq!(sb.load_state().unwrap().unwrap(), s1);

        let s2 = sample_state(serde_json::json!({
            "0xaaa": { "sighashDigestHex": "0x1234" }
        }));
        let r2 = sb.save_state(&s2, false).unwrap();
        assert!(r2.backup_path.is_some());
        let prev = fs::read_to_string(dir.join(SANDBOX_PREV_FILE)).unwrap();
        assert_eq!(prev, s1);
        assert_eq!(sb.load_state().unwrap().unwrap(), s2);

        let info1 = sb.runtime_info();
        assert!(info1.state_file_exists);
        assert_eq!(info1.state_bytes, s2.len() as u64);

        // Corrupt state must fail closed on both load and non-destructive save.
        fs::write(dir.join(SANDBOX_STATE_FILE), b"{not valid json").unwrap();
        assert!(sb.load_state().is_err());
        assert!(sb.save_state(&s2, false).is_err());

        // Destructive replace explicitly allowed can recover from corrupt file.
        assert!(sb.save_state(&s2, true).is_ok());
        assert_eq!(sb.load_state().unwrap().unwrap(), s2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sandbox_anti_double_sign_monotonic_ledger() {
        let dir = unique_tmp_dir("monotonic");
        let sb = MobileGuardSandbox::new(dir.clone(), true);

        let initial = sample_state(serde_json::json!({
            "0xlock1": { "sighashDigestHex": "0xAAAA" },
            "0xlock2": { "sighashDigestHex": "0xBBBB" }
        }));
        sb.save_state(&initial, false).unwrap();

        // Adding a new approval and changing case of existing digest is allowed.
        let extended = sample_state(serde_json::json!({
            "0xlock1": { "sighashDigestHex": "0xaaaa" },
            "0xlock2": { "sighashDigestHex": "0xbbbb" },
            "0xlock3": { "sighashDigestHex": "0xcccc" }
        }));
        assert!(sb.save_state(&extended, false).is_ok());

        // Dropping an existing approval is blocked.
        let dropped = sample_state(serde_json::json!({
            "0xlock1": { "sighashDigestHex": "0xaaaa" },
            "0xlock3": { "sighashDigestHex": "0xcccc" }
        }));
        let err_drop = sb.save_state(&dropped, false).unwrap_err();
        assert!(err_drop.contains("anti-double-sign invariant violated"));

        // Overwriting an existing approval digest is blocked.
        let mutated = sample_state(serde_json::json!({
            "0xlock1": { "sighashDigestHex": "0xdddd" },
            "0xlock2": { "sighashDigestHex": "0xbbbb" },
            "0xlock3": { "sighashDigestHex": "0xcccc" }
        }));
        let err_mut = sb.save_state(&mutated, false).unwrap_err();
        assert!(err_mut.contains("anti-double-sign invariant violated"));

        // Explicit destructive replace (reset/import/undo) is permitted.
        let empty = sample_state(serde_json::json!({}));
        assert!(sb.save_state(&empty, true).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sandbox_export_filename_sanitization() {
        let dir = unique_tmp_dir("export");
        let sb = MobileGuardSandbox::new(dir.clone(), true);

        assert!(sb.export_snapshot("../escape.json", "{}").is_err());
        assert!(sb.export_snapshot("a/b.json", "{}").is_err());
        assert!(sb.export_snapshot("a\\b.json", "{}").is_err());
        assert!(sb.export_snapshot("", "{}").is_err());
        assert!(sb.export_snapshot("bad\nname.json", "{}").is_err());

        let path = sb
            .export_snapshot("woov-shadow-rev1.woov", "{\"ok\":true}")
            .unwrap();
        assert!(path.ends_with("/exports/woov-shadow-rev1.woov"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"ok\":true}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sandbox_tls_fetch_pinned_wrong_pin_403_and_404() {
        let dir = unique_tmp_dir("tlsfetch");
        let sb = MobileGuardSandbox::new(dir.clone(), true);
        let server = LanGuardServer::new_on_demand(dir.join("lan"));
        let info = server.ensure_started().unwrap();
        let fp = info
            .cert_fingerprint_sha256
            .clone()
            .expect("cert fingerprint");
        let url = format!("https://127.0.0.1:{}/?mode=guard", info.port);
        let token = "ab".repeat(32);
        let expected_digest = "0x".to_string() + &"cc".repeat(32);

        let base_json = serde_json::json!({
            "format": "woov-keystore",
            "version": 1,
            "kdf": { "saltB64": "U0FMVDEyMzQ=" },
            "nonceB64": "Tk9OQ0U=",
            "ciphertextB64": "Q0lQSEVS"
        })
        .to_string();

        // 404 when no pending pair base is mounted.
        let err_404 = sb
            .fetch_lan_pair_base_verified(
                &url,
                &token,
                Some(&fp),
                "U0FMVDEyMzQ=",
                &expected_digest,
                |_| Ok(expected_digest.clone()),
            )
            .unwrap_err();
        assert!(err_404.contains("404"), "expected 404 error, got: {err_404}");

        // Mount pair base with token.
        server.set_pair_base_with_token(base_json.clone(), token.clone(), PAIR_BASE_TTL_SECS);

        // 403 on wrong token.
        let wrong_token = "cd".repeat(32);
        let err_403 = sb
            .fetch_lan_pair_base_verified(
                &url,
                &wrong_token,
                Some(&fp),
                "U0FMVDEyMzQ=",
                &expected_digest,
                |_| Ok(expected_digest.clone()),
            )
            .unwrap_err();
        assert!(err_403.contains("403"), "expected 403 error, got: {err_403}");

        // Wrong cert pin rejected during TLS handshake.
        let wrong_fp = "00".repeat(32);
        let err_pin = sb
            .fetch_lan_pair_base_verified(
                &url,
                &token,
                Some(&wrong_fp),
                "U0FMVDEyMzQ=",
                &expected_digest,
                |_| Ok(expected_digest.clone()),
            )
            .unwrap_err();
        assert!(
            err_pin.to_ascii_lowercase().contains("fingerprint mismatch"),
            "expected fingerprint mismatch, got: {err_pin}"
        );

        // Pinned cert + valid token + matching salt & digest succeeds.
        let fetched = sb
            .fetch_lan_pair_base_verified(
                &url,
                &token,
                Some(&fp),
                "U0FMVDEyMzQ=",
                &expected_digest,
                |_| Ok(expected_digest.clone()),
            )
            .unwrap();
        assert_eq!(fetched, base_json);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
