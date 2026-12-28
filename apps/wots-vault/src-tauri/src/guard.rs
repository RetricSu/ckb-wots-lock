use crate::keystore::{
    EncryptedEnvelope, EncryptedVaultPatch, EnvelopeMetadata, UnlockedKeystore, VaultEntry,
    compact_burn_record_for_sync, write_atomic_secure,
};
use crate::vault::{
    BurnLifecycle, BurnRecord, SighashModeArg, VaultVariant, decode_hex_32, encode_0x,
};
use base64::{
    Engine as _, engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const GUARD_URI_PREFIX: &str = "woov://guard/";
pub const GUARD_PROTOCOL_VERSION: u32 = 2;
/// Hard ceiling on generated `v: 2` guard URI byte length (far below EC-M 2,331B byte cap).
pub const MAX_V2_GUARD_URI_BYTES: usize = 2200;

pub const APPROVAL_SESSION_TTL_SECS: u64 = 600; // 10 minutes
pub const APPROVAL_MAX_ATTEMPTS: u32 = 5;
pub const APPROVAL_LOCKOUT_SECS: u64 = 300; // 5 minutes

const ACTION_CODE_PAIR: u8 = 1;
const ACTION_CODE_BACKUP: u8 = 2;
const ACTION_CODE_APPROVE: u8 = 3;
const ACTION_CODE_BURN: u8 = 4;
const ACTION_CODE_HANDOVER: u8 = 5;

const AUTH_LABEL_BACKUP_V2: &[u8] = b"WOOV2_QR_BACKUP\0";
const AUTH_LABEL_APPROVE_V2: &[u8] = b"WOOV2_QR_APPROVE\0";
const AUTH_LABEL_BURN_V2: &[u8] = b"WOOV2_QR_BURN\0";

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k0 = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k0[..32].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Computes the 6-digit WOOV Mobile Guard HMAC confirmation code.
///
/// Formula (identical in Rust `guard.rs` and TypeScript `mobileGuardProtocol.ts`):
/// ```text
/// msg_utf8 = "{domain}|{device_id}|{subject}|{payload_digest_hex}"
/// tag      = HMAC_SHA256(pairing_secret_32_bytes, msg_utf8.as_bytes())
/// code_6   = format!("{:06}", u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000)
/// ```
pub fn compute_guard_code6(
    pairing_secret_hex: &str,
    domain: &str,
    device_id: &str,
    subject: &str,
    payload_digest_hex: &str,
) -> Result<String, String> {
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let normalized_subject = if subject.starts_with("0x") || subject.starts_with("0X") {
        subject.trim().to_lowercase()
    } else {
        subject.trim().to_string()
    };
    let normalized_digest = payload_digest_hex.trim().to_lowercase();
    let msg = format!("{domain}|{device_id}|{normalized_subject}|{normalized_digest}");
    let tag = hmac_sha256(&*secret, msg.as_bytes());
    let num = u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000;
    Ok(format!("{num:06}"))
}

/// Normalizes user-entered 6-digit code (allows spaces or dashes like `123 456`)
/// and performs constant-time comparison against the expected code.
pub fn verify_guard_code6(
    pairing_secret_hex: &str,
    domain: &str,
    device_id: &str,
    subject: &str,
    payload_digest_hex: &str,
    provided_code: &str,
) -> Result<bool, String> {
    let clean: String = provided_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let expected = compute_guard_code6(
        pairing_secret_hex,
        domain,
        device_id,
        subject,
        payload_digest_hex,
    )?;
    let mut diff = 0u8;
    for (a, b) in clean.as_bytes().iter().zip(expected.as_bytes().iter()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

/// Canonical digest identifying a base `.woov` encrypted envelope.
///
/// Formula (shared verbatim with TypeScript `computeKeystoreDigestHex`):
/// `"0x" + hex(SHA256("{kdf.salt_b64}|{nonce_b64}|{ciphertext_b64}"))`
pub fn compute_keystore_digest_hex(env: &EncryptedEnvelope) -> String {
    let canonical = format!(
        "{}|{}|{}",
        env.kdf.salt_b64.trim(),
        env.nonce_b64.trim(),
        env.ciphertext_b64.trim()
    );
    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    encode_0x(&digest)
}

pub fn variant_wire_str(variant: VaultVariant) -> &'static str {
    match variant {
        VaultVariant::WotsC => "wots-c",
        VaultVariant::WotsPlus => "wots-plus",
    }
}

pub fn sighash_mode_wire_str(mode: SighashModeArg) -> &'static str {
    match mode {
        SighashModeArg::All => "all",
        SighashModeArg::Partial => "partial",
    }
}

/// Computes a full 256-bit HMAC-SHA256 origin authentication tag (`0x` + 64 lowercase hex chars)
/// for PC -> Phone QR payloads (`BACKUP`, `APPROVE`, `BURN`).
pub fn compute_qr_auth_tag_bytes(
    pairing_secret_hex: &str,
    canonical_msg: &[u8],
) -> Result<String, String> {
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let tag = hmac_sha256(&*secret, canonical_msg);
    Ok(encode_0x(&tag))
}

/// Constant-time verification of a 256-bit HMAC-SHA256 QR origin authentication tag.
pub fn verify_qr_auth_tag_bytes(
    pairing_secret_hex: &str,
    canonical_msg: &[u8],
    provided_tag_hex: &str,
) -> Result<bool, String> {
    let Ok(provided) = decode_hex_32(provided_tag_hex) else {
        return Ok(false);
    };
    let secret = Zeroizing::new(decode_hex_32(pairing_secret_hex)?);
    let expected = hmac_sha256(&*secret, canonical_msg);
    let mut diff = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    Ok(diff == 0)
}

pub fn compute_qr_auth_tag_hex(
    pairing_secret_hex: &str,
    canonical_msg: &str,
) -> Result<String, String> {
    compute_qr_auth_tag_bytes(pairing_secret_hex, canonical_msg.as_bytes())
}

pub fn verify_qr_auth_tag_hex(
    pairing_secret_hex: &str,
    canonical_msg: &str,
    provided_tag_hex: &str,
) -> Result<bool, String> {
    verify_qr_auth_tag_bytes(
        pairing_secret_hex,
        canonical_msg.as_bytes(),
        provided_tag_hex,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_backup_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    kdf_salt_b64: &str,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    created_at_unix: u64,
    nonce_b64: &str,
    patch_cipher_b64: &str,
    content_hash_hex: &str,
) -> String {
    format!(
        "QR_BACKUP|{v}|{device_id}|{rev}|{}|{}|{index}|{}|{created_at_unix}|{}|{}|{}",
        kdf_salt_b64.trim(),
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        nonce_b64.trim(),
        patch_cipher_b64.trim(),
        content_hash_hex.trim().to_lowercase()
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_approve_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    sighash_digest_hex: &str,
    sighash_mode: SighashModeArg,
    destination: &str,
    amount_shannons: &str,
    fee_shannons: &str,
) -> String {
    format!(
        "QR_APPROVE|{v}|{device_id}|{rev}|{}|{index}|{}|{}|{}|{destination}|{amount_shannons}|{fee_shannons}",
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        sighash_digest_hex.trim().to_lowercase(),
        sighash_mode_wire_str(sighash_mode)
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_burn_qr_auth_msg(
    v: u32,
    device_id: &str,
    rev: u64,
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    tx_hash_hex: &str,
    tombstone_nonce_b64: &str,
    tombstone_cipher_b64: &str,
) -> String {
    format!(
        "QR_BURN|{v}|{device_id}|{rev}|{}|{index}|{}|{}|{}|{}",
        variant_wire_str(variant),
        lock_args_hex.trim().to_lowercase(),
        tx_hash_hex.trim().to_lowercase(),
        tombstone_nonce_b64.trim(),
        tombstone_cipher_b64.trim()
    )
}

/// Canonical content hash for an incremental encrypted vault patch.
///
/// Formula (shared verbatim with TypeScript `computePatchContentHashHex`):
/// `"0x" + hex(SHA256("{variant}|{index}|{lock_args_hex_lowercase}|{nonce_b64}|{patch_cipher_b64}"))`
pub fn compute_patch_content_hash_hex(
    variant: VaultVariant,
    index: u32,
    lock_args_hex: &str,
    nonce_b64: &str,
    patch_cipher_b64: &str,
) -> String {
    let canonical = format!(
        "{}|{}|{}|{}|{}",
        variant_wire_str(variant),
        index,
        lock_args_hex.trim().to_lowercase(),
        nonce_b64.trim(),
        patch_cipher_b64.trim()
    );
    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    encode_0x(&digest)
}

pub fn generate_pairing_secret_hex() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    encode_0x(&*bytes)
}

pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("dev_{}", hex::encode(bytes))
}

pub fn default_device_name() -> String {
    for var in ["WOOV_DEVICE_NAME", "HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(48).collect();
            }
        }
    }
    if let Ok(user) = std::env::var("USER") {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            return format!("{trimmed}'s WOOV Desktop");
        }
    }
    "WOOV Desktop".to_string()
}

// ---------------------------------------------------------------------------
// Compact canonical binary primitives for WOOV Guard protocol v2
// ---------------------------------------------------------------------------

fn put_u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes_u8(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u8::try_from(bytes.len()).map_err(|_| "byte slice exceeds u8 length".to_string())?;
    out.push(len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_bytes_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len =
        u16::try_from(bytes.len()).map_err(|_| "byte slice exceeds u16 length".to_string())?;
    put_u16le(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_str16(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    put_bytes_u16(out, s.as_bytes())
}

fn put_device_id(out: &mut Vec<u8>, device_id: &str) -> Result<(), String> {
    if device_id.is_empty() {
        return Err("device_id cannot be empty".into());
    }
    if device_id.len() == 36
        && device_id.starts_with("dev_")
        && let Ok(raw) = hex::decode(&device_id[4..])
        && raw.len() == 16
    {
        out.push(0x00);
        out.extend_from_slice(&raw);
        return Ok(());
    }
    out.push(0x01);
    put_str16(out, device_id)
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "guard binary offset overflow".to_string())?;
        if end > self.buf.len() {
            return Err("truncated WOOV Guard v2 binary payload".into());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16le(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32le(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64le(&mut self) -> Result<u64, String> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn str16(&mut self) -> Result<String, String> {
        let len = usize::from(self.u16le()?);
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|_| "invalid UTF-8 string in guard binary payload".to_string())
    }

    fn bytes_u8(&mut self) -> Result<&'a [u8], String> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn bytes_u16(&mut self) -> Result<&'a [u8], String> {
        let len = usize::from(self.u16le()?);
        self.take(len)
    }

    fn device_id(&mut self) -> Result<String, String> {
        match self.u8()? {
            0x00 => Ok(format!("dev_{}", hex::encode(self.take(16)?))),
            0x01 => {
                let s = self.str16()?;
                if s.is_empty() {
                    return Err("device_id cannot be empty".into());
                }
                Ok(s)
            }
            tag => Err(format!("invalid device_id encoding tag: {tag}")),
        }
    }

    fn bytes32_hex(&mut self) -> Result<String, String> {
        Ok(encode_0x(self.take(32)?))
    }

    fn decimal_str(&mut self) -> Result<String, String> {
        let raw = self.bytes_u8()?;
        if raw.len() > 32 || (!raw.is_empty() && raw[0] == 0) {
            return Err("non-canonical decimal byte encoding in guard payload".into());
        }
        Ok(be_bytes_to_decimal_str(raw))
    }

    fn finish(self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err(format!(
                "trailing bytes in WOOV Guard v2 binary payload ({} extra bytes)",
                self.buf.len() - self.pos
            ));
        }
        Ok(())
    }
}

fn decimal_str_to_be_bytes(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid non-negative decimal integer: '{s}'"));
    }
    let mut digits: Vec<u8> = t
        .trim_start_matches('0')
        .bytes()
        .map(|b| b - b'0')
        .collect();
    if digits.is_empty() {
        return Ok(Vec::new());
    }
    let mut out_le = Vec::new();
    while !digits.is_empty() {
        let mut rem = 0u32;
        let mut next: Vec<u8> = Vec::with_capacity(digits.len());
        for d in digits {
            let cur = rem * 10 + u32::from(d);
            let q = cur / 256;
            rem = cur % 256;
            if q > 0 || !next.is_empty() {
                next.push(q as u8);
            }
        }
        out_le.push(rem as u8);
        digits = next;
    }
    out_le.reverse();
    if out_le.len() > 32 {
        return Err("decimal value exceeds 256-bit range".into());
    }
    Ok(out_le)
}

fn be_bytes_to_decimal_str(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "0".to_string();
    }
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in digits.iter_mut().rev() {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.insert(0, (carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits[0] == 0 {
        digits.remove(0);
    }
    digits.iter().map(|d| char::from(b'0' + *d)).collect()
}

fn put_decimal(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let be = decimal_str_to_be_bytes(s)?;
    put_bytes_u8(out, &be)
}

fn put_b64_raw_u8(out: &mut Vec<u8>, b64: &str, label: &str) -> Result<(), String> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 for {label}: {e}"))?;
    put_bytes_u8(out, &raw)
}

fn put_b64_raw_u16(out: &mut Vec<u8>, b64: &str, label: &str) -> Result<(), String> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 for {label}: {e}"))?;
    put_bytes_u16(out, &raw)
}

fn variant_code(variant: VaultVariant) -> u8 {
    match variant {
        VaultVariant::WotsC => 0,
        VaultVariant::WotsPlus => 1,
    }
}

fn variant_from_code(code: u8) -> Result<VaultVariant, String> {
    match code {
        0 => Ok(VaultVariant::WotsC),
        1 => Ok(VaultVariant::WotsPlus),
        _ => Err(format!("invalid vault variant code: {code}")),
    }
}

fn concat_auth_msg(label: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + body.len());
    out.extend_from_slice(label);
    out.extend_from_slice(body);
    out
}

fn check_v2_packet_header(raw: &[u8], expected_code: u8) -> Result<(), String> {
    if raw.len() < 2 || raw[0] != GUARD_PROTOCOL_VERSION as u8 || raw[1] != expected_code {
        return Err("WOOV Guard v2 binary header/action mismatch".into());
    }
    Ok(())
}

pub trait GuardUriWire: Serialize + for<'de> Deserialize<'de> {
    const ACTION: &'static str;
    const ACTION_CODE: u8;

    fn protocol_version(&self) -> u32;
    fn encode_v2_body(&self) -> Result<Vec<u8>, String>;
    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String>;

    fn auth_tag_hex_for_wire(&self) -> Option<&str> {
        None
    }

    fn encode_v2_packet(&self) -> Result<Vec<u8>, String> {
        let mut body = self.encode_v2_body()?;
        if let Some(tag_hex) = self.auth_tag_hex_for_wire() {
            let tag = decode_hex_32(tag_hex)?;
            body.extend_from_slice(&tag);
        }
        Ok(body)
    }
}

pub fn encode_guard_uri<T: GuardUriWire>(action: &str, payload: &T) -> Result<String, String> {
    if action != T::ACTION {
        return Err(format!(
            "guard payload action mismatch: expected '{}', got '{action}'",
            T::ACTION
        ));
    }
    let raw = match payload.protocol_version() {
        GUARD_PROTOCOL_VERSION => payload.encode_v2_packet()?,
        1 => serde_json::to_vec(payload)
            .map_err(|e| format!("failed serializing legacy v1 guard payload: {e}"))?,
        other => return Err(format!("unsupported WOOV Guard protocol version: {other}")),
    };
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    let uri = format!("{GUARD_URI_PREFIX}{action}?p={encoded}");
    if payload.protocol_version() == GUARD_PROTOCOL_VERSION && uri.len() > MAX_V2_GUARD_URI_BYTES {
        return Err(format!(
            "guard URI exceeds safe QR capacity ({} B > {} B limit)",
            uri.len(),
            MAX_V2_GUARD_URI_BYTES
        ));
    }
    Ok(uri)
}

pub fn decode_guard_uri<T: GuardUriWire>(uri: &str, expected_action: &str) -> Result<T, String> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix(GUARD_URI_PREFIX)
        .ok_or_else(|| "invalid WOOV guard URI prefix".to_string())?;
    let (action, query) = rest
        .split_once("?p=")
        .ok_or_else(|| "missing ?p= payload parameter in guard URI".to_string())?;
    if action != expected_action {
        return Err(format!(
            "unexpected guard action: expected '{expected_action}', got '{action}'"
        ));
    }
    if action != T::ACTION {
        return Err(format!(
            "guard payload type mismatch: URI action '{action}' cannot be decoded as '{}'",
            T::ACTION
        ));
    }
    let query_clean = query.split('&').next().unwrap_or(query);
    let raw = URL_SAFE_NO_PAD
        .decode(query_clean)
        .map_err(|e| format!("invalid base64url guard payload: {e}"))?;

    if raw.first().copied() == Some(GUARD_PROTOCOL_VERSION as u8) {
        return T::decode_v2_packet(&raw);
    }
    if let Some(&b) = raw.first()
        && (3..=64).contains(&b)
        && b != b'{'
        && b != b'['
    {
        return Err(format!(
            "unsupported WOOV Guard protocol version: {b} (supported: 1, {GUARD_PROTOCOL_VERSION})"
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| "invalid or unsupported WOOV Guard payload encoding".to_string())?;
    let v = val
        .get("v")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| "guard payload is missing numeric 'v' version field".to_string())?;
    if v != 1 {
        return Err(format!(
            "unsupported WOOV Guard protocol version: {v} (supported: 1, {GUARD_PROTOCOL_VERSION})"
        ));
    }
    serde_json::from_value(val).map_err(|e| format!("invalid v1 guard payload JSON: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardPairPayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub pairing_secret_hex: String,
    pub rev: u64,
    pub kdf_salt_b64: String,
    pub keystore_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_envelope: Option<EncryptedEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardBackupPayload {
    pub v: u32,
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    pub rev: u64,
    #[serde(default)]
    pub kdf_salt_b64: String,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub created_at_unix: u64,
    pub nonce_b64: String,
    pub patch_cipher_b64: String,
    pub content_hash_hex: String,
    #[serde(default)]
    pub auth_tag_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardApprovePayload {
    pub v: u32,
    pub device_id: String,
    pub device_name: String,
    pub rev: u64,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub sighash_digest_hex: String,
    pub sighash_mode: SighashModeArg,
    pub destination: String,
    pub amount_shannons: String,
    pub fee_shannons: String,
    #[serde(default)]
    pub auth_tag_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardBurnPayload {
    pub v: u32,
    pub device_id: String,
    pub rev: u64,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    #[serde(default)]
    pub pk_root_hex: String,
    #[serde(default)]
    pub pub_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randomizer_hex: Option<String>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub tombstone_nonce_b64: String,
    #[serde(default)]
    pub tombstone_cipher_b64: String,
    #[serde(default)]
    pub auth_tag_hex: String,
    #[serde(default)]
    pub confirmed_on_chain: bool,
    pub burn_record: BurnRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardHandoverPayload {
    pub v: u32,
    pub new_device_id: String,
    pub new_device_name: String,
    pub new_pairing_secret_hex: String,
    pub rev: u64,
    pub kdf_salt_b64: String,
    pub keystore_digest_hex: String,
}

impl GuardBackupPayload {
    pub fn v2_auth_message(&self) -> Result<Vec<u8>, String> {
        Ok(concat_auth_msg(
            AUTH_LABEL_BACKUP_V2,
            &self.encode_v2_body()?,
        ))
    }
}

impl GuardApprovePayload {
    pub fn v2_auth_message(&self) -> Result<Vec<u8>, String> {
        Ok(concat_auth_msg(
            AUTH_LABEL_APPROVE_V2,
            &self.encode_v2_body()?,
        ))
    }
}

impl GuardBurnPayload {
    pub fn v2_auth_message(&self) -> Result<Vec<u8>, String> {
        Ok(concat_auth_msg(AUTH_LABEL_BURN_V2, &self.encode_v2_body()?))
    }
}

impl GuardUriWire for GuardPairPayload {
    const ACTION: &'static str = "pair";
    const ACTION_CODE: u8 = ACTION_CODE_PAIR;

    fn protocol_version(&self) -> u32 {
        self.v
    }

    fn encode_v2_body(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(160);
        out.push(GUARD_PROTOCOL_VERSION as u8);
        out.push(Self::ACTION_CODE);
        put_device_id(&mut out, &self.device_id)?;
        put_str16(&mut out, &self.device_name)?;
        out.extend_from_slice(&decode_hex_32(&self.pairing_secret_hex)?);
        put_u64le(&mut out, self.rev);
        put_b64_raw_u8(&mut out, &self.kdf_salt_b64, "kdf_salt_b64")?;
        out.extend_from_slice(&decode_hex_32(&self.keystore_digest_hex)?);
        match &self.inline_envelope {
            None => out.push(0),
            Some(env) => {
                out.push(1);
                let json = serde_json::to_vec(env)
                    .map_err(|e| format!("failed serializing inline envelope: {e}"))?;
                let len = u32::try_from(json.len())
                    .map_err(|_| "inline envelope JSON too large".to_string())?;
                put_u32le(&mut out, len);
                out.extend_from_slice(&json);
            }
        }
        Ok(out)
    }

    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String> {
        check_v2_packet_header(raw, Self::ACTION_CODE)?;
        let mut r = BinReader::new(&raw[2..]);
        let device_id = r.device_id()?;
        let device_name = r.str16()?;
        let pairing_secret_hex = r.bytes32_hex()?;
        let rev = r.u64le()?;
        let salt = r.bytes_u8()?;
        let kdf_salt_b64 = B64.encode(salt);
        let keystore_digest_hex = r.bytes32_hex()?;
        let inline_envelope = match r.u8()? {
            0 => None,
            1 => {
                let len = usize::try_from(r.u32le()?)
                    .map_err(|_| "inline envelope length overflow".to_string())?;
                let bytes = r.take(len)?;
                Some(
                    serde_json::from_slice::<EncryptedEnvelope>(bytes)
                        .map_err(|e| format!("invalid inline envelope JSON: {e}"))?,
                )
            }
            tag => return Err(format!("invalid inline envelope flag: {tag}")),
        };
        r.finish()?;
        Ok(Self {
            v: GUARD_PROTOCOL_VERSION,
            device_id,
            device_name,
            pairing_secret_hex,
            rev,
            kdf_salt_b64,
            keystore_digest_hex,
            inline_envelope,
        })
    }
}

impl GuardUriWire for GuardBackupPayload {
    const ACTION: &'static str = "backup";
    const ACTION_CODE: u8 = ACTION_CODE_BACKUP;

    fn protocol_version(&self) -> u32 {
        self.v
    }

    fn encode_v2_body(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(160);
        out.push(GUARD_PROTOCOL_VERSION as u8);
        out.push(Self::ACTION_CODE);
        put_device_id(&mut out, &self.device_id)?;
        put_u64le(&mut out, self.rev);
        out.push(variant_code(self.variant));
        put_u32le(&mut out, self.index);
        put_u32le(
            &mut out,
            u32::try_from(self.created_at_unix)
                .map_err(|_| "created_at_unix exceeds u32 compact range".to_string())?,
        );
        out.extend_from_slice(&decode_hex_32(&self.lock_args_hex)?);
        put_b64_raw_u8(&mut out, &self.nonce_b64, "nonce_b64")?;
        put_b64_raw_u16(&mut out, &self.patch_cipher_b64, "patch_cipher_b64")?;
        Ok(out)
    }

    fn auth_tag_hex_for_wire(&self) -> Option<&str> {
        Some(&self.auth_tag_hex)
    }

    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String> {
        check_v2_packet_header(raw, Self::ACTION_CODE)?;
        let mut r = BinReader::new(&raw[2..]);
        let device_id = r.device_id()?;
        let rev = r.u64le()?;
        let variant = variant_from_code(r.u8()?)?;
        let index = r.u32le()?;
        let created_at_unix = u64::from(r.u32le()?);
        let lock_args_hex = r.bytes32_hex()?;
        let nonce_b64 = B64.encode(r.bytes_u8()?);
        let patch_cipher_b64 = B64.encode(r.bytes_u16()?);
        let auth_tag_hex = r.bytes32_hex()?;
        r.finish()?;
        let content_hash_hex = compute_patch_content_hash_hex(
            variant,
            index,
            &lock_args_hex,
            &nonce_b64,
            &patch_cipher_b64,
        );
        Ok(Self {
            v: GUARD_PROTOCOL_VERSION,
            device_id,
            device_name: String::new(),
            rev,
            kdf_salt_b64: String::new(),
            variant,
            index,
            lock_args_hex,
            created_at_unix,
            nonce_b64,
            patch_cipher_b64,
            content_hash_hex,
            auth_tag_hex,
        })
    }
}

impl GuardUriWire for GuardApprovePayload {
    const ACTION: &'static str = "approve";
    const ACTION_CODE: u8 = ACTION_CODE_APPROVE;

    fn protocol_version(&self) -> u32 {
        self.v
    }

    fn encode_v2_body(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(260);
        out.push(GUARD_PROTOCOL_VERSION as u8);
        out.push(Self::ACTION_CODE);
        put_device_id(&mut out, &self.device_id)?;
        put_u64le(&mut out, self.rev);
        let mut flags = variant_code(self.variant);
        if self.sighash_mode == SighashModeArg::Partial {
            flags |= 0x02;
        }
        out.push(flags);
        put_u32le(&mut out, self.index);
        out.extend_from_slice(&decode_hex_32(&self.lock_args_hex)?);
        out.extend_from_slice(&decode_hex_32(&self.sighash_digest_hex)?);
        put_decimal(&mut out, &self.amount_shannons)?;
        put_decimal(&mut out, &self.fee_shannons)?;
        put_str16(&mut out, &self.destination)?;
        Ok(out)
    }

    fn auth_tag_hex_for_wire(&self) -> Option<&str> {
        Some(&self.auth_tag_hex)
    }

    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String> {
        check_v2_packet_header(raw, Self::ACTION_CODE)?;
        let mut r = BinReader::new(&raw[2..]);
        let device_id = r.device_id()?;
        let rev = r.u64le()?;
        let flags = r.u8()?;
        if flags & !0x03 != 0 {
            return Err("non-zero reserved flag bits in APPROVE payload".into());
        }
        let variant = variant_from_code(flags & 0x01)?;
        let sighash_mode = if flags & 0x02 != 0 {
            SighashModeArg::Partial
        } else {
            SighashModeArg::All
        };
        let index = r.u32le()?;
        let lock_args_hex = r.bytes32_hex()?;
        let sighash_digest_hex = r.bytes32_hex()?;
        let amount_shannons = r.decimal_str()?;
        let fee_shannons = r.decimal_str()?;
        let destination = r.str16()?;
        let auth_tag_hex = r.bytes32_hex()?;
        r.finish()?;
        Ok(Self {
            v: GUARD_PROTOCOL_VERSION,
            device_id,
            device_name: String::new(),
            rev,
            variant,
            index,
            lock_args_hex,
            sighash_digest_hex,
            sighash_mode,
            destination,
            amount_shannons,
            fee_shannons,
            auth_tag_hex,
        })
    }
}

impl GuardUriWire for GuardBurnPayload {
    const ACTION: &'static str = "burn";
    const ACTION_CODE: u8 = ACTION_CODE_BURN;

    fn protocol_version(&self) -> u32 {
        self.v
    }

    fn encode_v2_body(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(170);
        out.push(GUARD_PROTOCOL_VERSION as u8);
        out.push(Self::ACTION_CODE);
        put_device_id(&mut out, &self.device_id)?;
        put_u64le(&mut out, self.rev);
        let mut flags = variant_code(self.variant);
        if self.burn_record.sighash_mode == SighashModeArg::Partial {
            flags |= 0x02;
        }
        if self.burn_record.broadcast_completed {
            flags |= 0x04;
        }
        if self.confirmed_on_chain {
            flags |= 0x08;
        }
        out.push(flags);
        put_u32le(&mut out, self.index);
        put_u32le(
            &mut out,
            u32::try_from(self.created_at_unix)
                .map_err(|_| "created_at_unix exceeds u32 compact range".to_string())?,
        );
        out.extend_from_slice(&decode_hex_32(&self.lock_args_hex)?);
        out.extend_from_slice(&decode_hex_32(&self.burn_record.tx_hash)?);
        put_b64_raw_u8(&mut out, &self.tombstone_nonce_b64, "tombstone_nonce_b64")?;
        put_b64_raw_u16(&mut out, &self.tombstone_cipher_b64, "tombstone_cipher_b64")?;
        Ok(out)
    }

    fn auth_tag_hex_for_wire(&self) -> Option<&str> {
        Some(&self.auth_tag_hex)
    }

    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String> {
        check_v2_packet_header(raw, Self::ACTION_CODE)?;
        let mut r = BinReader::new(&raw[2..]);
        let device_id = r.device_id()?;
        let rev = r.u64le()?;
        let flags = r.u8()?;
        if flags & !0x0f != 0 {
            return Err("non-zero reserved flag bits in BURN payload".into());
        }
        let variant = variant_from_code(flags & 0x01)?;
        let sighash_mode = if flags & 0x02 != 0 {
            SighashModeArg::Partial
        } else {
            SighashModeArg::All
        };
        let broadcast_completed = flags & 0x04 != 0;
        let confirmed_on_chain = flags & 0x08 != 0;
        let index = r.u32le()?;
        let created_at_unix = u64::from(r.u32le()?);
        let lock_args_hex = r.bytes32_hex()?;
        let tx_hash = r.bytes32_hex()?;
        let tombstone_nonce_b64 = B64.encode(r.bytes_u8()?);
        let tombstone_cipher_b64 = B64.encode(r.bytes_u16()?);
        let auth_tag_hex = r.bytes32_hex()?;
        r.finish()?;
        let witness_bytes = match variant {
            VaultVariant::WotsC => 292,
            VaultVariant::WotsPlus => 2176,
        } + usize::from(sighash_mode.is_partial());
        Ok(Self {
            v: GUARD_PROTOCOL_VERSION,
            device_id,
            rev,
            variant,
            index,
            lock_args_hex,
            pk_root_hex: String::new(),
            pub_seed_hex: String::new(),
            randomizer_hex: None,
            created_at_unix,
            tombstone_nonce_b64,
            tombstone_cipher_b64,
            auth_tag_hex,
            confirmed_on_chain,
            burn_record: BurnRecord {
                index,
                message_digest_hex: tx_hash.clone(),
                tx_hash,
                destination: String::new(),
                cycles: None,
                witness_bytes,
                signed_at_unix: created_at_unix,
                variant,
                sighash_mode,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                signed_tx_bytes_hex: None,
                lifecycle: if confirmed_on_chain {
                    BurnLifecycle::ConfirmedOnChain
                } else if broadcast_completed {
                    BurnLifecycle::RpcAcceptedPending
                } else {
                    BurnLifecycle::SignedFrozen
                },
                last_observed_status: None,
                confirmations: None,
                confirmed_at_unix: None,
                broadcast_completed,
            },
        })
    }
}

impl GuardUriWire for GuardHandoverPayload {
    const ACTION: &'static str = "handover";
    const ACTION_CODE: u8 = ACTION_CODE_HANDOVER;

    fn protocol_version(&self) -> u32 {
        self.v
    }

    fn encode_v2_body(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(160);
        out.push(GUARD_PROTOCOL_VERSION as u8);
        out.push(Self::ACTION_CODE);
        put_device_id(&mut out, &self.new_device_id)?;
        put_str16(&mut out, &self.new_device_name)?;
        out.extend_from_slice(&decode_hex_32(&self.new_pairing_secret_hex)?);
        put_u64le(&mut out, self.rev);
        put_b64_raw_u8(&mut out, &self.kdf_salt_b64, "kdf_salt_b64")?;
        out.extend_from_slice(&decode_hex_32(&self.keystore_digest_hex)?);
        Ok(out)
    }

    fn decode_v2_packet(raw: &[u8]) -> Result<Self, String> {
        check_v2_packet_header(raw, Self::ACTION_CODE)?;
        let mut r = BinReader::new(&raw[2..]);
        let new_device_id = r.device_id()?;
        let new_device_name = r.str16()?;
        let new_pairing_secret_hex = r.bytes32_hex()?;
        let rev = r.u64le()?;
        let kdf_salt_b64 = B64.encode(r.bytes_u8()?);
        let keystore_digest_hex = r.bytes32_hex()?;
        r.finish()?;
        Ok(Self {
            v: GUARD_PROTOCOL_VERSION,
            new_device_id,
            new_device_name,
            new_pairing_secret_hex,
            rev,
            kdf_salt_b64,
            keystore_digest_hex,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardStatus {
    pub device_id: String,
    pub device_name: String,
    pub paired: bool,
    pub needs_handover: bool,
    pub needs_resync: bool,
    pub recovery_pending: bool,
    pub revision: u64,
    pub updated_at_unix: u64,
    pub pending_backup_count: usize,
    pub unsynced_burn_count: usize,
    pub total_vault_count: usize,
    pub latest_vault_created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardQrSession {
    pub action: String,
    pub uri: String,
    pub revision: u64,
    pub digest_hex: String,
    pub inline_envelope_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalSession {
    pub session_id: String,
    pub variant: VaultVariant,
    pub index: u32,
    pub lock_args_hex: String,
    pub sighash_digest_hex: String,
    pub sighash_mode: SighashModeArg,
    pub destination: String,
    pub amount_shannons: String,
    pub fee_shannons: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub failed_attempts: u32,
    pub max_attempts: u32,
}

/// Machine-local Mobile Guard device & pairing state (`~/.woov/device.json`, mode `0600`).
///
/// Anti-clone design: `device_id` and `active_pairing_secret_hex` are never stored inside
/// `.woov` encrypted backups, so copying `.woov` to another machine cannot clone pairing authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceGuardState {
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub paired: bool,
    #[serde(default)]
    pub needs_handover: bool,
    #[serde(default)]
    pub needs_resync: bool,
    #[serde(default)]
    pub recovery_pending: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pairing_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pairing_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_pairing_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_handover_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_handover_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_kdf_salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval_session: Option<PendingApprovalSession>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub approve_lockout_until_unix: std::collections::BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub approve_failed_attempts: std::collections::BTreeMap<String, u32>,
}

impl Drop for DeviceGuardState {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.active_pairing_secret_hex {
            s.zeroize();
        }
        if let Some(ref mut s) = self.pending_pairing_secret_hex {
            s.zeroize();
        }
        if let Some(ref mut s) = self.pending_handover_secret_hex {
            s.zeroize();
        }
    }
}

impl DeviceGuardState {
    pub fn load_or_init(path: &Path, now_unix: u64) -> Result<Self, String> {
        if path.exists() {
            let raw = fs::read_to_string(path).map_err(|e| {
                format!("failed reading device guard state {}: {e}", path.display())
            })?;
            let mut state: Self = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid device guard state JSON: {e}"))?;
            if state.device_id.trim().is_empty() {
                state.device_id = generate_device_id();
                state.save(path)?;
            }
            if state.device_name.trim().is_empty() {
                state.device_name = default_device_name();
                state.save(path)?;
            }
            return Ok(state);
        }

        let state = Self {
            device_id: generate_device_id(),
            device_name: default_device_name(),
            paired: false,
            needs_handover: false,
            needs_resync: false,
            recovery_pending: false,
            revision: 0,
            updated_at_unix: now_unix,
            active_pairing_secret_hex: None,
            pending_pairing_secret_hex: None,
            pending_pairing_digest_hex: None,
            pending_handover_secret_hex: None,
            pending_handover_digest_hex: None,
            paired_kdf_salt_b64: None,
            pending_approval_session: None,
            approve_lockout_until_unix: std::collections::BTreeMap::new(),
            approve_failed_attempts: std::collections::BTreeMap::new(),
        };
        state.save(path)?;
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed serializing device guard state: {e}"))?;
        write_atomic_secure(path, &json)
    }

    pub fn build_envelope_meta(&self, vault_count: usize, now_unix: u64) -> EnvelopeMetadata {
        EnvelopeMetadata {
            revision: self.revision,
            updated_at_unix: now_unix,
            last_device_id: self.device_id.clone(),
            last_device_name: self.device_name.clone(),
            vault_count,
            guard_enabled: self.paired
                || self.needs_handover
                || self.needs_resync
                || self.recovery_pending,
        }
    }

    pub fn to_status(
        &self,
        pending_backup_count: usize,
        unsynced_burn_count: usize,
        total_vault_count: usize,
        latest_vault_created_at_unix: u64,
    ) -> GuardStatus {
        GuardStatus {
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            paired: self.paired,
            needs_handover: self.needs_handover,
            needs_resync: self.needs_resync,
            recovery_pending: self.recovery_pending,
            revision: self.revision,
            updated_at_unix: self.updated_at_unix,
            pending_backup_count,
            unsynced_burn_count,
            total_vault_count,
            latest_vault_created_at_unix,
        }
    }

    pub fn clear_pending_sessions(&mut self) {
        if let Some(ref mut s) = self.pending_pairing_secret_hex {
            s.zeroize();
        }
        self.pending_pairing_secret_hex = None;
        self.pending_pairing_digest_hex = None;

        if let Some(ref mut s) = self.pending_handover_secret_hex {
            s.zeroize();
        }
        self.pending_handover_secret_hex = None;
        self.pending_handover_digest_hex = None;
        self.pending_approval_session = None;
    }

    pub fn pending_pairing_secret(&self) -> Option<&str> {
        self.pending_pairing_secret_hex.as_deref()
    }

    pub fn ensure_vault_not_locked_out(
        &self,
        lock_args_hex: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let key = lock_args_hex.trim().to_lowercase();
        if let Some(&until) = self.approve_lockout_until_unix.get(&key)
            && now_unix < until
        {
            let remaining = until.saturating_sub(now_unix);
            return Err(format!(
                "Vault approval is temporarily locked out due to too many invalid codes — retry in {remaining}s."
            ));
        }
        Ok(())
    }

    /// Cancels an unconfirmed PAIR session without touching the active pairing binding.
    /// Used when the user closes the PAIR dialog on desktop so the pending secret is not
    /// left live on disk while an existing pairing (Re-Pair / Resync) keeps working.
    pub fn cancel_pending_pairing(
        &mut self,
        device_state_path: &Path,
        now_unix: u64,
    ) -> Result<bool, String> {
        if self.pending_pairing_secret_hex.is_none()
            && self.pending_pairing_digest_hex.is_none()
        {
            return Ok(false);
        }
        if let Some(ref mut s) = self.pending_pairing_secret_hex {
            s.zeroize();
        }
        self.pending_pairing_secret_hex = None;
        self.pending_pairing_digest_hex = None;
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;
        Ok(true)
    }

    pub fn clear_active_secret(&mut self) {
        if let Some(ref mut s) = self.active_pairing_secret_hex {
            s.zeroize();
        }
        self.active_pairing_secret_hex = None;
    }

    pub fn ensure_operational(&self) -> Result<(), String> {
        if self.recovery_pending {
            return Err(
                "Mobile Guard recovery pairing is pending — finish pairing your new phone before creating or signing vaults."
                    .into(),
            );
        }
        if self.needs_handover {
            return Err(
                "Mobile Guard handover required: scan the Handover QR on your paired phone to activate this PC."
                    .into(),
            );
        }
        if self.needs_resync {
            return Err(
                "Keystore passphrase changed: re-sync Mobile Guard in Settings before creating or signing vaults."
                    .into(),
            );
        }
        Ok(())
    }

    /// Reconciles local `device.json` against an unlocked keystore's AEAD-authenticated Guard binding
    /// (and outer envelope metadata). Fails closed into `needs_handover = true` if `device.json` was
    /// deleted, corrupted, or belongs to another machine.
    pub fn reconcile_with_unlocked_keystore(
        &mut self,
        device_state_path: &Path,
        ks: &UnlockedKeystore,
        env_meta: Option<&EnvelopeMetadata>,
        now_unix: u64,
    ) -> Result<(), String> {
        let guard_required = ks.guard_enabled() || env_meta.is_some_and(|m| m.guard_enabled);
        if !guard_required {
            return Ok(());
        }

        let max_rev = self
            .revision
            .max(ks.guard_revision())
            .max(env_meta.map_or(0, |m| m.revision));
        let rev_changed = max_rev != self.revision;
        self.revision = max_rev;

        let valid_resync_state = self.needs_resync
            && self.paired
            && self.active_pairing_secret_hex.is_some()
            && ks.bound_device_id().is_none_or(|id| id == self.device_id);
        let binding_ok = self.paired
            && self.active_pairing_secret_hex.is_some()
            && self.paired_kdf_salt_b64.as_deref() == Some(ks.kdf_salt_b64())
            && ks.bound_device_id().is_none_or(|id| id == self.device_id);

        if !binding_ok && !valid_resync_state && !self.recovery_pending {
            self.clear_active_secret();
            self.clear_pending_sessions();
            self.paired = false;
            self.needs_resync = false;
            self.needs_handover = true;
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
        } else if rev_changed {
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
        }
        Ok(())
    }

    /// Updates local machine state after importing an encrypted `.woov` backup.
    /// Uses both AEAD-authenticated plaintext binding and outer envelope metadata.
    /// Never overwrites `device_id` or `device_name`, and never copies a pairing secret.
    pub fn apply_imported_backup_state(
        &mut self,
        ks: &UnlockedKeystore,
        meta: Option<&EnvelopeMetadata>,
        now_unix: u64,
    ) {
        self.clear_active_secret();
        self.clear_pending_sessions();
        self.paired = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.paired_kdf_salt_b64 = None;

        let guard_enabled = ks.guard_enabled() || meta.is_some_and(|m| m.guard_enabled);
        let imported_rev = ks.guard_revision().max(meta.map_or(0, |m| m.revision));
        self.revision = self.revision.max(imported_rev);
        self.needs_handover = guard_enabled;
        self.updated_at_unix = now_unix;
    }

    pub fn begin_pairing(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        if self.needs_handover {
            return Err(
                "This PC requires a Mobile Guard Handover (or Lost Phone Recovery) before pairing."
                    .into(),
            );
        }
        let secret_hex = generate_pairing_secret_hex();
        let digest_hex = compute_keystore_digest_hex(base_envelope);
        // Unified pairing flow: PAIR QR is always lightweight; phone attaches the exported
        // `.woov` base envelope file (digest-verified locally). Never inline large envelopes
        // into PAIR QRs, which previously produced 2,438B overflow URIs.
        let inline_envelope = None;
        let inline_included = false;

        let rev = self.revision.max(1);
        let payload = GuardPairPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            pairing_secret_hex: secret_hex.clone(),
            rev,
            kdf_salt_b64: base_envelope.kdf.salt_b64.clone(),
            keystore_digest_hex: digest_hex.clone(),
            inline_envelope,
        };
        let uri = encode_guard_uri("pair", &payload)?;

        self.clear_pending_sessions();
        self.pending_pairing_secret_hex = Some(secret_hex);
        self.pending_pairing_digest_hex = Some(digest_hex.clone());
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;

        Ok(GuardQrSession {
            action: "pair".into(),
            uri,
            revision: rev,
            digest_hex,
            inline_envelope_included: inline_included,
            session_id: None,
        })
    }

    pub fn confirm_pairing(
        &mut self,
        device_state_path: &Path,
        code: &str,
        kdf_salt_b64: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let pending_secret = self
            .pending_pairing_secret_hex
            .clone()
            .ok_or_else(|| "no pending Mobile Guard pairing session".to_string())?;
        let pending_digest = self
            .pending_pairing_digest_hex
            .clone()
            .ok_or_else(|| "missing pending pairing digest".to_string())?;

        let ok = verify_guard_code6(
            &pending_secret,
            "PAIR",
            &self.device_id,
            "pair",
            &pending_digest,
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit PAIR confirmation code".into());
        }

        self.clear_active_secret();
        self.active_pairing_secret_hex = Some(pending_secret);
        self.clear_pending_sessions();
        self.paired = true;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.revision = self.revision.max(1);
        self.updated_at_unix = now_unix;
        self.paired_kdf_salt_b64 = Some(kdf_salt_b64.to_string());
        self.save(device_state_path)
    }

    pub fn begin_handover(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        let secret_hex = generate_pairing_secret_hex();
        let digest_hex = compute_keystore_digest_hex(base_envelope);
        let rev = self.revision;
        let payload = GuardHandoverPayload {
            v: GUARD_PROTOCOL_VERSION,
            new_device_id: self.device_id.clone(),
            new_device_name: self.device_name.clone(),
            new_pairing_secret_hex: secret_hex.clone(),
            rev,
            kdf_salt_b64: base_envelope.kdf.salt_b64.clone(),
            keystore_digest_hex: digest_hex.clone(),
        };
        let uri = encode_guard_uri("handover", &payload)?;

        self.clear_pending_sessions();
        self.pending_handover_secret_hex = Some(secret_hex);
        self.pending_handover_digest_hex = Some(digest_hex.clone());
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;

        Ok(GuardQrSession {
            action: "handover".into(),
            uri,
            revision: rev,
            digest_hex,
            inline_envelope_included: false,
            session_id: None,
        })
    }

    pub fn confirm_handover(
        &mut self,
        device_state_path: &Path,
        code: &str,
        kdf_salt_b64: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let pending_secret = self
            .pending_handover_secret_hex
            .clone()
            .ok_or_else(|| "no pending Mobile Guard handover session".to_string())?;
        let pending_digest = self
            .pending_handover_digest_hex
            .clone()
            .ok_or_else(|| "missing pending handover digest".to_string())?;

        let ok = verify_guard_code6(
            &pending_secret,
            "HANDOVER",
            &self.device_id,
            "handover",
            &pending_digest,
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit HANDOVER confirmation code".into());
        }

        self.clear_active_secret();
        self.active_pairing_secret_hex = Some(pending_secret);
        self.clear_pending_sessions();
        self.paired = true;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = false;
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix = now_unix;
        self.paired_kdf_salt_b64 = Some(kdf_salt_b64.to_string());
        self.save(device_state_path)
    }

    pub fn build_backup_qr_session(
        &self,
        _kdf_salt_b64: &str,
        patch: &EncryptedVaultPatch,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        let lock_args_lower = patch.lock_args_hex.trim().to_lowercase();
        // Recompute canonical content hash from encoded binary fields so phone's locally
        // computed `compute_patch_content_hash_hex` matches byte-for-byte.
        let nonce_canon = B64.encode(
            B64.decode(patch.nonce_b64.trim())
                .map_err(|e| format!("invalid patch nonce base64: {e}"))?,
        );
        let cipher_canon = B64.encode(
            B64.decode(patch.patch_cipher_b64.trim())
                .map_err(|e| format!("invalid patch cipher base64: {e}"))?,
        );
        let content_hash_lower = compute_patch_content_hash_hex(
            patch.variant,
            patch.index,
            &lock_args_lower,
            &nonce_canon,
            &cipher_canon,
        );
        let mut payload = GuardBackupPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: String::new(),
            rev: self.revision,
            kdf_salt_b64: String::new(),
            variant: patch.variant,
            index: patch.index,
            lock_args_hex: lock_args_lower,
            created_at_unix: patch.created_at_unix,
            nonce_b64: nonce_canon,
            patch_cipher_b64: cipher_canon,
            content_hash_hex: content_hash_lower.clone(),
            auth_tag_hex: String::new(),
        };
        let auth_msg = payload.v2_auth_message()?;
        payload.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg)?;
        let uri = encode_guard_uri("backup", &payload)?;
        Ok(GuardQrSession {
            action: "backup".into(),
            uri,
            revision: self.revision,
            digest_hex: content_hash_lower,
            inline_envelope_included: false,
            session_id: None,
        })
    }

    pub fn verify_backup_code(
        &self,
        lock_args_hex: &str,
        content_hash_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "BACKUP",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &content_hash_hex.to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit BACKUP confirmation code".into());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_approve_qr_session(
        &self,
        variant: VaultVariant,
        index: u32,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        sighash_mode: SighashModeArg,
        destination: String,
        amount_shannons: String,
        fee_shannons: String,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        let digest_bytes = decode_hex_32(sighash_digest_hex)?;
        let normalized_digest = encode_0x(&digest_bytes);
        let lock_args_lower = encode_0x(&decode_hex_32(lock_args_hex)?);
        let mut payload = GuardApprovePayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            device_name: String::new(),
            rev: self.revision,
            variant,
            index,
            lock_args_hex: lock_args_lower,
            sighash_digest_hex: normalized_digest.clone(),
            sighash_mode,
            destination,
            amount_shannons,
            fee_shannons,
            auth_tag_hex: String::new(),
        };
        let auth_msg = payload.v2_auth_message()?;
        payload.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg)?;
        let uri = encode_guard_uri("approve", &payload)?;
        Ok(GuardQrSession {
            action: "approve".into(),
            uri,
            revision: self.revision,
            digest_hex: normalized_digest,
            inline_envelope_included: false,
            session_id: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_approve_qr_session_with_persisted(
        &mut self,
        device_state_path: &Path,
        variant: VaultVariant,
        index: u32,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        sighash_mode: SighashModeArg,
        destination: String,
        amount_shannons: String,
        fee_shannons: String,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        self.ensure_vault_not_locked_out(lock_args_hex, now_unix)?;
        let mut session = self.build_approve_qr_session(
            variant,
            index,
            lock_args_hex,
            sighash_digest_hex,
            sighash_mode,
            destination.clone(),
            amount_shannons.clone(),
            fee_shannons.clone(),
        )?;
        let mut id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut id_bytes);
        let session_id = hex::encode(id_bytes);
        let lock_args_lower = encode_0x(&decode_hex_32(lock_args_hex)?);
        let digest_lower = encode_0x(&decode_hex_32(sighash_digest_hex)?);
        let existing_attempts = self
            .approve_failed_attempts
            .get(&lock_args_lower)
            .copied()
            .unwrap_or(0);
        self.pending_approval_session = Some(PendingApprovalSession {
            session_id: session_id.clone(),
            variant,
            index,
            lock_args_hex: lock_args_lower,
            sighash_digest_hex: digest_lower,
            sighash_mode,
            destination,
            amount_shannons,
            fee_shannons,
            created_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(APPROVAL_SESSION_TTL_SECS),
            failed_attempts: existing_attempts,
            max_attempts: APPROVAL_MAX_ATTEMPTS,
        });
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;
        session.session_id = Some(session_id);
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_approval_session_code(
        &mut self,
        device_state_path: &Path,
        session_id: &str,
        variant: VaultVariant,
        index: u32,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        sighash_mode: SighashModeArg,
        destination: &str,
        amount_shannons: &str,
        fee_shannons: &str,
        code: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        self.ensure_vault_not_locked_out(lock_args_hex, now_unix)?;
        let secret = self
            .active_pairing_secret_hex
            .clone()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let lock_args_lower = encode_0x(&decode_hex_32(lock_args_hex)?);
        let digest_lower = encode_0x(&decode_hex_32(sighash_digest_hex)?);

        let session_snapshot = self
            .pending_approval_session
            .clone()
            .ok_or_else(|| "no active Mobile Guard approval session; request a fresh APPROVE QR".to_string())?;
        if session_snapshot.session_id != session_id.trim() {
            return Err("Mobile Guard approval session mismatch; request a fresh APPROVE QR".into());
        }
        if now_unix > session_snapshot.expires_at_unix {
            self.pending_approval_session = None;
            self.updated_at_unix = now_unix;
            let _ = self.save(device_state_path);
            return Err("Mobile Guard approval session expired; request a fresh APPROVE QR".into());
        }
        if session_snapshot.variant != variant
            || session_snapshot.index != index
            || session_snapshot.lock_args_hex != lock_args_lower
            || session_snapshot.sighash_digest_hex != digest_lower
            || session_snapshot.sighash_mode != sighash_mode
            || session_snapshot.destination != destination
            || session_snapshot.amount_shannons != amount_shannons
            || (sighash_mode == SighashModeArg::All
                && session_snapshot.fee_shannons != fee_shannons)
        {
            return Err(
                "Mobile Guard approval session parameters do not match the transaction being signed; request a fresh APPROVE QR."
                    .into(),
            );
        }

        let ok = verify_guard_code6(
            &secret,
            "APPROVE",
            &self.device_id,
            &lock_args_lower,
            &digest_lower,
            code,
        )?;
        if !ok {
            let max_attempts = session_snapshot.max_attempts.max(1);
            let attempts = self
                .approve_failed_attempts
                .get(&lock_args_lower)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if attempts >= max_attempts {
                self.pending_approval_session = None;
                self.approve_failed_attempts.remove(&lock_args_lower);
                self.approve_lockout_until_unix
                    .insert(lock_args_lower, now_unix.saturating_add(APPROVAL_LOCKOUT_SECS));
                self.updated_at_unix = now_unix;
                self.save(device_state_path)?;
                return Err(format!(
                    "invalid 6-digit APPROVE confirmation code; maximum attempts reached — vault approval locked out for {APPROVAL_LOCKOUT_SECS}s."
                ));
            }
            self.approve_failed_attempts
                .insert(lock_args_lower, attempts);
            if let Some(sess) = self.pending_approval_session.as_mut() {
                sess.failed_attempts = attempts;
            }
            let remaining = max_attempts.saturating_sub(attempts);
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
            return Err(format!(
                "invalid 6-digit APPROVE confirmation code ({remaining} attempt(s) remaining before lockout)."
            ));
        }

        Ok(())
    }

    pub fn consume_approval_session(
        &mut self,
        device_state_path: &Path,
        session_id: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let matched_lock_args = self
            .pending_approval_session
            .as_ref()
            .filter(|s| s.session_id == session_id.trim())
            .map(|s| s.lock_args_hex.clone());
        if let Some(lock_args_lower) = matched_lock_args {
            self.approve_failed_attempts.remove(&lock_args_lower);
            self.pending_approval_session = None;
            self.updated_at_unix = now_unix;
            self.save(device_state_path)?;
        }
        Ok(())
    }

    pub fn verify_approve_code(
        &self,
        lock_args_hex: &str,
        sighash_digest_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "APPROVE",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &sighash_digest_hex.to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit APPROVE confirmation code from Mobile Guard".into());
        }
        Ok(())
    }

    pub fn build_burn_qr_session(
        &self,
        entry: &VaultEntry,
        burn_record: &BurnRecord,
        tombstone_nonce_b64: String,
        tombstone_cipher_b64: String,
    ) -> Result<GuardQrSession, String> {
        self.ensure_operational()?;
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .filter(|_| self.paired)
            .ok_or_else(|| "Mobile Guard is not paired on this PC".to_string())?;
        if burn_record.lifecycle != BurnLifecycle::ConfirmedOnChain {
            return Err(
                "Cannot sync burn receipt before uncached chain confirmation (confirmed_on_chain); retry or wait for confirmations first."
                    .into(),
            );
        }
        if tombstone_nonce_b64.trim().is_empty() || tombstone_cipher_b64.trim().is_empty() {
            return Err("missing AEAD burn tombstone payload".into());
        }
        let compact_record = BurnRecord {
            tx_hash: encode_0x(&decode_hex_32(&burn_record.tx_hash)?),
            ..compact_burn_record_for_sync(burn_record)
        };
        let tx_hash_norm = compact_record.tx_hash.clone();
        let lock_args_lower = entry.lock_args_hex.trim().to_lowercase();
        let mut payload = GuardBurnPayload {
            v: GUARD_PROTOCOL_VERSION,
            device_id: self.device_id.clone(),
            rev: self.revision,
            variant: entry.variant,
            index: entry.index,
            lock_args_hex: lock_args_lower,
            pk_root_hex: String::new(),
            pub_seed_hex: String::new(),
            randomizer_hex: None,
            created_at_unix: entry.created_at_unix,
            tombstone_nonce_b64,
            tombstone_cipher_b64,
            auth_tag_hex: String::new(),
            confirmed_on_chain: true,
            burn_record: compact_record,
        };
        let auth_msg = payload.v2_auth_message()?;
        payload.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg)?;
        let uri = encode_guard_uri("burn", &payload)?;
        Ok(GuardQrSession {
            action: "burn".into(),
            uri,
            revision: self.revision,
            digest_hex: tx_hash_norm,
            inline_envelope_included: false,
            session_id: None,
        })
    }

    pub fn verify_burn_code(
        &self,
        lock_args_hex: &str,
        tx_hash_hex: &str,
        code: &str,
    ) -> Result<(), String> {
        let secret = self
            .active_pairing_secret_hex
            .as_deref()
            .ok_or_else(|| "Mobile Guard is not paired".to_string())?;
        let ok = verify_guard_code6(
            secret,
            "BURN",
            &self.device_id,
            &lock_args_hex.to_lowercase(),
            &tx_hash_hex.trim().to_lowercase(),
            code,
        )?;
        if !ok {
            return Err("invalid 6-digit BURN confirmation code".into());
        }
        Ok(())
    }

    /// Disaster recovery when the paired phone is lost or broken.
    /// Clears old pairing state, marks `recovery_pending = true` (fail-closed until new phone confirms),
    /// bumps revision, and starts a fresh `PAIR` session.
    pub fn reset_for_lost_phone(
        &mut self,
        device_state_path: &Path,
        base_envelope: &EncryptedEnvelope,
        now_unix: u64,
    ) -> Result<GuardQrSession, String> {
        self.clear_active_secret();
        self.clear_pending_sessions();
        self.paired = false;
        self.needs_handover = false;
        self.needs_resync = false;
        self.recovery_pending = true;
        self.paired_kdf_salt_b64 = None;
        self.revision = self.revision.saturating_add(1);
        self.updated_at_unix = now_unix;
        self.save(device_state_path)?;
        self.begin_pairing(device_state_path, base_envelope, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cancel_pending_pairing_preserves_active_pairing_and_repair_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "woov_cancel_pair_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.enc");
        let dev_path = dir.join("device.json");
        let ks = UnlockedKeystore::create_new(&ks_path, "cancel-pair-pass", 1_700_000_000).unwrap();
        let mut st = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();
        let env = ks
            .read_or_seal_envelope(&ks_path, Some(st.build_envelope_meta(ks.total_vault_count(), 1_700_000_001)))
            .unwrap();

        // No pending session: cancel is a no-op.
        assert!(!st.cancel_pending_pairing(&dev_path, 1_700_000_001).unwrap());

        // Initial pair + confirm.
        let s1 = st.begin_pairing(&dev_path, &env, 1_700_000_002).unwrap();
        let p1: GuardPairPayload = decode_guard_uri(&s1.uri, "pair").unwrap();
        let c1 = compute_guard_code6(
            &p1.pairing_secret_hex,
            "PAIR",
            &p1.device_id,
            "pair",
            &p1.keystore_digest_hex,
        )
        .unwrap();
        st.confirm_pairing(&dev_path, &c1, ks.kdf_salt_b64(), 1_700_000_003)
            .unwrap();
        assert!(st.paired);
        let active_secret = st.active_pairing_secret_hex.clone().unwrap();

        // Re-Pair starts a pending secret without replacing active secret until confirm;
        // cancelling the Re-Pair modal must leave active pairing fully operational.
        let s2 = st.begin_pairing(&dev_path, &env, 1_700_000_004).unwrap();
        let p2: GuardPairPayload = decode_guard_uri(&s2.uri, "pair").unwrap();
        assert_ne!(p2.pairing_secret_hex, p1.pairing_secret_hex);
        assert!(st.cancel_pending_pairing(&dev_path, 1_700_000_005).unwrap());
        assert!(st.pending_pairing_secret_hex.is_none());
        assert!(st.pending_pairing_digest_hex.is_none());
        assert_eq!(st.active_pairing_secret_hex.as_deref(), Some(active_secret.as_str()));
        assert!(st.paired);

        let reloaded = DeviceGuardState::load_or_init(&dev_path, 1_700_000_006).unwrap();
        assert!(reloaded.paired);
        assert!(reloaded.pending_pairing_secret_hex.is_none());
        assert_eq!(reloaded.active_pairing_secret_hex.as_deref(), Some(active_secret.as_str()));
        let lock_args_hex = encode_0x(&[0xab; 32]);
        let valid_code = compute_guard_code6(
            &active_secret,
            "BACKUP",
            &reloaded.device_id,
            &lock_args_hex,
            "0x1234",
        )
        .unwrap();
        assert!(reloaded
            .verify_backup_code(&lock_args_hex, "0x1234", &valid_code)
            .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        let expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        assert_eq!(hex::encode(hmac_sha256(&key1, data1)), expected1);

        // RFC 4231 Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        let expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(hex::encode(hmac_sha256(key2, data2)), expected2);

        // RFC 4231 Test Case 3
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        let expected3 = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";
        assert_eq!(hex::encode(hmac_sha256(&key3, &data3)), expected3);

        // RFC 4231 Test Case 6 (key longer than 64-byte block size)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected6 = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
        assert_eq!(hex::encode(hmac_sha256(&key6, data6)), expected6);
    }

    #[test]
    fn test_deterministic_guard_code6_vector_for_ts_parity() {
        // Cross-language parity vector shared with mobileGuardProtocol.ts!
        let secret = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let device_id = "dev_00112233445566778899aabbccddeeff";
        let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
        let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";

        let msg = format!("APPROVE|{device_id}|{lock_args}|{digest}");
        let tag = hmac_sha256(&decode_hex_32(secret).unwrap(), msg.as_bytes());
        let expected_num = u32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]]) % 1_000_000;
        let code = compute_guard_code6(secret, "APPROVE", device_id, lock_args, digest).unwrap();
        assert_eq!(code, format!("{expected_num:06}"));
        // Verify exact pinned code value matching TypeScript WebCrypto mobileGuardProtocol.ts!
        assert_eq!(code, "564955");
        let pair_code = compute_guard_code6(secret, "PAIR", device_id, "pair", digest).unwrap();
        assert_eq!(pair_code, "305154");
        let patch_hash = compute_patch_content_hash_hex(
            VaultVariant::WotsC,
            1,
            lock_args,
            "bm9uY2U=",
            "Y2lwaGVy",
        );
        assert_eq!(
            patch_hash,
            "0x5c5d48486995a204852d1a3531f941ae20d6322c0f0e7538154defe5b7b2041d"
        );
        let env_digest = compute_keystore_digest_hex(&EncryptedEnvelope {
            format: "woov-keystore".into(),
            version: 1,
            kdf: crate::keystore::KdfParams {
                algorithm: "argon2id".into(),
                m_cost: 4096,
                t_cost: 1,
                p_cost: 1,
                salt_b64: "c2FsdA==".into(),
            },
            cipher: "aes-256-gcm".into(),
            nonce_b64: "bm9uY2U=".into(),
            ciphertext_b64: "Y2lwaGVy".into(),
            meta: None,
            incremental_patches: vec![],
            public_burn_receipts: vec![],
        });
        assert_eq!(
            env_digest,
            "0x332d536919cd863d4b3ef76783bb0cfc79f5f9c1b615b6e60c24b04c7279a593"
        );
        assert!(
            verify_guard_code6(
                secret,
                "APPROVE",
                device_id,
                &lock_args.to_uppercase(),
                &digest.to_uppercase(),
                &format!("{} {}", &code[..3], &code[3..])
            )
            .unwrap()
        );
        assert!(
            !verify_guard_code6(secret, "APPROVE", device_id, lock_args, digest, "000000").unwrap()
        );
    }

    #[test]
    fn test_guard_uri_round_trip_all_five_actions() {
        let pair = GuardPairPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            pairing_secret_hex: encode_0x(&[0x11; 32]),
            rev: 1,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x22; 32]),
            inline_envelope: None,
        };
        let uri_pair = encode_guard_uri("pair", &pair).unwrap();
        let dec_pair: GuardPairPayload = decode_guard_uri(&uri_pair, "pair").unwrap();
        assert_eq!(dec_pair.device_id, pair.device_id);
        assert_eq!(dec_pair.keystore_digest_hex, pair.keystore_digest_hex);

        let backup = GuardBackupPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            rev: 2,
            kdf_salt_b64: "c2FsdA==".into(),
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            created_at_unix: 1_700_000_001,
            nonce_b64: "bm9uY2U=".into(),
            patch_cipher_b64: "Y2lwaGVy".into(),
            content_hash_hex: encode_0x(&[0x44; 32]),
            auth_tag_hex: encode_0x(&[0x99; 32]),
        };
        let uri_backup = encode_guard_uri("backup", &backup).unwrap();
        let dec_backup: GuardBackupPayload = decode_guard_uri(&uri_backup, "backup").unwrap();
        assert_eq!(dec_backup.index, 1);
        assert_eq!(dec_backup.content_hash_hex, backup.content_hash_hex);
        assert_eq!(dec_backup.auth_tag_hex, backup.auth_tag_hex);

        let approve = GuardApprovePayload {
            v: 1,
            device_id: "dev_aaa".into(),
            device_name: "MacBook Pro".into(),
            rev: 2,
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            sighash_digest_hex: encode_0x(&[0x55; 32]),
            sighash_mode: SighashModeArg::All,
            destination: "ckt1dest".into(),
            amount_shannons: "10000000000".into(),
            fee_shannons: "1164".into(),
            auth_tag_hex: encode_0x(&[0x98; 32]),
        };
        let uri_approve = encode_guard_uri("approve", &approve).unwrap();
        let dec_approve: GuardApprovePayload = decode_guard_uri(&uri_approve, "approve").unwrap();
        assert_eq!(dec_approve.sighash_digest_hex, approve.sighash_digest_hex);
        assert_eq!(dec_approve.auth_tag_hex, approve.auth_tag_hex);

        let burn = GuardBurnPayload {
            v: 1,
            device_id: "dev_aaa".into(),
            rev: 3,
            variant: VaultVariant::WotsC,
            index: 1,
            lock_args_hex: encode_0x(&[0x33; 32]),
            pk_root_hex: encode_0x(&[0x34; 16]),
            pub_seed_hex: encode_0x(&[0x35; 16]),
            randomizer_hex: Some(encode_0x(&[0x36; 32])),
            created_at_unix: 1_700_000_001,
            tombstone_nonce_b64: "bm9uY2U=".into(),
            tombstone_cipher_b64: "dG9tYg==".into(),
            auth_tag_hex: encode_0x(&[0x97; 32]),
            confirmed_on_chain: false,
            burn_record: BurnRecord {
                index: 1,
                message_digest_hex: encode_0x(&[0x55; 32]),
                tx_hash: encode_0x(&[0x66; 32]),
                destination: "ckt1dest".into(),
                cycles: Some(9_800_000),
                witness_bytes: 292,
                signed_at_unix: 1_700_000_010,
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::All,
                witness_lock_hex: None,
                ctr: Some(1063),
                bump_count: 0,
                last_fee_shannons: Some(1164),
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                signed_tx_bytes_hex: None,
                lifecycle: BurnLifecycle::ConfirmedOnChain,
                last_observed_status: None,
                confirmations: None,
                confirmed_at_unix: None,
                broadcast_completed: true,
            },
        };
        let uri_burn = encode_guard_uri("burn", &burn).unwrap();
        let dec_burn: GuardBurnPayload = decode_guard_uri(&uri_burn, "burn").unwrap();
        assert_eq!(dec_burn.burn_record.tx_hash, burn.burn_record.tx_hash);

        let handover = GuardHandoverPayload {
            v: 1,
            new_device_id: "dev_bbb".into(),
            new_device_name: "New Mac".into(),
            new_pairing_secret_hex: encode_0x(&[0x77; 32]),
            rev: 3,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x88; 32]),
        };
        let uri_handover = encode_guard_uri("handover", &handover).unwrap();
        let dec_handover: GuardHandoverPayload =
            decode_guard_uri(&uri_handover, "handover").unwrap();
        assert_eq!(dec_handover.new_device_id, "dev_bbb");
        assert!(decode_guard_uri::<GuardPairPayload>(&uri_handover, "pair").is_err());
    }

    #[test]
    fn test_qr_auth_tag_hex_parity_and_tamper_rejection() {
        let secret = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let device_id = "dev_00112233445566778899aabbccddeeff";
        let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
        let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";

        let backup_msg = build_backup_qr_auth_msg(
            1,
            device_id,
            2,
            "c2FsdA==",
            VaultVariant::WotsC,
            1,
            lock_args,
            1_700_000_001,
            "bm9uY2U=",
            "Y2lwaGVy",
            digest,
        );
        let backup_tag = compute_qr_auth_tag_hex(secret, &backup_msg).unwrap();
        assert_eq!(
            backup_tag,
            "0x05d61a95b746e45f2e0c5ed2687d3e928d74d6f9e5f0e3a92b6ea879de87e072"
        );

        let approve_msg = build_approve_qr_auth_msg(
            1,
            device_id,
            2,
            VaultVariant::WotsC,
            1,
            lock_args,
            digest,
            SighashModeArg::All,
            "ckt1dest",
            "10000000000",
            "1164",
        );
        let approve_tag = compute_qr_auth_tag_hex(secret, &approve_msg).unwrap();
        assert_eq!(
            approve_tag,
            "0xb22abeb5b92bb11df9d36773dc5f538dc26808f4f54ec62fbdfcb6a2a9692c78"
        );

        let burn_msg = build_burn_qr_auth_msg(
            1,
            device_id,
            3,
            VaultVariant::WotsC,
            1,
            lock_args,
            digest,
            "bm9uY2U=",
            "dG9tYg==",
        );
        let burn_tag = compute_qr_auth_tag_hex(secret, &burn_msg).unwrap();
        assert_eq!(
            burn_tag,
            "0xac2b402aefec9bc8274a8f1b199e4fe583dc72f9e6873c5312dbbf2137a4c140"
        );

        assert!(verify_qr_auth_tag_hex(secret, &approve_msg, &approve_tag).unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, &backup_tag).unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, "").unwrap());
        assert!(!verify_qr_auth_tag_hex(secret, &approve_msg, "0xdeadbeef").unwrap());
    }

    #[test]
    fn test_guard_v2_pinned_cross_language_vectors() {
        let secret = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let device_id = "dev_00112233445566778899aabbccddeeff";
        let device_name = "MacBook-Pro 测试 64";
        let lock_args = "0x9e348a10c4f82e71b30562d917440bc1f02a63d8e71a99c3810644a9c2817f04";
        let digest = "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";
        let keystore_digest = "0x332d536919cd863d4b3ef76783bb0cfc79f5f9c1b615b6e60c24b04c7279a593";
        let salt_b64 = "AQIDBAUGBwgJCgsMDQ4PEA==";
        let nonce_b64 = "MTIzNDU2Nzg5MDEy";
        let cipher_bytes: Vec<u8> = (0u8..81).collect();
        let cipher_b64 = B64.encode(&cipher_bytes);

        // PAIR
        let pair = GuardPairPayload {
            v: 2,
            device_id: device_id.into(),
            device_name: device_name.into(),
            pairing_secret_hex: secret.into(),
            rev: 42,
            kdf_salt_b64: salt_b64.into(),
            keystore_digest_hex: keystore_digest.into(),
            inline_envelope: None,
        };
        let pair_uri = encode_guard_uri("pair", &pair).unwrap();
        assert_eq!(
            pair_uri,
            "woov://guard/pair?p=AgEAABEiM0RVZneImaq7zN3u_xUATWFjQm9vay1Qcm8g5rWL6K-VIDY0AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAqAAAAAAAAABABAgMEBQYHCAkKCwwNDg8QMy1TaRnNhj1LPvdng7sM_Hn1-cG2FbbmDCSwTHJ5pZMA"
        );
        assert_eq!(
            compute_guard_code6(secret, "PAIR", device_id, "pair", keystore_digest).unwrap(),
            "634346"
        );

        // BACKUP (v2 binary compact patch)
        let mut backup = GuardBackupPayload {
            v: 2,
            device_id: device_id.into(),
            device_name: String::new(),
            rev: 42,
            kdf_salt_b64: String::new(),
            variant: VaultVariant::WotsC,
            index: 7,
            lock_args_hex: lock_args.into(),
            created_at_unix: 1_700_000_001,
            nonce_b64: nonce_b64.into(),
            patch_cipher_b64: cipher_b64,
            content_hash_hex: String::new(),
            auth_tag_hex: String::new(),
        };
        let body = backup.encode_v2_body().unwrap();
        let auth_msg = backup.v2_auth_message().unwrap();
        assert!(auth_msg.ends_with(&body));
        backup.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg).unwrap();
        assert_eq!(
            backup.auth_tag_hex,
            "0x91cc148aa8688ffb0db8003fce697a165770aa7e4e4a4700f72ba27274a015a5"
        );
        let backup_uri = encode_guard_uri("backup", &backup).unwrap();
        assert_eq!(
            backup_uri,
            "woov://guard/backup?p=AgIAABEiM0RVZneImaq7zN3u_yoAAAAAAAAAAAcAAAAB8VNlnjSKEMT4LnGzBWLZF0QLwfAqY9jnGpnDgQZEqcKBfwQMMTIzNDU2Nzg5MDEyUQAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1CRzBSKqGiP-w24AD_OaXoWV3Cqfk5KRwD3K6JydKAVpQ"
        );
        let dec_backup: GuardBackupPayload = decode_guard_uri(&backup_uri, "backup").unwrap();
        assert_eq!(
            dec_backup.content_hash_hex,
            "0x5b49ea61abb3292fb5615ba28b26d2d6bbfc3eaf281d0aea1b348064643a5584"
        );
        assert_eq!(
            compute_guard_code6(
                secret,
                "BACKUP",
                device_id,
                &dec_backup.lock_args_hex,
                &dec_backup.content_hash_hex
            )
            .unwrap(),
            "302637"
        );
        assert!(
            verify_qr_auth_tag_bytes(
                secret,
                &backup.v2_auth_message().unwrap(),
                &backup.auth_tag_hex
            )
            .unwrap()
        );

        // APPROVE (Partial mode flag = bit1)
        let mut approve = GuardApprovePayload {
            v: 2,
            device_id: device_id.into(),
            device_name: String::new(),
            rev: 42,
            variant: VaultVariant::WotsC,
            index: 7,
            lock_args_hex: lock_args.into(),
            sighash_digest_hex: digest.into(),
            sighash_mode: SighashModeArg::Partial,
            destination: "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqt435c3epyrupszm7khk6weq5lrlyt52lg48ucew".into(),
            amount_shannons: "15000000000".into(),
            fee_shannons: "1164".into(),
            auth_tag_hex: String::new(),
        };
        let auth_msg = approve.v2_auth_message().unwrap();
        approve.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg).unwrap();
        assert_eq!(
            approve.auth_tag_hex,
            "0x33cf0d87bf11aa7c982be735b3f68a8042c2ed95043b4b5d6e7d36a33932f0e6"
        );
        let approve_uri = encode_guard_uri("approve", &approve).unwrap();
        assert_eq!(
            approve_uri,
            "woov://guard/approve?p=AgMAABEiM0RVZneImaq7zN3u_yoAAAAAAAAAAgcAAACeNIoQxPgucbMFYtkXRAvB8Cpj2OcamcOBBkSpwoF_BC4RDWru_GCXMSAQhy4XZ01vZCUnf4Mzx9Bg4PvTQnu8BQN-EdYAAgSMYQBja3QxcXpkYTBjcjA4bTg1aGM4amxuZnAzemVyN3h1bGVqeXd0NDlrdDJycjB2dGh5d2FhNTB4d3NxdDQzNWMzZXB5cnVwc3ptN2toazZ3ZXE1bHJseXQ1MmxnNDh1Y2V3M88Nh78RqnyYK-c1s_aKgELC7ZUEO0tdbn02ozky8OY"
        );
        assert_eq!(
            compute_guard_code6(secret, "APPROVE", device_id, lock_args, digest).unwrap(),
            "564955"
        );

        // BURN
        let mut burn = GuardBurnPayload {
            v: 2,
            device_id: device_id.into(),
            rev: 42,
            variant: VaultVariant::WotsC,
            index: 7,
            lock_args_hex: lock_args.into(),
            pk_root_hex: String::new(),
            pub_seed_hex: String::new(),
            randomizer_hex: None,
            created_at_unix: 1_700_000_001,
            tombstone_nonce_b64: "8PHy8/T19vf4+fr7".into(),
            tombstone_cipher_b64: "AAMGCQwPEhUYGx4hJCcqLTAzNjk8".into(),
            auth_tag_hex: String::new(),
            confirmed_on_chain: true,
            burn_record: BurnRecord {
                index: 7,
                message_digest_hex: String::new(),
                tx_hash: format!("0x{}", "ab".repeat(32)),
                destination: String::new(),
                cycles: None,
                witness_bytes: 293,
                signed_at_unix: 1_700_000_001,
                variant: VaultVariant::WotsC,
                sighash_mode: SighashModeArg::Partial,
                witness_lock_hex: None,
                ctr: None,
                bump_count: 0,
                last_fee_shannons: None,
                partial_inputs: vec![],
                partial_output_shannons: None,
                burn_synced_to_guard: true,
                prepared_tx_json: None,
                signed_tx_bytes_hex: None,
                lifecycle: BurnLifecycle::ConfirmedOnChain,
                last_observed_status: None,
                confirmations: None,
                confirmed_at_unix: None,
                broadcast_completed: true,
            },
        };
        let auth_msg = burn.v2_auth_message().unwrap();
        burn.auth_tag_hex = compute_qr_auth_tag_bytes(secret, &auth_msg).unwrap();
        assert_eq!(
            burn.auth_tag_hex,
            "0xcb030d2c98dc45fb42f6e9457014bf1e11340524e48c421bffcf2e1697970def"
        );
        let burn_uri = encode_guard_uri("burn", &burn).unwrap();
        assert_eq!(
            burn_uri,
            "woov://guard/burn?p=AgQAABEiM0RVZneImaq7zN3u_yoAAAAAAAAADgcAAAAB8VNlnjSKEMT4LnGzBWLZF0QLwfAqY9jnGpnDgQZEqcKBfwSrq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqwzw8fLz9PX29_j5-vsVAAADBgkMDxIVGBseISQnKi0wMzY5PMsDDSyY3EX7QvbpRXAUvx4RNAUk5IxCG__PLhaXlw3v"
        );
        assert_eq!(
            compute_guard_code6(
                secret,
                "BURN",
                device_id,
                lock_args,
                &burn.burn_record.tx_hash
            )
            .unwrap(),
            "123428"
        );

        // HANDOVER
        let handover = GuardHandoverPayload {
            v: 2,
            new_device_id: device_id.into(),
            new_device_name: device_name.into(),
            new_pairing_secret_hex: format!("0x{}", "11".repeat(32)),
            rev: 42,
            kdf_salt_b64: salt_b64.into(),
            keystore_digest_hex: keystore_digest.into(),
        };
        let handover_uri = encode_guard_uri("handover", &handover).unwrap();
        assert_eq!(
            handover_uri,
            "woov://guard/handover?p=AgUAABEiM0RVZneImaq7zN3u_xUATWFjQm9vay1Qcm8g5rWL6K-VIDY0EREREREREREREREREREREREREREREREREREREREREREqAAAAAAAAABABAgMEBQYHCAkKCwwNDg8QMy1TaRnNhj1LPvdng7sM_Hn1-cG2FbbmDCSwTHJ5pZM"
        );
        assert_eq!(
            compute_guard_code6(
                &handover.new_pairing_secret_hex,
                "HANDOVER",
                device_id,
                "handover",
                keystore_digest
            )
            .unwrap(),
            "907623"
        );
    }

    #[test]
    fn test_guard_v2_round_trip_extremes_and_error_handling() {
        // Non-standard device_id + 64-char CJK device_name + inline envelope round trip
        let env = EncryptedEnvelope {
            format: "woov-keystore".into(),
            version: 1,
            kdf: crate::keystore::KdfParams {
                algorithm: "argon2id".into(),
                m_cost: 4096,
                t_cost: 1,
                p_cost: 1,
                salt_b64: "c2FsdA==".into(),
            },
            cipher: "aes-256-gcm".into(),
            nonce_b64: "bm9uY2U=".into(),
            ciphertext_b64: "Y2lwaGVy".into(),
            meta: None,
            incremental_patches: vec![],
            public_burn_receipts: vec![],
        };
        let pair = GuardPairPayload {
            v: 2,
            device_id: "custom-device-id".into(),
            device_name: "长".repeat(64),
            pairing_secret_hex: encode_0x(&[0x11; 32]),
            rev: u64::from(u32::MAX) + 999,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x22; 32]),
            inline_envelope: Some(env.clone()),
        };
        let uri = encode_guard_uri("pair", &pair).unwrap();
        let dec: GuardPairPayload = decode_guard_uri(&uri, "pair").unwrap();
        assert_eq!(dec.device_id, pair.device_id);
        assert_eq!(dec.device_name, pair.device_name);
        assert_eq!(dec.rev, pair.rev);
        assert_eq!(dec.kdf_salt_b64, "c2FsdA==");
        assert_eq!(
            dec.inline_envelope.unwrap().ciphertext_b64,
            env.ciphertext_b64
        );

        // Production `begin_pairing` never inlines even tiny envelopes -> always lightweight
        let dir = std::env::temp_dir().join(format!("woov_guard_pair_test_{}", std::process::id()));
        fs::create_dir_all(&dir).ok();
        let dev_path = dir.join("device.json");
        let mut st = DeviceGuardState::load_or_init(&dev_path, 1_700_000_000).unwrap();
        st.device_name = "x".repeat(64);
        let sess = st.begin_pairing(&dev_path, &env, 1_700_000_001).unwrap();
        assert!(!sess.inline_envelope_included);
        assert!(sess.uri.len() < 600, "pair uri len = {}", sess.uri.len());
        let _ = fs::remove_dir_all(&dir);

        // BACKUP for v1 (wots-plus) and large indices
        for (variant, idx) in [
            (VaultVariant::WotsC, 0u32),
            (VaultVariant::WotsPlus, 1),
            (VaultVariant::WotsC, 123_456_789),
            (VaultVariant::WotsPlus, u32::MAX),
        ] {
            let b = GuardBackupPayload {
                v: 2,
                device_id: "dev_00112233445566778899aabbccddeeff".into(),
                device_name: String::new(),
                rev: 99,
                kdf_salt_b64: String::new(),
                variant,
                index: idx,
                lock_args_hex: encode_0x(&[0x33; 32]),
                created_at_unix: 1_700_000_000,
                nonce_b64: B64.encode([7u8; 12]),
                patch_cipher_b64: B64.encode([8u8; 81]),
                content_hash_hex: String::new(),
                auth_tag_hex: encode_0x(&[0x99; 32]),
            };
            let uri = encode_guard_uri("backup", &b).unwrap();
            let dec: GuardBackupPayload = decode_guard_uri(&uri, "backup").unwrap();
            assert_eq!(dec.variant, variant);
            assert_eq!(dec.index, idx);
            assert_eq!(dec.patch_cipher_b64, b.patch_cipher_b64);
        }

        // APPROVE huge amount (30 digits > u64::MAX) and tiny amount "0"
        for (amt, fee) in [
            ("0", "0"),
            ("123456789012345678901234567890", "999999999999999999"),
        ] {
            let a = GuardApprovePayload {
                v: 2,
                device_id: "dev_00112233445566778899aabbccddeeff".into(),
                device_name: String::new(),
                rev: 10,
                variant: VaultVariant::WotsPlus,
                index: 5,
                lock_args_hex: encode_0x(&[0x44; 32]),
                sighash_digest_hex: encode_0x(&[0x55; 32]),
                sighash_mode: SighashModeArg::Partial,
                destination: "ckt1qshort".into(),
                amount_shannons: amt.into(),
                fee_shannons: fee.into(),
                auth_tag_hex: encode_0x(&[0x98; 32]),
            };
            let uri = encode_guard_uri("approve", &a).unwrap();
            let dec: GuardApprovePayload = decode_guard_uri(&uri, "approve").unwrap();
            assert_eq!(dec.amount_shannons, amt);
            assert_eq!(dec.fee_shannons, fee);
            assert_eq!(dec.sighash_mode, SighashModeArg::Partial);
        }
        assert!(
            encode_guard_uri(
                "approve",
                &GuardApprovePayload {
                    amount_shannons: "not-a-number".into(),
                    ..GuardApprovePayload {
                        v: 2,
                        device_id: "dev_00112233445566778899aabbccddeeff".into(),
                        device_name: String::new(),
                        rev: 1,
                        variant: VaultVariant::WotsC,
                        index: 0,
                        lock_args_hex: encode_0x(&[0x44; 32]),
                        sighash_digest_hex: encode_0x(&[0x55; 32]),
                        sighash_mode: SighashModeArg::All,
                        destination: "d".into(),
                        amount_shannons: "1".into(),
                        fee_shannons: "1".into(),
                        auth_tag_hex: encode_0x(&[0x98; 32]),
                    }
                }
            )
            .is_err()
        );

        // Error cases: unsupported JSON version, unsupported binary version byte, wrong action, truncation, trailing garbage
        let unsupported_json = format!(
            "woov://guard/pair?p={}",
            URL_SAFE_NO_PAD.encode(br#"{"v":99,"deviceId":"x"}"#)
        );
        let err = decode_guard_uri::<GuardPairPayload>(&unsupported_json, "pair").unwrap_err();
        assert!(err.contains("99"), "unexpected error: {err}");

        let unsupported_bin = format!(
            "woov://guard/pair?p={}",
            URL_SAFE_NO_PAD.encode([3u8, 1, 0, 0])
        );
        let err = decode_guard_uri::<GuardPairPayload>(&unsupported_bin, "pair").unwrap_err();
        assert!(err.contains("3"), "unexpected error: {err}");

        assert!(decode_guard_uri::<GuardPairPayload>(&unsupported_bin, "backup").is_err());

        // Truncated / trailing garbage on a valid v2 backup packet must fail cleanly (no panic)
        let raw_valid = URL_SAFE_NO_PAD
            .decode(
                encode_guard_uri(
                    "approve",
                    &GuardApprovePayload {
                        v: 2,
                        device_id: "dev_00112233445566778899aabbccddeeff".into(),
                        device_name: String::new(),
                        rev: 1,
                        variant: VaultVariant::WotsC,
                        index: 0,
                        lock_args_hex: encode_0x(&[0x44; 32]),
                        sighash_digest_hex: encode_0x(&[0x55; 32]),
                        sighash_mode: SighashModeArg::All,
                        destination: "ckt1dest".into(),
                        amount_shannons: "100".into(),
                        fee_shannons: "10".into(),
                        auth_tag_hex: encode_0x(&[0x98; 32]),
                    },
                )
                .unwrap()
                .split("?p=")
                .nth(1)
                .unwrap(),
            )
            .unwrap();
        for cut in [2, 5, 20, raw_valid.len() - 1] {
            let bad = format!(
                "woov://guard/approve?p={}",
                URL_SAFE_NO_PAD.encode(&raw_valid[..cut])
            );
            assert!(decode_guard_uri::<GuardApprovePayload>(&bad, "approve").is_err());
        }
        let mut extended = raw_valid.clone();
        extended.push(0);
        let bad_ext = format!(
            "woov://guard/approve?p={}",
            URL_SAFE_NO_PAD.encode(&extended)
        );
        assert!(decode_guard_uri::<GuardApprovePayload>(&bad_ext, "approve").is_err());

        // Cross-type decode: backup URI cannot decode as approve struct even with expected_action="approve" spoofed? Action check catches.
        let pair_uri = encode_guard_uri(
            "pair",
            &GuardPairPayload {
                v: 2,
                device_id: "dev_00112233445566778899aabbccddeeff".into(),
                device_name: "n".into(),
                pairing_secret_hex: encode_0x(&[0x11; 32]),
                rev: 1,
                kdf_salt_b64: "c2FsdA==".into(),
                keystore_digest_hex: encode_0x(&[0x22; 32]),
                inline_envelope: None,
            },
        )
        .unwrap();
        assert!(decode_guard_uri::<GuardApprovePayload>(&pair_uri, "pair").is_err());

        // Ambiguity check: canonical binary auth messages never collide across shifted field boundaries
        let base_a = GuardApprovePayload {
            v: 2,
            device_id: "dev_00112233445566778899aabbccddeeff".into(),
            device_name: String::new(),
            rev: 1,
            variant: VaultVariant::WotsC,
            index: 0,
            lock_args_hex: encode_0x(&[0x44; 32]),
            sighash_digest_hex: encode_0x(&[0x55; 32]),
            sighash_mode: SighashModeArg::All,
            destination: "ab".into(),
            amount_shannons: "12".into(),
            fee_shannons: "3".into(),
            auth_tag_hex: String::new(),
        };
        let base_b = GuardApprovePayload {
            destination: "b".into(),
            ..base_a.clone()
        };
        assert_ne!(
            base_a.v2_auth_message().unwrap(),
            base_b.v2_auth_message().unwrap()
        );
    }

    #[test]
    fn test_v2_bom_and_reserved_flag_canonicality() {
        // Leading U+FEFF must be preserved verbatim (Rust str::from_utf8 behavior).
        let bom_name = "\u{feff}MacBook\u{feff}";
        let p = GuardPairPayload {
            v: 2,
            device_id: "dev_00112233445566778899aabbccddeeff".into(),
            device_name: bom_name.into(),
            pairing_secret_hex: encode_0x(&[0x11; 32]),
            rev: 1,
            kdf_salt_b64: "c2FsdA==".into(),
            keystore_digest_hex: encode_0x(&[0x22; 32]),
            inline_envelope: None,
        };
        let uri = encode_guard_uri("pair", &p).unwrap();
        let dec: GuardPairPayload = decode_guard_uri(&uri, "pair").unwrap();
        assert_eq!(dec.device_name, bom_name);

        // Reserved flag bits must be rejected, not ignored.
        let a = GuardApprovePayload {
            v: 2,
            device_id: "dev_00112233445566778899aabbccddeeff".into(),
            device_name: String::new(),
            rev: 1,
            variant: VaultVariant::WotsC,
            index: 0,
            lock_args_hex: encode_0x(&[0x44; 32]),
            sighash_digest_hex: encode_0x(&[0x55; 32]),
            sighash_mode: SighashModeArg::All,
            destination: "ckt1dest".into(),
            amount_shannons: "100".into(),
            fee_shannons: "10".into(),
            auth_tag_hex: encode_0x(&[0x98; 32]),
        };
        let uri_a = encode_guard_uri("approve", &a).unwrap();
        let mut raw_a = URL_SAFE_NO_PAD
            .decode(uri_a.split("?p=").nth(1).unwrap())
            .unwrap();
        // flags offset: 2 (hdr) + 17 (device_id) + 8 (rev) = 27
        raw_a[27] |= 0x40;
        let bad = format!("woov://guard/approve?p={}", URL_SAFE_NO_PAD.encode(&raw_a));
        assert!(decode_guard_uri::<GuardApprovePayload>(&bad, "approve").is_err());
    }

    #[test]
    fn test_approval_session_lockout_mismatch_consume_and_replay() {
        let dir = std::env::temp_dir().join(format!(
            "woov_approval_lockout_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.enc");
        let dev_path = dir.join("device.json");
        let now = 1_700_000_000u64;
        let ks = UnlockedKeystore::create_new(&ks_path, "StrongVault!99", now).unwrap();
        let mut st = DeviceGuardState::load_or_init(&dev_path, now).unwrap();
        let env = ks
            .read_or_seal_envelope(&ks_path, Some(st.build_envelope_meta(ks.total_vault_count(), now)))
            .unwrap();
        let pair_sess = st.begin_pairing(&dev_path, &env, now).unwrap();
        let pp: GuardPairPayload = decode_guard_uri(&pair_sess.uri, "pair").unwrap();
        let pair_code = compute_guard_code6(
            &pp.pairing_secret_hex,
            "PAIR",
            &pp.device_id,
            "pair",
            &pp.keystore_digest_hex,
        )
        .unwrap();
        st.confirm_pairing(&dev_path, &pair_code, ks.kdf_salt_b64(), now + 1)
            .unwrap();

        let lock_args = encode_0x(&[0x33; 32]);
        let digest = encode_0x(&[0x44; 32]);
        let sess = st
            .build_approve_qr_session_with_persisted(
                &dev_path,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest".into(),
                "10000000000".into(),
                "1500".into(),
                now + 10,
            )
            .unwrap();
        let sid = sess.session_id.expect("session_id must be present");
        let valid_code = compute_guard_code6(
            st.active_pairing_secret_hex.as_deref().unwrap(),
            "APPROVE",
            &st.device_id,
            &lock_args,
            &digest,
            
        )
        .unwrap();
        let wrong_code = if valid_code == "000000" { "111111" } else { "000000" };

        // Mismatched parameters must fail without consuming session.
        assert!(
            st.verify_approval_session_code(
                &dev_path,
                &sid,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1evil",
                "10000000000",
                "1500",
                &valid_code,
                now + 11,
            )
            .is_err()
        );
        assert!(
            st.verify_approval_session_code(
                &dev_path,
                &sid,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest",
                "99999999999",
                "1500",
                &valid_code,
                now + 11,
            )
            .is_err()
        );
        assert!(
            st.verify_approval_session_code(
                &dev_path,
                &sid,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &encode_0x(&[0x55; 32]),
                SighashModeArg::All,
                "ckt1dest",
                "10000000000",
                "1500",
                &valid_code,
                now + 11,
            )
            .is_err()
        );

        // Correct code succeeds without consuming (transient RPC retry safety).
        st.verify_approval_session_code(
            &dev_path,
            &sid,
            VaultVariant::WotsC,
            0,
            &lock_args,
            &digest,
            SighashModeArg::All,
            "ckt1dest",
            "10000000000",
            "1500",
            &valid_code,
            now + 12,
        )
        .unwrap();
        assert!(st.pending_approval_session.is_some());

        // Consume prevents replay.
        st.consume_approval_session(&dev_path, &sid, now + 13).unwrap();
        assert!(
            st.verify_approval_session_code(
                &dev_path,
                &sid,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest",
                "10000000000",
                "1500",
                &valid_code,
                now + 14,
            )
            .is_err()
        );

        // Fresh session: 5 failed attempts trigger persistent lockout across disk reload.
        let sess2 = st
            .build_approve_qr_session_with_persisted(
                &dev_path,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest".into(),
                "10000000000".into(),
                "1500".into(),
                now + 20,
            )
            .unwrap();
        let sid2 = sess2.session_id.unwrap();
        // 3 wrong attempts on session 2...
        for attempt in 1..=3u32 {
            let err = st
                .verify_approval_session_code(
                    &dev_path,
                    &sid2,
                    VaultVariant::WotsC,
                    0,
                    &lock_args,
                    &digest,
                    SighashModeArg::All,
                    "ckt1dest",
                    "10000000000",
                    "1500",
                    wrong_code,
                    now + 20 + u64::from(attempt),
                )
                .unwrap_err();
            assert!(err.contains("remaining"), "expected remaining count, got: {err}");
        }

        // Re-issuing a fresh session must NOT reset the per-vault failed attempt counter!
        let sess3 = st
            .build_approve_qr_session_with_persisted(
                &dev_path,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest".into(),
                "10000000000".into(),
                "1500".into(),
                now + 24,
            )
            .unwrap();
        assert_eq!(st.pending_approval_session.as_ref().unwrap().failed_attempts, 3);
        let sid3 = sess3.session_id.unwrap();

        // 2 more wrong attempts on session 3 MUST trigger the 5-minute lockout.
        let err4 = st
            .verify_approval_session_code(
                &dev_path,
                &sid3,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest",
                "10000000000",
                "1500",
                wrong_code,
                now + 25,
            )
            .unwrap_err();
        assert!(err4.contains("1 attempt(s) remaining"), "got: {err4}");
        let err5 = st
            .verify_approval_session_code(
                &dev_path,
                &sid3,
                VaultVariant::WotsC,
                0,
                &lock_args,
                &digest,
                SighashModeArg::All,
                "ckt1dest",
                "10000000000",
                "1500",
                wrong_code,
                now + 26,
            )
            .unwrap_err();
        assert!(err5.contains("locked out"), "expected lockout message, got: {err5}");
        assert!(st.approve_failed_attempts.is_empty(), "counter cleared into lockout");

        // Reload from disk: lockout persists and rejects even a brand-new QR or valid code.
        let reloaded = DeviceGuardState::load_or_init(&dev_path, now + 30).unwrap();
        assert!(reloaded.pending_approval_session.is_none());
        assert!(reloaded.ensure_vault_not_locked_out(&lock_args, now + 30).is_err());
        let mut reloaded_mut = reloaded;
        assert!(
            reloaded_mut
                .build_approve_qr_session_with_persisted(
                    &dev_path,
                    VaultVariant::WotsC,
                    0,
                    &lock_args,
                    &digest,
                    SighashModeArg::All,
                    "ckt1dest".into(),
                    "10000000000".into(),
                    "1500".into(),
                    now + 30,
                )
                .is_err()
        );
        // After cooldown expires, new session works again.
        assert!(
            reloaded_mut
                .ensure_vault_not_locked_out(&lock_args, now + 26 + APPROVAL_LOCKOUT_SECS)
                .is_ok()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
