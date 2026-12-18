use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) const KEY_FILE: &str = "secure-account-storage.key";
pub(crate) const LEGACY_TOKEN_KEY_FILE: &str = "account-token.key";
const VERSION: u32 = 1;
pub(crate) const ROTATION_SECONDS: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SecureAccountEnvelope {
    version: u32,
    pub(crate) kind: String,
    algorithm: String,
    key_id: String,
    nonce: String,
    ciphertext: String,
    pub(crate) encrypted_at: i64,
}
pub(crate) fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("读取账号详情加密密钥失败: {}", e))?;
    let bytes = general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| format!("解析账号详情加密密钥失败: {}", e))?;
    bytes
        .try_into()
        .map_err(|_| "账号详情加密密钥长度无效".to_string())
}
pub(crate) fn decrypt_envelope<T: DeserializeOwned>(
    envelope: &SecureAccountEnvelope,
    cipher: Aes256Gcm,
) -> Result<T, String> {
    if envelope.version != VERSION || envelope.algorithm != "AES-256-GCM" {
        return Err("账号详情加密版本不受支持".to_string());
    }
    decrypt_payload(cipher, &envelope.nonce, &envelope.ciphertext)
}

fn decrypt_payload<T: DeserializeOwned>(
    cipher: Aes256Gcm,
    nonce: &str,
    ciphertext: &str,
) -> Result<T, String> {
    let nonce = general_purpose::STANDARD
        .decode(nonce.trim())
        .map_err(|e| format!("解析账号详情 nonce 失败: {}", e))?;
    if nonce.len() != 12 {
        return Err("账号详情 nonce 长度无效".to_string());
    }
    let ciphertext = general_purpose::STANDARD
        .decode(ciphertext.trim())
        .map_err(|e| format!("解析账号详情密文失败: {}", e))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|e| format!("解密账号详情失败: {:?}", e))?;
    serde_json::from_slice(&plaintext).map_err(|e| format!("解析账号详情明文失败: {}", e))
}

pub(crate) fn serialize_with_cipher(
    kind: &str,
    plaintext: &[u8],
    cipher: Aes256Gcm,
) -> Result<String, String> {
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| format!("加密账号详情失败: {:?}", e))?;
    let envelope = SecureAccountEnvelope {
        version: VERSION,
        kind: kind.to_string(),
        algorithm: "AES-256-GCM".to_string(),
        key_id: "local-secure-account-storage-v1".to_string(),
        nonce: general_purpose::STANDARD.encode(nonce_bytes),
        ciphertext: general_purpose::STANDARD.encode(ciphertext),
        encrypted_at: chrono::Utc::now().timestamp(),
    };
    serde_json::to_string_pretty(&envelope).map_err(|e| format!("序列化账号详情密文失败: {}", e))
}
pub(crate) fn read_account_file_readonly<T: DeserializeOwned>(
    path: &Path,
    key_path: &Path,
) -> Result<T, String> {
    let content = fs::read_to_string(path).map_err(|e| format!("读取账号详情失败: {}", e))?;
    if let Ok(envelope) = serde_json::from_str::<SecureAccountEnvelope>(&content) {
        let cipher = Aes256Gcm::new_from_slice(&read_key(key_path)?)
            .map_err(|e| format!("初始化账号详情加密失败: {}", e))?;
        return decrypt_envelope(&envelope, cipher);
    }
    serde_json::from_str(&content).map_err(|e| format!("解析账号详情失败: {}", e))
}
