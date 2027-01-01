use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

const ENC_PREFIX: &str = "enc:v1:";
const NONCE_LEN: usize = 12;

/// AES-256-GCM envelope cipher for encrypting private keys and partner credentials at rest in SQLite.
/// Uses explicit AAD (domain context) so ciphertexts cannot be substituted across columns/fields.
#[derive(Clone)]
pub struct SecretCipher {
    key: [u8; 32],
}

impl SecretCipher {
    /// Parses a master key from `NORDGRID_MASTER_KEY` / `--master-key`.
    /// Accepts:
    /// - 64 hex chars (raw 32-byte key, e.g. `openssl rand -hex 32`)
    /// - Base64 decoding to exactly 32 bytes (e.g. `openssl rand -base64 32`)
    /// - Any high-entropy passphrase >= 32 characters (domain-separated SHA-256 derivation)
    pub fn from_raw_key(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.len() < 32 {
            bail!(
                "NORDGRID_MASTER_KEY must be at least 32 characters (recommended: `openssl rand -hex 32` or `openssl rand -base64 32`)"
            );
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed).map_err(|e| anyhow!("invalid hex master key: {}", e))?;
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(Self { key });
            }
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(Self { key });
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(b"nordgrid-master-key-v1:");
        hasher.update(trimmed.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Ok(Self { key })
    }

    pub fn encrypt(&self, aad: &str, plaintext: &str) -> Result<String> {
        if plaintext.starts_with(ENC_PREFIX) {
            // Avoid double-encrypting already-sealed values; verify it decrypts under this AAD first.
            let _ = self.decrypt(aad, plaintext)?;
            return Ok(plaintext.to_string());
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("init AES-256-GCM cipher: {}", e))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| anyhow!("encrypt secret at rest failed: {}", e))?;
        let mut combined = Vec::with_capacity(NONCE_LEN + ct.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ct);
        Ok(format!(
            "{}{}",
            ENC_PREFIX,
            base64::engine::general_purpose::STANDARD.encode(combined)
        ))
    }

    pub fn decrypt(&self, aad: &str, value: &str) -> Result<String> {
        let Some(b64) = value.strip_prefix(ENC_PREFIX) else {
            // Backward compatibility for legacy unencrypted SQLite records
            return Ok(value.to_string());
        };
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| anyhow!("decode encrypted secret base64: {}", e))?;
        if raw.len() <= NONCE_LEN + 16 {
            bail!("truncated encrypted secret payload");
        }
        let (nonce_bytes, ct) = raw.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("init AES-256-GCM cipher: {}", e))?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("failed to decrypt secret at rest (wrong NORDGRID_MASTER_KEY or tampered ciphertext)"))?;
        String::from_utf8(plain).map_err(|e| anyhow!("decrypted secret is not valid UTF-8: {}", e))
    }

    /// Encrypts file contents in place. The nonce goes first.
    pub fn seal_bytes(&self, aad: &str, mut data: Vec<u8>) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("init AES-256-GCM cipher: {e}"))?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        cipher.encrypt_in_place(Nonce::from_slice(&nonce), aad.as_bytes(), &mut data).map_err(|e| anyhow!("encrypt file: {e}"))?;
        data.splice(0..0, nonce);
        Ok(data)
    }

    pub fn open_bytes(&self, aad: &str, mut data: Vec<u8>) -> Result<Vec<u8>> {
        if data.len() < NONCE_LEN + 16 {
            bail!("the encrypted file is cut off");
        }
        let nonce: Vec<u8> = data.drain(..NONCE_LEN).collect();
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("init AES-256-GCM cipher: {e}"))?;
        cipher
            .decrypt_in_place(Nonce::from_slice(&nonce), aad.as_bytes(), &mut data)
            .map_err(|_| anyhow!("the file cannot be decrypted: wrong NORDGRID_MASTER_KEY or damaged file"))?;
        Ok(data)
    }

    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ENC_PREFIX)
    }
}

pub fn encrypt_opt(cipher: Option<&SecretCipher>, aad: &str, val: Option<&str>) -> Result<Option<String>> {
    match (cipher, val) {
        (_, None) => Ok(None),
        (None, Some(v)) => Ok(Some(v.to_string())),
        (Some(_), Some(v)) if v.is_empty() => Ok(Some(String::new())),
        (Some(c), Some(v)) => Ok(Some(c.encrypt(aad, v)?)),
    }
}

pub fn decrypt_opt(cipher: Option<&SecretCipher>, aad: &str, val: Option<String>) -> Result<Option<String>> {
    match val {
        None => Ok(None),
        Some(v) if !SecretCipher::is_encrypted(&v) => Ok(Some(v)),
        Some(v) => match cipher {
            Some(c) => Ok(Some(c.decrypt(aad, &v)?)),
            None => bail!(
                "encrypted secret encountered in database (context '{}') but NORDGRID_MASTER_KEY is not configured",
                aad
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encryption_roundtrip_and_tamper_resistance() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cipher = SecretCipher::from_raw_key(hex_key).unwrap();
        let secret = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----";
        let enc = cipher.encrypt("cert:pem_key:local", secret).unwrap();
        assert!(enc.starts_with("enc:v1:"));
        assert!(!enc.contains("PRIVATE KEY"));
        assert_eq!(cipher.decrypt("cert:pem_key:local", &enc).unwrap(), secret);

        // Wrong AAD fails authentication
        assert!(cipher.decrypt("cert:pem_key:other", &enc).is_err());

        // Wrong master key fails authentication
        let other = SecretCipher::from_raw_key("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210").unwrap();
        assert!(other.decrypt("cert:pem_key:local", &enc).is_err());

        // Legacy plaintext passes through cleanly
        assert_eq!(cipher.decrypt("cert:pem_key:local", "legacy-plain").unwrap(), "legacy-plain");

        // Missing cipher fails closed on encrypted value
        assert!(decrypt_opt(None, "cert:pem_key:local", Some(enc)).is_err());

        // Short key rejected
        assert!(SecretCipher::from_raw_key("too-short").is_err());
    }
}
