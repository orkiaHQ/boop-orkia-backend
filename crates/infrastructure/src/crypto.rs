use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct TokenCipher {
    cipher: XChaCha20Poly1305,
}

impl TokenCipher {
    pub fn from_base64(value: &str) -> Result<Self> {
        let key = STANDARD
            .decode(value)
            .context("ORKIA_TOKEN_ENCRYPTION_KEY must be base64")?;
        if key.len() != 32 {
            bail!("ORKIA_TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes");
        }
        Ok(Self {
            cipher: XChaCha20Poly1305::new_from_slice(&key)
                .map_err(|_| anyhow::anyhow!("invalid encryption key"))?,
        })
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut nonce = [0_u8; 24];
        rand::fill(&mut nonce);
        let nonce_value = XNonce::from(nonce);
        let ciphertext = self
            .cipher
            .encrypt(&nonce_value, plaintext.as_bytes())
            .map_err(|_| anyhow::anyhow!("token encryption failed"))?;
        Ok((ciphertext, nonce.to_vec()))
    }

    pub fn decrypt(&self, ciphertext: &[u8], nonce: &[u8]) -> Result<String> {
        if nonce.len() != 24 {
            bail!("invalid token nonce");
        }
        let nonce_value =
            XNonce::try_from(nonce).map_err(|_| anyhow::anyhow!("invalid token nonce"))?;
        let plaintext = self
            .cipher
            .decrypt(&nonce_value, ciphertext)
            .map_err(|_| anyhow::anyhow!("token decryption failed"))?;
        String::from_utf8(plaintext).context("decrypted token is not utf-8")
    }
}

pub fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

pub fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trip() {
        let key = STANDARD.encode([7_u8; 32]);
        let cipher = TokenCipher::from_base64(&key).unwrap();
        let (encrypted, nonce) = cipher.encrypt("ghu_secret").unwrap();
        assert_ne!(encrypted, b"ghu_secret");
        assert_eq!(cipher.decrypt(&encrypted, &nonce).unwrap(), "ghu_secret");
    }
}
