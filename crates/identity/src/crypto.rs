use std::sync::Arc;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::Context;
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use rand::{RngCore, rngs::OsRng};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct SecretCipher {
    key: Arc<Zeroizing<[u8; 32]>>,
}

impl SecretCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Arc::new(Zeroizing::new(key)),
        }
    }

    pub fn random() -> [u8; 32] {
        let mut key = [0_u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    }

    pub fn encrypt(
        &self,
        plaintext: &[u8],
        associated_data: impl AsRef<[u8]>,
    ) -> anyhow::Result<Vec<u8>> {
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_slice()).context("initialize AES-256-GCM")?;
        let mut nonce = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: associated_data.as_ref(),
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt database record"))?;
        let mut output = Vec::with_capacity(1 + nonce.len() + ciphertext.len());
        output.push(1);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    pub fn decrypt(
        &self,
        encoded: &[u8],
        associated_data: impl AsRef<[u8]>,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        if encoded.len() < 29 || encoded[0] != 1 {
            anyhow::bail!("invalid encrypted database record");
        }
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_slice()).context("initialize AES-256-GCM")?;
        let plaintext = cipher
            .decrypt(
                (&encoded[1..13]).into(),
                Payload {
                    msg: &encoded[13..],
                    aad: associated_data.as_ref(),
                },
            )
            .map_err(|_| anyhow::anyhow!("decrypt database record"))?;
        Ok(Zeroizing::new(plaintext))
    }
}

pub(crate) fn hash_password(password: &str) -> anyhow::Result<String> {
    validate_password(password)?;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("hash password: {error}"))
}

pub(crate) fn verify_password(password: &str, encoded: &str) -> bool {
    let Ok(hash) = PasswordHash::new(encoded) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}

pub(crate) fn validate_password(password: &str) -> anyhow::Result<()> {
    if !(12..=1024).contains(&password.len()) {
        anyhow::bail!("password must contain between 12 and 1024 bytes");
    }
    Ok(())
}

pub(crate) fn validate_username(username: &str) -> anyhow::Result<()> {
    if username.is_empty()
        || username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
    {
        anyhow::bail!(
            "username must contain 1-64 ASCII letters, digits, dots, dashes, underscores, or @"
        );
    }
    Ok(())
}
