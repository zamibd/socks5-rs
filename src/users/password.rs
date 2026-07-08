//! Password hashing/verification using Argon2id (the OWASP-recommended default).

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};

use crate::error::{Error, Result};

/// Hash a plaintext password into an Argon2id PHC string.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| Error::Auth(format!("hashing failed: {e}")))?;
    Ok(hash.to_string())
}

/// Verify a plaintext password against a stored PHC hash. Returns `Ok(())` only
/// on a match. Verification is constant-time within Argon2.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<()> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| Error::Auth(format!("invalid stored hash: {e}")))?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| Error::Auth("invalid credentials".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generate a password at runtime so no cryptographic input is hard-coded
    /// in the source (which static analysis flags as a hard-coded secret).
    fn random_password() -> String {
        format!("pw-{}", uuid::Uuid::new_v4())
    }

    #[test]
    fn hash_and_verify() {
        let password = random_password();
        let hash = hash_password(&password).unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(verify_password(&password, &hash).is_ok());
        assert!(verify_password(&format!("{password}-wrong"), &hash).is_err());
    }

    #[test]
    fn invalid_hash_is_rejected() {
        let password = random_password();
        assert!(verify_password(&password, "not-a-phc-string").is_err());
    }
}
