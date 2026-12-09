//! Password hashes: argon2id hashing for `mailserv hash-password`, the
//! parsing and strength check of the hashes in the credentials file, and
//! the dummy hash an unknown login is checked against.

use anyhow::{Result, anyhow};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHashString, PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// Hash `password` for the credentials file: argon2id (v19) with the
/// crate's default parameters (19 MiB of memory, 2 passes, 1 lane: the
/// OWASP baseline) and a random 16-byte salt.
///
/// Returns the PHC string, e.g. `$argon2id$v=19$m=19456,t=2,p=1$...`.
///
/// # Errors
///
/// Hashing fails (not expected with the default parameters).
pub fn hash_password(password: &str) -> Result<String> {
    hash_with(Argon2::default(), password)
}

/// Hash `password` with the argon2 context `argon2` and a random salt.
///
/// # Errors
///
/// Hashing fails (invalid parameters).
pub(super) fn hash_with(argon2: Argon2<'_>, password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("password hashing failed: {e}"))?
        .to_string())
}

/// Parse `value` as an argon2id PHC string with usable parameters and a
/// hash output.
///
/// # Errors
///
/// Why it isn't one (never echoing `value`, which might be a password).
pub(super) fn parse_argon2id(value: &str) -> std::result::Result<PasswordHashString, String> {
    let hash = PasswordHashString::new(value).map_err(|_| "not a PHC hash string".to_string())?;
    let parsed = hash.password_hash();
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Err(format!("algorithm is {}, not argon2id", parsed.algorithm));
    }
    Params::try_from(&parsed).map_err(|e| format!("invalid parameters: {e}"))?;
    if parsed.salt.is_none() || parsed.hash.is_none() {
        return Err("missing salt or hash".to_string());
    }
    Ok(hash)
}

/// Below these argon2id costs a hash is weaker than OWASP's minimum
/// recommendations (which trade memory against passes, from 47 MiB × 1 to
/// 7 MiB × 5): at least 7 MiB, and memory × passes of at least 35 MiB.
const MIN_MEMORY_KIB: u32 = 7 * 1024;
/// See [`MIN_MEMORY_KIB`].
const MIN_MEMORY_TIMES_PASSES_KIB: u64 = 35 * 1024;

/// Whether `hash`'s parameters are below OWASP's minimum recommendations
/// ([`MIN_MEMORY_KIB`], [`MIN_MEMORY_TIMES_PASSES_KIB`]); unreadable
/// parameters count as weak.
pub(super) fn is_weak(hash: &PasswordHashString) -> bool {
    Params::try_from(&hash.password_hash()).map_or(true, |p| {
        p.m_cost() < MIN_MEMORY_KIB
            || u64::from(p.m_cost()) * u64::from(p.t_cost()) < MIN_MEMORY_TIMES_PASSES_KIB
    })
}

/// Returns the hash of a random password with `like`'s parameters, for
/// checking unknown logins against, so they cost as much as a known one.
///
/// # Errors
///
/// `like`'s parameters are unusable, or hashing fails.
pub(super) fn dummy_like(like: &PasswordHashString) -> Result<PasswordHashString> {
    let params = Params::try_from(&like.password_hash())
        .map_err(|e| anyhow!("unusable argon2 parameters: {e}"))?;
    let random_password = SaltString::generate(&mut OsRng);
    let dummy = hash_with(
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        random_password.as_str(),
    )?;
    PasswordHashString::new(&dummy).map_err(|e| anyhow!("dummy hash unparseable: {e}"))
}

/// Hash `password` with the cheapest argon2id parameters (8 KiB, 1 pass),
/// so tests stay fast. Verification uses each hash's own parameters, so
/// these work everywhere a real hash does.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn test_hash(password: &str) -> String {
    let params = Params::new(8, 1, 1, None).expect("valid test parameters");
    hash_with(
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        password,
    )
    .expect("test hash")
}
