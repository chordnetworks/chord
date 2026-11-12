//! What an enrollment token looks like, and how it is stored without being
//! kept.
//!
//! ```text
//! chord_et_3f9a1c07_9b2e…64 hex characters…d41c
//!          └ lookup ┘ └──────── secret ────────┘
//! ```
//!
//! The lookup part finds the record; it is not secret and is stored as it
//! is. The whole token is stored only as a SHA-256 digest, so the database
//! holds nothing that could be used to enroll: someone who copies it learns
//! which connectors have outstanding tokens, and nothing more.
//!
//! The secret is 32 random bytes. A token is short-lived and single-use, and
//! 256 bits is far more than either needs, which is the point: guessing is not
//! a strategy, so the only attacks left are stealing a token and racing its
//! owner to use it.

use boring::error::ErrorStack;
use chord_common::enrollment::EnrollmentToken;

const TOKEN_PREFIX: &str = "chord_et_";
const LOOKUP_BYTES: usize = 4;
const SECRET_BYTES: usize = 32;

/// A freshly generated token, with the two values that are stored for it.
#[derive(Debug)]
pub struct NewToken {
    /// Shown to the operator once, then forgotten.
    pub token: EnrollmentToken,
    pub lookup: String,
    pub digest: [u8; 32],
}

/// Generates a new token from the operating system's random source.
pub fn generate() -> Result<NewToken, ErrorStack> {
    let mut lookup = [0_u8; LOOKUP_BYTES];
    let mut secret = [0_u8; SECRET_BYTES];
    boring::rand::rand_bytes(&mut lookup)?;
    boring::rand::rand_bytes(&mut secret)?;

    let lookup = hex(&lookup);
    let token = EnrollmentToken::new(format!("{TOKEN_PREFIX}{lookup}_{}", hex(&secret)));
    let digest = digest(&token);
    Ok(NewToken {
        token,
        lookup,
        digest,
    })
}

/// The lookup part of a presented token, or `None` if it is not shaped like
/// one of ours. The token comes from an anonymous caller, so this only
/// slices and never panics.
pub fn lookup_of(token: &EnrollmentToken) -> Option<&str> {
    let (lookup, secret) = token.expose().strip_prefix(TOKEN_PREFIX)?.split_once('_')?;
    let well_formed = lookup.len() == LOOKUP_BYTES * 2
        && secret.len() == SECRET_BYTES * 2
        && lookup
            .bytes()
            .chain(secret.bytes())
            .all(|b| b.is_ascii_hexdigit());
    well_formed.then_some(lookup)
}

/// The digest a token is stored as.
pub fn digest(token: &EnrollmentToken) -> [u8; 32] {
    boring::sha::sha256(token.expose().as_bytes())
}

/// Compares a stored digest with a presented one in constant time, so the
/// time a refusal takes says nothing about how close the guess was.
pub fn digests_match(stored: &[u8], presented: &[u8; 32]) -> bool {
    stored.len() == presented.len() && boring::memcmp::eq(stored, presented)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_token_can_be_found_and_matched() {
        let new = generate().unwrap();
        assert_eq!(lookup_of(&new.token), Some(new.lookup.as_str()));
        assert!(digests_match(&new.digest, &digest(&new.token)));
    }

    #[test]
    fn two_tokens_are_never_the_same() {
        assert_ne!(generate().unwrap().token, generate().unwrap().token);
    }

    #[test]
    fn a_different_token_does_not_match() {
        let first = generate().unwrap();
        let second = generate().unwrap();
        assert!(!digests_match(&first.digest, &digest(&second.token)));
    }

    #[test]
    fn malformed_tokens_have_no_lookup() {
        for token in [
            "",
            "chord_et_",
            "chord_et_zzzzzzzz_00",
            "nope_3f9a1c07_00",
            "chord_et_3f9a1c07",
            "chord_et_3f9a1c07_ünïcödé",
        ] {
            assert_eq!(lookup_of(&EnrollmentToken::new(token)), None, "{token:?}");
        }
    }
}
