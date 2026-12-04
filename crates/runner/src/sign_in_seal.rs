use std::fmt;

use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::error::Unspecified;
use ring::{aead, hkdf, rand};
use zeroize::Zeroizing;

const PUBLIC_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAX_SEALED_LEN: usize = 2048;
const MAX_CODE_LEN: usize = MAX_SEALED_LEN - PUBLIC_KEY_LEN - TAG_LEN;
const MIN_SEALED_LEN: usize = PUBLIC_KEY_LEN + TAG_LEN + 1;
const INFO_LABEL: &[u8] = b"useful.runner-sign-in.code.v1";
// A fresh sender ephemeral key derives a different AES key for each seal.
const NONCE: [u8; aead::NONCE_LEN] = [0; aead::NONCE_LEN];

/// An in-memory private key for one runner sign-in session.
pub struct RunnerKey {
    private: EphemeralPrivateKey,
    public: [u8; PUBLIC_KEY_LEN],
}

/// Failure to generate a sign-in key pair or seal a code.
#[derive(Debug, PartialEq)]
pub enum SealFailure {
    Length,
    KeyGeneration(Unspecified),
    KeyAgreement(Unspecified),
    Encryption(Unspecified),
}

impl fmt::Display for SealFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "sign-in code length is outside the accepted bounds",
            Self::KeyGeneration(_) => "generate sign-in key pair",
            Self::KeyAgreement(_) => "agree on sign-in encryption key",
            Self::Encryption(_) => "seal sign-in code",
        })
    }
}

impl std::error::Error for SealFailure {}

/// Failure to authenticate and open a sealed sign-in code.
#[derive(Debug, PartialEq)]
pub enum OpenFailure {
    Length,
    KeyAgreement(Unspecified),
    Authentication(Unspecified),
}

impl fmt::Display for OpenFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "sealed sign-in code length is outside the accepted bounds",
            Self::KeyAgreement(_) => "agree on sign-in decryption key",
            Self::Authentication(_) => "authenticate sealed sign-in code",
        })
    }
}

impl std::error::Error for OpenFailure {}

impl RunnerKey {
    /// Generates a private key and its X25519 public key.
    pub fn generate() -> Result<(Self, [u8; PUBLIC_KEY_LEN]), SealFailure> {
        let (private, public) = generate_key_pair()?;
        Ok((Self { private, public }, public))
    }

    /// Consumes the runner key to authenticate and open a code for this session.
    pub fn open(self, session_id: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, OpenFailure> {
        if !(MIN_SEALED_LEN..=MAX_SEALED_LEN).contains(&sealed.len()) {
            return Err(OpenFailure::Length);
        }

        let (ephemeral_public, ciphertext) = sealed.split_at(PUBLIC_KEY_LEN);
        let key = session_key(
            self.private,
            ephemeral_public,
            ephemeral_public,
            &self.public,
            session_id,
        )
        .map_err(OpenFailure::KeyAgreement)?;
        let mut code = Zeroizing::new(ciphertext.to_vec());
        let plaintext_len = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(NONCE),
                aead::Aad::from(session_id.as_bytes()),
                &mut code,
            )
            .map_err(OpenFailure::Authentication)?
            .len();
        code.truncate(plaintext_len);
        Ok(code)
    }
}

/// Seals a code for a runner and session as an ephemeral public key, ciphertext and tag.
pub fn seal(
    runner_public: &[u8; PUBLIC_KEY_LEN],
    session_id: &str,
    code: &[u8],
) -> Result<Vec<u8>, SealFailure> {
    if !(1..=MAX_CODE_LEN).contains(&code.len()) {
        return Err(SealFailure::Length);
    }

    let (private, ephemeral_public) = generate_key_pair()?;
    let key = session_key(
        private,
        runner_public,
        &ephemeral_public,
        runner_public,
        session_id,
    )
    .map_err(SealFailure::KeyAgreement)?;
    let mut sealed = Zeroizing::new(Vec::with_capacity(PUBLIC_KEY_LEN + code.len() + TAG_LEN));
    sealed.extend_from_slice(&ephemeral_public);
    sealed.extend_from_slice(code);
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(NONCE),
            aead::Aad::from(session_id.as_bytes()),
            &mut sealed[PUBLIC_KEY_LEN..],
        )
        .map_err(SealFailure::Encryption)?;
    sealed.extend_from_slice(tag.as_ref());
    Ok(std::mem::take(&mut *sealed))
}

fn generate_key_pair() -> Result<(EphemeralPrivateKey, [u8; PUBLIC_KEY_LEN]), SealFailure> {
    let private = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
        .map_err(SealFailure::KeyGeneration)?;
    let public = private
        .compute_public_key()
        .map_err(SealFailure::KeyGeneration)?;
    let public_bytes = public
        .as_ref()
        .try_into()
        .map_err(|_| SealFailure::KeyGeneration(Unspecified))?;
    Ok((private, public_bytes))
}

fn session_key(
    private: EphemeralPrivateKey,
    peer_public: &[u8],
    ephemeral_public: &[u8],
    runner_public: &[u8; PUBLIC_KEY_LEN],
    session_id: &str,
) -> Result<aead::LessSafeKey, Unspecified> {
    let mut public_keys = [0; PUBLIC_KEY_LEN * 2];
    public_keys[..PUBLIC_KEY_LEN].copy_from_slice(ephemeral_public);
    public_keys[PUBLIC_KEY_LEN..].copy_from_slice(runner_public);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &public_keys);
    let info = [INFO_LABEL, session_id.as_bytes()];
    let peer = UnparsedPublicKey::new(&X25519, peer_public);
    agreement::agree_ephemeral(private, &peer, |shared_secret| {
        let extracted = salt.extract(shared_secret);
        let expanded = extracted.expand(&info, &aead::AES_256_GCM)?;
        Ok(aead::LessSafeKey::new(expanded.into()))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_ID: &str = "sign-in-session";
    const CODE: &[u8] = b"provider-code\x00\xff";

    #[test]
    fn round_trip_preserves_code_bytes_at_both_length_limits() {
        for code in [&b"x"[..], CODE, &[b'x'; 2000][..]] {
            let (key, public) = RunnerKey::generate().unwrap();
            let sealed = seal(&public, SESSION_ID, code).unwrap();
            assert_eq!(sealed.len(), code.len() + 48);
            assert_eq!(key.open(SESSION_ID, &sealed).unwrap().as_slice(), code);
        }
    }

    #[test]
    fn changing_any_byte_in_the_sealed_value_refuses_to_open() {
        for index in 0..CODE.len() + 48 {
            let (key, public) = RunnerKey::generate().unwrap();
            let mut sealed = seal(&public, SESSION_ID, CODE).unwrap();
            sealed[index] ^= 0x80;
            assert!(
                matches!(
                    key.open(SESSION_ID, &sealed),
                    Err(OpenFailure::KeyAgreement(_) | OpenFailure::Authentication(_))
                ),
                "modified byte {index} was not rejected"
            );
        }
    }

    #[test]
    fn opening_under_another_session_or_runner_key_fails() {
        let (key, public) = RunnerKey::generate().unwrap();
        let sealed = seal(&public, SESSION_ID, CODE).unwrap();
        assert_eq!(
            key.open("another-session", &sealed).unwrap_err(),
            OpenFailure::Authentication(Unspecified)
        );

        let (other_key, _) = RunnerKey::generate().unwrap();
        assert_eq!(
            other_key.open(SESSION_ID, &sealed).unwrap_err(),
            OpenFailure::Authentication(Unspecified)
        );
    }

    #[test]
    fn invalid_sealed_lengths_are_refused_before_key_agreement() {
        // All-zero public keys would fail X25519 key agreement if reached.
        for sealed in [&[0; 48][..], &[0; 2049][..]] {
            let (key, _) = RunnerKey::generate().unwrap();
            assert_eq!(
                key.open(SESSION_ID, sealed).unwrap_err(),
                OpenFailure::Length
            );
        }
    }

    #[test]
    fn sealing_the_same_code_uses_a_fresh_ephemeral_key() {
        let (_, public) = RunnerKey::generate().unwrap();
        let first = seal(&public, SESSION_ID, CODE).unwrap();
        let second = seal(&public, SESSION_ID, CODE).unwrap();
        assert_ne!(&first[..32], &second[..32]);
    }

    #[test]
    fn sealing_refuses_an_invalid_peer_key_and_out_of_bounds_codes() {
        assert_eq!(
            seal(&[0; 32], SESSION_ID, CODE),
            Err(SealFailure::KeyAgreement(Unspecified))
        );
        let (_, public) = RunnerKey::generate().unwrap();
        for code in [&[][..], &[b'x'; 2001][..]] {
            assert_eq!(seal(&public, SESSION_ID, code), Err(SealFailure::Length));
        }
    }
}
