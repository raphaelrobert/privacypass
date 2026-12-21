//! # Publicly Verifiable Tokens

use std::fmt::Debug;

use blind_rsa_signatures::reexports::rsa::traits::PublicKeyParts;
use blind_rsa_signatures::{Deterministic, PSS, Sha384};
use hybrid_array::{Array, ArraySize};
use sha2::{Digest, Sha256};
use typenum::{U256, U512, Unsigned};

use blind_rsa_signatures::Error as BlindRsaError;

use crate::{
    TokenKeyId, TokenType, TruncatedTokenKeyId, auth::authorize::Token, truncate_token_key_id,
};

pub mod request;
pub mod response;
pub mod server;

#[cfg(feature = "kat")]
pub mod det_rng;

pub use request::*;
pub use response::*;

/// Parameters of a publicly verifiable token type.
///
/// Every token type uses RSABSSA-SHA384-PSS-Deterministic. The token types
/// differ in the size of the RSA modulus.
pub trait PublicCipherSuite: Debug + Clone + PartialEq + Send + Sync {
    /// Token type of the issuance protocol.
    const TOKEN_TYPE: TokenType;
    /// Token type of the public metadata issuance protocol, if one is
    /// defined for this modulus size.
    const METADATA_TOKEN_TYPE: Option<TokenType>;
    /// Length of the RSA modulus in bytes. Blinded messages, blind
    /// signatures and authenticators have the same length.
    ///
    /// The derived `PartialEq` of requests and responses needs the
    /// `PartialEq` bound to apply in generic code.
    type Nk: ArraySize + PartialEq;
}

/// Blind RSA with a 2048-bit modulus (token type 0x0002) as specified in
/// [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html#section-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindRsa2048;

impl PublicCipherSuite for BlindRsa2048 {
    const TOKEN_TYPE: TokenType = TokenType::PublicRsa2048;
    const METADATA_TOKEN_TYPE: Option<TokenType> = Some(TokenType::PublicMetadata);
    type Nk = U256;
}

/// Blind RSA with a 4096-bit modulus (token type 0x0006) as specified in
/// [draft-meunier-privacypass-blindrsa-4096](https://www.ietf.org/archive/id/draft-meunier-privacypass-blindrsa-4096-00.html).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindRsa4096;

impl PublicCipherSuite for BlindRsa4096 {
    const TOKEN_TYPE: TokenType = TokenType::PublicRsa4096;
    const METADATA_TOKEN_TYPE: Option<TokenType> = None;
    type Nk = U512;
}

/// Publicly Verifiable Token alias
pub type PublicToken<V> = Token<<V as PublicCipherSuite>::Nk>;
/// Publicly Verifiable Token public key type alias (SHA-384, PSS, Deterministic).
pub type PublicKey = blind_rsa_signatures::PublicKey<Sha384, PSS, Deterministic>;

use self::server::serialize_public_key;

/// Converts a public key to a truncated token key ID.
///
/// # Errors
/// Returns an error if the public key cannot be serialized.
pub fn public_key_to_truncated_token_key_id(
    public_key: &PublicKey,
) -> Result<TruncatedTokenKeyId, BlindRsaError> {
    Ok(truncate_token_key_id(&public_key_to_token_key_id(
        public_key,
    )?))
}

fn public_key_to_token_key_id(public_key: &PublicKey) -> Result<TokenKeyId, BlindRsaError> {
    let public_key = serialize_public_key(public_key)?;

    Ok(Sha256::digest(public_key).into())
}

/// Returns the RSA modulus size in bits for a cipher suite.
fn modulus_bits<V: PublicCipherSuite>() -> usize {
    V::Nk::USIZE * 8
}

/// Returns the length of the RSA modulus of a public key in bits.
///
/// We compare bits instead of bytes. A 4095-bit modulus has the same byte
/// length as a 4096-bit modulus but does not match the token type.
fn key_modulus_bits(public_key: &PublicKey) -> usize {
    public_key.as_ref().n().bit_width() as usize
}

/// Copies a modulus-sized RSA value into an array of length `Nk`.
///
/// The RSA library pads its outputs to the modulus length. A different
/// length means the key does not match the cipher suite. We report that as
/// the error the RSA library uses for unsupported key sizes.
fn to_nk_array<V: PublicCipherSuite>(bytes: &[u8]) -> Result<Array<u8, V::Nk>, BlindRsaError> {
    Array::try_from(bytes).map_err(|_| BlindRsaError::UnsupportedParameters)
}
