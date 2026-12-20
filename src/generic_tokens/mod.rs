//! # Generic Tokens

use p384::NistP384;
use voprf::Ristretto255;

use crate::{
    ChallengeDigest, TokenType,
    public_tokens::{BlindRsa2048, BlindRsa4096, PublicToken},
};

pub mod request;
pub mod response;
pub mod server;

pub use request::*;
pub use response::*;

/// Generic token
#[derive(Debug)]
pub enum GenericToken {
    /// Private p384 token
    PrivateP384(Box<crate::private_tokens::PrivateToken<NistP384>>),
    /// Public token with a 2048-bit RSA modulus
    PublicRsa2048(Box<PublicToken<BlindRsa2048>>),
    /// Private ristretto255 token
    PrivateRistretto255(Box<crate::private_tokens::PrivateToken<Ristretto255>>),
    /// Public token with a 4096-bit RSA modulus
    PublicRsa4096(Box<PublicToken<BlindRsa4096>>),
}

impl GenericToken {
    /// Get the token type
    pub fn token_type(&self) -> TokenType {
        match self {
            GenericToken::PrivateP384(_) => TokenType::PrivateP384,
            GenericToken::PublicRsa2048(_) => TokenType::PublicRsa2048,
            GenericToken::PrivateRistretto255(_) => TokenType::PrivateRistretto255,
            GenericToken::PublicRsa4096(_) => TokenType::PublicRsa4096,
        }
    }

    /// Get the challenge
    pub fn challenge_digest(&self) -> &ChallengeDigest {
        match self {
            GenericToken::PrivateP384(token) => token.challenge_digest(),
            GenericToken::PublicRsa2048(token) => token.challenge_digest(),
            GenericToken::PrivateRistretto255(token) => token.challenge_digest(),
            GenericToken::PublicRsa4096(token) => token.challenge_digest(),
        }
    }
}

impl GenericToken {
    pub(crate) fn from_private_p384(tok: crate::private_tokens::PrivateToken<NistP384>) -> Self {
        GenericToken::PrivateP384(Box::new(tok))
    }
    pub(crate) fn from_public_rsa2048(tok: PublicToken<BlindRsa2048>) -> Self {
        GenericToken::PublicRsa2048(Box::new(tok))
    }
    pub(crate) fn from_private_ristretto(
        tok: crate::private_tokens::PrivateToken<Ristretto255>,
    ) -> Self {
        GenericToken::PrivateRistretto255(Box::new(tok))
    }
    pub(crate) fn from_public_rsa4096(tok: PublicToken<BlindRsa4096>) -> Self {
        GenericToken::PublicRsa4096(Box::new(tok))
    }
}
