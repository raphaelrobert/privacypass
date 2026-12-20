//! Response implementation of the Publicly Verifiable Token protocol.

use std::io::{Read, Write};

use blind_rsa_signatures::BlindSignature;
use hybrid_array::Array;
use log::warn;
use tls_codec::{Deserialize, Serialize, Size};
use typenum::Unsigned;

use crate::{auth::authorize::Token, common::errors::IssueTokenError};

use super::{PublicCipherSuite, PublicToken, TokenState, request::TokenStateInner, to_nk_array};

/// Token response as specified in the spec:
///
/// ```c
/// struct {
///     uint8_t blind_sig[Nk];
///  } TokenResponse;
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct TokenResponse<V: PublicCipherSuite> {
    pub(crate) blind_sig: Array<u8, V::Nk>,
}

impl<V: PublicCipherSuite> Size for TokenResponse<V> {
    fn tls_serialized_len(&self) -> usize {
        V::Nk::USIZE
    }
}

impl<V: PublicCipherSuite> Serialize for TokenResponse<V> {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        writer.write_all(&self.blind_sig)?;
        Ok(self.blind_sig.len())
    }
}

impl<V: PublicCipherSuite> Deserialize for TokenResponse<V> {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let mut blind_sig = Array::<u8, V::Nk>::default();
        bytes.read_exact(&mut blind_sig)?;
        Ok(Self { blind_sig })
    }
}

impl<V: PublicCipherSuite> TokenResponse<V> {
    /// Issue a token.
    ///
    /// # Errors
    /// Returns an error if the token response is invalid.
    pub fn issue_token(
        self,
        token_state: &TokenState<V>,
    ) -> Result<PublicToken<V>, IssueTokenError> {
        // authenticator = rsabssa_finalize(pkI, nonce, blind_sig, blind_inv)
        let blind_sig = BlindSignature(self.blind_sig.to_vec());

        let (token_input, signature) = match &token_state.inner {
            TokenStateInner::Public {
                token_input,
                blinding_result,
                public_key,
            } => (
                token_input,
                public_key.finalize(&blind_sig, blinding_result, token_input.serialize()),
            ),
            TokenStateInner::PublicMetadata {
                token_input,
                blinding_result,
                metadata,
                public_key,
            } => (
                token_input,
                public_key.finalize(
                    &blind_sig,
                    blinding_result,
                    token_input.serialize(),
                    Some(metadata),
                ),
            ),
        };

        let finalization_failed = |source| IssueTokenError::SignatureFinalizationFailed {
            token_type: token_input.token_type,
            source,
        };
        let signature = signature
            .inspect_err(|e| warn!(error:% = e; "Failed to finalize blind signature"))
            .map_err(finalization_failed)?;
        let authenticator = to_nk_array::<V>(&signature).map_err(finalization_failed)?;

        Ok(Token::new(
            token_input.token_type,
            token_input.nonce,
            token_input.challenge_digest,
            token_input.token_key_id,
            authenticator,
        ))
    }
}
