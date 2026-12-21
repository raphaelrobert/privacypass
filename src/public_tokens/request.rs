//! Request implementation of the Publicly Verifiable Token protocol.

use std::io::{Read, Write};
use std::marker::PhantomData;

use blind_rsa_signatures::reexports::rand::CryptoRng;
use blind_rsa_signatures::{BlindingResult, pbrsa::PartiallyBlindPublicKey};
use hybrid_array::Array;
use log::warn;
use tls_codec::{Deserialize, Serialize, Size};
use typenum::Unsigned;

use crate::common::extensions::Extensions;
use crate::public_tokens::server::PbrsaPublicKey;
use crate::{
    Nonce, TokenInput, TokenType, auth::authenticate::TokenChallenge,
    common::errors::IssueTokenRequestError, truncate_token_key_id,
};

use super::{
    BlindRsa2048, BlindRsaError, PublicCipherSuite, PublicKey, key_modulus_bits, modulus_bits,
    public_key_to_token_key_id, to_nk_array,
};

/// State that is kept between the token requests and token responses.
#[derive(Debug)]
pub struct TokenState<V: PublicCipherSuite> {
    pub(super) inner: TokenStateInner,
    _marker: PhantomData<V>,
}

#[derive(Debug)]
pub(super) enum TokenStateInner {
    Public {
        token_input: TokenInput,
        blinding_result: BlindingResult,
        public_key: PublicKey,
    },
    PublicMetadata {
        token_input: TokenInput,
        blinding_result: BlindingResult,
        metadata: Vec<u8>,
        public_key: PbrsaPublicKey,
    },
}

/// Token request as specified in the spec:
///
/// ```c
/// struct {
///     uint16_t token_type = 0x0002; /* 0x0006 for 4096-bit keys */
///     uint8_t truncated_token_key_id;
///     uint8_t blinded_msg[Nk];
///  } TokenRequest;
/// ```
///
/// or, if created with extensions:
/// ```c
/// struct {
///     TokenRequest request;
///     Extensions extensions;
/// } ExtendedTokenRequest;
/// ```
/// As specified in
/// [`draft-ietf-privacypass-public-metadata-issuance-03 §6.1`](https://www.ietf.org/archive/id/draft-ietf-privacypass-public-metadata-issuance-03.html#section-6.1).
#[derive(Debug, Clone, PartialEq)]
pub struct TokenRequest<V: PublicCipherSuite> {
    pub(crate) token_type: TokenType,
    pub(crate) truncated_token_key_id: u8,
    pub(crate) blinded_msg: Array<u8, V::Nk>,
    pub(crate) extensions: Option<Extensions>,
}

impl<V: PublicCipherSuite> TokenRequest<V> {
    /// Get the extensions associated with this request, if any.
    ///
    /// This is useful for validating the extensions before signing, e.g. for checking an
    /// expiration date etc.
    pub fn extensions(&self) -> Option<&Extensions> {
        self.extensions.as_ref()
    }
}

// We have to implement these manually in order to avoid having the Option<T> serialization byte
impl<V: PublicCipherSuite> Size for TokenRequest<V> {
    fn tls_serialized_len(&self) -> usize {
        self.token_type.tls_serialized_len()
            + self.truncated_token_key_id.tls_serialized_len()
            + V::Nk::USIZE
            + match &self.extensions {
                Some(e) => e.tls_serialized_len(),
                None => 0,
            }
    }
}

impl<V: PublicCipherSuite> Serialize for TokenRequest<V> {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        let mut written = 0;
        written += self.token_type.tls_serialize(writer)?;
        written += self.truncated_token_key_id.tls_serialize(writer)?;
        writer.write_all(&self.blinded_msg)?;
        written += self.blinded_msg.len();
        if let Some(extensions) = &self.extensions {
            written += extensions.tls_serialize(writer)?;
        }

        Ok(written)
    }
}

impl<V: PublicCipherSuite> Deserialize for TokenRequest<V> {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let token_type = TokenType::tls_deserialize(bytes)?;
        let truncated_token_key_id = u8::tls_deserialize(bytes)?;
        let mut blinded_msg = Array::<u8, V::Nk>::default();
        bytes.read_exact(&mut blinded_msg)?;

        // Only the public metadata token type has extensions on the wire. We
        // never read extensions for a suite without one. The issuer then
        // rejects the request because of its token type.
        let extensions = if V::METADATA_TOKEN_TYPE == Some(token_type) {
            Some(Extensions::tls_deserialize(bytes)?)
        } else {
            None
        };

        Ok(Self {
            token_type,
            truncated_token_key_id,
            blinded_msg,
            extensions,
        })
    }
}

impl<V: PublicCipherSuite> TokenRequest<V> {
    /// Issue a new token request.
    ///
    /// # Errors
    /// Returns an error if the challenge is invalid, if the RSA modulus of
    /// the public key does not match the token type, or if blinding fails.
    pub fn new<R: CryptoRng>(
        rng: &mut R,
        public_key: PublicKey,
        challenge: &TokenChallenge,
    ) -> Result<(Self, TokenState<V>), IssueTokenRequestError> {
        check_challenge_token_type(challenge, V::TOKEN_TYPE)?;
        check_key_size::<V>(&public_key)?;
        let token_input = new_token_input(rng, V::TOKEN_TYPE, &public_key, challenge)?;

        // blinded_msg, blind_inv = rsabssa_blind(pkI, token_input)
        let blinding_result = public_key
            .blind(rng, token_input.serialize())
            .inspect_err(|e| warn!(error:% = e; "Failed to blind token input"))
            .map_err(blinding_error)?;
        let blinded_msg =
            to_nk_array::<V>(&blinding_result.blind_message).map_err(blinding_error)?;

        let token_request = Self {
            token_type: V::TOKEN_TYPE,
            truncated_token_key_id: truncate_token_key_id(&token_input.token_key_id),
            blinded_msg,
            extensions: None,
        };
        let token_state = TokenState {
            inner: TokenStateInner::Public {
                token_input,
                blinding_result,
                public_key,
            },
            _marker: PhantomData,
        };

        Ok((token_request, token_state))
    }
}

impl TokenRequest<BlindRsa2048> {
    /// Issue a new token request using the given extensions
    ///
    /// # Errors
    /// Returns an error if the challenge is invalid, if the RSA modulus of
    /// the public key does not match the token type, or if blinding the token
    /// input fails.
    pub fn new_with_extensions<R: CryptoRng>(
        rng: &mut R,
        public_key: PublicKey,
        challenge: &TokenChallenge,
        extensions: Extensions,
    ) -> Result<(Self, TokenState<BlindRsa2048>), IssueTokenRequestError> {
        check_challenge_token_type(challenge, TokenType::PublicMetadata)?;
        check_key_size::<BlindRsa2048>(&public_key)?;
        let token_input = new_token_input(rng, TokenType::PublicMetadata, &public_key, challenge)?;

        let metadata = extensions
            .tls_serialize_detached()
            .inspect_err(|e| warn!(error:% = e; "Failed to serialize extensions"))
            .map_err(|source| IssueTokenRequestError::ExtensionSerializationError { source })?;

        let pbrsa_pk: PbrsaPublicKey = PartiallyBlindPublicKey::new(public_key.as_ref().clone());
        let derived_pk = pbrsa_pk
            .derive_public_key_for_metadata(&metadata)
            .inspect_err(|e| warn!(error:% = e; "Failed to derive metadata public key"))
            .map_err(blinding_error)?;

        let blinding_result = derived_pk
            .blind(rng, token_input.serialize(), Some(&metadata))
            .inspect_err(|e| warn!(error:% = e; "Failed to blind token input"))
            .map_err(blinding_error)?;
        let blinded_msg =
            to_nk_array::<BlindRsa2048>(&blinding_result.blind_message).map_err(blinding_error)?;

        let token_request = Self {
            token_type: TokenType::PublicMetadata,
            truncated_token_key_id: truncate_token_key_id(&token_input.token_key_id),
            blinded_msg,
            extensions: Some(extensions),
        };
        let token_state = TokenState {
            inner: TokenStateInner::PublicMetadata {
                token_input,
                blinding_result,
                metadata,
                public_key: derived_pk,
            },
            _marker: PhantomData,
        };

        Ok((token_request, token_state))
    }
}

fn blinding_error(source: BlindRsaError) -> IssueTokenRequestError {
    IssueTokenRequestError::BlindingError {
        source: source.into(),
    }
}

fn check_challenge_token_type(
    challenge: &TokenChallenge,
    expected: TokenType,
) -> Result<(), IssueTokenRequestError> {
    if challenge.token_type() != expected {
        return Err(IssueTokenRequestError::InvalidTokenType {
            expected,
            found: challenge.token_type(),
        });
    }
    Ok(())
}

fn check_key_size<V: PublicCipherSuite>(
    public_key: &PublicKey,
) -> Result<(), IssueTokenRequestError> {
    let expected = modulus_bits::<V>();
    let found = key_modulus_bits(public_key);
    if found != expected {
        return Err(IssueTokenRequestError::KeySizeMismatch { expected, found });
    }
    Ok(())
}

/// Draws the nonce and builds the token input.
///
/// The nonce is the first value drawn from `rng`. Deterministic test vectors
/// rely on this order.
fn new_token_input<R: CryptoRng>(
    rng: &mut R,
    token_type: TokenType,
    public_key: &PublicKey,
    challenge: &TokenChallenge,
) -> Result<TokenInput, IssueTokenRequestError> {
    let mut nonce: Nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);

    let challenge_digest = challenge
        .digest()
        .inspect_err(|e| warn!(error:% = e; "Failed to create challenge digest"))
        .map_err(|source| IssueTokenRequestError::InvalidTokenChallenge { source })?;

    let token_key_id = public_key_to_token_key_id(public_key).map_err(blinding_error)?;

    // token_input = concat(token_type, nonce, challenge_digest, token_key_id)
    Ok(TokenInput::new(
        token_type,
        nonce,
        challenge_digest,
        token_key_id,
    ))
}
