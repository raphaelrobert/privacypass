//! Server-side implementation of Publicly Verifiable Token protocol.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{PoisonError, RwLock};

use async_trait::async_trait;
use blind_rsa_signatures::pbrsa::{
    PartiallyBlindKeyPair, PartiallyBlindPublicKey, PartiallyBlindSecretKey,
};
use blind_rsa_signatures::reexports::rand::CryptoRng;
use blind_rsa_signatures::{
    Deterministic, KeyPair as GenericKeyPair, PSS, PublicKey as GenericPublicKey, SecretKey,
    Sha384, Signature,
};
use hybrid_array::ArraySize;
use log::{debug, warn};
use tls_codec::Serialize;

type KeyPair = GenericKeyPair<Sha384, PSS, Deterministic>;
type PublicKey = GenericPublicKey<Sha384, PSS, Deterministic>;

pub(crate) type PbrsaKeyPair = PartiallyBlindKeyPair<Sha384, PSS, Deterministic>;
pub(crate) type PbrsaPublicKey = PartiallyBlindPublicKey<Sha384, PSS, Deterministic>;

use crate::common::extensions::Extensions;
use crate::{
    COLLISION_AVOIDANCE_ATTEMPTS, NonceStore, TokenInput, TruncatedTokenKeyId,
    auth::authorize::Token,
    common::errors::{CreateKeypairError, IssueTokenResponseError, RedeemTokenError},
};
use crate::{TokenKeyId, TokenType};

use super::{
    BlindRsa2048, PublicCipherSuite, PublicToken, TokenRequest, TokenResponse, key_modulus_bits,
    modulus_bits, public_key_to_token_key_id, to_nk_array, truncate_token_key_id,
};

/// Key store for RSA issuer keys (public tokens).
///
/// The store requires interior mutability.
///
/// # Truncated key ID collision space
///
/// RFC 9578 mandates a single-byte `truncated_token_key_id` (256 possible
/// values). By the birthday bound, collision probability exceeds 50% at
/// ~20 active keys. Key creation retries a fixed number of times and then
/// fails with [`CollisionExhausted`]. Use [`remove`](Self::remove) to
/// reclaim slots when rotating keys.
///
/// [`CollisionExhausted`]: crate::common::errors::CreateKeypairError::CollisionExhausted
///
/// # Zeroization
///
/// RSA `KeyPair` does **not** implement `Zeroize` or `ZeroizeOnDrop`
/// (upstream `blind-rsa-signatures` gap). Implementors storing private keys
/// at rest should serialize into a `Zeroizing<Vec<u8>>` wrapper or
/// otherwise ensure that private key bytes are zeroized on drop.
#[async_trait]
pub trait IssuerKeyStore: Send + Sync {
    /// Inserts a keypair with a given `truncated_token_key_id` into the key
    /// store, only if it does not collide with an existing
    /// `truncated_token_key_id`.
    ///
    /// Returns `true` if the key was inserted, `false` if a collision occurred.
    async fn insert(&self, truncated_token_key_id: TruncatedTokenKeyId, server: KeyPair) -> bool;
    /// Returns a keypair with a given `truncated_token_key_id` from the key
    /// store.
    async fn get(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> Option<KeyPair>;
    /// Removes a keypair by its `truncated_token_key_id`, reclaiming the
    /// slot for future key creation.
    ///
    /// Returns `true` if a key was removed, `false` if the ID was not found.
    async fn remove(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> bool;
}

/// Key store for public keys used by origin servers to verify tokens.
///
/// The store requires interior mutability.
///
/// # Truncated key ID collision space
///
/// Multiple public keys may map to the same `truncated_token_key_id`.
/// [`get`](Self::get) returns all matching keys; the origin server tries
/// each during verification.
///
/// # Zeroization
///
/// `PublicKey` does not implement `Zeroize`, but public keys are not secret
/// material, so no zeroization is required.
#[async_trait]
pub trait OriginKeyStore {
    /// Inserts a public key with a given `truncated_token_key_id` into the
    /// key store.
    async fn insert(&self, truncated_token_key_id: TruncatedTokenKeyId, server: PublicKey);
    /// Returns all public keys with a given `truncated_token_key_id` from
    /// the key store.
    async fn get(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> Vec<PublicKey>;
    /// Removes all public keys for a given `truncated_token_key_id`.
    ///
    /// Returns `true` if any keys were removed, `false` if the ID was not
    /// found.
    async fn remove(&self, truncated_token_key_id: &TruncatedTokenKeyId) -> bool;
}

/// Serializes a public key into a DER-encoded SPKI document.
///
/// # Errors
/// Returns an error if the public key cannot be serialized.
pub fn serialize_public_key(
    public_key: &PublicKey,
) -> Result<Vec<u8>, blind_rsa_signatures::Error> {
    public_key.to_spki()
}

fn pbrsa_to_keypair(pbrsa: &PbrsaKeyPair) -> Result<KeyPair, blind_rsa_signatures::Error> {
    let sk_der = pbrsa.sk.to_der()?;
    let sk = SecretKey::from_der(&sk_der)?;
    let pk = sk.public_key()?;

    Ok(KeyPair { sk, pk })
}

fn keypair_to_pbrsa(keypair: &KeyPair) -> Result<PbrsaKeyPair, blind_rsa_signatures::Error> {
    let sk_der = keypair.sk.to_der()?;
    // validates that the keypair has safe primes, e.g. was generated as a PBRSA keypair
    let sk = PartiallyBlindSecretKey::from_der(&sk_der)?;
    let pk = sk.public_key()?;

    Ok(PbrsaKeyPair { sk, pk })
}

/// Server-side implementation of Publicly Verifiable Token protocol for
/// issuers.
///
/// The key store of an issuer server holds keys of one modulus size only.
/// We expect a separate key store per cipher suite. The 2048-bit suite uses
/// its store for both token types 0x0002 and 0xDA7A.
#[derive(Debug)]
pub struct IssuerServer<V: PublicCipherSuite> {
    /// Caches the validated PBRSA conversion so we don't re-validate on every token response.
    /// Keyed by the full key id so the map stays stable across rotation
    pbrsa_cache: RwLock<HashMap<TokenKeyId, PbrsaKeyPair>>,
    _marker: PhantomData<V>,
}

impl<V: PublicCipherSuite> Default for IssuerServer<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: PublicCipherSuite> IssuerServer<V> {
    /// Creates a new server.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pbrsa_cache: RwLock::new(HashMap::new()),
            _marker: PhantomData,
        }
    }

    /// Gets the PBRSA keypair associated with the given Blind-RSA keypair.
    ///
    /// The given keypair MUST have been generated as a PBRSA keypair,
    /// i.e. using safe primes (p and q where (p-1)/2 and (q-1)/2 are also prime)
    fn get_pbrsa_pair(
        &self,
        key_pair: &KeyPair,
    ) -> Result<PbrsaKeyPair, blind_rsa_signatures::Error> {
        let key_id = public_key_to_token_key_id(&key_pair.pk)?;

        if let Some(pbrsa) = self
            .pbrsa_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key_id)
        {
            Ok(pbrsa.clone())
        } else {
            let pbrsa = keypair_to_pbrsa(key_pair)?;
            self.pbrsa_cache
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key_id, pbrsa.clone());
            Ok(pbrsa)
        }
    }

    /// Creates a new keypair and inserts it into the key store.
    ///
    /// # Errors
    /// Returns an error if creating the keypair fails.
    pub async fn create_keypair<IKS: IssuerKeyStore, R: CryptoRng>(
        &self,
        rng: &mut R,
        key_store: &IKS,
    ) -> Result<PublicKey, CreateKeypairError> {
        for _ in 0..COLLISION_AVOIDANCE_ATTEMPTS {
            let key_pair = KeyPair::generate(rng, modulus_bits::<V>())
                .inspect_err(|e| debug!(error:% = e; "Failed to generate RSA keypair"))
                .map_err(|source| CreateKeypairError::KeyGenerationFailed { source })?;
            let truncated_token_key_id = truncate_token_key_id(
                &public_key_to_token_key_id(&key_pair.pk)
                    .map_err(|source| CreateKeypairError::KeySerializationFailed { source })?,
            );

            if key_store.get(&truncated_token_key_id).await.is_some() {
                continue;
            }

            let public_key = key_pair.pk.clone();

            if key_store.insert(truncated_token_key_id, key_pair).await {
                return Ok(public_key);
            }
        }
        Err(CreateKeypairError::CollisionExhausted)
    }

    /// Issues a new token response.
    ///
    /// Note that this method does not validate the extensions provided in the token request. If
    /// such validation is required (for example, validating that the provided extension types are
    /// allowed by this issuer), issuers are expected to perform this validation before calling
    /// this method.
    /// Validation can be done by inspecting the extensions from the token request.
    ///
    /// # Errors
    /// Returns an error if the token request is invalid, or if token_type == PublicMetadata and the
    /// key is not PBRSA compatible.
    pub async fn issue_token_response<IKS: IssuerKeyStore>(
        &self,
        key_store: &IKS,
        token_request: TokenRequest<V>,
    ) -> Result<TokenResponse<V>, IssueTokenResponseError> {
        // The decoder reads extensions only for the metadata token type of
        // the suite. We check the same pairing here because the extensions
        // select the signing path below.
        let expected = match (&token_request.extensions, V::METADATA_TOKEN_TYPE) {
            (Some(_), Some(metadata_token_type)) => metadata_token_type,
            (None, Some(_) | None) => V::TOKEN_TYPE,
            (Some(_), None) => {
                return Err(IssueTokenResponseError::InvalidTokenType {
                    expected: V::TOKEN_TYPE,
                    found: token_request.token_type,
                });
            }
        };
        if token_request.token_type != expected {
            return Err(IssueTokenResponseError::InvalidTokenType {
                expected,
                found: token_request.token_type,
            });
        }

        let key_pair = key_store
            .get(&token_request.truncated_token_key_id)
            .await
            .ok_or(IssueTokenResponseError::KeyIdNotFound)?;

        let expected_bits = modulus_bits::<V>();
        let key_bits = key_modulus_bits(&key_pair.pk);
        if key_bits != expected_bits {
            return Err(IssueTokenResponseError::KeySizeMismatch {
                expected: expected_bits,
                found: key_bits,
            });
        }

        // blind_sig = rsabssa_blind_sign(skI, TokenRequest.blinded_msg)

        let blind_signature = match token_request.extensions {
            Some(extensions) => {
                let metadata = extensions
                    .tls_serialize_detached()
                    .inspect_err(|e| warn!(error:% = e; "Failed to serialize extensions"))
                    .map_err(
                        |source| IssueTokenResponseError::ExtensionSerializationError { source },
                    )?;

                let pbrsa = self
                    .get_pbrsa_pair(&key_pair)
                    .inspect_err(
                        |e| warn!(error:% = e; "Stored key not PBRSA compatible (no safe primes)"),
                    )
                    .map_err(|source| IssueTokenResponseError::KeyNotMetadataCapable { source })?;

                let derived_sk = pbrsa
                    .derive_secret_key_for_metadata(&metadata)
                    .inspect_err(|e| warn!(error:% = e; "Failed to derive augmented secret key"))
                    .map_err(|source| IssueTokenResponseError::BlindSignatureFailed { source })?;

                derived_sk
                    .blind_sign(token_request.blinded_msg)
                    .inspect_err(|e| warn!(error:% = e; "Failed to blind_sign token"))
                    .map_err(|source| IssueTokenResponseError::BlindSignatureFailed { source })?
            }
            None => key_pair
                .sk
                .blind_sign(token_request.blinded_msg)
                .inspect_err(|e| warn!(error:% = e; "Failed to blind_sign token"))
                .map_err(|source| IssueTokenResponseError::BlindSignatureFailed { source })?,
        };

        let blind_sig = to_nk_array::<V>(&blind_signature)
            .map_err(|source| IssueTokenResponseError::BlindSignatureFailed { source })?;

        Ok(TokenResponse { blind_sig })
    }

    /// Sets the given keypair.
    ///
    /// # Errors
    /// Returns an error if the public key cannot be serialized.
    #[cfg(feature = "kat")]
    pub async fn set_keypair<IKS: IssuerKeyStore>(
        &self,
        key_store: &IKS,
        key_pair: KeyPair,
    ) -> Result<(), CreateKeypairError> {
        let truncated_token_key_id = truncate_token_key_id(
            &public_key_to_token_key_id(&key_pair.pk)
                .map_err(|source| CreateKeypairError::KeySerializationFailed { source })?,
        );
        key_store.insert(truncated_token_key_id, key_pair).await;
        Ok(())
    }
}

impl IssuerServer<BlindRsa2048> {
    /// Creates a new partially-blinded keypair and inserts it into the key store.
    ///
    /// # Errors
    /// Returns an error if creating the keypair or converting it to plain RSA fails.
    pub async fn create_keypair_pbrsa<IKS: IssuerKeyStore, R: CryptoRng>(
        &self,
        rng: &mut R,
        key_store: &IKS,
    ) -> Result<PublicKey, CreateKeypairError> {
        for _ in 0..COLLISION_AVOIDANCE_ATTEMPTS {
            let pbrsa_key_pair = PbrsaKeyPair::generate(rng, modulus_bits::<BlindRsa2048>())
                .inspect_err(|e| debug!(error:% = e; "Failed to generate RSA keypair"))
                .map_err(|source| CreateKeypairError::KeyGenerationFailed { source })?;

            let key_pair = pbrsa_to_keypair(&pbrsa_key_pair)
                .inspect_err(|e| debug!(error:% = e; "Key Conversion Failed"))
                .map_err(|source| CreateKeypairError::KeyGenerationFailed { source })?;

            let token_key_id = public_key_to_token_key_id(&key_pair.pk)
                .map_err(|source| CreateKeypairError::KeySerializationFailed { source })?;

            let truncated_token_key_id = truncate_token_key_id(&token_key_id);

            if key_store.get(&truncated_token_key_id).await.is_some() {
                continue;
            }

            let public_key = key_pair.pk.clone();

            if key_store.insert(truncated_token_key_id, key_pair).await {
                self.pbrsa_cache
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(token_key_id, pbrsa_key_pair);

                return Ok(public_key);
            }
        }
        Err(CreateKeypairError::CollisionExhausted)
    }
}

/// Verifies a token without performing nonce validation
///
/// Useful for debug CLIs and configurations where nonce validation is separate from validating the
/// tokens themselves.
///
/// # Errors
/// Returns an error if the token is invalid.
pub fn verify_token<V: PublicCipherSuite>(
    public_key: &PublicKey,
    token: &PublicToken<V>,
) -> Result<(), RedeemTokenError> {
    validate_token_type(token.token_type(), V::TOKEN_TYPE)?;

    let signature = Signature(token.authenticator().to_vec());
    public_key
        .verify(&signature, None, token_input(token).serialize())
        .map_err(|e| {
            warn!(error:% = e; "Verify failed");
            RedeemTokenError::InvalidSignature {
                token_type: token.token_type(),
            }
        })
}

/// Verifies a token with public metadata without performing nonce validation
///
/// Useful for debug CLIs and configurations where nonce validation is separate from validating the
/// tokens themselves.
///
/// # Errors
/// Returns an error if the token is invalid.
pub fn verify_token_with_extensions(
    public_key: &PublicKey,
    token: &PublicToken<BlindRsa2048>,
    extensions: &Extensions,
) -> Result<(), RedeemTokenError> {
    validate_token_type(token.token_type(), TokenType::PublicMetadata)?;

    let metadata = extensions
        .tls_serialize_detached()
        .inspect_err(|e| warn!(error:% = e; "Extension serialization failed"))
        .map_err(|source| RedeemTokenError::ExtensionSerializationError { source })?;

    let signature = Signature(token.authenticator().to_vec());
    let invalid_signature = || RedeemTokenError::InvalidSignature {
        token_type: token.token_type(),
    };
    let derived = PbrsaPublicKey::new(public_key.as_ref().clone())
        .derive_public_key_for_metadata(&metadata)
        .map_err(|e| {
            warn!(error:% = e; "Key derivation failed");
            invalid_signature()
        })?;
    derived
        .verify(
            &signature,
            None,
            token_input(token).serialize(),
            Some(&metadata),
        )
        .map_err(|e| {
            warn!(error:% = e; "Verify failed");
            invalid_signature()
        })
}

fn token_input<Nk: ArraySize>(token: &Token<Nk>) -> TokenInput {
    TokenInput::new(
        token.token_type(),
        token.nonce(),
        *token.challenge_digest(),
        *token.token_key_id(),
    )
}

fn validate_token_type(found: TokenType, expected: TokenType) -> Result<(), RedeemTokenError> {
    if found != expected {
        return Err(RedeemTokenError::TokenTypeMismatch { expected, found });
    }
    Ok(())
}

/// Server-side implementation of Publicly Verifiable Token protocol for
/// origins.
#[derive(Debug)]
pub struct OriginServer<V: PublicCipherSuite> {
    _marker: PhantomData<V>,
}

impl<V: PublicCipherSuite> Default for OriginServer<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: PublicCipherSuite> OriginServer<V> {
    /// Creates a new server.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }

    /// Redeems a token.
    ///
    /// # Errors
    /// Returns an error if the token is invalid.
    pub async fn redeem_token<OKS: OriginKeyStore, NS: NonceStore>(
        &self,
        key_store: &OKS,
        nonce_store: &NS,
        token: PublicToken<V>,
    ) -> Result<(), RedeemTokenError> {
        redeem(
            key_store,
            nonce_store,
            &token,
            V::TOKEN_TYPE,
            |public_key| verify_token::<V>(public_key, &token).is_ok(),
        )
        .await
    }
}

impl OriginServer<BlindRsa2048> {
    /// Redeems a token using the given extensions.
    ///
    /// # Errors
    /// Returns an error if the token is invalid or deriving the key for the metadata fails.
    pub async fn redeem_token_with_extensions<OKS: OriginKeyStore, NS: NonceStore>(
        &self,
        key_store: &OKS,
        nonce_store: &NS,
        token: PublicToken<BlindRsa2048>,
        extensions: &Extensions,
    ) -> Result<(), RedeemTokenError> {
        redeem(
            key_store,
            nonce_store,
            &token,
            TokenType::PublicMetadata,
            |public_key| verify_token_with_extensions(public_key, &token, extensions).is_ok(),
        )
        .await
    }
}

/// Reserves the nonce of a token and accepts the token if `verify` accepts
/// one of the public keys for its truncated key ID.
///
/// We check the token type before reserving the nonce. A malformed token
/// then leaves the nonce store untouched.
async fn redeem<OKS: OriginKeyStore, NS: NonceStore, Nk: ArraySize>(
    key_store: &OKS,
    nonce_store: &NS,
    token: &Token<Nk>,
    expected_token_type: TokenType,
    verify: impl Fn(&PublicKey) -> bool,
) -> Result<(), RedeemTokenError> {
    validate_token_type(token.token_type(), expected_token_type)?;
    let nonce = token.nonce();

    if !nonce_store.reserve(&nonce).await {
        return Err(RedeemTokenError::DoubleSpending);
    }

    let crypto_result = async {
        let truncated_token_key_id = truncate_token_key_id(token.token_key_id());
        let public_keys = key_store.get(&truncated_token_key_id).await;
        if public_keys.is_empty() {
            return Err(RedeemTokenError::KeyIdNotFound);
        }

        if !public_keys.iter().any(verify) {
            return Err(RedeemTokenError::InvalidSignature {
                token_type: token.token_type(),
            });
        }
        Ok(())
    }
    .await;

    match crypto_result {
        Ok(()) => {
            nonce_store.commit(&nonce).await;
            Ok(())
        }
        Err(e) => {
            nonce_store.release(&nonce).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use hybrid_array::Array;

    use crate::TokenType;
    use crate::common::errors::IssueTokenResponseError;
    use crate::common::extensions::Extensions;
    use crate::public_tokens::{BlindRsa4096, TokenRequest, server::IssuerServer};
    use crate::test_utils::public_memory_store::IssuerMemoryKeyStore;

    /// A request with extensions never decodes for the 4096-bit suite. We
    /// build one by hand to check that the issuer refuses to sign it.
    #[tokio::test]
    async fn issuer_without_metadata_token_type_rejects_extensions() {
        let token_request = TokenRequest::<BlindRsa4096> {
            token_type: TokenType::PublicMetadata,
            truncated_token_key_id: 0,
            blinded_msg: Array::default(),
            extensions: Some(Extensions::new(vec![]).unwrap()),
        };

        assert_eq!(
            IssuerServer::<BlindRsa4096>::new()
                .issue_token_response(&IssuerMemoryKeyStore::default(), token_request)
                .await,
            Err(IssueTokenResponseError::InvalidTokenType {
                expected: TokenType::PublicRsa4096,
                found: TokenType::PublicMetadata,
            })
        );
    }
}
