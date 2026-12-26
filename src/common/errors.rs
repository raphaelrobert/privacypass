//! Common error types

#[cfg(feature = "public-tokens")]
use blind_rsa_signatures::Error as BlindRsaError;
use rand::rngs::SysError;
use thiserror::Error;

use crate::{
    TokenType, auth::authenticate::SerializationError as TokenChallengeSerializationError,
    common::extensions::ExtensionType,
};
use tls_codec::Error as TlsCodecError;
#[cfg(any(feature = "p384", feature = "ristretto255"))]
use voprf::Error as VoprfError;

/// Serialization error
#[derive(PartialEq, Eq, Error, Debug)]
pub enum SerializationError {
    #[error("Invalid serialized data")]
    /// Invalid serialized data
    InvalidData {
        /// Underlying TLS codec error that triggered the failure.
        #[source]
        source: TlsCodecError,
    },
}

/// Errors that can occur when creating a keypair.
#[derive(PartialEq, Eq, Error, Debug)]
pub enum CreateKeypairError {
    #[cfg(any(feature = "p384", feature = "ristretto255"))]
    #[error("Seed is too long")]
    /// Error when the seed is too long.
    SeedError {
        /// Underlying VOPRF error that triggered the failure.
        #[source]
        source: VoprfError,
    },
    #[cfg(feature = "public-tokens")]
    #[error("Key generation failed")]
    /// Error when generating an RSA keypair fails.
    KeyGenerationFailed {
        /// Underlying RSA error that triggered the failure.
        #[source]
        source: BlindRsaError,
    },
    #[cfg(feature = "public-tokens")]
    #[error("Key serialization failed")]
    /// Error when serializing the public key fails.
    KeySerializationFailed {
        /// Underlying RSA error that triggered the failure.
        #[source]
        source: BlindRsaError,
    },
    #[error("Collision exhausted")]
    /// Error when collision attempts are exhausted
    CollisionExhausted,
    #[error("Failed to gather randomness from the operating system")]
    /// Error when the operating system fails to provide randomness.
    RngFailed {
        /// Underlying OS randomness error that triggered the failure.
        #[source]
        source: SysError,
    },
}

/// Errors that can occur when issuing token requests.
#[derive(PartialEq, Eq, Error, Debug)]
pub enum IssueTokenRequestError {
    #[error("Token blinding error")]
    /// Error when blinding the token.
    BlindingError {
        /// Underlying blinding error that triggered the failure.
        #[source]
        source: BlindingErrorSource,
    },
    #[error("Invalid TokenChallenge")]
    /// Error when the token challenge is invalid.
    InvalidTokenChallenge {
        /// Underlying token challenge serialization error that triggered the failure.
        #[source]
        source: TokenChallengeSerializationError,
    },
    #[error("Failed to gather randomness from the operating system")]
    /// Error when the operating system fails to provide randomness.
    RngFailed {
        /// Underlying OS randomness error that triggered the failure.
        #[source]
        source: SysError,
    },
    #[error("Extension serialization error")]
    /// Error when serializing Extensions fails
    ExtensionSerializationError {
        /// Underlying TLS error that triggered the failure
        #[source]
        source: TlsCodecError,
    },
    #[error("Invalid token type: expected {expected:?}, found {found:?}")]
    /// Error when the token type does not match the expected type.
    InvalidTokenType {
        /// Expected token type for the operation.
        expected: TokenType,
        /// Actual token type found in the request.
        found: TokenType,
    },
}

/// Errors that can occur when issuing a deterministic token request.
#[cfg(feature = "deterministic-issuance")]
#[derive(PartialEq, Eq, Error, Debug)]
pub enum DeterministicIssuanceError {
    #[error("Number of blinds does not match number of nonces")]
    /// Error when the number of blinds does not match the number of nonces.
    BlindCountMismatch {
        /// Number of nonces that were supplied.
        nonces: usize,
        /// Number of blinds that were supplied.
        blinds: usize,
    },
    #[error("Blinding scalar at index {index} is zero")]
    /// Error when a supplied blinding scalar is zero.
    ZeroBlind {
        /// Zero-based index of the offending blind.
        index: usize,
    },
    #[error(transparent)]
    /// Error when constructing the underlying token request.
    IssueTokenRequest(#[from] IssueTokenRequestError),
}

/// Source errors for blinding failures.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum BlindingErrorSource {
    /// VOPRF-specific blinding error.
    #[cfg(any(feature = "p384", feature = "ristretto255"))]
    #[error(transparent)]
    Voprf(#[from] VoprfError),
    /// RSA-specific blinding error.
    #[cfg(feature = "public-tokens")]
    #[error(transparent)]
    Rsa(#[from] BlindRsaError),
}

/// Errors that can occur when issuing the token response.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum IssueTokenResponseError {
    #[error("Key ID not found")]
    /// Error when the key ID is not found.
    KeyIdNotFound,
    #[cfg(any(feature = "p384", feature = "ristretto255"))]
    #[error("Invalid blinded message")]
    /// Error when deserializing the blinded message fails.
    InvalidBlindedMessage {
        /// Underlying VOPRF error that triggered the failure.
        #[source]
        source: VoprfError,
    },
    #[error("Blind evaluation failed")]
    /// Error when the server fails to evaluate the blinded elements.
    BlindEvaluationFailed {
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[cfg(feature = "public-tokens")]
    #[error("Blind signature failed")]
    /// Error when the server fails to compute a blind signature.
    BlindSignatureFailed {
        /// Underlying RSA error that triggered the failure.
        #[source]
        source: BlindRsaError,
    },
    #[cfg(feature = "public-tokens")]
    #[error("Key is not metadata capable")]
    /// Error when the issuer key cannot be used for public metadata issuance.
    KeyNotMetadataCapable {
        /// Underlying RSA error that triggered the failure.
        #[source]
        source: BlindRsaError,
    },
    #[error("Invalid token type: expected {expected:?}, found {found:?}")]
    /// Error when the token type does not match the expected type.
    InvalidTokenType {
        /// Expected token type for the operation.
        expected: TokenType,
        /// Actual token type found in the request.
        found: TokenType,
    },
    #[error("Batch size {size} exceeds maximum {max}")]
    /// Error when the batch size exceeds the server's configured limit.
    BatchTooLarge {
        /// Maximum allowed batch size.
        max: usize,
        /// Actual batch size in the request.
        size: usize,
    },
    #[error("Batch contains no token requests")]
    /// Error when a batch contains no token requests.
    EmptyBatch,
    #[error("Extension serialization error")]
    /// Error when serializing Extensions fails
    ExtensionSerializationError {
        /// Underlying TLS error that triggered the failure
        #[source]
        source: TlsCodecError,
    },
}

/// Errors that can occur when issuing tokens.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum IssueTokenError {
    #[error("Invalid evaluation element for {token_type:?} token")]
    /// Error when the evaluation element cannot be deserialized.
    InvalidEvaluationElement {
        /// Token type for which deserialization failed.
        token_type: TokenType,
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[error("Invalid proof for {token_type:?} token")]
    /// Error when the proof cannot be deserialized.
    InvalidProof {
        /// Token type for which proof deserialization failed.
        token_type: TokenType,
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[error("Finalization failed for {token_type:?} token")]
    /// Error when finalizing a single token fails.
    FinalizationFailed {
        /// Token type for which finalization failed.
        token_type: TokenType,
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[error("Batch finalization failed for {token_type:?} token")]
    /// Error when finalizing a batch of tokens fails.
    BatchFinalizationFailed {
        /// Token type for which batch finalization failed.
        token_type: TokenType,
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[error("Unexpected token response type: expected {expected:?}, found {found:?}")]
    /// Error when a generic token response does not match the expected type.
    UnexpectedTokenResponseType {
        /// Expected token type inferred from the token state.
        expected: TokenType,
        /// Token type present in the response.
        found: TokenType,
    },
    #[cfg(feature = "public-tokens")]
    #[error("Signature finalization failed for {token_type:?} token")]
    /// Error when finalizing a public token signature fails.
    SignatureFinalizationFailed {
        /// Token type for which signature finalization failed.
        token_type: TokenType,
        /// Underlying RSA error that triggered the failure.
        #[source]
        source: BlindRsaError,
    },
}

/// Errors that can occur when redeeming the token.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum RedeemTokenError {
    #[error("Key ID not found")]
    /// Error when the key ID is not found.
    KeyIdNotFound,
    #[error("The token has already been redeemed")]
    /// Error when the token has already been redeemed.
    DoubleSpending,
    #[error("Token type mismatch: expected {expected:?}, found {found:?}")]
    /// Error when the token type does not match the expected type.
    TokenTypeMismatch {
        /// Expected token type.
        expected: TokenType,
        /// Token type found in the token.
        found: TokenType,
    },
    #[error("Invalid authenticator length: expected {expected}, found {found}")]
    /// Error when the authenticator length does not match the expected size.
    InvalidAuthenticatorLength {
        /// Expected authenticator length.
        expected: usize,
        /// Actual authenticator length found in the token.
        found: usize,
    },
    #[error("Failed to derive authenticator for {token_type:?} token")]
    /// Error when deriving the expected authenticator fails.
    AuthenticatorDerivationFailed {
        /// Token type that was being redeemed.
        token_type: TokenType,
        /// Underlying VOPRF error that triggered the failure.
        #[cfg(any(feature = "p384", feature = "ristretto255"))]
        #[source]
        source: VoprfError,
    },
    #[error("Authenticator mismatch for {token_type:?} token")]
    /// Error when the provided authenticator does not match the expected value.
    AuthenticatorMismatch {
        /// Token type that was being redeemed.
        token_type: TokenType,
    },
    #[error("Invalid {token_type:?} token signature")]
    /// Error when the public token signature verification fails.
    InvalidSignature {
        /// Token type that was being redeemed.
        token_type: TokenType,
    },
    #[error("Extension serialization error")]
    /// Error when serializing Extensions fails
    ExtensionSerializationError {
        /// Underlying TLS error that triggered the failure
        #[source]
        source: TlsCodecError,
    },
}

/// Error when creating extensions
#[derive(Error, Debug, PartialEq, Eq)]
pub enum CreateExtensionsError {
    /// Extension size is invalid
    #[error("Extension size is invalid")]
    InvalidSize,
    /// Extension type is invalid
    #[error("Extension type is invalid")]
    InvalidType,
    /// Extensions were not sorted
    #[error("Extensions were not sorted")]
    ExtensionsUnsorted,
}

/// Error when parsing the expiration extension.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum ExpirationExtensionError {
    /// Extension type is not the registered Expiration type.
    #[error("Extension type is not Expiration")]
    InvalidType,
    /// Extension data is not exactly one ExpirationTimestamp value.
    #[error("Expiration extension data is invalid")]
    InvalidData,
    /// More than one Expiration extension is present.
    #[error("Duplicate Expiration extension")]
    DuplicateExpiration,
}

/// Error that occurs during extension negotiation.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum NegotiationError {
    /// A required extension was missing.
    #[error("Missing required extension type: {extension_type:?}")]
    MissingExtensionType {
        /// Extension type that was required.
        extension_type: ExtensionType,
    },
}
