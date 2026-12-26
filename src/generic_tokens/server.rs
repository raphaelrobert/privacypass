//! Server-side implementation of Privately Verifiable Token protocol.

use log::warn;
#[cfg(feature = "p384")]
use p384::NistP384;
#[cfg(feature = "ristretto255")]
use voprf::Ristretto255;

#[cfg(feature = "public-tokens")]
use crate::public_tokens::server::{IssuerKeyStore, IssuerServer};
use crate::{DEFAULT_MAX_BATCH_SIZE, common::errors::IssueTokenResponseError};
#[cfg(any(feature = "p384", feature = "ristretto255"))]
use crate::{common::store::PrivateKeyStore, private_tokens::server::Server as PrivateServer};

use super::GenericBatchTokenRequest;
use super::GenericBatchTokenResponse;

/// Server side implementation of Generic Tokens.
#[derive(Debug)]
pub struct Server {
    max_batch_size: usize,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    /// Creates a new server.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
        }
    }

    /// Creates a new server with a custom maximum batch size. The default is
    /// [`DEFAULT_MAX_BATCH_SIZE`](crate::DEFAULT_MAX_BATCH_SIZE).
    #[must_use]
    pub const fn with_max_batch_size(max_batch_size: usize) -> Self {
        Self { max_batch_size }
    }

    /// Issues token responses.
    ///
    /// When some but not all tokens in a generic batch fail, the server
    /// produces `None` entries for the failed tokens and returns the rest.
    /// Callers can inspect [`GenericBatchTokenResponse::issued_count`] to
    /// detect partial issuance. The draft uses a successful response
    /// (e.g. HTTP 200) for both full and partial issuance.
    ///
    /// # Errors
    /// Returns an error only for batch-level failures.
    ///
    /// - [`IssueTokenResponseError::EmptyBatch`] if the batch contains no token requests.
    /// - [`IssueTokenResponseError::BatchTooLarge`] if the batch exceeds the size limit.
    /// - The error of the first token request if the server issues no token.
    pub async fn issue_token_responses<
        #[cfg(feature = "p384")] P384KS: PrivateKeyStore<CS = NistP384>,
        #[cfg(feature = "ristretto255")] R255KS: PrivateKeyStore<CS = Ristretto255>,
        #[cfg(feature = "public-tokens")] IKS: IssuerKeyStore,
    >(
        &self,
        #[cfg(feature = "p384")] private_p384_key_store: &P384KS,
        #[cfg(feature = "ristretto255")] private_ristretto255_key_store: &R255KS,
        #[cfg(feature = "public-tokens")] issuer_key_store: &IKS,
        token_request: GenericBatchTokenRequest,
    ) -> Result<GenericBatchTokenResponse, IssueTokenResponseError> {
        let batch_size = token_request.token_requests.len();
        if batch_size == 0 {
            return Err(IssueTokenResponseError::EmptyBatch);
        }
        if batch_size > self.max_batch_size {
            return Err(IssueTokenResponseError::BatchTooLarge {
                max: self.max_batch_size,
                size: batch_size,
            });
        }
        let mut token_responses = Vec::with_capacity(batch_size);
        let mut first_error = None;
        for (index, request) in token_request.token_requests.into_iter().enumerate() {
            let result = issue_token_response(
                #[cfg(feature = "p384")] private_p384_key_store,
                #[cfg(feature = "ristretto255")] private_ristretto255_key_store,
                #[cfg(feature = "public-tokens")] issuer_key_store,
                request,
            )
            .await;
            let token_response = match result {
                Ok(response) => Some(response),
                Err(error) => {
                    warn!(index, error:% = error; "Failed to issue token in batch");
                    first_error.get_or_insert(error);
                    None
                }
            };
            token_responses.push(super::OptionalTokenResponse { token_response });
        }
        let batch_token_response = GenericBatchTokenResponse { token_responses };
        // The draft says the Issuer rejects a request for which it issues no token.
        if batch_token_response.issued_count() == 0
            && let Some(error) = first_error
        {
            return Err(error);
        }
        Ok(batch_token_response)
    }
}

async fn issue_token_response<
    #[cfg(feature = "p384")] P384KS: PrivateKeyStore<CS = NistP384>,
    #[cfg(feature = "ristretto255")] R255KS: PrivateKeyStore<CS = Ristretto255>,
    #[cfg(feature = "public-tokens")] IKS: IssuerKeyStore,
>(
    #[cfg(feature = "p384")] private_p384_key_store: &P384KS,
    #[cfg(feature = "ristretto255")] private_ristretto255_key_store: &R255KS,
    #[cfg(feature = "public-tokens")] issuer_key_store: &IKS,
    token_request: super::GenericTokenRequest,
) -> Result<super::GenericTokenResponse, IssueTokenResponseError> {
    match token_request {
        #[cfg(feature = "p384")]
        super::GenericTokenRequest::PrivateP384(token_request) => PrivateServer::new()
            .issue_token_response(private_p384_key_store, *token_request)
            .await
            .map(|r| super::GenericTokenResponse::PrivateP384(Box::new(r))),
        #[cfg(feature = "public-tokens")]
        super::GenericTokenRequest::Public(token_request) => IssuerServer::new()
            .issue_token_response(issuer_key_store, *token_request)
            .await
            .map(|r| super::GenericTokenResponse::Public(Box::new(r))),
        #[cfg(feature = "ristretto255")]
        super::GenericTokenRequest::PrivateRistretto255(token_request) => PrivateServer::new()
            .issue_token_response(private_ristretto255_key_store, *token_request)
            .await
            .map(|r| super::GenericTokenResponse::PrivateRistretto255(Box::new(r))),
    }
}
