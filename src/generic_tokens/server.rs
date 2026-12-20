//! Server-side implementation of Privately Verifiable Token protocol.

use log::warn;
use p384::NistP384;
use voprf::Ristretto255;

use crate::{
    DEFAULT_MAX_BATCH_SIZE,
    common::{errors::IssueTokenResponseError, store::PrivateKeyStore},
    private_tokens::server::Server as PrivateServer,
    public_tokens::{
        BlindRsa2048, BlindRsa4096,
        server::{IssuerKeyStore, IssuerServer},
    },
};

use super::GenericBatchTokenRequest;
use super::GenericBatchTokenResponse;

/// Key stores of the generic server, one for each token type.
#[derive(Debug)]
pub struct GenericKeyStores<'a, P384KS, R255KS, IKS, IKS4096> {
    /// Key store for VOPRF(P-384, SHA-384) tokens.
    pub private_p384: &'a P384KS,
    /// Key store for VOPRF(ristretto255, SHA-512) tokens.
    pub private_ristretto255: &'a R255KS,
    /// Key store for Blind RSA (2048-bit) tokens.
    pub public_rsa2048: &'a IKS,
    /// Key store for Blind RSA (4096-bit) tokens.
    pub public_rsa4096: &'a IKS4096,
}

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
    /// [`DEFAULT_MAX_BATCH_SIZE`].
    ///
    /// The limit counts token requests. It does not weight them by token
    /// type. A 4096-bit RSA signature (token type 0x0006) costs the issuer
    /// several times as much as a 2048-bit one (token type 0x0002). Issuers
    /// that accept 0x0006 requests may want a lower limit.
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
        P384KS: PrivateKeyStore<CS = NistP384>,
        R255KS: PrivateKeyStore<CS = Ristretto255>,
        IKS: IssuerKeyStore,
        IKS4096: IssuerKeyStore,
    >(
        &self,
        key_stores: &GenericKeyStores<'_, P384KS, R255KS, IKS, IKS4096>,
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
            let result = issue_token_response(key_stores, request).await;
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
    P384KS: PrivateKeyStore<CS = NistP384>,
    R255KS: PrivateKeyStore<CS = Ristretto255>,
    IKS: IssuerKeyStore,
    IKS4096: IssuerKeyStore,
>(
    key_stores: &GenericKeyStores<'_, P384KS, R255KS, IKS, IKS4096>,
    token_request: super::GenericTokenRequest,
) -> Result<super::GenericTokenResponse, IssueTokenResponseError> {
    match token_request {
        super::GenericTokenRequest::PrivateP384(token_request) => PrivateServer::new()
            .issue_token_response(key_stores.private_p384, *token_request)
            .await
            .map(|r| super::GenericTokenResponse::PrivateP384(Box::new(r))),
        super::GenericTokenRequest::PublicRsa2048(token_request) => {
            IssuerServer::<BlindRsa2048>::new()
                .issue_token_response(key_stores.public_rsa2048, *token_request)
                .await
                .map(|r| super::GenericTokenResponse::PublicRsa2048(Box::new(r)))
        }
        super::GenericTokenRequest::PrivateRistretto255(token_request) => PrivateServer::new()
            .issue_token_response(key_stores.private_ristretto255, *token_request)
            .await
            .map(|r| super::GenericTokenResponse::PrivateRistretto255(Box::new(r))),
        super::GenericTokenRequest::PublicRsa4096(token_request) => {
            IssuerServer::<BlindRsa4096>::new()
                .issue_token_response(key_stores.public_rsa4096, *token_request)
                .await
                .map(|r| super::GenericTokenResponse::PublicRsa4096(Box::new(r)))
        }
    }
}
