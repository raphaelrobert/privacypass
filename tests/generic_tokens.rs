use blind_rsa_signatures::reexports::rand::rng;
use p384::NistP384;
use privacypass::{
    TokenType,
    auth::authenticate::TokenChallenge,
    common::errors::{IssueTokenError, IssueTokenResponseError},
    generic_tokens::{
        self, GenericBatchTokenRequest, GenericBatchTokenResponse, GenericToken,
        GenericTokenResponse, OptionalTokenResponse, server::GenericKeyStores,
    },
    private_tokens::{self, server::Server as PrivateServer},
    public_tokens::{
        self, BlindRsa2048, BlindRsa4096, public_key_to_truncated_token_key_id,
        server::{IssuerKeyStore, IssuerServer, OriginKeyStore, OriginServer},
    },
    test_utils::{
        nonce_store::MemoryNonceStore,
        private_memory_store,
        public_memory_store::{IssuerMemoryKeyStore, OriginMemoryKeyStore},
    },
};
use tls_codec::{Deserialize as _, Serialize as _};
use voprf::Ristretto255;

mod common;

use common::{challenge, draft_rsa4096_key_pair};

#[tokio::test]
async fn generic_tokens_cycle() {
    // === Set up the private token server ===

    // Server: Instantiate in-memory keystore and nonce store.
    let private_p384_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let private_ristretto255_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let private_nonce_store = MemoryNonceStore::default();

    // Server: Create server
    let private_p384_server = PrivateServer::new();
    let private_ristretto255_server = PrivateServer::new();

    // Server: Create a new p384 keypair
    let private_p384_public_key = private_p384_server
        .create_keypair(&private_p384_key_store)
        .await
        .unwrap();

    // Server: Create a new ristretto keypair
    let private_ristretto255_public_key = private_ristretto255_server
        .create_keypair(&private_ristretto255_key_store)
        .await
        .unwrap();

    // === Set up the public token server ===

    let rng = &mut rng();

    // Server: Instantiate in-memory keystore and nonce store.
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let public_nonce_store = MemoryNonceStore::default();

    // Server: Create servers for issuer and origin
    let issuer_server = IssuerServer::<BlindRsa2048>::new();
    let origin_server = OriginServer::<BlindRsa2048>::new();

    // Issuer server: Create a new keypair
    let public_token_public_key = issuer_server
        .create_keypair(rng, &issuer_key_store)
        .await
        .unwrap();

    origin_key_store
        .insert(
            privacypass::public_tokens::public_key_to_truncated_token_key_id(
                &public_token_public_key,
            )
            .unwrap(),
            public_token_public_key.clone(),
        )
        .await;

    // === Set up the generic token server ===

    let server = generic_tokens::server::Server::new();

    // Client: Generate private & public challenges
    let private_p384_challenge = TokenChallenge::new(
        TokenType::PrivateP384,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    let private_ristretto255_challenge = TokenChallenge::new(
        TokenType::PrivateRistretto255,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    let public_challenge = TokenChallenge::new(
        TokenType::PublicRsa2048,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    // Client: Generic batch the token requests
    let mut builder = GenericBatchTokenRequest::builder();

    for _ in 0..10 {
        // Private p384 token
        let (token_request, token_state) = private_tokens::TokenRequest::<NistP384>::new(
            private_p384_public_key,
            &private_p384_challenge,
        )
        .unwrap();
        builder = builder.add_token_request(token_request.into(), token_state.into());

        // Public token
        let (token_request, token_state) = public_tokens::TokenRequest::<BlindRsa2048>::new(
            rng,
            public_token_public_key.clone(),
            &public_challenge,
        )
        .unwrap();
        builder = builder.add_token_request(token_request.into(), token_state.into());

        // Private ristretto255 token
        let (token_request, token_state) = private_tokens::TokenRequest::<Ristretto255>::new(
            private_ristretto255_public_key,
            &private_ristretto255_challenge,
        )
        .unwrap();
        builder = builder.add_token_request(token_request.into(), token_state.into());
    }

    let (token_request, token_states) = builder.build();

    // Server: Issue a TokenResponse
    let token_response = server
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_p384_key_store,
                private_ristretto255: &private_ristretto255_key_store,
                public_rsa2048: &issuer_key_store,
                public_rsa4096: &IssuerMemoryKeyStore::default(),
            },
            token_request,
        )
        .await
        .unwrap();

    // Client: Turn the TokenResponse into tokens
    let tokens = token_response.issue_tokens(&token_states).unwrap();

    // Server: Compare the challenge digest
    for (i, token) in tokens.iter().enumerate() {
        if i % 3 == 0 {
            assert_eq!(private_p384_challenge.token_type(), TokenType::PrivateP384);
            assert_eq!(
                token.challenge_digest(),
                &private_p384_challenge.digest().unwrap()
            );
        } else if i % 3 == 1 {
            assert_eq!(public_challenge.token_type(), TokenType::PublicRsa2048);
            assert_eq!(
                token.challenge_digest(),
                &public_challenge.digest().unwrap()
            );
        } else {
            assert_eq!(
                private_ristretto255_challenge.token_type(),
                TokenType::PrivateRistretto255
            );
            assert_eq!(
                token.challenge_digest(),
                &private_ristretto255_challenge.digest().unwrap()
            );
        }
    }

    // Server: Redeem the tokens
    for token in tokens {
        match token {
            GenericToken::PrivateP384(token) => {
                assert!(
                    private_p384_server
                        .redeem_token(
                            &private_p384_key_store,
                            &private_nonce_store,
                            *token.clone()
                        )
                        .await
                        .is_ok()
                );
            }
            GenericToken::PublicRsa2048(token) => {
                assert!(
                    origin_server
                        .redeem_token(&origin_key_store, &public_nonce_store, *token.clone())
                        .await
                        .is_ok()
                );
            }
            GenericToken::PrivateRistretto255(token) => {
                assert!(
                    private_ristretto255_server
                        .redeem_token(
                            &private_ristretto255_key_store,
                            &private_nonce_store,
                            *token.clone()
                        )
                        .await
                        .is_ok()
                );
            }
            GenericToken::PublicRsa4096(_) => unreachable!("The batch has no 0x0006 requests"),
        }
    }
}

/// When some tokens in a batch use unknown keys, the server should return
/// `None` for those entries (partial issuance) instead of aborting the
/// entire batch.
#[tokio::test]
async fn generic_tokens_partial_issuance() {
    // Set up a P384 key store with a valid key.
    let private_p384_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let private_p384_server = PrivateServer::new();
    let private_p384_public_key = private_p384_server
        .create_keypair(&private_p384_key_store)
        .await
        .unwrap();

    // Ristretto255 key store with a key — used only for client-side request
    // creation, NOT passed to the server.
    let client_ristretto_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let ristretto_server = PrivateServer::new();
    let ristretto_public_key = ristretto_server
        .create_keypair(&client_ristretto_key_store)
        .await
        .unwrap();

    // Server gets an EMPTY Ristretto255 key store → those tokens will fail
    // with KeyIdNotFound.
    let empty_ristretto_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let issuer_key_store = IssuerMemoryKeyStore::default();

    let p384_challenge = TokenChallenge::new(
        TokenType::PrivateP384,
        "example.com",
        None,
        &["example.com".to_string()],
    );
    let ristretto_challenge = TokenChallenge::new(
        TokenType::PrivateRistretto255,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    // Build a batch: 2 valid P384 requests interleaved with 2 invalid
    // Ristretto255 requests (unknown key on server).
    let mut builder = GenericBatchTokenRequest::builder();

    let (req, state) =
        private_tokens::TokenRequest::<NistP384>::new(private_p384_public_key, &p384_challenge)
            .unwrap();
    builder = builder.add_token_request(req.into(), state.into());

    let (req, state) = private_tokens::TokenRequest::<Ristretto255>::new(
        ristretto_public_key,
        &ristretto_challenge,
    )
    .unwrap();
    builder = builder.add_token_request(req.into(), state.into());

    let (req, state) =
        private_tokens::TokenRequest::<NistP384>::new(private_p384_public_key, &p384_challenge)
            .unwrap();
    builder = builder.add_token_request(req.into(), state.into());

    let (req, state) = private_tokens::TokenRequest::<Ristretto255>::new(
        ristretto_public_key,
        &ristretto_challenge,
    )
    .unwrap();
    builder = builder.add_token_request(req.into(), state.into());

    let (token_request, _token_states) = builder.build();

    let server = generic_tokens::server::Server::new();
    let response = server
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_p384_key_store,
                private_ristretto255: &empty_ristretto_key_store,
                public_rsa2048: &issuer_key_store,
                public_rsa4096: &IssuerMemoryKeyStore::default(),
            },
            token_request,
        )
        .await
        .expect("partial issuance should not return Err");

    // 4 entries total, 2 succeeded, 2 failed.
    assert_eq!(response.token_responses.len(), 4);
    assert_eq!(response.issued_count(), 2);

    // Indices 0 and 2 (P384) should be Some; 1 and 3 (Ristretto255) None.
    assert!(response.token_responses[0].token_response.is_some());
    assert!(response.token_responses[1].token_response.is_none());
    assert!(response.token_responses[2].token_response.is_some());
    assert!(response.token_responses[3].token_response.is_none());
}

/// When no token in a batch can be issued, the server rejects the batch
/// with the error of the first failed token.
#[tokio::test]
async fn generic_tokens_no_token_issued() {
    let client_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let public_key = PrivateServer::new()
        .create_keypair(&client_key_store)
        .await
        .unwrap();

    let challenge = TokenChallenge::new(
        TokenType::PrivateP384,
        "example.com",
        None,
        &["example.com".to_string()],
    );
    let mut builder = GenericBatchTokenRequest::builder();
    for _ in 0..2 {
        let (token_request, token_state) =
            private_tokens::TokenRequest::<NistP384>::new(public_key, &challenge).unwrap();
        builder = builder.add_token_request(token_request.into(), token_state.into());
    }
    let (token_request, _token_states) = builder.build();

    // The server key stores do not contain the key of the token requests.
    let result = generic_tokens::server::Server::new()
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default(),
                private_ristretto255:
                    &private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default(),
                public_rsa2048: &IssuerMemoryKeyStore::default(),
                public_rsa4096: &IssuerMemoryKeyStore::default(),
            },
            token_request,
        )
        .await;

    assert_eq!(result, Err(IssueTokenResponseError::KeyIdNotFound));
}

#[tokio::test]
async fn generic_tokens_batch_too_large() {
    let max_batch = 2;

    let private_p384_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let private_ristretto255_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let issuer_key_store = IssuerMemoryKeyStore::default();

    let private_p384_server = PrivateServer::new();
    let private_p384_public_key = private_p384_server
        .create_keypair(&private_p384_key_store)
        .await
        .unwrap();

    let challenge = TokenChallenge::new(
        TokenType::PrivateP384,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    let mut builder = GenericBatchTokenRequest::builder();
    for _ in 0..(max_batch + 1) {
        let (token_request, token_state) =
            private_tokens::TokenRequest::<NistP384>::new(private_p384_public_key, &challenge)
                .unwrap();
        builder = builder.add_token_request(token_request.into(), token_state.into());
    }
    let (token_request, _token_states) = builder.build();

    let server = generic_tokens::server::Server::with_max_batch_size(max_batch);
    let result = server
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_p384_key_store,
                private_ristretto255: &private_ristretto255_key_store,
                public_rsa2048: &issuer_key_store,
                public_rsa4096: &IssuerMemoryKeyStore::default(),
            },
            token_request,
        )
        .await;

    assert!(
        matches!(
            result,
            Err(IssueTokenResponseError::BatchTooLarge { max: 2, size: 3 })
        ),
        "Expected BatchTooLarge error, got {result:?}"
    );
}

#[tokio::test]
async fn generic_tokens_rsa4096() {
    let rng = &mut rng();

    // Server: Load the issuer key of the draft-meunier-privacypass-blindrsa-4096
    // test vectors.
    let key_pair = draft_rsa4096_key_pair();
    let public_key = key_pair.pk.clone();
    let truncated_token_key_id = public_key_to_truncated_token_key_id(&public_key).unwrap();

    let private_p384_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let private_ristretto255_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let rsa4096_issuer_key_store = IssuerMemoryKeyStore::default();
    rsa4096_issuer_key_store
        .insert(truncated_token_key_id, key_pair)
        .await;
    let origin_key_store = OriginMemoryKeyStore::default();
    origin_key_store
        .insert(truncated_token_key_id, public_key.clone())
        .await;
    let nonce_store = MemoryNonceStore::default();

    let private_p384_server = PrivateServer::new();
    let private_p384_public_key = private_p384_server
        .create_keypair(&private_p384_key_store)
        .await
        .unwrap();

    let rsa4096_challenge = challenge(TokenType::PublicRsa4096);
    let p384_challenge = challenge(TokenType::PrivateP384);

    // Client: Batch a 4096-bit public token request with a private one
    let (rsa4096_request, rsa4096_state) =
        public_tokens::TokenRequest::<BlindRsa4096>::new(rng, public_key, &rsa4096_challenge)
            .unwrap();
    let (p384_request, p384_state) =
        private_tokens::TokenRequest::<NistP384>::new(private_p384_public_key, &p384_challenge)
            .unwrap();
    let (token_request, token_states) = GenericBatchTokenRequest::builder()
        .add_token_request(rsa4096_request.into(), rsa4096_state.into())
        .add_token_request(p384_request.into(), p384_state.into())
        .build();

    // The batch decodes from its wire encoding
    let encoded_request = token_request.tls_serialize_detached().unwrap();
    let token_request = GenericBatchTokenRequest::try_from_bytes(&encoded_request).unwrap();

    // Server: Issue the token responses
    let token_response = generic_tokens::server::Server::new()
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_p384_key_store,
                private_ristretto255: &private_ristretto255_key_store,
                public_rsa2048: &issuer_key_store,
                public_rsa4096: &rsa4096_issuer_key_store,
            },
            token_request,
        )
        .await
        .unwrap();
    assert_eq!(token_response.issued_count(), 2);

    // The response decodes from its wire encoding
    let encoded_response = token_response.tls_serialize_detached().unwrap();
    let token_response = GenericBatchTokenResponse::try_from_bytes(&encoded_response).unwrap();

    // Client: Turn the responses into tokens
    let tokens = token_response.issue_tokens(&token_states).unwrap();
    assert_eq!(tokens.len(), 2);
    assert_eq!(tokens[0].token_type(), TokenType::PublicRsa4096);
    assert_eq!(tokens[1].token_type(), TokenType::PrivateP384);

    // Origin: Redeem the 4096-bit token
    let GenericToken::PublicRsa4096(token) = &tokens[0] else {
        panic!(
            "Expected a 0x0006 token, found {:?}",
            tokens[0].token_type()
        );
    };
    OriginServer::<BlindRsa4096>::new()
        .redeem_token(&origin_key_store, &nonce_store, *token.clone())
        .await
        .unwrap();
}

/// A 0x0002 request does not use keys from the 4096-bit key store.
#[tokio::test]
async fn generic_tokens_keep_key_stores_per_token_type() {
    let rng = &mut rng();
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let public_key = IssuerServer::<BlindRsa2048>::new()
        .create_keypair(rng, &issuer_key_store)
        .await
        .unwrap();

    let (token_request, token_state) = public_tokens::TokenRequest::<BlindRsa2048>::new(
        rng,
        public_key,
        &challenge(TokenType::PublicRsa2048),
    )
    .unwrap();
    let (token_request, _token_states) = GenericBatchTokenRequest::builder()
        .add_token_request(token_request.into(), token_state.into())
        .build();

    // The 2048-bit key sits in the 4096-bit store only.
    let result = generic_tokens::server::Server::new()
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default(),
                private_ristretto255:
                    &private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default(),
                public_rsa2048: &IssuerMemoryKeyStore::default(),
                public_rsa4096: &issuer_key_store,
            },
            token_request,
        )
        .await;
    assert_eq!(result, Err(IssueTokenResponseError::KeyIdNotFound));
}

/// A response turns into a token only with a state of the same token type.
#[test]
fn issue_tokens_rejects_response_of_other_token_type() {
    let rng = &mut rng();
    let (rsa4096_request, rsa4096_state) = public_tokens::TokenRequest::<BlindRsa4096>::new(
        rng,
        draft_rsa4096_key_pair().pk,
        &challenge(TokenType::PublicRsa4096),
    )
    .unwrap();
    let (_token_request, token_states) = GenericBatchTokenRequest::builder()
        .add_token_request(rsa4096_request.into(), rsa4096_state.into())
        .build();

    let rsa2048_response =
        public_tokens::TokenResponse::<BlindRsa2048>::tls_deserialize_exact([0u8; 256]).unwrap();
    let token_response = GenericBatchTokenResponse {
        token_responses: vec![OptionalTokenResponse {
            token_response: Some(GenericTokenResponse::PublicRsa2048(Box::new(
                rsa2048_response,
            ))),
        }],
    };

    assert_eq!(
        token_response.issue_tokens(&token_states).unwrap_err(),
        IssueTokenError::UnexpectedTokenResponseType {
            expected: TokenType::PublicRsa4096,
            found: TokenType::PublicRsa2048,
        }
    );
}

#[tokio::test]
async fn generic_tokens_empty_batch() {
    let private_p384_key_store = private_memory_store::MemoryKeyStoreVoprf::<NistP384>::default();
    let private_ristretto255_key_store =
        private_memory_store::MemoryKeyStoreVoprf::<Ristretto255>::default();
    let issuer_key_store = IssuerMemoryKeyStore::default();

    let (token_request, _token_states) = GenericBatchTokenRequest::builder().build();

    let result = generic_tokens::server::Server::new()
        .issue_token_responses(
            &GenericKeyStores {
                private_p384: &private_p384_key_store,
                private_ristretto255: &private_ristretto255_key_store,
                public_rsa2048: &issuer_key_store,
                public_rsa4096: &IssuerMemoryKeyStore::default(),
            },
            token_request,
        )
        .await;

    assert_eq!(result, Err(IssueTokenResponseError::EmptyBatch));
}
