use blind_rsa_signatures::reexports::crypto_bigint::BoxedUint;
use blind_rsa_signatures::reexports::rand::rng;
use blind_rsa_signatures::reexports::rsa::PrivateKey;
use blind_rsa_signatures::{Deterministic, KeyPair, PSS, PublicKey, SecretKey, Sha384};
use hybrid_array::{
    Array,
    typenum::{U256, U512},
};
use privacypass::common::extensions::{Extension, ExtensionType, Extensions};
use privacypass::{
    Nonce, NonceStore, TokenType,
    auth::{authenticate::TokenChallenge, authorize::Token},
    common::errors::{IssueTokenRequestError, IssueTokenResponseError, RedeemTokenError},
    public_tokens::{
        BlindRsa2048, BlindRsa4096, PublicCipherSuite, PublicToken, TokenRequest,
        public_key_to_truncated_token_key_id,
        server::{IssuerKeyStore, IssuerServer, OriginKeyStore, OriginServer, verify_token},
    },
    test_utils::{
        nonce_store::MemoryNonceStore,
        public_memory_store::{IssuerMemoryKeyStore, OriginMemoryKeyStore},
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tls_codec::{Deserialize as _, Serialize as _, Size as _};

mod common;

use common::{challenge, draft_rsa4096_key_pair};

#[derive(Default)]
struct CountingNonceStore {
    reserves: AtomicUsize,
    commits: AtomicUsize,
    releases: AtomicUsize,
}

#[async_trait::async_trait]
impl NonceStore for CountingNonceStore {
    async fn reserve(&self, _nonce: &Nonce) -> bool {
        self.reserves.fetch_add(1, Ordering::Relaxed);
        true
    }

    async fn commit(&self, _nonce: &Nonce) {
        self.commits.fetch_add(1, Ordering::Relaxed);
    }

    async fn release(&self, _nonce: &Nonce) {
        self.releases.fetch_add(1, Ordering::Relaxed);
    }
}

impl CountingNonceStore {
    fn assert_untouched(&self) {
        assert_eq!(self.reserves.load(Ordering::Relaxed), 0);
        assert_eq!(self.commits.load(Ordering::Relaxed), 0);
        assert_eq!(self.releases.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn public_tokens_cycle() {
    let rng = &mut rng();

    // Server: Instantiate in-memory keystore and nonce store.
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    // Server: Create servers for issuer and origin
    let issuer_server = IssuerServer::<BlindRsa2048>::new();
    let origin_server = OriginServer::<BlindRsa2048>::new();

    // Issuer server: Create a new keypair
    let public_key = issuer_server
        .create_keypair(rng, &issuer_key_store)
        .await
        .unwrap();

    origin_key_store
        .insert(
            public_key_to_truncated_token_key_id(&public_key).unwrap(),
            public_key.clone(),
        )
        .await;

    // Generate a challenge
    let token_challenge = TokenChallenge::new(
        TokenType::PublicRsa2048,
        "example.com",
        None,
        &["example.com".to_string()],
    );
    let challenge_digest = token_challenge.digest().unwrap();

    // Client: Prepare a TokenRequest after having received a challenge
    let (token_request, token_state) =
        TokenRequest::new(rng, public_key.clone(), &token_challenge).unwrap();
    assert!(token_request.extensions().is_none());

    // Issuer server: Issue a TokenResponse
    let token_response = issuer_server
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap();

    // Client: Turn the TokenResponse into a Token
    let token = token_response.issue_token(&token_state).unwrap();

    // Origin server: Compare the challenge digest
    assert_eq!(token.challenge_digest(), &challenge_digest);

    // Origin server: Redeem the token
    assert!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, token.clone())
            .await
            .is_ok()
    );

    // Origin server: Test double spend protection
    assert_eq!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, token)
            .await,
        Err(RedeemTokenError::DoubleSpending)
    );

    let metadata_challenge = TokenChallenge::new(
        TokenType::PublicMetadata,
        "example.com",
        None,
        &["example.com".to_string()],
    );
    let extensions = Extensions::new(vec![]).unwrap();
    let (token_request, _) =
        TokenRequest::new_with_extensions(rng, public_key, &metadata_challenge, extensions)
            .unwrap();
    assert!(matches!(
        issuer_server
            .issue_token_response(&issuer_key_store, token_request)
            .await,
        Err(IssueTokenResponseError::KeyNotMetadataCapable { .. })
    ));
}

#[tokio::test]
async fn malformed_tokens_do_not_reserve_nonces() {
    let origin_server = OriginServer::<BlindRsa2048>::new();
    let key_store = OriginMemoryKeyStore::default();
    let nonce_store = CountingNonceStore::default();
    let extensions = Extensions::new(vec![]).unwrap();

    let wrong_type = Token::<U256>::new(
        TokenType::PrivateP384,
        [0; 32],
        [0; 32],
        [0; 32],
        Array::default(),
    );
    assert_eq!(
        origin_server
            .redeem_token(&key_store, &nonce_store, wrong_type.clone())
            .await,
        Err(RedeemTokenError::TokenTypeMismatch {
            expected: TokenType::PublicRsa2048,
            found: TokenType::PrivateP384,
        })
    );
    assert_eq!(
        origin_server
            .redeem_token_with_extensions(&key_store, &nonce_store, wrong_type, &extensions,)
            .await,
        Err(RedeemTokenError::TokenTypeMismatch {
            expected: TokenType::PublicMetadata,
            found: TokenType::PrivateP384,
        })
    );

    let rsa4096_origin_server = OriginServer::<BlindRsa4096>::new();
    let rsa2048_type = Token::<U512>::new(
        TokenType::PublicRsa2048,
        [1; 32],
        [0; 32],
        [0; 32],
        Array::default(),
    );
    assert_eq!(
        rsa4096_origin_server
            .redeem_token(&key_store, &nonce_store, rsa2048_type)
            .await,
        Err(RedeemTokenError::TokenTypeMismatch {
            expected: TokenType::PublicRsa4096,
            found: TokenType::PublicRsa2048,
        })
    );

    nonce_store.assert_untouched();
}

#[tokio::test]
async fn public_rsa4096_tokens_cycle() {
    let rng = &mut rng();

    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    let issuer_server = IssuerServer::<BlindRsa4096>::new();
    let origin_server = OriginServer::<BlindRsa4096>::new();

    let public_key = issuer_server
        .create_keypair(rng, &issuer_key_store)
        .await
        .unwrap();
    assert_eq!(public_key.components().n().len(), 512);

    origin_key_store
        .insert(
            public_key_to_truncated_token_key_id(&public_key).unwrap(),
            public_key.clone(),
        )
        .await;

    let token_challenge = challenge(TokenType::PublicRsa4096);
    let (token_request, token_state) =
        TokenRequest::<BlindRsa4096>::new(rng, public_key, &token_challenge).unwrap();
    assert_eq!(token_request.tls_serialized_len(), 2 + 1 + 512);

    let token_response = issuer_server
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap();
    assert_eq!(token_response.tls_serialized_len(), 512);

    let token = token_response.issue_token(&token_state).unwrap();
    assert_eq!(token.token_type(), TokenType::PublicRsa4096);
    assert_eq!(token.challenge_digest(), &token_challenge.digest().unwrap());
    assert_eq!(token.tls_serialized_len(), 2 + 32 + 32 + 32 + 512);

    origin_server
        .redeem_token(&origin_key_store, &nonce_store, token.clone())
        .await
        .unwrap();
    assert_eq!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, token)
            .await,
        Err(RedeemTokenError::DoubleSpending)
    );
}

#[test]
fn token_request_rejects_key_of_other_size() {
    let rng = &mut rng();
    let rsa4096_key = draft_rsa4096_key_pair().pk;
    let rsa2048_key = KeyPair::<Sha384, PSS, Deterministic>::generate(rng, 2048)
        .unwrap()
        .pk;
    let rsa2048_challenge = challenge(TokenType::PublicRsa2048);

    assert_eq!(
        TokenRequest::<BlindRsa2048>::new(rng, rsa4096_key, &rsa2048_challenge).unwrap_err(),
        IssueTokenRequestError::KeySizeMismatch {
            expected: 2048,
            found: 4096,
        }
    );
    assert_eq!(
        TokenRequest::<BlindRsa4096>::new(rng, rsa2048_key, &challenge(TokenType::PublicRsa4096))
            .unwrap_err(),
        IssueTokenRequestError::KeySizeMismatch {
            expected: 4096,
            found: 2048,
        }
    );
}

#[test]
fn token_request_rejects_challenge_of_other_type() {
    let rng = &mut rng();
    let rsa2048_challenge = challenge(TokenType::PublicRsa2048);

    assert_eq!(
        TokenRequest::<BlindRsa4096>::new(rng, draft_rsa4096_key_pair().pk, &rsa2048_challenge)
            .unwrap_err(),
        IssueTokenRequestError::InvalidTokenType {
            expected: TokenType::PublicRsa4096,
            found: TokenType::PublicRsa2048,
        }
    );
}

/// Encodes a token request with a zero blinded message of `nk` bytes.
fn encode_token_request(token_type: TokenType, truncated_token_key_id: u8, nk: usize) -> Vec<u8> {
    let mut bytes = (token_type as u16).to_be_bytes().to_vec();
    bytes.push(truncated_token_key_id);
    bytes.resize(bytes.len() + nk, 0);
    bytes
}

#[tokio::test]
async fn issuer_rejects_key_of_other_size() {
    let rng = &mut rng();
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let rsa2048_key_pair = KeyPair::<Sha384, PSS, Deterministic>::generate(rng, 2048).unwrap();
    let truncated_token_key_id =
        public_key_to_truncated_token_key_id(&rsa2048_key_pair.pk).unwrap();
    issuer_key_store
        .insert(truncated_token_key_id, rsa2048_key_pair)
        .await;

    let bytes = encode_token_request(TokenType::PublicRsa4096, truncated_token_key_id, 512);
    let token_request = TokenRequest::<BlindRsa4096>::tls_deserialize_exact(&bytes).unwrap();

    assert_eq!(
        IssuerServer::<BlindRsa4096>::new()
            .issue_token_response(&issuer_key_store, token_request)
            .await,
        Err(IssueTokenResponseError::KeySizeMismatch {
            expected: 4096,
            found: 2048,
        })
    );
}

#[tokio::test]
async fn rsa4096_issuer_rejects_other_token_types() {
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let issuer_server = IssuerServer::<BlindRsa4096>::new();

    for token_type in [TokenType::PublicRsa2048, TokenType::PublicMetadata] {
        // A metadata request decodes without extensions because the 4096-bit
        // suite has no metadata token type.
        let bytes = encode_token_request(token_type, 0, 512);
        let token_request = TokenRequest::<BlindRsa4096>::tls_deserialize_exact(&bytes).unwrap();
        assert!(token_request.extensions().is_none());

        assert_eq!(
            issuer_server
                .issue_token_response(&issuer_key_store, token_request)
                .await,
            Err(IssueTokenResponseError::InvalidTokenType {
                expected: TokenType::PublicRsa4096,
                found: token_type,
            })
        );
    }
}

#[test]
fn rsa4096_token_request_rejects_wrong_length() {
    let short = encode_token_request(TokenType::PublicRsa4096, 0, 256);
    assert!(TokenRequest::<BlindRsa4096>::tls_deserialize_exact(&short).is_err());

    let long = encode_token_request(TokenType::PublicRsa4096, 0, 513);
    assert!(TokenRequest::<BlindRsa4096>::tls_deserialize_exact(&long).is_err());
}

/// A 2047-bit modulus has the same byte length as a 2048-bit modulus. The
/// client and the issuer both reject it for token type 0x0002.
#[tokio::test]
async fn rsa2048_suite_rejects_2047_bit_key() {
    let rng = &mut rng();
    let sk = SecretKey::<Sha384, PSS, Deterministic>::new(PrivateKey::new(rng, 2047).unwrap());
    let pk = sk.public_key().unwrap();

    assert_eq!(
        TokenRequest::<BlindRsa2048>::new(rng, pk.clone(), &challenge(TokenType::PublicRsa2048))
            .unwrap_err(),
        IssueTokenRequestError::KeySizeMismatch {
            expected: 2048,
            found: 2047,
        }
    );

    let issuer_key_store = IssuerMemoryKeyStore::default();
    let truncated_token_key_id = public_key_to_truncated_token_key_id(&pk).unwrap();
    issuer_key_store
        .insert(truncated_token_key_id, KeyPair { sk, pk })
        .await;
    let bytes = encode_token_request(TokenType::PublicRsa2048, truncated_token_key_id, 256);
    let token_request = TokenRequest::<BlindRsa2048>::tls_deserialize_exact(&bytes).unwrap();

    assert_eq!(
        IssuerServer::<BlindRsa2048>::new()
            .issue_token_response(&issuer_key_store, token_request)
            .await,
        Err(IssueTokenResponseError::KeySizeMismatch {
            expected: 2048,
            found: 2047,
        })
    );
}

/// A cipher suite defined outside the crate. `TokenType` has no metadata
/// token type besides 0xDA7A. We borrow an unrelated one to tell them apart.
#[derive(Debug, Clone, PartialEq)]
struct OtherMetadataSuite;

impl PublicCipherSuite for OtherMetadataSuite {
    const TOKEN_TYPE: TokenType = TokenType::PublicRsa4096;
    const METADATA_TOKEN_TYPE: Option<TokenType> = Some(TokenType::PrivateRistretto255);
    type Nk = U512;
}

/// The issuer accepts the token type that the decoder reads extensions for.
#[tokio::test]
async fn issuer_accepts_metadata_token_type_of_suite() {
    let mut bytes = encode_token_request(TokenType::PrivateRistretto255, 0, 512);
    bytes.extend(
        Extensions::new(vec![])
            .unwrap()
            .tls_serialize_detached()
            .unwrap(),
    );
    let token_request = TokenRequest::<OtherMetadataSuite>::tls_deserialize_exact(&bytes).unwrap();
    assert!(token_request.extensions().is_some());

    // The request passes the token type check and stops at the empty key store.
    assert_eq!(
        IssuerServer::<OtherMetadataSuite>::new()
            .issue_token_response(&IssuerMemoryKeyStore::default(), token_request)
            .await,
        Err(IssueTokenResponseError::KeyIdNotFound)
    );
}

/// Issues a token of the cipher suite `V` with the given issuer key pair.
async fn issue_token<V: PublicCipherSuite>(
    key_pair: KeyPair<Sha384, PSS, Deterministic>,
) -> PublicToken<V> {
    let rng = &mut rng();
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let public_key = key_pair.pk.clone();
    issuer_key_store
        .insert(
            public_key_to_truncated_token_key_id(&public_key).unwrap(),
            key_pair,
        )
        .await;

    let (token_request, token_state) =
        TokenRequest::<V>::new(rng, public_key, &challenge(V::TOKEN_TYPE)).unwrap();
    IssuerServer::<V>::new()
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap()
        .issue_token(&token_state)
        .unwrap()
}

/// The RSA library rejects a signature whose length differs from the modulus
/// of the key. We rely on that check in `verify_token`.
#[tokio::test]
async fn verify_token_rejects_key_of_other_size() {
    let rng = &mut rng();
    let rsa4096_key_pair = draft_rsa4096_key_pair();
    let rsa2048_key_pair = KeyPair::<Sha384, PSS, Deterministic>::generate(rng, 2048).unwrap();
    let rsa4096_key = rsa4096_key_pair.pk.clone();
    let rsa2048_key = rsa2048_key_pair.pk.clone();
    let rsa4096_token = issue_token::<BlindRsa4096>(rsa4096_key_pair).await;
    let rsa2048_token = issue_token::<BlindRsa2048>(rsa2048_key_pair).await;

    verify_token::<BlindRsa4096>(&rsa4096_key, &rsa4096_token).unwrap();
    verify_token::<BlindRsa2048>(&rsa2048_key, &rsa2048_token).unwrap();
    assert_eq!(
        verify_token::<BlindRsa4096>(&rsa2048_key, &rsa4096_token),
        Err(RedeemTokenError::InvalidSignature {
            token_type: TokenType::PublicRsa4096,
        })
    );
    assert_eq!(
        verify_token::<BlindRsa2048>(&rsa4096_key, &rsa2048_token),
        Err(RedeemTokenError::InvalidSignature {
            token_type: TokenType::PublicRsa2048,
        })
    );
}

/// An origin may hold a 2048-bit key under the truncated key ID of a 0x0006
/// token. The origin rejects the token with that key and releases the nonce.
#[tokio::test]
async fn rsa4096_origin_skips_2048_bit_key_with_same_truncated_id() {
    let rng = &mut rng();
    let rsa4096_key_pair = draft_rsa4096_key_pair();
    let rsa4096_key = rsa4096_key_pair.pk.clone();
    let truncated_token_key_id = public_key_to_truncated_token_key_id(&rsa4096_key).unwrap();
    let token = issue_token::<BlindRsa4096>(rsa4096_key_pair).await;

    let origin_key_store = OriginMemoryKeyStore::default();
    let rsa2048_key = KeyPair::<Sha384, PSS, Deterministic>::generate(rng, 2048)
        .unwrap()
        .pk;
    origin_key_store
        .insert(truncated_token_key_id, rsa2048_key)
        .await;
    let nonce_store = MemoryNonceStore::default();
    let origin_server = OriginServer::<BlindRsa4096>::new();

    assert_eq!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, token.clone())
            .await,
        Err(RedeemTokenError::InvalidSignature {
            token_type: TokenType::PublicRsa4096,
        })
    );

    // The same token redeems once the store also holds the 4096-bit key.
    origin_key_store
        .insert(truncated_token_key_id, rsa4096_key)
        .await;
    origin_server
        .redeem_token(&origin_key_store, &nonce_store, token)
        .await
        .unwrap();
}

#[tokio::test]
async fn redeem_token_supports_multiple_public_keys_per_truncated_id() {
    let rng = &mut rng();

    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    let issuer_server = IssuerServer::<BlindRsa2048>::new();
    let origin_server = OriginServer::<BlindRsa2048>::new();

    const TRUNCATED_TOKEN_KEY_ID_HEX: &str = "cd";
    const INITIAL_PUBLIC_KEY_SPKI_DER_HEX: &str = "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f003082010a0282010100abda72d4e29a23d84d1423e567aa9a1e7a6fa10fd6fddb7d2d6806369fe36b3e038bc7dbdb54cc3fd80069e1978feb0d2e7f8c6f3c8dc9358ddb00dd86024d25721e7cb216fef8f8d0d6772e2afffb47312ef593598fbdcd35ada526d36d708eb63352bc7921265df2b69bff1367f5c1f93248e2ff82b9ee8a2cea1755691a4447cb02072cf227a5743d3ee365ebdf40ac54d71c385cfb1e4c8c1cfa827b81438f7bf915235b8a8ceb8826392ca96d551392419366fc2be13654532556da13d50fd630c74c850871d537f6b9583b661165d42f92973dcbd1fb7307cf3fffbee43764f778ca29a6735b081f2060ec50ea1e101fae72ebc2f978c9d341df90d1930203010001";
    const INITIAL_SECRET_KEY_PKCS8_DER_HEX: &str = "308204be020100300d06092a864886f70d0101010500048204a8308204a40201000282010100abda72d4e29a23d84d1423e567aa9a1e7a6fa10fd6fddb7d2d6806369fe36b3e038bc7dbdb54cc3fd80069e1978feb0d2e7f8c6f3c8dc9358ddb00dd86024d25721e7cb216fef8f8d0d6772e2afffb47312ef593598fbdcd35ada526d36d708eb63352bc7921265df2b69bff1367f5c1f93248e2ff82b9ee8a2cea1755691a4447cb02072cf227a5743d3ee365ebdf40ac54d71c385cfb1e4c8c1cfa827b81438f7bf915235b8a8ceb8826392ca96d551392419366fc2be13654532556da13d50fd630c74c850871d537f6b9583b661165d42f92973dcbd1fb7307cf3fffbee43764f778ca29a6735b081f2060ec50ea1e101fae72ebc2f978c9d341df90d193020301000102820101008b424ab96e2300170066e8abb634ce0d12a430bcf837e04bf0a6921a63b85327fe919fd3ee4929f63660276cd277a23e9d4668939f5b3a0876ba585a2a84e4e50a33e05224465b94ad0e8da750dafc51756e9b3bdb609aaa96ebee9fa6c6d166240934eb5bb0dc39573c58eefb57cc13728f27f7229c59750e6d5508b182a8f005511b05dfac53021889ba8c4c1bd96b140ec17d34e4bb6f01051462ac5b92bd89c4b7380fc91f88fd957d50e9de375e10a7cc8400ed453f107903c101e07082122d8cb10be03b8409bf3c189f9fbf179e06f3bd45bdb70f76d2f31d99f6e8facd4408d817ba908feaa4d42fe8f3acf075c9aaa8512576982b7ce73f2686593102818100c659186c3a20b6380653c8ad5487e61c62bca0e1494c7b49a688409d0dbd7176f63d333bfe2752268c26d008d70b2ed974f530d19cc02dddb3baeaeea1246235ee01b6c52499bfc6aedffc1adf17f8bc3f49a2eb5e07c8f4602b598c063cc11ec148b6a947551425e42acdcbae5bc07600b6fd7c896c8a4fd7abb31f3401682902818100ddcde78c0a5120fdc53d7dd6484411a284bb94eb2afba7738614434aeaf40ba86c6772aae0e9640c6fce5796f119f20c61f2e0df1c55c56df8a6dfd54f370c8734754378c2b2a1c874f6c8ecf612bd72654bc614074ccedf101a0e2d69a5487874113932cf48d1fa7f99b4efecd9d103676ee41699af8af8076498d95b5fd35b02818051d3ddd48062906a2a8a142715d17ee844ffa6ab6a8ee7e9e98f1a80f073304530aeecdd1a2be4a34c7c92a4a2fad518173d3427b5b03efbd0b3134ae125de727b3f2fc4c325becd5bc5c1fedffcc6bbfaac094f6a9a719807b8ba979ed71fa0ed826f0105119f5f467336358a3805fd68ac1585743858133a59766b300c488902818100bd7bb0aa7709d5c8559ef18884d5f9c6bfe3cc1596f3c39ab2594f1f8a56903b02d8e121cfe0328359648a793d616fe15a2ff621440096181b8adbbf4bdbf84cece89c8a66b1d9f9f8c9f6de505db4102d2f2d7960bf221f778efabb9afc034c3bc396fcac0e46abdc244069930a853f86363a8e801e71f6efc1e5be120c6bef0281807a1d4af802d8e4c7b92de8e1bd90f73af328afe7d72a862a2c42dbeb16a51912a6697bd40cbb5674f790aba4473e33cb38b9efc9194c57fb392dd6e31e1ec6d31f7d99865ff15910c17d407de4be39972c6c90d7710bcfb1afa1cce4cf4b29d037577769fcc251a005eef7e74ed9dfacc426fd1fa79b57dbca9168d2752aa830";
    const ROTATED_PUBLIC_KEY_SPKI_DER_HEX: &str = "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f003082010a0282010100d0b87841943c6b4923e9d05733e32733eaebad32b89337d6aca739a4aeaf568eedad36b3b1ef3b01c540b1034780c2ae86d9becfae5fbc0ca1a8fd0b9cd0e4fdc109a4963e1c64aed8c08f294460f2042440fbb7646a939866fd1dbbde91786bec0cbdc88a4baf3915b303f0ed9e86cfbf38b922990da82e68cac72714a6d5f0fed457969ce3736082bf2016cca0c93396eb69765a48008043bf583a86a932ac8fb42939da54c48d4801732a902ddf229e3cd60dd0ccb0a91569b104d1bbc75e3514edb9afa56d144396e56b86c49ee58d0710d38671153735605a29fb37b6289fe7833fca44224d5b02a0a320f7726b84fea229409ebbd1784da1d5972063cb0203010001";
    const ROTATED_SECRET_KEY_PKCS8_DER_HEX: &str = "308204be020100300d06092a864886f70d0101010500048204a8308204a40201000282010100d0b87841943c6b4923e9d05733e32733eaebad32b89337d6aca739a4aeaf568eedad36b3b1ef3b01c540b1034780c2ae86d9becfae5fbc0ca1a8fd0b9cd0e4fdc109a4963e1c64aed8c08f294460f2042440fbb7646a939866fd1dbbde91786bec0cbdc88a4baf3915b303f0ed9e86cfbf38b922990da82e68cac72714a6d5f0fed457969ce3736082bf2016cca0c93396eb69765a48008043bf583a86a932ac8fb42939da54c48d4801732a902ddf229e3cd60dd0ccb0a91569b104d1bbc75e3514edb9afa56d144396e56b86c49ee58d0710d38671153735605a29fb37b6289fe7833fca44224d5b02a0a320f7726b84fea229409ebbd1784da1d5972063cb02030100010282010046046c0b0bd04ce9474beb61257de12bd075e92f27adf34067c0dd5c7a6145774312255498af392b39e19ec00bdf8cef813b508058edb2a6c6206b6ad6db58c62b58b1c6d8e52b7d6027109f7659d33642772e39f24cb260a0c3ee929472566455d65c6006cca6e64e7a342b417b399c3d78a8da8b5f8278b71cb73c4bf83fb232938044cda41fe260e42675b4b124ea2b4fee4549f3dc1557ac64da4d0fe2d2b961bf1b58a529dc96e1ea469052feb54702af43c5d73bd67d7e5ec63b34b3db53cba0c6fae490e8a11d0bc8db4832f40db7def7ece49f9a9b2de56be82e85082df2eda06a603ac09784a3f4c59914364e2a25ccce110a8aea03d0fa79093cd102818100e0a717e71004386fc832363d18e3164c0b47b5d6c8a1a309fc999f6f9a98a6c070a4fbed654f4add9d1fdfc0b1cee25b9987cd64b8811cd1cba39762830ea06f51238509fc4f57c129d109eede3a764918006efe11bbe32da38f7345da4f44e955f8909cd4f7f7bc5c0820bf9a311a0f324a86181c21fc426b6fd76d4649fdd302818100edd842416e605c04158b65481c93900ca73941195aa6ef6bc71026853e5d48ab5d6ead864f140c506b8abb148248093ecb82c31d8c609074a835f3c27e0eccec1f8409f9e3e5f66e148c61dd03a1e60ca46553c8cfd16d56d2074c0f22b53772cab1e0dd0443bbfb86ce7d7f344fc3049a25d1110a0e7839ef80a8db5c7f2f2902818069f585e99efd4e9d32a0b44266fd9ce3ab225c9afcb07854da869ed3a5e840265e3b02f43aa786993665f5444ed9549c7db2b6e6bdbb701b67e03623e9cab95327c30819e89e87b67d01b29caec68649fd7f1edac90484a75f10e6fed87430fd99660ed759ffc722598a1fe01f5aef7ea16ad30a86226577f272a2fa507fcfaf028181008aa70070de64841fc9637ac6a00a11f69e618d26b7a70b79bc111933a1d885ad888925d55f3223bf9a01c4efbec739c486a513139dab096b4848337315439188b112ab3226fdff3bcaf4cf742552f326398bec5ceb717e1917d5332cbba202d20381d0c167640929273c2702c9bf19c40c0cb1a50a44c727970c5ce38c37848902818100ba3f80decaef23ba192b813334325cdbb284cfede64ebc39d3ef1a09c672f75f6dced39228c8f791016d747974f64c5e3176f3c7fdd4d81641b321afaa29a9dce3d3f09b8698430f9a9836eeb3d1eea79c47407398e421eacdfce81e4d272e772e37f09fe145ce72e03179e7e1d7500376b9fa19b69af62948e9e470d3567ca9";

    let decode_hex = |s: &str| -> Vec<u8> { hex::decode(s).expect("valid hex") };

    let truncated_token_key_id =
        u8::from_str_radix(TRUNCATED_TOKEN_KEY_ID_HEX, 16).expect("valid truncated id");
    let initial_public_key = PublicKey::<Sha384, PSS, Deterministic>::from_spki(&decode_hex(
        INITIAL_PUBLIC_KEY_SPKI_DER_HEX,
    ))
    .expect("initial public key should decode");
    let initial_secret_key = SecretKey::<Sha384, PSS, Deterministic>::from_der(&decode_hex(
        INITIAL_SECRET_KEY_PKCS8_DER_HEX,
    ))
    .expect("initial secret key should decode");
    let initial_keypair = KeyPair {
        pk: initial_public_key.clone(),
        sk: initial_secret_key,
    };
    assert_eq!(
        truncated_token_key_id,
        public_key_to_truncated_token_key_id(&initial_keypair.pk).unwrap()
    );
    issuer_key_store
        .insert(truncated_token_key_id, initial_keypair.clone())
        .await;
    origin_key_store
        .insert(truncated_token_key_id, initial_public_key.clone())
        .await;

    let token_challenge = TokenChallenge::new(
        TokenType::PublicRsa2048,
        "example.com",
        None,
        &["example.com".to_string()],
    );

    let (token_request, token_state) =
        TokenRequest::new(rng, initial_public_key, &token_challenge).unwrap();
    let token_response = issuer_server
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap();
    let token = token_response.issue_token(&token_state).unwrap();

    let rotated_public_key = PublicKey::<Sha384, PSS, Deterministic>::from_spki(&decode_hex(
        ROTATED_PUBLIC_KEY_SPKI_DER_HEX,
    ))
    .expect("rotated public key should decode");
    let rotated_secret_key = SecretKey::<Sha384, PSS, Deterministic>::from_der(&decode_hex(
        ROTATED_SECRET_KEY_PKCS8_DER_HEX,
    ))
    .expect("rotated secret key should decode");
    let rotated_keypair = KeyPair {
        pk: rotated_public_key.clone(),
        sk: rotated_secret_key,
    };
    assert_eq!(
        truncated_token_key_id,
        public_key_to_truncated_token_key_id(&rotated_keypair.pk).unwrap()
    );

    origin_key_store
        .insert(truncated_token_key_id, rotated_public_key)
        .await;

    let stored_keys = origin_key_store.get(&truncated_token_key_id).await;
    assert_eq!(stored_keys.len(), 2);

    origin_server
        .redeem_token(&origin_key_store, &nonce_store, token)
        .await
        .unwrap();
}

fn hex_to_boxed_uint(h: &[u8]) -> BoxedUint {
    let bytes: Vec<u8> = h
        .chunks(2)
        .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
        .collect();
    let bits_precision = bytes.len() as u32 * 8;
    BoxedUint::from_be_slice(&bytes, bits_precision).unwrap()
}

#[tokio::test]
async fn public_metadata_tokens() {
    // https://gist.github.com/chris-wood/b77536febb25a5a11af428afff77820a
    const P_ENC: &[u8] = b"dcd90af1be463632c0d5ea555256a20605af3db667475e190e3af12a34a3324c46a3094062c59fb4b249e0ee6afba8bee14e0276d126c99f4784b23009bf6168ff628ac1486e5ae8e23ce4d362889de4df63109cbd90ef93db5ae64372bfe1c55f832766f21e94ea3322eb2182f10a891546536ba907ad74b8d72469bea396f3";
    const Q_ENC: &[u8] = b"f8ba5c89bd068f57234a3cf54a1c89d5b4cd0194f2633ca7c60b91a795a56fa8c8686c0e37b1c4498b851e3420d08bea29f71d195cfbd3671c6ddc49cf4c1db5b478231ea9d91377ffa98fe95685fca20ba4623212b2f2def4da5b281ed0100b651f6db32112e4017d831c0da668768afa7141d45bbc279f1e0f8735d74395b3";
    const N_ENC: &[u8] = b"d6930820f71fe517bf3259d14d40209b02a5c0d3d61991c731dd7da39f8d69821552e2318d6c9ad897e603887a476ea3162c1205da9ac96f02edf31df049bd55f142134c17d4382a0e78e275345f165fbe8e49cdca6cf5c726c599dd39e09e75e0f330a33121e73976e4facba9cfa001c28b7c96f8134f9981db6750b43a41710f51da4240fe03106c12acb1e7bb53d75ec7256da3fddd0718b89c365410fce61bc7c99b115fb4c3c318081fa7e1b65a37774e8e50c96e8ce2b2cc6b3b367982366a2bf9924c4bafdb3ff5e722258ab705c76d43e5f1f121b984814e98ea2b2b8725cd9bc905c0bc3d75c2a8db70a7153213c39ae371b2b5dc1dafcb19d6fae9";
    const E_ENC: &[u8] = b"010001";
    const D_ENC: &[u8] = b"4e21356983722aa1adedb084a483401c1127b781aac89eab103e1cfc52215494981d18dd8028566d9d499469c25476358de23821c78a6ae43005e26b394e3051b5ca206aa9968d68cae23b5affd9cbb4cb16d64ac7754b3cdba241b72ad6ddfc000facdb0f0dd03abd4efcfee1730748fcc47b7621182ef8af2eeb7c985349f62ce96ab373d2689baeaea0e28ea7d45f2d605451920ca4ea1f0c08b0f1f6711eaa4b7cca66d58a6b916f9985480f90aca97210685ac7b12d2ec3e30a1c7b97b65a18d38a93189258aa346bf2bc572cd7e7359605c20221b8909d599ed9d38164c9c4abf396f897b9993c1e805e574d704649985b600fa0ced8e5427071d7049d";
    let sk = SecretKey::new(
        PrivateKey::from_components(
            hex_to_boxed_uint(N_ENC),
            hex_to_boxed_uint(E_ENC),
            hex_to_boxed_uint(D_ENC),
            vec![hex_to_boxed_uint(P_ENC), hex_to_boxed_uint(Q_ENC)],
        )
        .unwrap(),
    );

    let public_key = sk.public_key().unwrap();

    let rng = &mut rng();

    // Server: Instantiate in-memory keystore and nonce store.
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    // Server: Create servers for issuer and origin
    let issuer_server = IssuerServer::<BlindRsa2048>::new();
    let origin_server = OriginServer::<BlindRsa2048>::new();

    // Issuer server: Create a new keypair
    let key_pair = KeyPair {
        sk,
        pk: public_key.clone(),
    };
    let token_key_id = public_key_to_truncated_token_key_id(&key_pair.pk).unwrap();

    issuer_key_store
        .insert(token_key_id, key_pair.clone())
        .await;

    origin_key_store
        .insert(
            public_key_to_truncated_token_key_id(&public_key).unwrap(),
            public_key.clone(),
        )
        .await;

    // Generate a challenge
    let token_challenge = TokenChallenge::new(
        TokenType::PublicMetadata,
        "example.com",
        None,
        &["example.com".to_string()],
    );
    let challenge_digest = token_challenge.digest().unwrap();
    let extension = Extension::new(ExtensionType(10), b"Hello world".to_vec()).unwrap();
    let extensions = Extensions::new(vec![extension]).unwrap();

    // Client: Prepare a TokenRequest after having received a challenge
    let (token_request, token_state) =
        TokenRequest::new_with_extensions(rng, public_key, &token_challenge, extensions.clone())
            .unwrap();
    assert_eq!(token_request.extensions(), Some(&extensions));

    // Issuer server: Issue a TokenResponse
    let token_response = issuer_server
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap();

    // Client: Turn the TokenResponse into a Token
    let token = token_response.issue_token(&token_state).unwrap();

    // Origin server: Compare the challenge digest
    assert_eq!(token.challenge_digest(), &challenge_digest);

    // Origin server: Redeem the token
    origin_server
        .redeem_token_with_extensions(&origin_key_store, &nonce_store, token.clone(), &extensions)
        .await
        .unwrap();

    // Origin server: Test double spend protection
    assert_eq!(
        origin_server
            .redeem_token_with_extensions(&origin_key_store, &nonce_store, token, &extensions)
            .await,
        Err(RedeemTokenError::DoubleSpending)
    );
}
