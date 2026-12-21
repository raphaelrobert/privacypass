use std::{fmt::Debug, fs::File, io::Write};

use serde::{Deserialize, Serialize};

use blind_rsa_signatures::{DefaultRng, Deterministic, KeyPair, PSS, PublicKey, SecretKey, Sha384};

use blind_rsa_signatures::reexports::rand::Rng;
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};

use privacypass::{
    Nonce,
    auth::authenticate::TokenChallenge,
    public_tokens::{
        BlindRsa2048, BlindRsa4096, PublicCipherSuite, PublicToken, TokenRequest, TokenState,
        det_rng::DeterministicRng, public_key_to_truncated_token_key_id, server::*,
    },
    test_utils::{
        nonce_store::MemoryNonceStore,
        public_memory_store::{IssuerMemoryKeyStore, OriginMemoryKeyStore},
    },
};

#[derive(Serialize, Deserialize)]
pub(crate) struct PublicTokenTestVector {
    #[serde(with = "hex", alias = "skS", alias = "skI")]
    pub(crate) sk_s: Vec<u8>,
    #[serde(with = "hex", alias = "pkS", alias = "pkI")]
    pub(crate) pk_s: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) token_challenge: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) nonce: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) blind: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) salt: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) token_request: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) token_response: Vec<u8>,
    #[serde(with = "hex")]
    pub(crate) token: Vec<u8>,
}

#[tokio::test]
async fn read_kat_public_token() {
    // === Check own KAT vectors ===

    let list: Vec<PublicTokenTestVector> =
        serde_json::from_str(include_str!("kat_vectors/public_rs.json").trim()).unwrap();
    evaluate_kat::<BlindRsa2048>(list).await;

    // === Check KAT vectors from Go ===

    let list: Vec<PublicTokenTestVector> =
        serde_json::from_str(include_str!("kat_vectors/public_go.json").trim()).unwrap();
    evaluate_kat::<BlindRsa2048>(list).await;
}

#[tokio::test]
async fn read_kat_public_rsa4096_token() {
    // === Check KAT vectors from draft-meunier-privacypass-blindrsa-4096-00 Appendix A ===

    let list: Vec<PublicTokenTestVector> =
        serde_json::from_str(include_str!("kat_vectors/public_rsa4096_draft.json").trim()).unwrap();
    assert_eq!(list.len(), 2);
    evaluate_kat::<BlindRsa4096>(list).await;
}

async fn evaluate_kat<V: PublicCipherSuite>(list: Vec<PublicTokenTestVector>) {
    for vector in list {
        evaluate_vector::<V>(vector).await;
    }
}

pub(crate) async fn evaluate_vector<V: PublicCipherSuite>(vector: PublicTokenTestVector) {
    // Server: Instantiate in-memory keystore and nonce store.
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    // Server: Create servers for issuer and origin
    let issuer_server = IssuerServer::<V>::new();
    let origin_server = OriginServer::<V>::new();

    let (keypair, token_request, token_state) = evaluate_token_request::<V>(&vector);
    let pub_key = keypair.pk.clone();

    // Issuer server: Set the keypair
    issuer_server
        .set_keypair(&issuer_key_store, keypair)
        .await
        .unwrap();

    // Origin key store: Set the public key
    origin_key_store
        .insert(
            public_key_to_truncated_token_key_id(&pub_key).unwrap(),
            pub_key,
        )
        .await;

    // Issuer server: Issue a TokenResponse
    let token_response = issuer_server
        .issue_token_response(&issuer_key_store, token_request)
        .await
        .unwrap();

    // KAT: Check token response
    assert_round_trip(&token_response, &vector.token_response);

    // Client: Turn the TokenResponse into a Token
    let token = token_response.issue_token(&token_state).unwrap();

    // Compare the challenge digest
    let token_challenge = TokenChallenge::deserialize(vector.token_challenge.as_slice()).unwrap();
    assert_eq!(token.challenge_digest(), &token_challenge.digest().unwrap());

    // Origin server: Redeem the token
    assert!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, token.clone())
            .await
            .is_ok()
    );

    // KAT: Check token
    assert_eq!(token.tls_serialize_detached().unwrap(), vector.token);
    let decoded_token = PublicToken::<V>::tls_deserialize_exact(&vector.token).unwrap();
    assert_eq!(
        decoded_token.tls_serialize_detached().unwrap(),
        vector.token
    );
}

/// Checks that `value` encodes to `bytes` and that `bytes` decode to `value`.
fn assert_round_trip<T: TlsSerializeTrait + TlsDeserializeTrait + PartialEq + Debug>(
    value: &T,
    bytes: &[u8],
) {
    assert_eq!(value.tls_serialize_detached().unwrap(), bytes);
    assert_eq!(&T::tls_deserialize_exact(bytes).unwrap(), value);
}

/// Derives the token request from the vector keys and the deterministic vector inputs.
///
/// Checks the public key, the token challenge type and the token request against the vector.
/// The `token_response` and `token` fields stay unread.
pub(crate) fn evaluate_token_request<V: PublicCipherSuite>(
    vector: &PublicTokenTestVector,
) -> (
    KeyPair<Sha384, PSS, Deterministic>,
    TokenRequest<V>,
    TokenState<V>,
) {
    // Keys
    let sec_key =
        SecretKey::<Sha384, PSS, Deterministic>::from_pem(&String::from_utf8_lossy(&vector.sk_s))
            .unwrap();
    let pub_key = PublicKey::<Sha384, PSS, Deterministic>::from_spki(&vector.pk_s).unwrap();

    // KAT: Check public key
    // Derive the public key from the private and compare it
    assert_eq!(
        sec_key.public_key().unwrap().to_spki().unwrap(),
        pub_key.to_spki().unwrap()
    );

    // Serialize the public key and compare it
    assert_eq!(serialize_public_key(&pub_key).unwrap(), vector.pk_s);

    // Prepare the deterministic number generator
    let mut blind = vector.blind.clone();
    blind.reverse();

    let det_rng = &mut DeterministicRng::new(vector.nonce.clone(), vector.salt.clone(), blind);

    let token_challenge = TokenChallenge::deserialize(vector.token_challenge.as_slice()).unwrap();

    // KAT: Check token challenge type
    assert_eq!(token_challenge.token_type(), V::TOKEN_TYPE);

    let (token_request, token_state) =
        TokenRequest::<V>::new(det_rng, pub_key.clone(), &token_challenge).unwrap();

    // KAT: Check token request
    assert_round_trip(&token_request, &vector.token_request);

    let keypair = KeyPair {
        sk: sec_key,
        pk: pub_key,
    };
    (keypair, token_request, token_state)
}

#[tokio::test]
async fn write_kat_public_token() {
    let mut elements = Vec::new();

    for _ in 0..5 {
        // Generate a new test vector
        let vector = generate_kat_public_token().await;

        elements.push(vector);
    }

    let data = serde_json::to_string_pretty(&elements).unwrap();

    evaluate_kat::<BlindRsa2048>(elements).await;

    let mut file = File::create("tests/kat_vectors/public_rs-new.json").unwrap();
    file.write_all(data.as_bytes()).unwrap();
}

pub(crate) async fn generate_kat_public_token() -> PublicTokenTestVector {
    // Server: Instantiate in-memory keystore and nonce store.
    let issuer_key_store = IssuerMemoryKeyStore::default();
    let origin_key_store = OriginMemoryKeyStore::default();
    let nonce_store = MemoryNonceStore::default();

    // Server: Create servers for issuer and origin
    let issuer_server = IssuerServer::<BlindRsa2048>::new();
    let origin_server = OriginServer::<BlindRsa2048>::new();

    // Keys
    let keypair = KeyPair::<Sha384, PSS, Deterministic>::generate(&mut DefaultRng, 2048).unwrap();

    let sk_s = keypair.sk.to_pem().unwrap().into_bytes();
    let pk_s = serialize_public_key(&keypair.pk).unwrap();

    // Issuer server: Set the keypair
    issuer_server
        .set_keypair(&issuer_key_store, keypair.clone())
        .await
        .unwrap();

    // Origin key store: Set the public key
    origin_key_store
        .insert(
            public_key_to_truncated_token_key_id(&keypair.pk).unwrap(),
            keypair.pk.clone(),
        )
        .await;

    // Prepare the deterministic number generator
    let mut nonce: Nonce = [0u8; 32];
    DefaultRng.fill_bytes(&mut nonce);

    let mut blind = [0u8; 256];
    DefaultRng.fill_bytes(&mut blind);

    let mut salt = [0u8; 48];
    DefaultRng.fill_bytes(&mut salt);

    let det_rng = &mut DeterministicRng::new(
        nonce.clone().to_vec(),
        salt.clone().to_vec(),
        blind.clone().to_vec(),
    );

    let redemption_context = if DefaultRng.next_u32().is_multiple_of(2) {
        let mut bytes = [0u8; 32];
        DefaultRng.fill_bytes(&mut bytes);
        Some(bytes)
    } else {
        None
    };

    let kat_token_challenge = TokenChallenge::new(
        privacypass::TokenType::PublicRsa2048,
        "Issuer Name",
        redemption_context,
        &["a".to_string(), "b".to_string(), "c".to_string()],
    );

    let token_challenge = kat_token_challenge.tls_serialize_detached().unwrap();

    let challenge_digest: [u8; 32] = kat_token_challenge.digest().unwrap();

    let (kat_token_request, token_state) =
        TokenRequest::new(det_rng, keypair.pk, &kat_token_challenge).unwrap();

    let nonce = nonce.to_vec();
    let mut blind = blind.to_vec();
    let salt = salt.to_vec();

    if let Some(additional_blind) = det_rng.additional_blind() {
        blind = additional_blind.to_vec();
    }

    blind.reverse();

    let token_request = kat_token_request.tls_serialize_detached().unwrap();

    // Issuer server: Issue a TokenResponse
    let kat_token_response = issuer_server
        .issue_token_response(&issuer_key_store, kat_token_request)
        .await
        .unwrap();

    let token_response = kat_token_response.tls_serialize_detached().unwrap();

    // Client: Turn the TokenResponse into a Token
    let kat_token = kat_token_response.issue_token(&token_state).unwrap();

    let token = kat_token.tls_serialize_detached().unwrap();

    // Compare the challenge digest
    assert_eq!(kat_token.challenge_digest(), &challenge_digest);

    // Origin server: Redeem the token
    assert!(
        origin_server
            .redeem_token(&origin_key_store, &nonce_store, kat_token.clone())
            .await
            .is_ok()
    );

    PublicTokenTestVector {
        sk_s,
        pk_s,
        token_challenge,
        nonce,
        blind,
        salt,
        token_request,
        token_response,
        token,
    }
}
