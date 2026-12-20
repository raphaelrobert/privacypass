use kat_private::generate_kat_private_token;
use kat_public::generate_kat_public_token;
use p384::NistP384;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fs::File, io::Write};
use tls_codec::{Deserialize as _, Serialize as TlsSerializeTrait};
use voprf::Ristretto255;

use privacypass::{
    TokenType,
    common::private::PrivateCipherSuite,
    generic_tokens::{
        GenericBatchTokenRequest, GenericBatchTokenResponse, GenericTokenRequest,
        GenericTokenResponse, OptionalTokenResponse,
    },
    private_tokens,
    public_tokens::{self, BlindRsa2048},
    test_utils::private_memory_store::MemoryKeyStoreVoprf,
};

mod kat_private;
mod kat_public;

mod option_hex {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(opt: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            Some(bytes) => {
                let hex = hex::encode(bytes);
                serializer.serialize_str(&hex)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(hex_str) => {
                let bytes = hex::decode(&hex_str).map_err(serde::de::Error::custom)?;
                Ok(Some(bytes))
            }
            None => Ok(None),
        }
    }
}

fn hex_str_to_u16<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let s: &str = Deserialize::deserialize(deserializer)?;
    u16::from_str_radix(s, 16).map_err(serde::de::Error::custom)
}

fn u16_to_hex_str<S>(x: &u16, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let s = format!("{x:04x}");
    serializer.serialize_str(&s)
}

#[derive(Debug, Serialize, Deserialize)]
struct Issuance {
    #[serde(
        deserialize_with = "hex_str_to_u16",
        serialize_with = "u16_to_hex_str",
        alias = "type"
    )]
    token_type: u16,
    #[serde(with = "hex", alias = "skS")]
    sk_s: Vec<u8>,
    #[serde(with = "hex", alias = "pkS")]
    pk_s: Vec<u8>,
    #[serde(with = "hex")]
    token_challenge: Vec<u8>,
    #[serde(with = "hex")]
    nonce: Vec<u8>,
    #[serde(with = "hex")]
    blind: Vec<u8>,
    #[serde(with = "option_hex", default)]
    salt: Option<Vec<u8>>,
    #[serde(with = "option_hex")]
    token: Option<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GenericTokenTestVector {
    issuance: Vec<Issuance>,
    #[serde(with = "hex")]
    token_request: Vec<u8>,
    #[serde(with = "hex")]
    token_response: Vec<u8>,
}

#[tokio::test]
async fn read_kat_generic_token() {
    // === Check own KAT vectors ===

    let list: Vec<GenericTokenTestVector> =
        serde_json::from_str(include_str!("kat_vectors/generic_rs.json").trim()).unwrap();
    evaluate_kat(list).await;

    // === Check KAT vectors from Go ===

    let list: Vec<GenericTokenTestVector> =
        serde_json::from_str(include_str!("kat_vectors/generic_go.json").trim()).unwrap();
    evaluate_kat(list).await;
}

async fn evaluate_kat(list: Vec<GenericTokenTestVector>) {
    for vector in list {
        let batch_token_request =
            GenericBatchTokenRequest::tls_deserialize(&mut vector.token_request.as_slice())
                .unwrap();
        let batch_token_response =
            GenericBatchTokenResponse::tls_deserialize(&mut vector.token_response.as_slice())
                .unwrap();

        // KAT: Check the batch encodings, including absent token responses
        assert_eq!(
            batch_token_request.tls_serialize_detached().unwrap(),
            vector.token_request
        );
        assert_eq!(
            batch_token_response.tls_serialize_detached().unwrap(),
            vector.token_response
        );
        assert_eq!(
            vector.issuance.len(),
            batch_token_request.token_requests.len()
        );
        assert_eq!(
            vector.issuance.len(),
            batch_token_response.token_responses.len()
        );

        for ((mut issuance, generic_token_request), optional_token_response) in vector
            .issuance
            .into_iter()
            .zip(batch_token_request.token_requests)
            .zip(batch_token_response.token_responses)
        {
            match (
                optional_token_response.token_response,
                issuance.token.take(),
            ) {
                (Some(generic_token_response), Some(token)) => {
                    evaluate_issued_token(
                        issuance,
                        generic_token_request,
                        generic_token_response,
                        token,
                    )
                    .await;
                }
                (None, None) => evaluate_withheld_token(issuance, generic_token_request).await,
                (Some(_), None) | (None, Some(_)) => panic!(
                    "The vector token and the token response for token type {:04x} disagree \
                     on whether the token was issued",
                    issuance.token_type
                ),
            }
        }
    }
}

async fn evaluate_issued_token(
    issuance: Issuance,
    generic_token_request: GenericTokenRequest,
    generic_token_response: GenericTokenResponse,
    token: Vec<u8>,
) {
    match generic_token_request {
        GenericTokenRequest::PrivateP384(token_request) => {
            let GenericTokenResponse::PrivateP384(token_response) = generic_token_response else {
                unreachable!("Expected a PrivateTokenResponse");
            };
            evaluate_private_token(issuance, &token_request, &token_response, token).await;
        }
        GenericTokenRequest::PublicRsa2048(token_request) => {
            let GenericTokenResponse::PublicRsa2048(token_response) = generic_token_response else {
                unreachable!("Expected a PublicTokenResponse");
            };
            let token_response = token_response.tls_serialize_detached().unwrap();
            let public_token_test_vector =
                public_token_test_vector(issuance, &token_request, token_response, token);

            kat_public::evaluate_vector::<BlindRsa2048>(public_token_test_vector).await;
        }
        GenericTokenRequest::PrivateRistretto255(token_request) => {
            let GenericTokenResponse::PrivateRistretto255(token_response) = generic_token_response
            else {
                unreachable!("Expected a PrivateTokenResponse");
            };
            evaluate_private_token(issuance, &token_request, &token_response, token).await;
        }
        GenericTokenRequest::PublicRsa4096(_) => {
            unreachable!("The generic test vectors contain no 0x0006 tokens")
        }
    }
}

async fn evaluate_private_token<CS: PrivateCipherSuite>(
    issuance: Issuance,
    token_request: &private_tokens::TokenRequest<CS>,
    token_response: &private_tokens::TokenResponse<CS>,
    token: Vec<u8>,
) {
    let token_response = token_response.tls_serialize_detached().unwrap();
    let private_token_test_vector =
        private_token_test_vector(issuance, token_request, token_response, token);

    kat_private::evaluate_vector::<CS>(private_token_test_vector).await;
}

/// Checks the parameters of a token that the Issuer withheld.
///
/// The vector contains no token response or token for a withheld token. The token request is
/// the only output left to check. The request checks leave the empty fields unread.
async fn evaluate_withheld_token(issuance: Issuance, generic_token_request: GenericTokenRequest) {
    match generic_token_request {
        GenericTokenRequest::PrivateP384(token_request) => {
            evaluate_withheld_private_token(issuance, &token_request).await;
        }
        GenericTokenRequest::PublicRsa2048(token_request) => {
            let public_token_test_vector =
                public_token_test_vector(issuance, &token_request, Vec::new(), Vec::new());
            kat_public::evaluate_token_request::<BlindRsa2048>(&public_token_test_vector);
        }
        GenericTokenRequest::PrivateRistretto255(token_request) => {
            evaluate_withheld_private_token(issuance, &token_request).await;
        }
        GenericTokenRequest::PublicRsa4096(_) => {
            unreachable!("The generic test vectors contain no 0x0006 tokens")
        }
    }
}

async fn evaluate_withheld_private_token<CS: PrivateCipherSuite>(
    issuance: Issuance,
    token_request: &private_tokens::TokenRequest<CS>,
) {
    let private_token_test_vector =
        private_token_test_vector(issuance, token_request, Vec::new(), Vec::new());
    kat_private::evaluate_token_request(
        &private_tokens::server::Server::new(),
        &MemoryKeyStoreVoprf::<CS>::default(),
        &private_token_test_vector,
    )
    .await;
}

fn private_token_test_vector<CS: PrivateCipherSuite>(
    issuance: Issuance,
    token_request: &private_tokens::TokenRequest<CS>,
    token_response: Vec<u8>,
    token: Vec<u8>,
) -> kat_private::PrivateTokenTestVector {
    kat_private::PrivateTokenTestVector {
        sk_s: issuance.sk_s,
        pk_s: issuance.pk_s,
        token_challenge: issuance.token_challenge,
        nonce: issuance.nonce,
        blind: issuance.blind,
        token_request: token_request.tls_serialize_detached().unwrap(),
        token_response,
        token,
    }
}

fn public_token_test_vector(
    issuance: Issuance,
    token_request: &public_tokens::TokenRequest<BlindRsa2048>,
    token_response: Vec<u8>,
    token: Vec<u8>,
) -> kat_public::PublicTokenTestVector {
    kat_public::PublicTokenTestVector {
        sk_s: issuance.sk_s,
        pk_s: issuance.pk_s,
        token_challenge: issuance.token_challenge,
        nonce: issuance.nonce,
        blind: issuance.blind,
        salt: issuance.salt.unwrap(),
        token_request: token_request.tls_serialize_detached().unwrap(),
        token_response,
        token,
    }
}

#[tokio::test]
async fn write_kat_generic_token() {
    let mut elements = Vec::new();

    for i in 1..4 {
        // Generate a new test vector
        let vector = match i {
            1 => generate_kat_generic_token_1().await,
            2 => generate_kat_generic_token_2().await,
            3 => generate_kat_generic_token_3().await,
            _ => unreachable!(),
        };

        elements.push(vector);
    }

    let data = serde_json::to_string_pretty(&elements).unwrap();

    println!("Evaluating KAT...");

    evaluate_kat(elements).await;

    let mut file = File::create("tests/kat_vectors/generic_rs-new.json").unwrap();
    file.write_all(data.as_bytes()).unwrap();
}

async fn generate_kat_generic_token_1() -> GenericTokenTestVector {
    // We withhold the first token to match the partial issuance in generic test vector 6 of
    // the batched tokens draft.
    let (mut issuance1, request1, _) = generate_private_token::<NistP384>().await;
    issuance1.token = None;
    let (issuance2, request2, response2) = generate_public_token().await;

    batch_generated_tokens(vec![
        (issuance1, request1, None),
        (issuance2, request2, Some(response2)),
    ])
}

async fn generate_kat_generic_token_2() -> GenericTokenTestVector {
    let (issuance1, request1, response1) = generate_public_token().await;
    let (issuance2, request2, response2) = generate_private_token::<NistP384>().await;

    batch_generated_tokens(vec![
        (issuance1, request1, Some(response1)),
        (issuance2, request2, Some(response2)),
    ])
}

async fn generate_kat_generic_token_3() -> GenericTokenTestVector {
    let (issuance1, request1, response1) = generate_private_token::<NistP384>().await;
    let (issuance2, request2, response2) = generate_public_token().await;
    let (issuance3, request3, response3) = generate_private_token::<Ristretto255>().await;
    let (issuance4, request4, response4) = generate_public_token().await;

    batch_generated_tokens(vec![
        (issuance1, request1, Some(response1)),
        (issuance2, request2, Some(response2)),
        (issuance3, request3, Some(response3)),
        (issuance4, request4, Some(response4)),
    ])
}

fn batch_generated_tokens(
    batch: Vec<(Issuance, GenericTokenRequest, Option<GenericTokenResponse>)>,
) -> GenericTokenTestVector {
    let mut issuances = Vec::with_capacity(batch.len());
    let mut token_requests = Vec::with_capacity(batch.len());
    let mut token_responses = Vec::with_capacity(batch.len());
    for (issuance, token_request, token_response) in batch {
        issuances.push(issuance);
        token_requests.push(token_request);
        token_responses.push(OptionalTokenResponse { token_response });
    }

    let batch_token_request = GenericBatchTokenRequest { token_requests };
    let batch_token_response = GenericBatchTokenResponse { token_responses };

    GenericTokenTestVector {
        issuance: issuances,
        token_request: batch_token_request.tls_serialize_detached().unwrap(),
        token_response: batch_token_response.tls_serialize_detached().unwrap(),
    }
}

async fn generate_private_token<CS: PrivateCipherSuite>()
-> (Issuance, GenericTokenRequest, GenericTokenResponse) {
    let pv = generate_kat_private_token::<CS>().await;

    let issuance = Issuance {
        token_type: CS::token_type() as u16,
        sk_s: pv.sk_s,
        pk_s: pv.pk_s,
        token_challenge: pv.token_challenge,
        nonce: pv.nonce,
        blind: pv.blind,
        salt: None,
        token: Some(pv.token),
    };

    match CS::token_type() {
        TokenType::PrivateP384 => {
            let token_request = private_tokens::TokenRequest::<NistP384>::tls_deserialize(
                &mut pv.token_request.as_slice(),
            )
            .unwrap();
            let token_response = private_tokens::TokenResponse::<NistP384>::tls_deserialize(
                &mut pv.token_response.as_slice(),
            )
            .unwrap();

            (
                issuance,
                GenericTokenRequest::PrivateP384(Box::new(token_request)),
                GenericTokenResponse::PrivateP384(Box::new(token_response)),
            )
        }
        TokenType::PrivateRistretto255 => {
            let token_request = private_tokens::TokenRequest::<Ristretto255>::tls_deserialize(
                &mut pv.token_request.as_slice(),
            )
            .unwrap();
            let token_response = private_tokens::TokenResponse::<Ristretto255>::tls_deserialize(
                &mut pv.token_response.as_slice(),
            )
            .unwrap();

            (
                issuance,
                GenericTokenRequest::PrivateRistretto255(Box::new(token_request)),
                GenericTokenResponse::PrivateRistretto255(Box::new(token_response)),
            )
        }
        _ => unreachable!(),
    }
}

async fn generate_public_token() -> (Issuance, GenericTokenRequest, GenericTokenResponse) {
    let pv = generate_kat_public_token().await;

    let token_request = public_tokens::TokenRequest::<BlindRsa2048>::tls_deserialize(
        &mut pv.token_request.as_slice(),
    )
    .unwrap();
    let token_response = public_tokens::TokenResponse::<BlindRsa2048>::tls_deserialize(
        &mut pv.token_response.as_slice(),
    )
    .unwrap();

    let issuance = Issuance {
        token_type: TokenType::PublicRsa2048 as u16,
        sk_s: pv.sk_s,
        pk_s: pv.pk_s,
        token_challenge: pv.token_challenge,
        nonce: pv.nonce,
        blind: pv.blind,
        salt: Some(pv.salt),
        token: Some(pv.token),
    };

    (
        issuance,
        GenericTokenRequest::PublicRsa2048(Box::new(token_request)),
        GenericTokenResponse::PublicRsa2048(Box::new(token_response)),
    )
}
