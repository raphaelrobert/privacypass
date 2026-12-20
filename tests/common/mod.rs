use blind_rsa_signatures::{Deterministic, KeyPair, PSS, SecretKey, Sha384};
use privacypass::{TokenType, auth::authenticate::TokenChallenge};

/// Returns the issuer key pair of the draft-meunier-privacypass-blindrsa-4096
/// test vectors. Generating a 4096-bit key takes several seconds in debug
/// builds, and most tests do not need a fresh key.
pub fn draft_rsa4096_key_pair() -> KeyPair<Sha384, PSS, Deterministic> {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../kat_vectors/public_rsa4096_draft.json")).unwrap();
    let pem = hex::decode(vectors[0]["skI"].as_str().unwrap()).unwrap();
    let sk = SecretKey::from_pem(std::str::from_utf8(&pem).unwrap()).unwrap();
    let pk = sk.public_key().unwrap();
    KeyPair { sk, pk }
}

/// Returns a challenge of the given token type for the origin `example.com`.
pub fn challenge(token_type: TokenType) -> TokenChallenge {
    TokenChallenge::new(
        token_type,
        "example.com",
        None,
        &["example.com".to_string()],
    )
}
