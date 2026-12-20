use scrutari_verify::crypto::verify_ml_dsa_87;
use scrutari_verify::hexutil;
use serde::Deserialize;

const KNOWN_ANSWER: &str = include_str!("../vectors/ml-dsa-87-signed-by-fips204-0.4.6.json");

#[derive(Deserialize)]
struct KnownAnswer {
    message_hex: String,
    public_key_hex: String,
    signature_hex: String,
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn a_signature_made_by_fips204_0_4_6_still_verifies() -> Result<()> {
    let fixture: KnownAnswer = serde_json::from_str(KNOWN_ANSWER)?;
    let message = hexutil::decode(&fixture.message_hex)?;
    let public_key = hexutil::decode(&fixture.public_key_hex)?;
    let signature = hexutil::decode(&fixture.signature_hex)?;

    assert!(verify_ml_dsa_87(&public_key, &message, &signature));

    let mut changed_message = message.clone();
    let Some(first_byte) = changed_message.first_mut() else {
        return Err("the fixture message is empty".into());
    };
    *first_byte ^= 1;
    assert!(!verify_ml_dsa_87(&public_key, &changed_message, &signature));
    Ok(())
}
