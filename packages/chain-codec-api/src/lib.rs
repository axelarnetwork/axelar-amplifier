mod client;
pub mod error;
pub mod msg;

pub use client::{Client, ClientError};
// Re-exporting types here to avoid implementors having to import them from multiple places
pub use multisig::{msg::SignerWithSig, verifier_set::VerifierSet};
pub use multisig_prover_api::payload::Payload;

/// Answers [msg::QueryMsg::ValidateKeyType] for a chain codec whose gateway verifies signatures of the `supported` key types.
pub fn validate_key_type(
    key_type: multisig::key::KeyType,
    supported: &[multisig::key::KeyType],
) -> Result<(), error::Error> {
    if supported.contains(&key_type) {
        Ok(())
    } else {
        Err(error::Error::UnsupportedKeyType(key_type))
    }
}

#[cfg(test)]
mod tests {
    use multisig::key::KeyType;

    use super::*;

    #[test]
    fn validate_key_type_accepts_only_supported_key_types() {
        assert!(validate_key_type(KeyType::Ecdsa, &[KeyType::Ecdsa]).is_ok());
        assert!(matches!(
            validate_key_type(KeyType::MlDsa65, &[KeyType::Ecdsa, KeyType::Ed25519]),
            Err(error::Error::UnsupportedKeyType(KeyType::MlDsa65))
        ));
        assert!(validate_key_type(KeyType::Ed25519, &[]).is_err());
    }
}
