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

/// Answers [msg::QueryMsg::ValidateStoresPublicKeys] for a chain codec whose gateway stores public
/// keys of the `stored` key types: `Ok` if `key_type` is one of them, otherwise
/// [error::Error::PublicKeysNotStored]. The multisig-prover asks this before it publishes a
/// verifier's key (`Payload::PublicKeys`). Codecs whose gateway stores no keys (Sui, Stellar,
/// Solana) answer with an empty `stored`; the EVM codec answers from `evm_gateway::stores_pub_keys`,
/// the same rule that decides its stored-key proof entries.
pub fn validate_stores_public_keys(
    key_type: multisig::key::KeyType,
    stored: &[multisig::key::KeyType],
) -> Result<(), error::Error> {
    if stored.contains(&key_type) {
        Ok(())
    } else {
        Err(error::Error::PublicKeysNotStored(key_type))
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
