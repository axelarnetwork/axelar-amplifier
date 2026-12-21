//! The compact form of a verifier set, with the keccak256 digest of each ML-DSA-65 public key in
//! place of the key.
//!
//! CosmWasm caps the request of a query from one contract to another at 64 KiB, and an ML-DSA-65
//! public key is 1952 bytes, 3.9 KB as hex in JSON. So verifier sets go to chain codecs in this
//! form. The digest is all an EVM gateway needs: a signer's address is the last 20 bytes of it.
//!
//! ECDSA and Ed25519 keys stay inline, and serialize as in [VerifierSet], so verifier sets of those
//! keys serialize the same in both forms.

use std::collections::BTreeMap;

use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, HexBinary, Uint128};
use sha3::{Digest, Keccak256};

use crate::key::PublicKey;
use crate::verifier_set::VerifierSet;

/// Compact form of [VerifierSet]: the same, except for ML-DSA-65 public keys
#[cw_serde]
pub struct CompactVerifierSet {
    pub signers: BTreeMap<String, CompactSigner>,
    pub threshold: Uint128,
    pub created_at: u64,
}

/// Compact form of [crate::msg::Signer]
#[cw_serde]
pub struct CompactSigner {
    pub address: Addr,
    pub weight: Uint128,
    pub pub_key: CompactPublicKey,
}

/// Compact form of [PublicKey]. The variants of the ECDSA and Ed25519 keys serialize as those of
/// [PublicKey].
#[cw_serde]
pub enum CompactPublicKey {
    Ecdsa(HexBinary),
    Ed25519(HexBinary),
    /// The keccak256 digest of the signer's ML-DSA-65 public key
    MlDsa65Keccak256(HexBinary),
}

/// The keccak256 digest of an ML-DSA-65 public key
pub fn ml_dsa65_key_digest(pub_key: &[u8]) -> HexBinary {
    Keccak256::digest(pub_key).to_vec().into()
}

impl From<&VerifierSet> for CompactVerifierSet {
    fn from(verifier_set: &VerifierSet) -> Self {
        // inserts rather than collect, which would add sorting code to the wasm
        let mut signers = BTreeMap::new();
        for (address, signer) in &verifier_set.signers {
            signers.insert(
                address.clone(),
                CompactSigner {
                    address: signer.address.clone(),
                    weight: signer.weight,
                    pub_key: CompactPublicKey::from(&signer.pub_key),
                },
            );
        }

        CompactVerifierSet {
            signers,
            threshold: verifier_set.threshold,
            created_at: verifier_set.created_at,
        }
    }
}

impl From<&PublicKey> for CompactPublicKey {
    fn from(pub_key: &PublicKey) -> Self {
        match pub_key {
            PublicKey::Ecdsa(key) => CompactPublicKey::Ecdsa(key.clone()),
            PublicKey::Ed25519(key) => CompactPublicKey::Ed25519(key.clone()),
            PublicKey::MlDsa65(key) => CompactPublicKey::MlDsa65Keccak256(ml_dsa65_key_digest(key)),
        }
    }
}

#[cfg(test)]
mod tests {
    use cosmwasm_std::to_json_vec;

    use super::*;
    use crate::key::KeyType;
    use crate::test::common::{
        build_verifier_set, ecdsa_test_data, ed25519_test_data, mldsa65_test_data,
    };

    #[test]
    fn ecdsa_and_ed25519_verifier_sets_serialize_as_before() {
        for verifier_set in [
            build_verifier_set(KeyType::Ecdsa, &ecdsa_test_data::signers()),
            build_verifier_set(KeyType::Ed25519, &ed25519_test_data::signers()),
        ] {
            assert_eq!(
                to_json_vec(&CompactVerifierSet::from(&verifier_set)).unwrap(),
                to_json_vec(&verifier_set).unwrap()
            );
        }
    }

    #[test]
    fn ml_dsa65_verifier_set_holds_key_digests() {
        let verifier_set = build_verifier_set(KeyType::MlDsa65, &mldsa65_test_data::signers());
        let compact = CompactVerifierSet::from(&verifier_set);

        assert_eq!(compact.signers.len(), verifier_set.signers.len());
        for (address, signer) in &verifier_set.signers {
            assert_eq!(
                compact.signers[address].pub_key,
                CompactPublicKey::MlDsa65Keccak256(ml_dsa65_key_digest(signer.pub_key.as_ref()))
            );
        }
        assert!(to_json_vec(&compact).unwrap().len() < 300 * verifier_set.signers.len());
    }
}
