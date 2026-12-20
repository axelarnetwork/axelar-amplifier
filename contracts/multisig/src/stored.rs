//! The stored form of a verifier set, which leaves ML-DSA-65 public keys out.
//!
//! An ML-DSA-65 public key is 1952 bytes, 3.9 KB as hex in JSON. Stored inline, a verifier set of
//! 31 ML-DSA-65 signers would exceed the largest value CosmWasm stores under one key (128 KiB),
//! and every read of the set (each signature submission) would load all the keys. So a stored
//! verifier set holds only the keccak256 digest of each ML-DSA-65 key
//! ([StoredPublicKey::MlDsa65Keccak256]), and the contract that stores the set keeps the keys
//! where it can find them by signer and digest: the multisig contract in its `pub_keys` map, where
//! every verifier registers its key anyway.
//!
//! ECDSA and Ed25519 keys stay inline, and serialize as in [VerifierSet], so verifier sets of those
//! keys are stored byte for byte as before. The verifier set id is the hash of the full set, with
//! the keys loaded.

use std::collections::BTreeMap;

use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, HexBinary, StdResult, Uint128};
use sha3::{Digest, Keccak256};

use crate::key::PublicKey;
use crate::msg::Signer;
use crate::verifier_set::VerifierSet;

/// Stored form of [VerifierSet]: the same, except for ML-DSA-65 public keys
#[cw_serde]
pub struct StoredVerifierSet {
    pub signers: BTreeMap<String, StoredSigner>,
    pub threshold: Uint128,
    pub created_at: u64,
}

/// Stored form of [Signer]
#[cw_serde]
pub struct StoredSigner {
    pub address: Addr,
    pub weight: Uint128,
    pub pub_key: StoredPublicKey,
}

/// Stored form of [PublicKey]. The variants of the ECDSA and Ed25519 keys serialize as those of
/// [PublicKey].
#[cw_serde]
pub enum StoredPublicKey {
    Ecdsa(HexBinary),
    Ed25519(HexBinary),
    /// The keccak256 digest of the signer's ML-DSA-65 public key
    MlDsa65Keccak256(HexBinary),
}

/// The keccak256 digest an ML-DSA-65 public key is stored by
pub fn ml_dsa65_key_digest(pub_key: &[u8]) -> HexBinary {
    Keccak256::digest(pub_key).to_vec().into()
}

impl From<&VerifierSet> for StoredVerifierSet {
    fn from(verifier_set: &VerifierSet) -> Self {
        // inserts rather than collect, which would add sorting code to the wasm
        let mut signers = BTreeMap::new();
        for (address, signer) in &verifier_set.signers {
            signers.insert(
                address.clone(),
                StoredSigner {
                    address: signer.address.clone(),
                    weight: signer.weight,
                    pub_key: StoredPublicKey::from(&signer.pub_key),
                },
            );
        }

        StoredVerifierSet {
            signers,
            threshold: verifier_set.threshold,
            created_at: verifier_set.created_at,
        }
    }
}

impl From<&PublicKey> for StoredPublicKey {
    fn from(pub_key: &PublicKey) -> Self {
        match pub_key {
            PublicKey::Ecdsa(key) => StoredPublicKey::Ecdsa(key.clone()),
            PublicKey::Ed25519(key) => StoredPublicKey::Ed25519(key.clone()),
            PublicKey::MlDsa65(key) => StoredPublicKey::MlDsa65Keccak256(ml_dsa65_key_digest(key)),
        }
    }
}

impl StoredVerifierSet {
    /// The full verifier set. `ml_dsa65_key` returns the ML-DSA-65 public key of a signer by its
    /// address and the digest of the key.
    pub fn load_keys(
        self,
        ml_dsa65_key: impl Fn(&Addr, &HexBinary) -> StdResult<HexBinary>,
    ) -> StdResult<VerifierSet> {
        let mut signers = BTreeMap::new();
        for (address, signer) in self.signers {
            let pub_key = signer.load_key(&ml_dsa65_key)?;
            signers.insert(
                address,
                Signer {
                    address: signer.address,
                    weight: signer.weight,
                    pub_key,
                },
            );
        }

        Ok(VerifierSet {
            signers,
            threshold: self.threshold,
            created_at: self.created_at,
        })
    }
}

impl StoredSigner {
    /// The signer's public key. See [StoredVerifierSet::load_keys].
    pub fn load_key(
        &self,
        ml_dsa65_key: impl Fn(&Addr, &HexBinary) -> StdResult<HexBinary>,
    ) -> StdResult<PublicKey> {
        Ok(match &self.pub_key {
            StoredPublicKey::Ecdsa(key) => PublicKey::Ecdsa(key.clone()),
            StoredPublicKey::Ed25519(key) => PublicKey::Ed25519(key.clone()),
            StoredPublicKey::MlDsa65Keccak256(digest) => {
                PublicKey::MlDsa65(ml_dsa65_key(&self.address, digest)?)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use cosmwasm_std::{to_json_vec, StdError};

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
            let stored = StoredVerifierSet::from(&verifier_set);
            assert_eq!(
                to_json_vec(&stored).unwrap(),
                to_json_vec(&verifier_set).unwrap()
            );
            assert_eq!(
                stored
                    .load_keys(|_, _| panic!("no ML-DSA-65 keys"))
                    .unwrap(),
                verifier_set
            );
        }
    }

    #[test]
    fn ml_dsa65_verifier_set_holds_key_digests() {
        let verifier_set = build_verifier_set(KeyType::MlDsa65, &mldsa65_test_data::signers());
        let stored = StoredVerifierSet::from(&verifier_set);

        let keys: HashMap<HexBinary, HexBinary> = verifier_set
            .signers
            .values()
            .map(|signer| {
                let key = HexBinary::from(signer.pub_key.as_ref());
                (ml_dsa65_key_digest(&key), key)
            })
            .collect();
        assert_eq!(keys.len(), stored.signers.len());
        for signer in stored.signers.values() {
            let StoredPublicKey::MlDsa65Keccak256(digest) = &signer.pub_key else {
                panic!("ML-DSA-65 key stored inline");
            };
            assert_eq!(digest.len(), 32);
            assert!(keys.contains_key(digest));
        }
        assert!(to_json_vec(&stored).unwrap().len() < 300 * verifier_set.signers.len());

        let loaded = stored
            .clone()
            .load_keys(|_, digest| Ok(keys[digest].clone()))
            .unwrap();
        assert_eq!(loaded, verifier_set);
        assert_eq!(loaded.id(), verifier_set.id());

        assert!(stored
            .load_keys(|_, _| Err(StdError::not_found("key")))
            .is_err());
    }
}
