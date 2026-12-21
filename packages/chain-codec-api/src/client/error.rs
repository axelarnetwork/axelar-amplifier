use axelar_wasm_std::hash::Hash;
use cosmwasm_schema::cw_serde;
use multisig::compact::CompactVerifierSet;
use multisig::key::KeyType;

use crate::msg::{PayloadWithKeyDigests, QueryMsg};

#[derive(thiserror::Error)]
#[cw_serde]
pub enum ClientError {
    #[error("failed to encode execution data. multisig session {multisig_session_id} of {multisig}, payload: {payload:?}")]
    EncodeExecData {
        domain_separator: Hash,
        multisig: String,
        multisig_session_id: cosmwasm_std::Uint64,
        payload: PayloadWithKeyDigests,
    },
    #[error("failed to validate address: {address}")]
    ValidateAddress { address: String },
    #[error("chain codec does not support key type {key_type}")]
    ValidateKeyType { key_type: KeyType },
    #[error("failed to get payload digest. verifier_set: {verifier_set:?}, payload: {payload:?}")]
    PayloadDigest {
        domain_separator: Hash,
        verifier_set: CompactVerifierSet,
        payload: PayloadWithKeyDigests,
    },
}

impl ClientError {
    pub fn for_query(value: QueryMsg) -> Self {
        match value {
            QueryMsg::EncodeExecData {
                domain_separator,
                multisig,
                multisig_session_id,
                payload,
            } => ClientError::EncodeExecData {
                domain_separator,
                multisig,
                multisig_session_id,
                payload,
            },
            QueryMsg::ValidateAddress { address } => ClientError::ValidateAddress { address },
            QueryMsg::ValidateKeyType { key_type } => ClientError::ValidateKeyType { key_type },
            QueryMsg::PayloadDigest {
                domain_separator,
                verifier_set,
                payload,
            } => ClientError::PayloadDigest {
                domain_separator,
                verifier_set,
                payload,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cosmwasm_std::{Addr, HexBinary, Uint128};
    use multisig::key::PublicKey;
    use multisig::msg::Signer;
    use multisig::verifier_set::VerifierSet;
    use multisig_prover_api::payload::Payload;

    use super::*;

    fn dummy_verifier_set() -> VerifierSet {
        let mut signers = BTreeMap::new();
        signers.insert(
            "signer".to_string(),
            Signer {
                address: Addr::unchecked("signer"),
                weight: Uint128::one(),
                pub_key: PublicKey::Ecdsa(HexBinary::from(&[1u8; 33][..])),
            },
        );
        VerifierSet {
            signers,
            threshold: Uint128::one(),
            created_at: 1,
        }
    }

    #[test]
    fn for_query_payload_digest() {
        let query = QueryMsg::PayloadDigest {
            domain_separator: [0u8; 32],
            verifier_set: (&dummy_verifier_set()).into(),
            payload: (&Payload::Messages(vec![])).into(),
        };

        let err = ClientError::for_query(query);
        assert!(matches!(err, ClientError::PayloadDigest { .. }));
    }
}
