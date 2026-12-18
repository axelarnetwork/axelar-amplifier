use axelar_wasm_std::hash::Hash;
use axelar_wasm_std::MajorityThreshold;
use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{HexBinary, Uint64};
use msgs_derive::Permissions;
use multisig::key::KeyType;
use router_api::CrossChainId;

use crate::payload::Payload;

#[cw_serde]
pub struct InstantiateMsg {
    /// Address that can execute all messages that either have unrestricted or admin permission level, such as Updateverifier set.
    /// Should be set to a trusted address that can react to unexpected interruptions to the contract's operation.
    pub admin_address: String,
    /// Address that can call all messages of unrestricted, admin and governance permission level, such as UpdateSigningThreshold.
    /// This address can execute messages that bypasses verification checks to rescue the contract if it got into an otherwise unrecoverable state due to external forces.
    /// On mainnet, it should match the address of the Cosmos governance module.
    pub governance_address: String,
    /// Address of the gateway on axelar associated with the destination chain. For example, if this prover is creating proofs to
    /// be relayed to Ethereum, this is the address of the gateway on Axelar for Ethereum.
    pub gateway_address: String,
    /// Address of the multisig contract on axelar.
    pub multisig_address: String,
    /// Address of the coordinator contract on axelar.
    pub coordinator_address: String,
    /// Address of the service registry contract on axelar.
    pub service_registry_address: String,
    /// Address of the voting verifier contract on axelar associated with the destination chain. For example, if this prover is creating
    /// proofs to be relayed to Ethereum, this is the address of the voting verifier for Ethereum.
    pub voting_verifier_address: String,
    /// Address of the chain codec contract on axelar associated with the destination chain.
    /// This is the contract that encodes the execute data for the target chain that the relayer will submit.
    pub chain_codec_address: String,
    /// Threshold of weighted signatures required for signing to be considered complete
    pub signing_threshold: MajorityThreshold,
    /// Name of service in the service registry for which verifiers are registered.
    pub service_name: String,
    /// TODO: Change to ChainName
    /// Name of chain for which this prover contract creates proofs.
    pub chain_name: String,
    /// Maximum tolerable difference between currently active verifier set and registered verifier set.
    /// The verifier set registered in the service registry must be different by more than this number
    /// of verifiers before calling UpdateVerifierSet. For example, if this is set to 1, UpdateVerifierSet
    /// will fail unless the registered verifier set and active verifier set differ by more than 1.
    pub verifier_set_diff_threshold: u32,
    /// Public key type verifiers use for signing payload. Different blockchains support different cryptographic signature algorithms (ECDSA, Ed25519, etc).
    /// This defines the specific signature algorithm to use for this prover, which should correspond to the signature algorithm used by the gateway
    /// deployed on the destination chain. The multisig contract supports multiple public keys per verifier (each a different type of key), and this
    /// parameter controls which registered public key to use for signing for each verifier registered to the destination chain.
    pub key_type: KeyType,
    /// An opaque value created to distinguish distinct chains that the external gateway should be initialized with.
    /// Value must be a String in hex format without `0x`, e.g. "598ba04d225cec385d1ce3cf3c9a076af803aa5c614bc0e0d176f04ac8d28f55".
    #[serde(with = "axelar_wasm_std::hex")] // (de)serialization with hex module
    #[schemars(with = "String")] // necessary attribute in conjunction with #[serde(with ...)]
    pub domain_separator: Hash,
    /// Whether to send the `NotifySigningSession` message to the chain-codec contract after a signing session is created.
    /// Disabling this will save some gas.
    pub notify_signing_session: bool,
    /// Whether to expect the full message payloads during proof construction. Disable this if your relayer does not send the full message payloads.
    pub expect_full_message_payloads: bool,
}

#[cw_serde]
#[serde(untagged)]
pub enum ConstructProofMsg {
    /// This variant is the default one and is used by most prover contracts.
    Messages(Vec<CrossChainId>),
    /// This variant was introduced for external integrations that need to receive the full message payloads in their chain-codec contract.
    WithFullPayloads {
        message_ids: Vec<CrossChainId>,
        full_message_payloads: Vec<HexBinary>,
    },
}

impl ConstructProofMsg {
    pub fn ids_and_payloads(self) -> (Vec<CrossChainId>, Option<Vec<HexBinary>>) {
        match self {
            ConstructProofMsg::Messages(message_ids) => (message_ids, None),
            ConstructProofMsg::WithFullPayloads {
                message_ids,
                full_message_payloads,
            } => (message_ids, Some(full_message_payloads)),
        }
    }
}

#[cw_serde]
#[derive(Permissions)]
pub enum ExecuteMsg {
    // Start building a proof that includes specified messages
    // Queries the gateway for actual message contents
    #[permission(Any)]
    ConstructProof(ConstructProofMsg),

    #[permission(Elevated)]
    UpdateVerifierSet,

    #[permission(Any)]
    ConfirmVerifierSet,
    // Updates the signing threshold. The threshold currently in use does not change.
    // The verifier set must be updated and confirmed for the change to take effect.
    #[permission(Governance)]
    UpdateSigningThreshold {
        new_signing_threshold: MajorityThreshold,
    },
    #[permission(Governance)]
    UpdateAdmin { new_admin_address: String },

    /// Has the current verifier set sign the sender's public key, so the external gateway can store
    /// it and proofs can refer to the sender instead of carrying its key. The sender must be an
    /// active verifier of this chain with a public key of the chain's key type. Does nothing if the
    /// external gateway doesn't store public keys of that key type.
    #[permission(Any)]
    PublishPublicKey,

    /// Has the current verifier set sign the public keys of `verifiers` (of the chain's key type),
    /// e.g. for a chain deployed after its verifiers registered their keys.
    #[permission(Elevated)]
    PublishPublicKeys { verifiers: Vec<String> },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(ProofResponse)]
    Proof { multisig_session_id: Uint64 },

    /// Returns a `VerifierSetResponse` with the current verifier set id and the verifier set itself.
    #[returns(Option<VerifierSetResponse>)]
    CurrentVerifierSet,

    /// Returns a `VerifierSetResponse` with the next verifier set id and the verifier set itself.
    #[returns(Option<VerifierSetResponse>)]
    NextVerifierSet,
}

#[cw_serde]
pub enum ProofStatus {
    Pending,
    Completed { execute_data: HexBinary }, // encoded data and proof sent to destination gateway
}

#[cw_serde]
pub struct ProofResponse {
    pub multisig_session_id: Uint64,
    pub message_ids: Vec<CrossChainId>,
    pub payload: Payload,
    pub status: ProofStatus,
}

#[cw_serde]
pub struct VerifierSetResponse {
    pub id: String,
    pub verifier_set: multisig::verifier_set::VerifierSet,
}

impl From<multisig::verifier_set::VerifierSet> for VerifierSetResponse {
    fn from(set: multisig::verifier_set::VerifierSet) -> Self {
        VerifierSetResponse {
            id: set.id(),
            verifier_set: set,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_construct_proof_backwards_compatibility() {
        // This is what the ConstructProof variant looked like in a previous version of the contract.
        #[cw_serde]
        enum OldExecMsg {
            ConstructProof(Vec<CrossChainId>),
        }

        // serialize the old msg
        let message_ids = vec![CrossChainId::new("test".to_string(), "test".to_string()).unwrap()];
        let old_exec_msg_json =
            cosmwasm_std::to_json_string(&OldExecMsg::ConstructProof(message_ids.clone())).unwrap();

        // ExecuteMsg should be able to deserialize the old json
        let construct_proof_msg = ConstructProofMsg::Messages(message_ids);
        let new_exec_msg = cosmwasm_std::from_json::<ExecuteMsg>(&old_exec_msg_json).unwrap();
        assert_eq!(
            new_exec_msg,
            ExecuteMsg::ConstructProof(construct_proof_msg)
        );
    }
}
