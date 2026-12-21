use std::collections::HashMap;

use axelar_wasm_std::nonempty;
use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, HexBinary, Uint128, Uint64};
use msgs_derive::Permissions;
use router_api::ChainName;

use crate::compact::CompactVerifierSet;
pub use crate::contract::MigrateMsg;
use crate::key::{KeyType, PublicKey, Signature};
use crate::verifier_set::VerifierSet;

#[cw_serde]
pub struct InstantiateMsg {
    /// The governance address is allowed to modify the authorized caller list for this contract
    pub governance_address: String,
    /// The admin address (or governance) is allowed to disable signing and enable signing
    pub admin_address: String,
    pub rewards_address: String,
    /// Number of blocks after which a signing session expires
    pub block_expiry: nonempty::Uint64,
    /// The coordinator can send messages to multisig
    pub coordinator_address: String,
}

#[cw_serde]
#[derive(Permissions)]
pub enum ExecuteMsg {
    /// Can only be called by an authorized contract.
    #[permission(Specific(authorized))]
    StartSigningSession {
        verifier_set_id: String,
        msg: HexBinary,
        chain_name: ChainName,
    },
    #[permission(Any)]
    SubmitSignature {
        session_id: Uint64,
        signature: HexBinary,
    },
    #[permission(Elevated, Specific(authorized))]
    RegisterVerifierSet { verifier_set: VerifierSet },
    #[permission(Any)]
    RegisterPublicKey {
        public_key: PublicKey,
        /// To prevent anyone from registering a public key that belongs to someone else, we require the sender
        /// to sign their own address using the private key
        signed_sender_address: HexBinary,
    },
    /// Authorizes a set of contracts to call StartSigningSession.
    /// WARNING: This message should only be executed by governance when
    /// rescuing the protocol from a faulty prover. Do not use when
    /// registering new chains.
    #[permission(Governance, Proxy(coordinator))]
    AuthorizeCallers {
        contracts: HashMap<String, ChainName>,
    },
    /// Unauthorizes a set of contracts, so they can no longer call StartSigningSession.
    #[permission(Elevated)]
    UnauthorizeCallers { contracts: Vec<String> },

    /// Emergency command to stop all amplifier signing
    #[permission(Elevated)]
    DisableSigning,

    /// Resumes routing after an emergency shutdown
    #[permission(Elevated)]
    EnableSigning,

    /// Update signing parameters. Callable only by governance.
    /// Each parameter is optional - `None` values keep the current configuration unchanged.
    /// This allows updating parameters individually or in combination.
    /// Updates only apply to future signing sessions, not currently active ones.
    /// Note: This endpoint is kept general to allow for future parameter additions
    /// while maintaining backward compatibility.
    #[permission(Governance)]
    UpdateSigningParameters {
        /// Number of blocks after which a signing session expires.
        /// `None` keeps current block expiry.
        block_expiry: Option<nonempty::Uint64>,
    },

    /// Update admin address.
    #[permission(Elevated)]
    UpdateAdmin { new_admin_address: String },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(crate::multisig::Multisig)]
    Multisig { session_id: Uint64 },

    /// The signatures a proof of the session needs: the fewest signers that reach the threshold
    /// (see [crate::multisig::Multisig::optimize_signatures]), with their public keys and
    /// signatures. `None` while the session is pending.
    ///
    /// Chain codecs ask this to encode a proof without loading the whole session: the verifier set
    /// comes with ML-DSA-65 keys as keccak256 digests, and only the signers in the proof bring
    /// their keys and signatures.
    #[returns(Option<ProofSignatures>)]
    ProofSignatures { session_id: Uint64 },

    #[returns(VerifierSet)]
    VerifierSet { verifier_set_id: String },

    #[returns(PublicKey)]
    PublicKey {
        verifier_address: String,
        key_type: KeyType,
    },

    #[returns(bool)]
    IsCallerAuthorized {
        contract_address: String,
        chain_name: ChainName,
    },

    #[returns(Addr)]
    AuthorizedCaller { chain_name: ChainName },

    #[returns(SigningParameters)]
    SigningParameters,
}

/// See [QueryMsg::ProofSignatures]
#[cw_serde]
pub struct ProofSignatures {
    /// The session's verifier set, with ML-DSA-65 public keys as keccak256 digests
    pub verifier_set: CompactVerifierSet,
    /// The fewest signers whose weight reaches the threshold, heaviest first
    pub signers: Vec<SignerWithSig>,
}

#[cw_serde]
pub struct SigningParameters {
    pub block_expiry: nonempty::Uint64,
}

#[cw_serde]
#[derive(Eq, Ord, PartialOrd)]
pub struct Signer {
    pub address: Addr,
    pub weight: Uint128,
    pub pub_key: PublicKey,
}

impl Signer {
    pub fn with_sig(&self, signature: Signature) -> SignerWithSig {
        SignerWithSig {
            signer: self.clone(),
            signature,
        }
    }
}

#[cw_serde]
pub struct SignerWithSig {
    pub signer: Signer,
    pub signature: Signature,
}
