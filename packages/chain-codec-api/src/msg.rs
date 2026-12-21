use axelar_wasm_std::hash::Hash;
use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::HexBinary;
use multisig::compact::CompactVerifierSet;
use multisig::key::KeyType;
use multisig::verifier_set::VerifierSet;
use multisig_prover_api::payload::Payload;
use router_api::Message;

/// The instantiate message for a chain-codec contract. If you need to receive additional parameters,
/// you can extend this struct using `#[serde(flatten)]` like this:
/// ```rust
/// # use cosmwasm_schema::cw_serde;
///
/// #[cw_serde]
/// pub struct InstantiateMsg {
///    my_custom_field: String,
///
///    #[serde(flatten)]
///    pub base: chain_codec_api::msg::InstantiateMsg,
/// }
#[cw_serde]
pub struct InstantiateMsg {}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Encodes the execute data for the target chain that the relayer will submit, for the signing
    /// session `multisig_session_id` of the multisig contract `multisig`, or `None` while the
    /// session is pending. The chain codec gets the signatures of the proof from the multisig
    /// contract (`multisig::msg::QueryMsg::ProofSignatures`), which picks them.
    #[returns(Option<HexBinary>)]
    EncodeExecData {
        /// An opaque value created to distinguish distinct chains that the external gateway should be initialized with.
        #[serde(with = "axelar_wasm_std::hex")]
        #[schemars(with = "String")]
        domain_separator: Hash,
        multisig: String,
        multisig_session_id: cosmwasm_std::Uint64,
        payload: PayloadWithKeyDigests,
    },
    /// This query must error if the address is malformed for the chain.
    /// Not erroring is interpreted as a successful validation.
    #[returns(cosmwasm_std::Empty)]
    ValidateAddress { address: String },
    /// This query must error if the external gateway cannot verify signatures of the given key type,
    /// i.e. if a proof signed with keys of this type cannot be encoded for the chain.
    /// Not erroring is interpreted as support.
    ///
    /// The multisig-prover asks this when it is instantiated, or migrated to another chain codec,
    /// with a key type that was added after this query (`ml_dsa65`). Chain codecs deployed before
    /// this query existed don't answer it, so they reject such key types too.
    #[returns(cosmwasm_std::Empty)]
    ValidateKeyType { key_type: KeyType },
    /// This query returns a digest for identifying the payload. This is what gets signed by the verifiers.
    /// It's called by the multisig-prover contract during proof construction.
    /// ML-DSA-65 public keys come as their keccak256 digest, to keep the request under CosmWasm's
    /// 64 KiB limit for queries between contracts.
    #[returns(HexBinary)]
    PayloadDigest {
        /// An opaque value created to distinguish distinct chains that the external gateway should be initialized with.
        #[serde(with = "axelar_wasm_std::hex")]
        #[schemars(with = "String")]
        domain_separator: Hash,
        verifier_set: CompactVerifierSet,
        payload: PayloadWithKeyDigests,
    },
}

/// [Payload] with the ML-DSA-65 public keys of a verifier set replaced by their keccak256 digest,
/// as in [CompactVerifierSet]
#[cw_serde]
pub enum PayloadWithKeyDigests {
    Messages(Vec<Message>),
    VerifierSet(CompactVerifierSet),
}

impl From<&Payload> for PayloadWithKeyDigests {
    fn from(payload: &Payload) -> Self {
        match payload {
            Payload::Messages(messages) => PayloadWithKeyDigests::Messages(messages.clone()),
            Payload::VerifierSet(verifier_set) => {
                PayloadWithKeyDigests::VerifierSet(verifier_set.into())
            }
        }
    }
}

#[cw_serde]
pub enum FullMessagePayloads {
    /// Indicates that the multisig-prover contract does not have the
    /// `expect_full_message_payloads` flag enabled and therefore no message payloads were sent.
    ///
    /// If you receive this, but require the full message payload, that indicates a mistake during deployment.
    NotSupported,
    /// Indicates that there are no full message payloads because this is a verifier set update.
    VerifierSetUpdate,
    /// Provides the full message payloads
    Payloads(Vec<HexBinary>),
}

#[cw_serde]
#[derive(msgs_derive::Permissions)]
pub enum ExecuteMsg {
    /// This message is called by the multisig-prover contract after a multisig session is started.
    /// It provides session information that the chain codec contract can store and use later.
    /// The contract can also still revert the transaction here by returning an error or panicking.
    ///
    /// This can only be called by the multisig-prover contract.
    /// If you need this functionality, you should extend the [`InstantiateMsg`] to include the multisig-prover address.
    /// In that case, you need to predict the multisig-prover address before instantiating it.
    ///
    /// This field is only available if the multisig-prover contract was instantiated with the `notify-signing-session` flag enabled.
    #[permission(Specific(multisig_prover))]
    NotifySigningSession {
        /// An opaque value created to distinguish distinct chains that the external gateway should be initialized with.
        #[serde(with = "axelar_wasm_std::hex")]
        #[schemars(with = "String")]
        domain_separator: Hash,
        multisig_session_id: cosmwasm_std::Uint64,
        verifier_set: VerifierSet,
        payload: Payload,
        /// This field is only filled if the multisig-prover contract received the full message payloads and
        /// if the session is for proof construction. For a verifier set update, it is empty.
        full_message_payloads: FullMessagePayloads,
    },
}
