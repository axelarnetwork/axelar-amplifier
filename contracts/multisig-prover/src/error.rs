use axelar_wasm_std::hash::Hash;
use axelar_wasm_std::{nonempty, IntoContractError};
use cosmwasm_std::{Addr, StdError};
use cw_utils::ParseReplyError;
use multisig::key::KeyType;
use router_api::{ChainName, CrossChainId};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, IntoContractError)]
pub enum ContractError {
    #[error(transparent)]
    Std(#[from] StdError),

    #[error(transparent)]
    ParseReply(#[from] ParseReplyError),

    #[error("message is invalid")]
    InvalidMessage,

    #[error("public key is invalid: {reason}")]
    InvalidPublicKey { reason: String },

    #[error("signature is invalid: {reason}")]
    InvalidSignature { reason: String },

    #[error("chain name is invalid")]
    #[deprecated(since = "0.6.0")]
    InvalidChainName,

    #[error("invalid participants: {reason}")]
    InvalidParticipants { reason: String },

    #[error("invalid contract reply: {reason}")]
    InvalidContractReply { reason: String },

    #[error("public key not found for participant {participant}")]
    PublicKeyNotFound { participant: String },

    #[error(transparent)]
    ServiceRegistryError(#[from] service_registry_api::error::ContractError),

    #[error(transparent)]
    NonEmptyError(#[from] nonempty::Error),

    #[error("verifier set has not changed sufficiently since last update")]
    VerifierSetUnchanged,

    #[error("verifier set not confirmed")]
    VerifierSetNotConfirmed,

    #[error("a verifier set confirmation already in progress")]
    VerifierSetConfirmationInProgress,

    #[error("no verifier set to confirm")]
    NoVerifierSetToConfirm,

    #[error("no verifier set stored")]
    NoVerifierSet,

    #[error("failed to serialize the response")]
    SerializeResponse,

    #[error("failed to create proof")]
    Proof,

    #[error("invalid verifier set")]
    InvalidVerifierSet,

    #[error("not enough verifiers")]
    NotEnoughVerifiers,

    #[error("verifier set of {signers} signers takes {len} bytes, more than the {max_len} bytes a storage value can hold")]
    VerifierSetTooLarge {
        signers: usize,
        len: usize,
        max_len: usize,
    },

    #[error("invalid destination chain '{actual}', expected '{expected}'")]
    InvalidDestinationChain {
        actual: ChainName,
        expected: ChainName,
    },

    #[error("payload does not match the stored value")]
    PayloadMismatch,

    #[error(
        "payload hash mismatch for message {message_id}: expected {expected:?}, actual {actual:?}"
    )]
    PayloadHashMismatch {
        message_id: CrossChainId,
        expected: Hash,
        actual: Hash,
    },

    #[error("expected same amount of full message payloads and messages, got {full_message_payloads} payloads and {messages} messages")]
    PayloadBytesMismatch {
        full_message_payloads: usize,
        messages: usize,
    },
    #[error("received full message payloads even though none were expected")]
    UnexpectedFullMessagePayloads,
    #[error("expected full message payloads, but none were provided")]
    MissingFullMessagePayloads,

    #[error("failed to get outgoing messages from gateway")]
    FailedToGetMessages,

    #[error("failed to build verifier set")]
    FailedToBuildVerifierSet,

    #[error("{0} is not an active verifier of this chain")]
    NotAnActiveVerifier(String),

    #[error("the external gateway does not store public keys of key type {0}")]
    PublicKeysNotStored(KeyType),

    #[error("expected between 1 and {max} public keys to publish, got {actual}")]
    InvalidPublicKeysCount { max: usize, actual: usize },

    #[error("failed to check verifier set verification status")]
    FailedToVerifyVerifierSet,

    #[error("failed to update admin")]
    FailedToUpdateAdmin,

    #[error("failed to create wasm execute msg")]
    FailedToCreateWasmExecuteMsg,

    #[error("failed to query chain codec contract")]
    FailedToQueryChainCodec,

    #[error("chain codec {chain_codec} does not support key type {key_type}: the chain's gateway cannot verify these signatures")]
    UnsupportedKeyType {
        key_type: KeyType,
        chain_codec: Addr,
    },

    // Generic error to wrap cw_storage_plus errors
    // This should only be used for things that shouldn't happen, such as encountering
    // an error when loading data that should always load successfully.
    #[error("storage error")]
    StorageError,

    #[error(transparent)]
    ChainCodecError(#[from] Box<chain_codec_api::ClientError>),
}
