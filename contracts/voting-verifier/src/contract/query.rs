use axelar_wasm_std::hash::Hash;
use axelar_wasm_std::voting::{PollId, PollStatus, Vote};
use axelar_wasm_std::VerificationStatus;
use cosmwasm_std::{Deps, HexBinary};
use error_stack::{report, Result, ResultExt};
use multisig::verifier_set::VerifierSet;
use router_api::Message;

use crate::error::ContractError;
use crate::msg::{MessageStatus, PollData, PollResponse, VotingParameters};
use crate::shared::Poll;
use crate::state::{poll_messages, poll_verifier_sets, PollContent, CONFIG, POLLS};

pub fn poll_by_message(deps: Deps, message: Message) -> Result<Option<Poll>, ContractError> {
    let loaded_poll_content = poll_messages()
        .may_load(deps.storage, &message.hash())
        .change_context(ContractError::StorageError)?;

    let poll_content = match loaded_poll_content {
        Some(poll_content) => poll_content,
        None => return Ok(None),
    };

    let poll_id = poll_content.poll_id;

    let poll = POLLS
        .load(deps.storage, poll_id)
        .change_context(ContractError::PollNotFound)?;

    Ok(Some(poll))
}

pub fn voting_parameters(deps: Deps) -> Result<VotingParameters, ContractError> {
    let config = CONFIG
        .load(deps.storage)
        .change_context(ContractError::StorageError)?;

    Ok(VotingParameters {
        voting_threshold: config.voting_threshold,
        block_expiry: config.block_expiry,
        confirmation_height: config.confirmation_height,
    })
}

pub fn messages_status(
    deps: Deps,
    messages: &[Message],
    cur_block_height: u64,
) -> Result<Vec<MessageStatus>, ContractError> {
    messages
        .iter()
        .map(|message| {
            message_status(deps, message, cur_block_height)
                .map(|status| MessageStatus::new(message.to_owned(), status))
        })
        .collect()
}

pub fn message_status(
    deps: Deps,
    message: &Message,
    cur_block_height: u64,
) -> Result<VerificationStatus, ContractError> {
    let loaded_poll_content = poll_messages()
        .may_load(deps.storage, &message.hash())
        .change_context(ContractError::StorageError)?;

    if let Some(stored) = &loaded_poll_content {
        assert_eq!(
            stored.content, *message,
            "invalid invariant: content mismatch with the stored one"
        );
    }

    Ok(verification_status(
        deps,
        loaded_poll_content,
        cur_block_height,
    ))
}

pub fn poll_response(
    deps: Deps,
    current_block_height: u64,
    poll_id: PollId,
) -> Result<PollResponse, ContractError> {
    let poll = POLLS
        .load(deps.storage, poll_id)
        .change_context(ContractError::PollNotFound)?;
    let (data, status) = match &poll {
        Poll::Messages(poll) => {
            let msgs = poll_messages()
                .idx
                .load_messages(deps.storage, poll_id)
                .change_context(ContractError::StorageError)?;
            assert_eq!(
                poll.tallies.len(),
                msgs.len(),
                "data inconsistency for number of messages in poll {}",
                poll.poll_id
            );

            (PollData::Messages(msgs), poll.status(current_block_height))
        }
        Poll::ConfirmVerifierSet(poll) => (
            PollData::VerifierSet(
                poll_verifier_sets()
                    .idx
                    .load_verifier_set(deps.storage, poll_id)
                    .change_context(ContractError::StorageError)?
                    .expect("verifier set not found in poll"),
            ),
            poll.status(current_block_height),
        ),
    };

    Ok(PollResponse {
        poll: poll.weighted_poll(),
        data,
        status,
    })
}

pub fn verifier_set_status(
    deps: Deps,
    verifier_set: &VerifierSet,
    cur_block_height: u64,
) -> Result<VerificationStatus, ContractError> {
    verifier_set_status_by_hash(deps, &verifier_set.hash(), cur_block_height)
}

pub fn verifier_set_status_by_id(
    deps: Deps,
    verifier_set_id: &str,
    cur_block_height: u64,
) -> Result<VerificationStatus, ContractError> {
    let hash: Hash = HexBinary::from_hex(verifier_set_id)
        .ok()
        .and_then(|id| id.as_slice().try_into().ok())
        .ok_or_else(|| {
            report!(ContractError::InvalidVerifierSetId(
                verifier_set_id.to_string()
            ))
        })?;

    verifier_set_status_by_hash(deps, &hash, cur_block_height)
}

fn verifier_set_status_by_hash(
    deps: Deps,
    hash: &Hash,
    cur_block_height: u64,
) -> Result<VerificationStatus, ContractError> {
    let loaded_poll_content = poll_verifier_sets()
        .may_load(deps.storage, hash)
        .change_context(ContractError::StorageError)?;

    Ok(verification_status(
        deps,
        loaded_poll_content,
        cur_block_height,
    ))
}

fn verification_status<T>(
    deps: Deps,
    stored_poll_content: Option<PollContent<T>>,
    cur_block_height: u64,
) -> VerificationStatus {
    match stored_poll_content {
        Some(stored) => {
            let poll = POLLS
                .load(deps.storage, stored.poll_id)
                .expect("invalid invariant: content's poll not found");

            let consensus = match &poll {
                Poll::Messages(poll) | Poll::ConfirmVerifierSet(poll) => poll
                    .consensus(stored.index_in_poll)
                    .expect("invalid invariant: message not found in poll"),
            };

            match consensus {
                Some(Vote::SucceededOnChain) => VerificationStatus::SucceededOnSourceChain,
                Some(Vote::FailedOnChain) => VerificationStatus::FailedOnSourceChain,
                Some(Vote::NotFound) => VerificationStatus::NotFoundOnSourceChain,
                None if voting_completed(&poll, cur_block_height) => {
                    VerificationStatus::FailedToVerify
                }
                None => VerificationStatus::InProgress,
            }
        }
        None => VerificationStatus::Unknown,
    }
}

fn voting_completed(poll: &Poll, cur_block_height: u64) -> bool {
    match poll {
        Poll::Messages(poll) | Poll::ConfirmVerifierSet(poll) => {
            matches!(
                poll.status(cur_block_height),
                PollStatus::Expired | PollStatus::Finished
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use axelar_wasm_std::msg_id::HexTxHashAndEventIndex;
    use axelar_wasm_std::voting::{PollId, Tallies, Vote, WeightedPoll};
    use axelar_wasm_std::{nonempty, Participant, Snapshot, Threshold};
    use cosmwasm_std::testing::{mock_dependencies, mock_env};
    use cosmwasm_std::{Uint128, Uint64};
    use itertools::Itertools;
    use router_api::{cosmos_addr, CrossChainId};

    use super::*;
    use crate::state::PollContent;

    #[test]
    fn verification_status_in_progress() {
        let mut deps = mock_dependencies();
        let idx = 0;
        let cur_block_height = 100;

        let poll = poll(cur_block_height + 10);
        POLLS
            .save(
                deps.as_mut().storage,
                poll.poll_id,
                &Poll::Messages(poll.clone()),
            )
            .unwrap();

        let msg = message(1);
        poll_messages()
            .save(
                deps.as_mut().storage,
                &msg.hash(),
                &PollContent::<Message>::new(msg.clone(), poll.poll_id, idx),
            )
            .unwrap();

        assert_eq!(
            vec![MessageStatus::new(
                msg.clone(),
                VerificationStatus::InProgress
            )],
            messages_status(deps.as_ref(), &[msg], cur_block_height).unwrap()
        );
    }

    #[test]
    fn verification_status_verified() {
        let mut deps = mock_dependencies();
        let idx = 0;
        let cur_block_height = 100;

        let mut poll = poll(cur_block_height + 10);
        poll.tallies[idx] = Tallies::default();
        poll.tallies[idx].tally(&Vote::SucceededOnChain, &Uint128::from(5u64));

        POLLS
            .save(
                deps.as_mut().storage,
                poll.poll_id,
                &Poll::Messages(poll.clone()),
            )
            .unwrap();

        let msg = message(1);
        poll_messages()
            .save(
                deps.as_mut().storage,
                &msg.hash(),
                &PollContent::<Message>::new(msg.clone(), poll.poll_id, idx),
            )
            .unwrap();

        assert_eq!(
            vec![MessageStatus::new(
                msg.clone(),
                VerificationStatus::SucceededOnSourceChain
            )],
            messages_status(deps.as_ref(), &[msg], cur_block_height).unwrap()
        );
    }

    #[test]
    fn verification_status_failed_to_verify() {
        let mut deps = mock_dependencies();
        let idx = 0;
        let cur_block_height = 100;
        let poll_duration = 10;
        let expires_at = cur_block_height + poll_duration;

        let poll = poll(expires_at);

        POLLS
            .save(
                deps.as_mut().storage,
                poll.poll_id,
                &Poll::Messages(poll.clone()),
            )
            .unwrap();

        let msg = message(1);
        poll_messages()
            .save(
                deps.as_mut().storage,
                &msg.hash(),
                &PollContent::<Message>::new(msg.clone(), poll.poll_id, idx),
            )
            .unwrap();

        assert_eq!(
            vec![MessageStatus::new(
                msg.clone(),
                VerificationStatus::FailedToVerify
            )],
            messages_status(deps.as_ref(), &[msg], expires_at).unwrap()
        );
    }

    #[test]
    fn verification_status_not_verified() {
        let deps = mock_dependencies();
        let msg = message(1);

        assert_eq!(
            vec![MessageStatus::new(msg.clone(), VerificationStatus::Unknown)],
            messages_status(deps.as_ref(), &[msg], 0).unwrap()
        );
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn poll_response() {
        let mut deps = mock_dependencies();

        let poll = poll(1);
        POLLS
            .save(
                deps.as_mut().storage,
                poll.poll_id,
                &Poll::Messages(poll.clone()),
            )
            .unwrap();

        let messages = (0..poll.poll_size).map(message);
        messages.clone().enumerate().for_each(|(idx, msg)| {
            poll_messages()
                .save(
                    deps.as_mut().storage,
                    &msg.hash(),
                    &PollContent::<Message>::new(msg, poll.poll_id, idx),
                )
                .unwrap()
        });

        assert_eq!(
            PollResponse {
                poll: poll.clone(),
                data: PollData::Messages(messages.collect_vec()),
                status: PollStatus::Expired
            },
            super::poll_response(deps.as_ref(), mock_env().block.height, poll.poll_id).unwrap()
        );
    }

    fn message(id: u64) -> Message {
        Message {
            cc_id: CrossChainId::new(
                "source-chain",
                HexTxHashAndEventIndex {
                    tx_hash: [0; 32],
                    event_index: id,
                }
                .to_string()
                .as_str(),
            )
            .unwrap(),
            source_address: format!("source-address{id}").parse().unwrap(),
            destination_chain: format!("destination-chain{id}").parse().unwrap(),
            destination_address: format!("destination-address{id}").parse().unwrap(),
            payload_hash: [0; 32],
        }
    }

    pub fn poll(expires_at: u64) -> WeightedPoll {
        let participants: nonempty::Vec<Participant> = vec![
            cosmos_addr!("addr1"),
            cosmos_addr!("addr2"),
            cosmos_addr!("addr3"),
        ]
        .into_iter()
        .map(|participant| Participant {
            address: participant,
            weight: nonempty::Uint128::try_from(Uint128::one()).unwrap(),
        })
        .collect::<Vec<Participant>>()
        .try_into()
        .unwrap();

        let numerator: nonempty::Uint64 = Uint64::from(2u8).try_into().unwrap();
        let denominator: nonempty::Uint64 = Uint64::from(3u8).try_into().unwrap();
        let threshold: Threshold = (numerator, denominator).try_into().unwrap();

        let snapshot = Snapshot::new(threshold.try_into().unwrap(), participants);

        WeightedPoll::new(PollId::from(Uint64::one()), snapshot, expires_at, 5)
    }
}
