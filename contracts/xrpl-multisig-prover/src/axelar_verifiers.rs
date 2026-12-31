use std::collections::{BTreeMap, BTreeSet};

use axelar_wasm_std::Participant;
use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Fraction, QuerierWrapper, Uint128};
use itertools::Itertools;
use multisig::key::{KeyType, PublicKey};
use multisig::msg::Signer;
use service_registry_api::WeightedVerifier;
use xrpl_types::types::AxelarSigner;

use crate::error::ContractError;
use crate::state::Config;
use crate::xrpl_multisig;

const XRPL_KEY_TYPE: KeyType = KeyType::Ecdsa;

#[cw_serde]
pub struct VerifierSet {
    pub signers: BTreeSet<AxelarSigner>,
    pub quorum: u32,
    // for hash uniqueness. The same exact verifier set could be in use at two different times,
    // and we need to be able to distinguish between the two
    pub created_at: u64,
}

impl TryFrom<VerifierSet> for multisig::verifier_set::VerifierSet {
    type Error = ContractError;
    fn try_from(verifier_set: VerifierSet) -> Result<Self, Self::Error> {
        let threshold = Uint128::from(u128::from(verifier_set.quorum));
        let participants: Vec<(Participant, PublicKey)> = verifier_set
            .signers
            .into_iter()
            .map(|s| {
                let participant: Participant = s
                    .clone()
                    .try_into()
                    .map_err(|_| ContractError::InvalidSigner(s.to_owned()))?;
                Ok((participant, s.pub_key))
            })
            .collect::<Result<Vec<_>, Self::Error>>()?;

        Ok(multisig::verifier_set::VerifierSet::new(
            participants,
            threshold,
            verifier_set.created_at,
        ))
    }
}

fn convert_uint128_to_u16(value: Uint128) -> Result<u16, ContractError> {
    if value > Uint128::from(u16::MAX) {
        return Err(ContractError::Overflow);
    }
    let bytes = value.to_le_bytes();
    Ok(u16::from(bytes[0])
        | u16::from(bytes[1])
            .checked_shl(8)
            .expect("unexpected overflow")) // this is never supposed to fail
}

// Converts a Vec<Uint256> to Vec<u16>, scaling down with precision loss, if necessary.
// We make sure that XRPL multisig and Axelar multisig both use the same scaled down numbers and have the same precision loss.
// This conversion is necessary because XRPL multisig accounts require weights to be u16.
fn convert_or_scale_weights(weights: &[Uint128]) -> Result<Vec<u16>, ContractError> {
    let max_weight: Option<&Uint128> = weights.iter().max();
    match max_weight {
        Some(max_weight) => {
            let max_u16_as_uint128 = Uint128::from(u16::MAX);
            let mut result = Vec::with_capacity(weights.len());
            for &weight in weights.iter() {
                let scaled = weight.multiply_ratio(max_u16_as_uint128, *max_weight);
                let scaled_u16 = convert_uint128_to_u16(scaled)?;
                // Weights cannot be 0 downstream
                result.push(scaled_u16.max(1));
            }

            Ok(result)
        }
        None => Ok(vec![]),
    }
}

fn mul_ceil(value: u64, numerator: u64, denominator: u64) -> Result<u64, ContractError> {
    let dividend = value
        .checked_mul(numerator)
        .ok_or(ContractError::Overflow)?;

    let floor_result = dividend
        .checked_div(denominator)
        .ok_or(ContractError::DivisionByZero)?;
    let remainder = dividend
        .checked_rem(denominator)
        .ok_or(ContractError::DivisionByZero)?;

    Ok(if remainder > 0 {
        floor_result.checked_add(1).ok_or(ContractError::Overflow)?
    } else {
        floor_result
    })
}

pub fn make_verifier_set(
    config: &Config,
    querier: QuerierWrapper,
    block_height: u64,
) -> Result<VerifierSet, ContractError> {
    let service_registry: service_registry_api::Client =
        client::ContractClient::new(querier, &config.service_registry).into();

    let verifiers: Vec<WeightedVerifier> = service_registry
        .active_verifiers(config.service_name.clone(), config.chain_name.to_owned())
        .map_err(|_| ContractError::FailedToBuildVerifierSet)?;

    let service = service_registry
        .service(config.service_name.clone(), Some(config.chain_name.clone()))
        .map_err(|_| ContractError::FailedToBuildVerifierSet)?;
    let min_num_verifiers = service.min_num_verifiers;

    // XRPL's SignerListSet is capped at MAX_SIGNERS entries: that is a hard ledger
    // limit and therefore the absolute ceiling. An operator may request a smaller
    // set via the service's max_num_verifiers override, but never a larger one.
    let max_num_verifiers = service
        .max_num_verifiers
        .map(|configured| configured.min(u16::from(xrpl_multisig::MAX_SIGNERS)))
        .unwrap_or_else(|| u16::from(xrpl_multisig::MAX_SIGNERS));

    let multisig: multisig::Client = client::ContractClient::new(querier, &config.multisig).into();

    let mut participants_with_pubkeys = verifiers
        .into_iter()
        .filter_map(|verifier| {
            match multisig.public_key(verifier.verifier_info.address.to_string(), XRPL_KEY_TYPE) {
                Ok(pub_key) => Some((verifier, pub_key)),
                Err(_) => None,
            }
        })
        .collect::<Vec<_>>();

    let num_of_participants = participants_with_pubkeys.len();
    if num_of_participants < min_num_verifiers as usize {
        return Err(ContractError::NotEnoughVerifiers);
    }

    if num_of_participants > max_num_verifiers as usize {
        // keep the highest-weight verifiers (descending by weight)
        participants_with_pubkeys
            .sort_by_key(|(participant, _)| std::cmp::Reverse(participant.weight.into_inner()));
        participants_with_pubkeys.truncate(max_num_verifiers as usize);
    }

    let weights = convert_or_scale_weights(
        participants_with_pubkeys
            .clone()
            .iter()
            .map(|(verifier, _)| Uint128::from(verifier.weight))
            .collect::<Vec<Uint128>>()
            .as_slice(),
    )?;

    let mut signers: Vec<AxelarSigner> = vec![];
    for (i, (verifier, pub_key)) in participants_with_pubkeys.iter().enumerate() {
        signers.push(AxelarSigner {
            address: verifier.verifier_info.address.clone(),
            weight: weights[i],
            pub_key: pub_key.clone(),
        });
    }

    let sum_of_weights = weights.iter().map(|w| u64::from(*w)).sum();
    let signing_threshold = config.signing_threshold;
    let numerator = u64::from(signing_threshold.numerator());
    let denominator = u64::from(signing_threshold.denominator());
    let quorum = mul_ceil(sum_of_weights, numerator, denominator)?;

    let verifier_set = VerifierSet {
        signers: BTreeSet::from_iter(signers),
        quorum: u32::try_from(quorum).map_err(|_| ContractError::QuorumTooLarge(quorum))?,
        created_at: block_height,
    };

    Ok(verifier_set)
}

pub fn should_update_verifier_set(
    new_verifiers: &multisig::verifier_set::VerifierSet,
    cur_verifiers: &multisig::verifier_set::VerifierSet,
    max_diff: usize,
) -> bool {
    new_verifiers.threshold != cur_verifiers.threshold
        || signers_symetric_difference_count(&new_verifiers.signers, &cur_verifiers.signers)
            > max_diff
}

fn signers_symetric_difference_count(
    s1: &BTreeMap<String, Signer>,
    s2: &BTreeMap<String, Signer>,
) -> usize {
    signers_difference_count(s1, s2).saturating_add(signers_difference_count(s2, s1))
}

fn signers_difference_count(s1: &BTreeMap<String, Signer>, s2: &BTreeMap<String, Signer>) -> usize {
    s1.values().filter(|v| !s2.values().contains(v)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_convert_or_scale_weights() {
        let weights = vec![Uint128::from(1u128), Uint128::from(1u128)];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![65535, 65535]);

        let weights = vec![
            Uint128::from(1u128),
            Uint128::from(2u128),
            Uint128::from(3u128),
        ];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![21845, 43690, 65535]);

        let weights = vec![
            Uint128::from(1u128),
            Uint128::from(2u128),
            Uint128::from(3u128),
            Uint128::from(4u128),
        ];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![16383, 32767, 49151, 65535]);

        let weights = vec![
            Uint128::MAX - Uint128::from(3u128),
            Uint128::MAX - Uint128::from(2u128),
            Uint128::MAX - Uint128::from(1u128),
            Uint128::MAX,
        ];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![65534, 65534, 65534, 65535]);

        let weights = vec![
            Uint128::from(0u128),
            Uint128::from(1u128),
            Uint128::MAX - Uint128::from(1u128),
            Uint128::MAX,
        ];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![1, 1, 65534, 65535]);

        let weights = vec![
            Uint128::from(100000u128),
            Uint128::from(2000000u128),
            Uint128::from(30000000u128),
            Uint128::from(400000000u128),
            Uint128::from(50000000000u128),
        ];
        let scaled_weights = convert_or_scale_weights(&weights).unwrap();
        assert_eq!(scaled_weights, vec![1, 2, 39, 524, 65535]);

        let scaled_weights = convert_or_scale_weights(&[]).unwrap();
        assert_eq!(scaled_weights, vec![] as Vec<u16>);
    }
}
