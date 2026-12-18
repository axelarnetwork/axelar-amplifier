use axelar_wasm_std::address::{validate_address, AddressFormat};
use axelar_wasm_std::{nonempty, VerificationStatus};
use cosmwasm_std::{from_json, to_json_binary, HexBinary, QuerierResult, Uint128, WasmQuery};
use multisig::msg::Signer;
use multisig::multisig::Multisig;
use multisig::types::MultisigState;
use multisig::verifier_set::VerifierSet;
use router_api::cosmos_addr;
use service_registry_api::{AuthorizationState, BondingState, Verifier, WeightedVerifier};

use super::test_data::{self, TestOperator};

pub const GATEWAY_ADDRESS: &str = "gateway";
pub const MULTISIG_ADDRESS: &str = "multisig";
pub const COORDINATOR_ADDRESS: &str = "coordinator";
pub const SERVICE_REGISTRY_ADDRESS: &str = "service_registry";
pub const VOTING_VERIFIER_ADDRESS: &str = "voting_verifier";
pub const CHAIN_CODEC_ADDRESS: &str = "chain_codec";
pub const ADMIN: &str = "admin";
pub const GOVERNANCE: &str = "governance";
pub const SERVICE_NAME: &str = "validators";

pub fn mock_querier_handler(
    operators: Vec<TestOperator>,
    verifier_set_status: VerificationStatus,
) -> impl Fn(&WasmQuery) -> QuerierResult {
    move |wq: &WasmQuery| match wq {
        WasmQuery::Smart { contract_addr, .. }
            if contract_addr == cosmos_addr!(GATEWAY_ADDRESS).as_str() =>
        {
            gateway_mock_querier_handler()
        }
        WasmQuery::Smart { contract_addr, msg }
            if contract_addr == cosmos_addr!(MULTISIG_ADDRESS).as_str() =>
        {
            multisig_mock_querier_handler(from_json(msg).unwrap(), operators.clone())
        }
        WasmQuery::Smart { contract_addr, msg }
            if contract_addr == cosmos_addr!(SERVICE_REGISTRY_ADDRESS).as_str() =>
        {
            service_registry_mock_querier_handler(from_json(msg).unwrap(), operators.clone())
        }
        WasmQuery::Smart { contract_addr, msg }
            if contract_addr == cosmos_addr!(CHAIN_CODEC_ADDRESS).as_str() =>
        {
            chain_codec_mock_querier_handler(from_json(msg).unwrap())
        }
        WasmQuery::Smart { contract_addr, .. }
            if contract_addr == cosmos_addr!(VOTING_VERIFIER_ADDRESS).as_str() =>
        {
            voting_verifier_mock_querier_handler(verifier_set_status)
        }
        _ => panic!("unexpected query: {:?}", wq),
    }
}

fn gateway_mock_querier_handler() -> QuerierResult {
    Ok(to_json_binary(&test_data::messages()).into()).into()
}

fn multisig_mock_querier_handler(
    msg: multisig::msg::QueryMsg,
    operators: Vec<TestOperator>,
) -> QuerierResult {
    let result = match msg {
        multisig::msg::QueryMsg::Multisig { session_id: _ } => {
            to_json_binary(&mock_multisig(operators))
        }
        multisig::msg::QueryMsg::PublicKey {
            verifier_address,
            key_type: _,
        } => to_json_binary(
            &operators
                .iter()
                .find(|op| op.address.as_str() == verifier_address)
                .unwrap()
                .pub_key,
        ),
        _ => panic!("unexpected query: {:?}", msg),
    };

    Ok(result.into()).into()
}

fn mock_multisig(operators: Vec<TestOperator>) -> Multisig {
    let quorum = test_data::quorum();

    let signers = operators
        .clone()
        .into_iter()
        .map(|op| {
            (
                op.address.as_str().into(),
                Signer {
                    address: op.address,
                    weight: op.weight,
                    pub_key: op.pub_key,
                },
            )
        })
        .collect();

    let signatures = operators
        .into_iter()
        .filter_map(|op| {
            if let Some(signature) = op.signature {
                Some((op.address.into_string(), signature))
            } else {
                None
            }
        })
        .collect();

    let verifier_set = VerifierSet {
        signers,
        threshold: quorum,
        created_at: 1,
    };

    Multisig {
        state: MultisigState::Completed {
            completed_at: 12345,
        },
        verifier_set,
        signatures,
    }
}

// TODO: this makes explicit assumptions about the weight distribution strategy of the service registry, it's probably better to change it into an integration test
fn service_registry_mock_querier_handler(
    msg: service_registry_api::msg::QueryMsg,
    operators: Vec<TestOperator>,
) -> QuerierResult {
    let result = match msg {
        service_registry_api::msg::QueryMsg::Service {
            service_name,
            chain_name: _,
        } => to_json_binary(&service_registry_api::Service {
            name: service_name.to_string(),
            coordinator_contract: cosmos_addr!(COORDINATOR_ADDRESS),
            min_num_verifiers: 1,
            max_num_verifiers: Some(100),
            min_verifier_bond: Uint128::new(1).try_into().unwrap(),
            bond_denom: "uaxl".to_string(),
            unbonding_period_days: 1,
            description: "verifiers".to_string(),
        }),
        service_registry_api::msg::QueryMsg::ActiveVerifiers {
            service_name: _,
            chain_name: _,
        } => to_json_binary(
            &operators
                .clone()
                .into_iter()
                .map(|op| WeightedVerifier {
                    verifier_info: Verifier {
                        address: op.address,
                        bonding_state: BondingState::Bonded {
                            amount: op.weight.try_into().unwrap(),
                        },
                        authorization_state: AuthorizationState::Authorized,
                        service_name: SERVICE_NAME.to_string(),
                    },
                    weight: nonempty::Uint128::one(),
                })
                .collect::<Vec<WeightedVerifier>>(),
        ),
        _ => panic!("unexpected query: {:?}", msg),
    };
    Ok(result.into()).into()
}

fn voting_verifier_mock_querier_handler(status: VerificationStatus) -> QuerierResult {
    Ok(to_json_binary(&status).into()).into()
}

fn chain_codec_mock_querier_handler(msg: chain_codec_api::msg::QueryMsg) -> QuerierResult {
    match msg {
        chain_codec_api::msg::QueryMsg::EncodeExecData { .. } => {
            Ok(to_json_binary(&HexBinary::from_hex("48656c6c6f20776f726c6421").unwrap()).into())
                .into()
        }
        chain_codec_api::msg::QueryMsg::ValidateAddress { address } => {
            Ok(validate_address(&address, &AddressFormat::Eip55)
                .map(|_| cosmwasm_std::to_json_binary(&cosmwasm_std::Empty {}).unwrap())
                .into())
            .into()
        }
        // like the EVM chain codec: only ECDSA signatures are supported
        chain_codec_api::msg::QueryMsg::ValidateKeyType { key_type } => {
            if key_type == multisig::key::KeyType::Ecdsa {
                Ok(cosmwasm_std::ContractResult::Ok(
                    to_json_binary(&cosmwasm_std::Empty {}).unwrap(),
                ))
                .into()
            } else {
                Ok(cosmwasm_std::ContractResult::Err(format!(
                    "unsupported key type {key_type}"
                )))
                .into()
            }
        }
        // the mock gateway stores public keys of the test operators' key type (ECDSA)
        chain_codec_api::msg::QueryMsg::ValidateStoresPublicKeys { key_type } => {
            if key_type == multisig::key::KeyType::Ecdsa {
                Ok(cosmwasm_std::ContractResult::Ok(
                    to_json_binary(&cosmwasm_std::Empty {}).unwrap(),
                ))
                .into()
            } else {
                Ok(cosmwasm_std::ContractResult::Err(format!(
                    "public keys of key type {key_type} are not stored"
                )))
                .into()
            }
        }
        chain_codec_api::msg::QueryMsg::PayloadDigest {
            domain_separator: _,
            verifier_set: _,
            payload: _,
            full_message_payloads: _,
        } => Ok(to_json_binary(&HexBinary::from_hex("deadbeef").unwrap()).into()).into(),
    }
}
