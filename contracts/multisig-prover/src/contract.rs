use axelar_wasm_std::{address, permission_control};
#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Reply, Response};
use error_stack::ResultExt;
use multisig::key::KeyType;
use multisig_prover_api::msg::{ExecuteMsg, InstantiateMsg, QueryMsg};

use crate::error::ContractError;
use crate::state::{Config, CONFIG};

mod execute;
mod migrations;
mod query;
mod reply;

pub use migrations::{migrate, MigrateMsg};

pub const START_MULTISIG_REPLY_ID: u64 = 1;

const CONTRACT_NAME: &str = env!("CARGO_PKG_NAME");
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, axelar_wasm_std::error::ContractError> {
    cw2::set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let config = Config {
        gateway: address::validate_cosmwasm_address(deps.api, &msg.gateway_address)?,
        multisig: address::validate_cosmwasm_address(deps.api, &msg.multisig_address)?,
        coordinator: address::validate_cosmwasm_address(deps.api, &msg.coordinator_address)?,
        service_registry: address::validate_cosmwasm_address(
            deps.api,
            &msg.service_registry_address,
        )?,
        voting_verifier: address::validate_cosmwasm_address(
            deps.api,
            &msg.voting_verifier_address,
        )?,
        chain_codec: address::validate_cosmwasm_address(deps.api, &msg.chain_codec_address)?,
        signing_threshold: msg.signing_threshold,
        service_name: msg.service_name,
        chain_name: msg.chain_name.parse()?,
        verifier_set_diff_threshold: msg.verifier_set_diff_threshold,
        key_type: msg.key_type,
        domain_separator: msg.domain_separator,
        notify_signing_session: msg.notify_signing_session,
        expect_full_message_payloads: msg.expect_full_message_payloads,
    };
    ensure_chain_codec_supports_key_type(deps.as_ref(), &config.chain_codec, config.key_type)?;
    CONFIG.save(deps.storage, &config)?;

    permission_control::set_admin(
        deps.storage,
        &address::validate_cosmwasm_address(deps.api, &msg.admin_address)?,
    )?;
    permission_control::set_governance(
        deps.storage,
        &address::validate_cosmwasm_address(deps.api, &msg.governance_address)?,
    )?;

    Ok(Response::default())
}

/// Asks the chain codec whether the chain's gateway can verify signatures of `key_type`.
///
/// Only key types added after the chain codec's `ValidateKeyType` query are checked (`ml_dsa65`):
/// no gateway could verify them before, and chain codecs deployed before the query, which don't
/// answer it, keep working for the key types they were made for.
pub(crate) fn ensure_chain_codec_supports_key_type(
    deps: Deps,
    chain_codec: &cosmwasm_std::Addr,
    key_type: KeyType,
) -> error_stack::Result<(), ContractError> {
    match key_type {
        KeyType::Ecdsa | KeyType::Ed25519 => Ok(()),
        KeyType::MlDsa65 => {
            let client: chain_codec_api::Client =
                client::ContractClient::new(deps.querier, chain_codec).into();
            client
                .validate_key_type(key_type)
                .map(|_| ())
                .change_context(ContractError::UnsupportedKeyType {
                    key_type,
                    chain_codec: chain_codec.clone(),
                })
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, axelar_wasm_std::error::ContractError> {
    match msg.ensure_permissions(deps.storage, &info.sender)? {
        ExecuteMsg::ConstructProof(proof_msg) => {
            let (message_ids, full_message_payloads) = proof_msg.ids_and_payloads();
            Ok(execute::construct_proof(
                deps,
                message_ids,
                full_message_payloads,
            )?)
        }
        ExecuteMsg::UpdateVerifierSet => Ok(execute::update_verifier_set(deps, env)?),
        ExecuteMsg::ConfirmVerifierSet => Ok(execute::confirm_verifier_set(deps, info.sender)?),
        ExecuteMsg::UpdateSigningThreshold {
            new_signing_threshold,
        } => Ok(execute::update_signing_threshold(
            deps,
            new_signing_threshold,
        )?),
        ExecuteMsg::UpdateAdmin { new_admin_address } => {
            Ok(execute::update_admin(deps, new_admin_address)?)
        }
        ExecuteMsg::PublishPublicKey => Ok(execute::publish_public_key(deps, info.sender)?),
        ExecuteMsg::PublishPublicKeys { verifiers } => {
            Ok(execute::publish_public_keys(deps, verifiers)?)
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn reply(
    deps: DepsMut,
    _env: Env,
    reply: Reply,
) -> Result<Response, axelar_wasm_std::error::ContractError> {
    match reply.id {
        START_MULTISIG_REPLY_ID => reply::start_multisig_reply(deps, reply),
        _ => unreachable!("unknown reply ID"),
    }
    .map_err(axelar_wasm_std::error::ContractError::from)
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(
    deps: Deps,
    _env: Env,
    msg: QueryMsg,
) -> Result<Binary, axelar_wasm_std::error::ContractError> {
    match msg {
        QueryMsg::Proof {
            multisig_session_id,
        } => to_json_binary(&query::proof(deps, multisig_session_id)?),
        QueryMsg::CurrentVerifierSet => to_json_binary(&query::current_verifier_set(deps)?),
        QueryMsg::NextVerifierSet => to_json_binary(&query::next_verifier_set(deps)?),
    }
    .change_context(ContractError::SerializeResponse)
    .map_err(axelar_wasm_std::error::ContractError::from)
}

#[cfg(test)]
mod tests {
    use axelar_wasm_std::permission_control::Permission;
    use axelar_wasm_std::{permission_control, MajorityThreshold, Threshold, VerificationStatus};
    use cosmwasm_std::testing::{
        message_info, mock_dependencies, mock_env, MockApi, MockQuerier, MockStorage,
    };
    use cosmwasm_std::{
        from_json, Addr, Empty, Fraction, HexBinary, OwnedDeps, SubMsgResponse, SubMsgResult,
        Uint128, Uint64,
    };
    use multisig::msg::Signer;
    use multisig::verifier_set::VerifierSet;
    use multisig_prover_api::msg::{
        ConstructProofMsg, ProofResponse, ProofStatus, VerifierSetResponse,
    };
    use prost::Message;
    use router_api::{cosmos_addr, CrossChainId};

    use super::*;
    use crate::contract::execute::should_update_verifier_set;
    use crate::test::test_data::{self, TestOperator};
    use crate::test::test_utils::{
        mock_querier_handler, ADMIN, CHAIN_CODEC_ADDRESS, COORDINATOR_ADDRESS, GATEWAY_ADDRESS,
        GOVERNANCE, MULTISIG_ADDRESS, SERVICE_NAME, SERVICE_REGISTRY_ADDRESS,
        VOTING_VERIFIER_ADDRESS,
    };

    const RELAYER: &str = "relayer";
    const MULTISIG_SESSION_ID: Uint64 = Uint64::one();

    pub fn setup_test_case() -> OwnedDeps<MockStorage, MockApi, MockQuerier, Empty> {
        let mut deps = mock_dependencies();

        deps.querier.update_wasm(mock_querier_handler(
            test_data::operators(),
            VerificationStatus::SucceededOnSourceChain,
        ));

        instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&cosmos_addr!(ADMIN), &[]),
            InstantiateMsg {
                admin_address: cosmos_addr!(ADMIN).to_string(),
                governance_address: cosmos_addr!(GOVERNANCE).to_string(),
                gateway_address: cosmos_addr!(GATEWAY_ADDRESS).to_string(),
                multisig_address: cosmos_addr!(MULTISIG_ADDRESS).to_string(),
                coordinator_address: cosmos_addr!(COORDINATOR_ADDRESS).to_string(),
                service_registry_address: cosmos_addr!(SERVICE_REGISTRY_ADDRESS).to_string(),
                voting_verifier_address: cosmos_addr!(VOTING_VERIFIER_ADDRESS).to_string(),
                chain_codec_address: cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string(),
                signing_threshold: test_data::threshold(),
                service_name: SERVICE_NAME.to_string(),
                chain_name: "ganache-0".to_string(),
                verifier_set_diff_threshold: 0,
                key_type: multisig::key::KeyType::Ecdsa,
                domain_separator: [0; 32],
                notify_signing_session: false,
                expect_full_message_payloads: false,
            },
        )
        .unwrap();

        deps
    }

    fn execute_update_verifier_set(
        deps: DepsMut,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let msg = ExecuteMsg::UpdateVerifierSet {};
        execute(
            deps,
            mock_env(),
            message_info(&cosmos_addr!(ADMIN), &[]),
            msg,
        )
    }

    fn confirm_verifier_set(
        deps: DepsMut,
        sender: Addr,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let msg = ExecuteMsg::ConfirmVerifierSet {};
        execute(deps, mock_env(), message_info(&sender, &[]), msg)
    }

    fn execute_update_signing_threshold(
        deps: DepsMut,
        sender: Addr,
        new_signing_threshold: MajorityThreshold,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let msg = ExecuteMsg::UpdateSigningThreshold {
            new_signing_threshold,
        };
        execute(deps, mock_env(), message_info(&sender, &[]), msg)
    }

    fn execute_update_admin(
        deps: DepsMut,
        sender: Addr,
        new_admin_address: String,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let msg = ExecuteMsg::UpdateAdmin { new_admin_address };
        execute(deps, mock_env(), message_info(&sender, &[]), msg)
    }

    fn execute_construct_proof(
        deps: DepsMut,
        message_ids: Option<Vec<CrossChainId>>,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let message_ids = message_ids.unwrap_or_else(|| {
            test_data::messages()
                .into_iter()
                .map(|msg| msg.cc_id)
                .collect::<Vec<CrossChainId>>()
        });

        let msg = ExecuteMsg::ConstructProof(ConstructProofMsg::Messages(message_ids));
        execute(
            deps,
            mock_env(),
            message_info(&cosmos_addr!(RELAYER), &[]),
            msg,
        )
    }

    fn reply_construct_proof(
        deps: DepsMut,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        let session_id = to_json_binary(&MULTISIG_SESSION_ID).unwrap();

        #[allow(deprecated)]
        // TODO: use `msg_responses` instead when the cosmwasm vm is updated to 2.x.x
        let response = SubMsgResponse {
            events: vec![],
            // the reply data gets protobuf encoded when moving through the wasm module. We need to emulate this behaviour in tests as well
            data: Some(
                prost::bytes::Bytes::from(session_id.to_vec())
                    .encode_to_vec()
                    .into(),
            ),
            msg_responses: vec![],
        };

        reply(
            deps,
            mock_env(),
            Reply {
                id: START_MULTISIG_REPLY_ID,
                result: SubMsgResult::Ok(response),
                payload: vec![].into(),
                gas_used: 0,
            },
        )
    }

    fn query_proof(
        deps: Deps,
        multisig_session_id: Option<Uint64>,
    ) -> Result<ProofResponse, axelar_wasm_std::error::ContractError> {
        let multisig_session_id = match multisig_session_id {
            Some(id) => id,
            None => MULTISIG_SESSION_ID,
        };

        query(
            deps,
            mock_env(),
            QueryMsg::Proof {
                multisig_session_id,
            },
        )
        .map(|res| from_json(res).unwrap())
    }

    fn query_verifier_set(
        deps: Deps,
    ) -> Result<Option<VerifierSetResponse>, axelar_wasm_std::error::ContractError> {
        query(deps, mock_env(), QueryMsg::CurrentVerifierSet {}).map(|res| from_json(res).unwrap())
    }

    #[test]
    fn migrate_sets_contract_version() {
        let mut deps = setup_test_case();

        migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                chain_codec_address: None,
            },
        )
        .unwrap();

        let contract_version = cw2::get_contract_version(deps.as_mut().storage).unwrap();
        assert_eq!(contract_version.contract, CONTRACT_NAME);
        assert_eq!(contract_version.version, CONTRACT_VERSION);
    }

    #[test]
    fn migrate_updates_chain_codec_address() {
        let mut deps = setup_test_case();

        let new_chain_codec_address = deps.api.addr_make("new_chain_codec_address").to_string();

        migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                chain_codec_address: Some(new_chain_codec_address.clone()),
            },
        )
        .unwrap();

        let config = CONFIG.load(deps.as_ref().storage).unwrap();
        assert_eq!(config.chain_codec.to_string(), new_chain_codec_address);
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn test_instantiation() {
        let instantiator = cosmos_addr!("instantiator");
        let admin = cosmos_addr!(ADMIN);
        let governance = cosmos_addr!(GOVERNANCE);
        let gateway_address = cosmos_addr!("gateway_address");
        let multisig_address = cosmos_addr!("multisig_address");
        let coordinator_address = cosmos_addr!("coordinator_address");
        let service_registry_address = cosmos_addr!("service_registry_address");
        let voting_verifier_address = cosmos_addr!(VOTING_VERIFIER_ADDRESS);
        let chain_codec_address = cosmos_addr!("chain_codec_address");
        let signing_threshold = Threshold::try_from((
            test_data::threshold().numerator(),
            test_data::threshold().denominator(),
        ))
        .unwrap()
        .try_into()
        .unwrap();
        let service_name = "service_name";

        let mut deps = mock_dependencies();
        let info = message_info(&instantiator, &[]);
        let env = mock_env();

        let msg = InstantiateMsg {
            admin_address: admin.to_string(),
            governance_address: governance.to_string(),
            gateway_address: gateway_address.to_string(),
            multisig_address: multisig_address.to_string(),
            coordinator_address: coordinator_address.to_string(),
            voting_verifier_address: voting_verifier_address.to_string(),
            service_registry_address: service_registry_address.to_string(),
            chain_codec_address: chain_codec_address.to_string(),
            signing_threshold,
            service_name: service_name.to_string(),
            chain_name: "Ethereum".to_string(),
            verifier_set_diff_threshold: 0,
            key_type: multisig::key::KeyType::Ecdsa,
            domain_separator: [0; 32],
            notify_signing_session: false,
            expect_full_message_payloads: false,
        };

        let res = instantiate(deps.as_mut(), env, info, msg);

        assert!(res.is_ok());
        let res = res.unwrap();

        assert_eq!(res.messages.len(), 0);

        let config = CONFIG.load(deps.as_ref().storage).unwrap();
        assert_eq!(config.gateway, gateway_address);
        assert_eq!(config.multisig, multisig_address);
        assert_eq!(config.service_registry, service_registry_address);
        assert_eq!(config.chain_codec, chain_codec_address);
        assert_eq!(config.signing_threshold, signing_threshold);
        assert_eq!(config.service_name, service_name);

        assert_eq!(
            permission_control::sender_role(deps.as_ref().storage, &admin).unwrap(),
            Permission::Admin.into()
        );

        assert_eq!(
            permission_control::sender_role(deps.as_ref().storage, &governance).unwrap(),
            Permission::Governance.into()
        );
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn test_operators_to_verifier_set(operators: Vec<TestOperator>, nonce: u64) -> VerifierSet {
        let total_weight: Uint128 = operators
            .iter()
            .fold(Uint128::zero(), |acc, x| acc + x.weight);
        let quorum = total_weight.mul_ceil(test_data::threshold());
        VerifierSet {
            signers: operators
                .into_iter()
                .map(|op| {
                    (
                        op.address.clone().to_string(),
                        Signer {
                            address: op.address,
                            pub_key: op.pub_key,
                            weight: op.weight,
                        },
                    )
                })
                .collect(),
            threshold: quorum,
            created_at: nonce,
        }
    }

    #[test]
    fn test_update_verifier_set_fresh() {
        let mut deps = setup_test_case();
        let verifier_set = query_verifier_set(deps.as_ref());
        assert!(verifier_set.is_ok());
        assert!(verifier_set.unwrap().is_none());
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let verifier_set = query_verifier_set(deps.as_ref());
        assert!(verifier_set.is_ok());

        let verifier_set = verifier_set.unwrap().unwrap();

        let expected_verifier_set =
            test_operators_to_verifier_set(test_data::operators(), mock_env().block.height);

        assert_eq!(verifier_set, expected_verifier_set.into());
    }

    #[test]
    fn test_update_verifier_set_from_non_admin_or_governance_should_fail() {
        let mut deps = setup_test_case();
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&cosmos_addr!("some random address"), &[]),
            ExecuteMsg::UpdateVerifierSet {},
        );
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(
                permission_control::Error::GeneralPermissionDenied {
                    expected: Permission::Elevated.into(),
                    actual: Permission::NoPrivilege.into()
                }
            )
            .to_string()
        );
    }

    #[test]
    fn test_update_verifier_set_from_governance_should_succeed() {
        let mut deps = setup_test_case();
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&cosmos_addr!(GOVERNANCE), &[]),
            ExecuteMsg::UpdateVerifierSet {},
        );
        assert!(res.is_ok());
    }

    #[test]
    fn test_update_verifier_set_from_admin_should_succeed() {
        let mut deps = setup_test_case();
        let res = execute(
            deps.as_mut(),
            mock_env(),
            message_info(&cosmos_addr!(ADMIN), &[]),
            ExecuteMsg::UpdateVerifierSet {},
        );
        assert!(res.is_ok());
    }

    #[test]
    fn test_update_verifier_set_remove_one() {
        let mut deps = setup_test_case();
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let mut new_verifier_set = test_data::operators();
        new_verifier_set.pop();

        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set,
            VerificationStatus::SucceededOnSourceChain,
        ));

        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let verifier_set = query_verifier_set(deps.as_ref());
        assert!(verifier_set.is_ok());

        let verifier_set = verifier_set.unwrap().unwrap();

        let expected_verifier_set =
            test_operators_to_verifier_set(test_data::operators(), mock_env().block.height);

        assert_eq!(verifier_set, expected_verifier_set.into());
    }

    #[test]
    fn test_update_verifier_set_add_one() {
        let mut deps = setup_test_case();

        let mut new_verifier_set = test_data::operators();
        new_verifier_set.pop();

        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set.clone(),
            VerificationStatus::SucceededOnSourceChain,
        ));

        let res = execute_update_verifier_set(deps.as_mut());
        assert!(res.is_ok());

        deps.querier.update_wasm(mock_querier_handler(
            test_data::operators(),
            VerificationStatus::SucceededOnSourceChain,
        ));

        let res = execute_update_verifier_set(deps.as_mut());
        assert!(res.is_ok());

        let verifier_set = query_verifier_set(deps.as_ref());
        assert!(verifier_set.is_ok());

        let verifier_set = verifier_set.unwrap().unwrap();

        let expected_verifier_set =
            test_operators_to_verifier_set(new_verifier_set, mock_env().block.height);

        assert_eq!(verifier_set, expected_verifier_set.into());
    }

    #[test]
    fn test_update_verifier_set_change_public_key() {
        let mut deps = setup_test_case();
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let mut new_verifier_set = test_data::operators();
        let (a, b) = (
            new_verifier_set[0].pub_key.clone(),
            new_verifier_set[1].pub_key.clone(),
        );
        new_verifier_set[0].pub_key = b;
        new_verifier_set[1].pub_key = a;

        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set,
            VerificationStatus::SucceededOnSourceChain,
        ));
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let verifier_set = query_verifier_set(deps.as_ref());
        assert!(verifier_set.is_ok());

        let verifier_set = verifier_set.unwrap().unwrap();

        let expected_verifier_set =
            test_operators_to_verifier_set(test_data::operators(), mock_env().block.height);

        assert_eq!(verifier_set, expected_verifier_set.into());
    }

    #[test]
    fn test_update_verifier_set_unchanged() {
        let mut deps = setup_test_case();
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(ContractError::VerifierSetUnchanged)
                .to_string()
        );
    }

    #[test]
    fn test_confirm_verifier_set_unconfirmed() {
        let mut deps = setup_test_case();
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let mut new_verifier_set = test_data::operators();
        new_verifier_set.pop();
        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set,
            VerificationStatus::Unknown,
        ));
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let res = confirm_verifier_set(deps.as_mut(), cosmos_addr!(RELAYER));
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(ContractError::VerifierSetNotConfirmed)
                .to_string()
        );
    }

    #[test]
    fn test_confirm_verifier_set_wrong_set() {
        let mut deps = setup_test_case();
        let res = execute_update_verifier_set(deps.as_mut());

        assert!(res.is_ok());

        let mut new_verifier_set = test_data::operators();
        new_verifier_set.pop();
        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set.clone(),
            VerificationStatus::SucceededOnSourceChain,
        ));
        execute_update_verifier_set(deps.as_mut()).unwrap();

        new_verifier_set.pop();
        deps.querier.update_wasm(mock_querier_handler(
            new_verifier_set,
            VerificationStatus::Unknown,
        ));

        let res = confirm_verifier_set(deps.as_mut(), cosmos_addr!(RELAYER));
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(ContractError::VerifierSetNotConfirmed)
                .to_string()
        );
    }

    #[test]
    fn confirm_verifier_no_update_in_progress_should_fail() {
        let mut deps = setup_test_case();

        let res = confirm_verifier_set(deps.as_mut(), cosmos_addr!(RELAYER));
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(ContractError::NoVerifierSetToConfirm)
                .to_string()
        );
    }

    #[test]
    fn test_construct_proof() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();

        execute_construct_proof(deps.as_mut(), None).unwrap();
        let res = reply_construct_proof(deps.as_mut()).unwrap();

        let event = res
            .events
            .iter()
            .find(|event| event.ty == "proof_under_construction");

        assert!(event.is_some());

        // test case where there is an existing payload
        execute_construct_proof(deps.as_mut(), None).unwrap();
        let res = reply_construct_proof(deps.as_mut()).unwrap(); // simulate reply from multisig
        let event = res
            .events
            .iter()
            .find(|event| event.ty == "proof_under_construction");

        assert!(event.is_some());
    }

    #[test]
    fn test_construct_proof_with_notify_signing_session() {
        let mut deps = mock_dependencies();

        deps.querier.update_wasm(mock_querier_handler(
            test_data::operators(),
            VerificationStatus::SucceededOnSourceChain,
        ));

        instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&cosmos_addr!(ADMIN), &[]),
            InstantiateMsg {
                admin_address: cosmos_addr!(ADMIN).to_string(),
                governance_address: cosmos_addr!(GOVERNANCE).to_string(),
                gateway_address: cosmos_addr!(GATEWAY_ADDRESS).to_string(),
                multisig_address: cosmos_addr!(MULTISIG_ADDRESS).to_string(),
                coordinator_address: cosmos_addr!(COORDINATOR_ADDRESS).to_string(),
                service_registry_address: cosmos_addr!(SERVICE_REGISTRY_ADDRESS).to_string(),
                voting_verifier_address: cosmos_addr!(VOTING_VERIFIER_ADDRESS).to_string(),
                chain_codec_address: cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string(),
                signing_threshold: test_data::threshold(),
                service_name: SERVICE_NAME.to_string(),
                chain_name: "ganache-0".to_string(),
                verifier_set_diff_threshold: 0,
                key_type: multisig::key::KeyType::Ecdsa,
                domain_separator: [0; 32],
                notify_signing_session: true, // enable this
                expect_full_message_payloads: false,
            },
        )
        .unwrap();

        execute_update_verifier_set(deps.as_mut()).unwrap();
        execute_construct_proof(deps.as_mut(), None).unwrap();
        let res = reply_construct_proof(deps.as_mut()).unwrap();

        assert_eq!(res.messages.len(), 1);

        let cosmwasm_std::CosmosMsg::Wasm(cosmwasm_std::WasmMsg::Execute {
            contract_addr,
            msg,
            ..
        }) = &res.messages[0].msg
        else {
            panic!("expected a WasmMsg::Execute");
        };
        assert_eq!(
            *contract_addr,
            cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string()
        );

        use chain_codec_api::msg::{ExecuteMsg, FullMessagePayloads};

        let execute_msg: ExecuteMsg = cosmwasm_std::from_json(msg).unwrap();
        let ExecuteMsg::NotifySigningSession {
            multisig_session_id,
            full_message_payloads,
            ..
        } = execute_msg;
        assert_eq!(multisig_session_id, MULTISIG_SESSION_ID);
        assert_eq!(
            full_message_payloads,
            FullMessagePayloads::VerifierSetUpdate
        );
    }

    #[test]
    fn test_query_proof() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();
        execute_construct_proof(deps.as_mut(), None).unwrap();
        reply_construct_proof(deps.as_mut()).unwrap(); // simulate reply from multisig

        let res = query_proof(deps.as_ref(), None).unwrap();

        assert_eq!(res.multisig_session_id, MULTISIG_SESSION_ID);
        assert_eq!(res.message_ids.len(), 1);
        match res.status {
            ProofStatus::Completed { execute_data } => {
                // the mock querier gives us mocked data:
                assert_eq!(
                    execute_data,
                    HexBinary::from_hex("48656c6c6f20776f726c6421").unwrap()
                );
            }
            _ => panic!("Expected proof status to be completed"), // multisig mock will always return completed multisig
        }
    }

    #[test]
    fn test_construct_proof_no_verifier_set() {
        let mut deps = setup_test_case();
        let res = execute_construct_proof(deps.as_mut(), None);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            axelar_wasm_std::error::ContractError::from(ContractError::NoVerifierSet).to_string()
        );
    }

    #[test]
    fn non_governance_should_not_be_able_to_call_update_signing_threshold() {
        let mut deps = setup_test_case();
        let res = execute_update_signing_threshold(
            deps.as_mut(),
            cosmos_addr!("random"),
            Threshold::try_from((6, 10)).unwrap().try_into().unwrap(),
        );
        assert!(res.is_err());
    }

    #[test]
    fn governance_should_be_able_to_call_update_signing_threshold() {
        let mut deps = setup_test_case();
        let governance = cosmos_addr!(GOVERNANCE);
        let res = execute_update_signing_threshold(
            deps.as_mut(),
            governance,
            Threshold::try_from((6, 10)).unwrap().try_into().unwrap(),
        );
        assert!(res.is_ok());
    }

    /// Calls update_signing_threshold, increasing the threshold by one.
    /// Returns (initial threshold, new threshold)
    fn update_signing_threshold_increase_by_one(deps: DepsMut) -> (Uint128, Uint128) {
        let verifier_set = query_verifier_set(deps.as_ref())
            .unwrap()
            .unwrap()
            .verifier_set;
        let initial_threshold = verifier_set.threshold;
        let total_weight = verifier_set
            .signers
            .iter()
            .fold(Uint128::zero(), |acc, signer| {
                acc.checked_add(signer.1.weight).unwrap()
            });
        let new_threshold = initial_threshold.checked_add(Uint128::one()).unwrap();

        let governance = cosmos_addr!(GOVERNANCE);
        execute_update_signing_threshold(
            deps,
            governance.clone(),
            Threshold::try_from((
                Uint64::try_from(new_threshold).unwrap(),
                Uint64::try_from(total_weight).unwrap(),
            ))
            .unwrap()
            .try_into()
            .unwrap(),
        )
        .unwrap();
        (initial_threshold, new_threshold)
    }

    #[test]
    fn update_signing_threshold_should_not_change_current_threshold() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();

        let (initial_threshold, new_threshold) =
            update_signing_threshold_increase_by_one(deps.as_mut());
        assert_ne!(initial_threshold, new_threshold);

        let verifier_set = query_verifier_set(deps.as_ref())
            .unwrap()
            .unwrap()
            .verifier_set;
        assert_eq!(verifier_set.threshold, initial_threshold);
    }

    #[test]
    fn update_signing_threshold_should_change_future_threshold() {
        let mut deps = setup_test_case();

        execute_update_verifier_set(deps.as_mut()).unwrap();

        let (initial_threshold, new_threshold) =
            update_signing_threshold_increase_by_one(deps.as_mut());
        assert_ne!(initial_threshold, new_threshold);

        execute_update_verifier_set(deps.as_mut()).unwrap();

        let governance = cosmos_addr!(GOVERNANCE);
        confirm_verifier_set(deps.as_mut(), governance).unwrap();

        let verifier_set = query_verifier_set(deps.as_ref())
            .unwrap()
            .unwrap()
            .verifier_set;
        assert_eq!(verifier_set.threshold, new_threshold);
    }

    #[test]
    fn should_confirm_new_threshold() {
        let mut deps = setup_test_case();

        execute_update_verifier_set(deps.as_mut()).unwrap();

        let (initial_threshold, new_threshold) =
            update_signing_threshold_increase_by_one(deps.as_mut());
        assert_ne!(initial_threshold, new_threshold);

        execute_update_verifier_set(deps.as_mut()).unwrap();

        let res = confirm_verifier_set(deps.as_mut(), cosmos_addr!(RELAYER));
        assert!(res.is_ok());

        let verifier_set = query_verifier_set(deps.as_ref())
            .unwrap()
            .unwrap()
            .verifier_set;
        assert_eq!(verifier_set.threshold, new_threshold);
    }

    #[test]
    fn should_update_verifier_set_no_change() {
        let verifier_set = test_data::new_verifier_set();
        assert!(!should_update_verifier_set(&verifier_set, &verifier_set, 0));
    }

    #[test]
    fn should_update_verifier_set_one_more() {
        let verifier_set = test_data::new_verifier_set();
        let mut new_verifier_set = verifier_set.clone();
        new_verifier_set.signers.pop_first();
        assert!(should_update_verifier_set(
            &verifier_set,
            &new_verifier_set,
            0
        ));
    }

    #[test]
    fn should_update_verifier_set_one_less() {
        let verifier_set = test_data::new_verifier_set();
        let mut new_verifier_set = verifier_set.clone();
        new_verifier_set.signers.pop_first();
        assert!(should_update_verifier_set(
            &new_verifier_set,
            &verifier_set,
            0
        ));
    }

    #[test]
    fn should_update_verifier_set_one_more_higher_threshold() {
        let verifier_set = test_data::new_verifier_set();
        let mut new_verifier_set = verifier_set.clone();
        new_verifier_set.signers.pop_first();
        assert!(!should_update_verifier_set(
            &verifier_set,
            &new_verifier_set,
            1
        ));
    }

    #[test]
    fn should_update_verifier_set_diff_pub_key() {
        let verifier_set = test_data::new_verifier_set();
        let mut new_verifier_set = verifier_set.clone();
        let (first_key, first) = new_verifier_set.signers.pop_first().unwrap();
        let (last_key, last) = new_verifier_set.signers.pop_last().unwrap();
        new_verifier_set.signers.insert(
            last_key,
            Signer {
                pub_key: first.clone().pub_key,
                ..last.clone()
            },
        );
        new_verifier_set.signers.insert(
            first_key,
            Signer {
                pub_key: last.pub_key,
                ..first
            },
        );
        assert!(should_update_verifier_set(
            &verifier_set,
            &new_verifier_set,
            0
        ));
    }

    #[test]
    fn non_governance_should_not_be_able_to_call_update_admin() {
        let mut deps = setup_test_case();
        let res = execute_update_admin(
            deps.as_mut(),
            cosmos_addr!("unauthorized"),
            "new admin".to_string(),
        );
        assert!(res.is_err());
    }

    #[test]
    fn governance_should_be_able_to_call_update_admin() {
        let mut deps = setup_test_case();
        let new_admin = cosmos_addr!("new admin");

        let res = execute_update_admin(
            deps.as_mut(),
            cosmos_addr!(GOVERNANCE),
            new_admin.to_string(),
        );
        assert!(res.is_ok(), "{:?}", res);

        assert_eq!(
            permission_control::sender_role(deps.as_ref().storage, &new_admin).unwrap(),
            Permission::Admin.into()
        );

        assert_eq!(
            permission_control::sender_role(deps.as_ref().storage, &cosmos_addr!(ADMIN)).unwrap(),
            Permission::NoPrivilege.into()
        );
    }

    fn instantiate_msg(key_type: KeyType) -> InstantiateMsg {
        InstantiateMsg {
            admin_address: cosmos_addr!(ADMIN).to_string(),
            governance_address: cosmos_addr!(GOVERNANCE).to_string(),
            gateway_address: cosmos_addr!(GATEWAY_ADDRESS).to_string(),
            multisig_address: cosmos_addr!(MULTISIG_ADDRESS).to_string(),
            coordinator_address: cosmos_addr!(COORDINATOR_ADDRESS).to_string(),
            service_registry_address: cosmos_addr!(SERVICE_REGISTRY_ADDRESS).to_string(),
            voting_verifier_address: cosmos_addr!(VOTING_VERIFIER_ADDRESS).to_string(),
            chain_codec_address: cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string(),
            signing_threshold: test_data::threshold(),
            service_name: SERVICE_NAME.to_string(),
            chain_name: "ganache-0".to_string(),
            verifier_set_diff_threshold: 0,
            key_type,
            domain_separator: [0; 32],
            notify_signing_session: false,
            expect_full_message_payloads: false,
        }
    }

    fn instantiate_with_key_type(
        deps: DepsMut,
        key_type: KeyType,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        instantiate(
            deps,
            mock_env(),
            message_info(&cosmos_addr!(ADMIN), &[]),
            instantiate_msg(key_type),
        )
    }

    /// A chain codec that answers ValidateKeyType for every key type, like one whose gateway verifies ML-DSA-65
    fn accepting_chain_codec(msg: &cosmwasm_std::WasmQuery) -> Option<cosmwasm_std::QuerierResult> {
        match msg {
            cosmwasm_std::WasmQuery::Smart { contract_addr, msg }
                if *contract_addr == cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string() =>
            {
                match from_json::<chain_codec_api::msg::QueryMsg>(msg).unwrap() {
                    chain_codec_api::msg::QueryMsg::ValidateKeyType { .. } => Some(
                        Ok(cosmwasm_std::ContractResult::Ok(
                            to_json_binary(&Empty {}).unwrap(),
                        ))
                        .into(),
                    ),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    #[test]
    fn instantiate_with_ml_dsa_65_fails_when_chain_codec_does_not_support_it() {
        let mut deps = mock_dependencies();
        deps.querier.update_wasm(mock_querier_handler(
            test_data::operators(),
            VerificationStatus::SucceededOnSourceChain,
        ));

        let err = instantiate_with_key_type(deps.as_mut(), KeyType::MlDsa65).unwrap_err();
        assert!(err.to_string().contains(
            &ContractError::UnsupportedKeyType {
                key_type: KeyType::MlDsa65,
                chain_codec: cosmos_addr!(CHAIN_CODEC_ADDRESS),
            }
            .to_string()
        ));
        assert!(CONFIG.may_load(deps.as_ref().storage).unwrap().is_none());
    }

    #[test]
    fn instantiate_with_ml_dsa_65_fails_when_chain_codec_predates_the_query() {
        let mut deps = mock_dependencies();
        // a chain codec that does not know the ValidateKeyType query
        deps.querier.update_wasm(|_| {
            Ok(cosmwasm_std::ContractResult::Err(
                "Error parsing into type chain_codec_api::msg::QueryMsg: unknown variant `validate_key_type`".to_string(),
            ))
            .into()
        });

        let err = instantiate_with_key_type(deps.as_mut(), KeyType::MlDsa65).unwrap_err();
        assert!(err
            .to_string()
            .contains("does not support key type MlDsa65"));
    }

    #[test]
    fn instantiate_with_ml_dsa_65_succeeds_when_chain_codec_supports_it() {
        let mut deps = mock_dependencies();
        deps.querier
            .update_wasm(|msg| accepting_chain_codec(msg).unwrap());

        instantiate_with_key_type(deps.as_mut(), KeyType::MlDsa65).unwrap();
        assert_eq!(
            CONFIG.load(deps.as_ref().storage).unwrap().key_type,
            KeyType::MlDsa65
        );
    }

    #[test]
    fn instantiate_with_existing_key_types_does_not_query_chain_codec() {
        for key_type in [KeyType::Ecdsa, KeyType::Ed25519] {
            let mut deps = mock_dependencies();
            // chain codecs deployed before ValidateKeyType keep working
            deps.querier
                .update_wasm(|_| panic!("the chain codec must not be queried"));

            instantiate_with_key_type(deps.as_mut(), key_type).unwrap();
        }
    }

    #[test]
    fn migrate_to_chain_codec_without_ml_dsa_65_support_fails() {
        let mut deps = mock_dependencies();
        deps.querier
            .update_wasm(|msg| accepting_chain_codec(msg).unwrap());
        instantiate_with_key_type(deps.as_mut(), KeyType::MlDsa65).unwrap();

        // the new chain codec rejects ML-DSA-65
        deps.querier.update_wasm(mock_querier_handler(
            test_data::operators(),
            VerificationStatus::SucceededOnSourceChain,
        ));
        let new_chain_codec_address = cosmos_addr!(CHAIN_CODEC_ADDRESS).to_string();
        CONFIG
            .update(
                deps.as_mut().storage,
                |mut config| -> Result<_, ContractError> {
                    config.chain_codec = cosmos_addr!("old_chain_codec");
                    Ok(config)
                },
            )
            .unwrap();

        let err = migrate(
            deps.as_mut(),
            mock_env(),
            MigrateMsg {
                chain_codec_address: Some(new_chain_codec_address),
            },
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("does not support key type MlDsa65"));
        assert_eq!(
            CONFIG.load(deps.as_ref().storage).unwrap().chain_codec,
            cosmos_addr!("old_chain_codec")
        );
    }

    fn publish_public_key(
        deps: DepsMut,
        sender: &Addr,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        execute(
            deps,
            mock_env(),
            message_info(sender, &[]),
            ExecuteMsg::PublishPublicKey,
        )
    }

    fn publish_public_keys(
        deps: DepsMut,
        sender: &Addr,
        verifiers: Vec<String>,
    ) -> Result<Response, axelar_wasm_std::error::ContractError> {
        execute(
            deps,
            mock_env(),
            message_info(sender, &[]),
            ExecuteMsg::PublishPublicKeys { verifiers },
        )
    }

    fn operator_public_key(operator: &TestOperator) -> HexBinary {
        HexBinary::from(operator.pub_key.as_ref())
    }

    #[test]
    fn publish_public_key_has_the_current_verifier_set_sign_the_senders_key() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();
        let operator = test_data::operators().remove(0);

        let res = publish_public_key(deps.as_mut(), &operator.address).unwrap();
        assert_eq!(res.messages.len(), 1);
        assert_eq!(res.messages[0].id, START_MULTISIG_REPLY_ID);

        let res = reply_construct_proof(deps.as_mut()).unwrap();
        let event = res
            .events
            .iter()
            .find(|event| event.ty == "proof_under_construction")
            .unwrap();
        assert!(event
            .attributes
            .iter()
            .any(|attr| attr.key == "msg_ids" && attr.value == "[]"));

        let proof = query_proof(deps.as_ref(), None).unwrap();
        assert_eq!(
            proof.payload,
            multisig_prover_api::payload::Payload::PublicKeys(vec![operator_public_key(&operator)])
        );
        assert!(proof.message_ids.is_empty());
    }

    #[test]
    fn publish_public_key_rejects_senders_that_are_not_active_verifiers() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();

        let err = publish_public_key(deps.as_mut(), &cosmos_addr!(RELAYER)).unwrap_err();
        assert!(err.to_string().contains("is not an active verifier"));
    }

    #[test]
    fn publish_public_key_does_nothing_if_the_gateway_does_not_store_keys_of_the_key_type() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();
        CONFIG
            .update(deps.as_mut().storage, |mut config| {
                config.key_type = multisig::key::KeyType::Ed25519;
                Ok::<_, cosmwasm_std::StdError>(config)
            })
            .unwrap();

        let res = publish_public_key(deps.as_mut(), &test_data::operators()[0].address).unwrap();
        assert!(res.messages.is_empty());
        assert!(res.events.is_empty());
    }

    #[test]
    fn publish_public_key_fails_without_a_verifier_set() {
        let mut deps = setup_test_case();

        assert!(publish_public_key(deps.as_mut(), &test_data::operators()[0].address).is_err());
    }

    #[test]
    fn publish_public_keys_signs_the_sorted_distinct_keys_of_the_verifiers_for_the_admin() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();
        let operators = test_data::operators();
        let verifiers = vec![
            operators[2].address.to_string(),
            operators[0].address.to_string(),
            operators[2].address.to_string(),
        ];

        assert!(
            publish_public_keys(deps.as_mut(), &cosmos_addr!(RELAYER), verifiers.clone()).is_err()
        );

        let res = publish_public_keys(deps.as_mut(), &cosmos_addr!(ADMIN), verifiers).unwrap();
        assert_eq!(res.messages.len(), 1);
        reply_construct_proof(deps.as_mut()).unwrap();

        let mut expected = vec![
            operator_public_key(&operators[0]),
            operator_public_key(&operators[2]),
        ];
        expected.sort();
        assert_eq!(
            query_proof(deps.as_ref(), None).unwrap().payload,
            multisig_prover_api::payload::Payload::PublicKeys(expected)
        );
    }

    #[test]
    fn publish_public_keys_rejects_an_empty_list() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();

        let err = publish_public_keys(deps.as_mut(), &cosmos_addr!(ADMIN), vec![]).unwrap_err();
        assert!(err.to_string().contains("public keys to publish"));
    }

    #[test]
    fn publish_public_keys_fails_if_the_gateway_does_not_store_keys_of_the_key_type() {
        let mut deps = setup_test_case();
        execute_update_verifier_set(deps.as_mut()).unwrap();
        CONFIG
            .update(deps.as_mut().storage, |mut config| {
                config.key_type = multisig::key::KeyType::Ed25519;
                Ok::<_, cosmwasm_std::StdError>(config)
            })
            .unwrap();

        let err = publish_public_keys(
            deps.as_mut(),
            &cosmos_addr!(ADMIN),
            vec![test_data::operators()[0].address.to_string()],
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not store public keys"));
    }
}
