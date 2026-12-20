use cosmwasm_std::{Deps, StdResult, Uint64};
use error_stack::{Result, ResultExt};
use multisig_prover_api::msg::{ProofResponse, ProofStatus, VerifierSetResponse};

use crate::error::ContractError;
use crate::state::{
    CONFIG, CURRENT_VERIFIER_SET, MULTISIG_SESSION_PAYLOAD, NEXT_VERIFIER_SET, PAYLOAD,
};

pub fn proof(deps: Deps, multisig_session_id: Uint64) -> Result<ProofResponse, ContractError> {
    let config = CONFIG.load(deps.storage).map_err(ContractError::from)?;

    let payload_id = MULTISIG_SESSION_PAYLOAD
        .load(deps.storage, multisig_session_id.u64())
        .map_err(ContractError::from)?;

    let payload = PAYLOAD
        .load(deps.storage, &payload_id)
        .map_err(ContractError::from)?;

    let chain_codec: chain_codec_api::Client =
        client::ContractClient::new(deps.querier, &config.chain_codec).into();

    // the chain codec gets the signatures of the proof from the multisig contract: the ML-DSA-65
    // keys and signatures of a proof don't fit in a query request
    let status = match chain_codec
        .encode_exec_data(
            config.domain_separator,
            config.multisig.to_string(),
            multisig_session_id,
            (&payload).into(),
        )
        .change_context(ContractError::FailedToQueryChainCodec)?
    {
        Some(execute_data) => ProofStatus::Completed { execute_data },
        None => ProofStatus::Pending,
    };

    Ok(ProofResponse {
        multisig_session_id,
        message_ids: payload.message_ids().unwrap_or_default(),
        payload,
        status,
    })
}

pub fn current_verifier_set(deps: Deps) -> StdResult<Option<VerifierSetResponse>> {
    CURRENT_VERIFIER_SET
        .may_load(deps.storage)
        .map(|op| op.map(|set| set.into()))
}

pub fn next_verifier_set(deps: Deps) -> StdResult<Option<VerifierSetResponse>> {
    NEXT_VERIFIER_SET
        .may_load(deps.storage)
        .map(|op| op.map(|set| set.into()))
}

#[cfg(test)]
mod test {
    use axelar_wasm_std::Threshold;
    use chain_codec_api::msg::QueryMsg;
    use cosmwasm_std::testing::mock_dependencies;
    use cosmwasm_std::{from_json, to_json_binary, HexBinary, Uint64, WasmQuery};
    use multisig::key::KeyType;
    use multisig_prover_api::msg::ProofStatus;
    use multisig_prover_api::payload::Payload;
    use router_api::{chain_name, cosmos_addr};

    use crate::state::{self, CONFIG, MULTISIG_SESSION_PAYLOAD, PAYLOAD};
    use crate::test::test_data::{messages, new_verifier_set};

    #[test]
    fn proof_is_encoded_by_the_chain_codec_from_the_session() {
        for execute_data in [None, Some(HexBinary::from_hex("48656c6c6f").unwrap())] {
            let mut deps = mock_dependencies();
            let config = crate::state::Config {
                gateway: cosmos_addr!("gateway"),
                multisig: cosmos_addr!("multisig"),
                coordinator: cosmos_addr!("coordinator"),
                service_registry: cosmos_addr!("service_registry"),
                voting_verifier: cosmos_addr!("voting_verifier"),
                chain_codec: cosmos_addr!("chain_codec"),
                signing_threshold: Threshold::try_from((2, 3)).unwrap().try_into().unwrap(),
                service_name: "validators".to_string(),
                chain_name: chain_name!("ethereum"),
                verifier_set_diff_threshold: 0,
                key_type: KeyType::MlDsa65,
                domain_separator: [1; 32],
                notify_signing_session: false,
                expect_full_message_payloads: false,
            };
            CONFIG.save(deps.as_mut().storage, &config).unwrap();
            let payload = Payload::Messages(messages());
            PAYLOAD
                .save(deps.as_mut().storage, &payload.id(), &payload)
                .unwrap();
            MULTISIG_SESSION_PAYLOAD
                .save(deps.as_mut().storage, 5, &payload.id())
                .unwrap();

            // only the chain codec is asked, not the multisig contract
            let expected = QueryMsg::EncodeExecData {
                domain_separator: config.domain_separator,
                multisig: config.multisig.to_string(),
                multisig_session_id: Uint64::new(5),
                payload: (&payload).into(),
            };
            let answer = to_json_binary(&execute_data).unwrap();
            deps.querier.update_wasm(move |query| match query {
                WasmQuery::Smart { contract_addr, msg }
                    if *contract_addr == config.chain_codec.to_string() =>
                {
                    assert_eq!(from_json::<QueryMsg>(msg).unwrap(), expected);
                    Ok(cosmwasm_std::ContractResult::Ok(answer.clone())).into()
                }
                _ => panic!("unexpected query {query:?}"),
            });

            let proof = super::proof(deps.as_ref(), Uint64::new(5)).unwrap();

            assert_eq!(proof.payload, payload);
            assert_eq!(
                proof.status,
                match execute_data {
                    Some(execute_data) => ProofStatus::Completed { execute_data },
                    None => ProofStatus::Pending,
                }
            );
        }
    }

    #[test]
    fn next_verifier_set() {
        let mut deps = mock_dependencies();

        assert_eq!(None, super::next_verifier_set(deps.as_ref()).unwrap());

        state::NEXT_VERIFIER_SET
            .save(deps.as_mut().storage, &new_verifier_set())
            .unwrap();

        assert_eq!(
            Some(new_verifier_set().into()),
            super::next_verifier_set(deps.as_ref()).unwrap()
        );
    }
}
