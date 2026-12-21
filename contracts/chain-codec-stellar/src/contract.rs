use axelar_wasm_std::error::ContractError;
use chain_codec_api::error::Error;
use chain_codec_api::msg::{InstantiateMsg, QueryMsg};
use cosmwasm_std::{
    entry_point, to_json_binary, Binary, Deps, DepsMut, Empty, Env, MessageInfo, Response,
};

const CONTRACT_NAME: &str = env!("CARGO_PKG_NAME");
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    _msg: InstantiateMsg,
) -> Result<Response, Error> {
    cw2::set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    Ok(Response::default())
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(_deps: Deps, _env: Env, msg: QueryMsg) -> Result<Binary, ContractError> {
    Ok(match msg {
        QueryMsg::EncodeExecData { .. } | QueryMsg::PayloadDigest { .. } => {
            return Err(Error::from(cosmwasm_std::StdError::generic_err(
                "not answered by this chain codec yet",
            ))
            .into())
        }
        QueryMsg::ValidateAddress { address } => {
            crate::stellar::validate_address(&address)?;

            to_json_binary(&Empty {})?
        }
        QueryMsg::ValidateKeyType { key_type } => {
            chain_codec_api::validate_key_type(key_type, crate::stellar::SUPPORTED_KEY_TYPES)?;

            to_json_binary(&Empty {})?
        }
    })
}

#[cfg(test)]
mod key_type_tests {
    use chain_codec_api::msg::QueryMsg;
    use cosmwasm_std::testing::{mock_dependencies, mock_env};
    use multisig::key::KeyType;

    use super::query;

    #[test]
    fn validate_key_type_accepts_only_what_the_gateway_verifies() {
        let deps = mock_dependencies();
        let validate = |key_type| {
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ValidateKeyType { key_type },
            )
        };

        assert!(validate(KeyType::Ed25519).is_ok());
        for key_type in [KeyType::Ecdsa, KeyType::MlDsa65] {
            assert!(validate(key_type)
                .unwrap_err()
                .to_string()
                .contains("does not support signatures of key type"));
        }
    }
}
