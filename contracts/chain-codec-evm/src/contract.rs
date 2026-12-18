use axelar_wasm_std::error::ContractError;
use chain_codec_api::error::Error;
use chain_codec_api::msg::{InstantiateMsg, QueryMsg};
use cosmwasm_std::{
    entry_point, to_json_binary, Binary, Deps, DepsMut, Empty, Env, HexBinary, MessageInfo,
    Response,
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
        QueryMsg::EncodeExecData {
            domain_separator,
            verifier_set,
            signers,
            payload,
        } => to_json_binary(&crate::evm::encode_execute_data(
            &domain_separator,
            &verifier_set,
            signers,
            &payload,
        )?)?,
        QueryMsg::ValidateAddress { address } => {
            crate::evm::validate_address(&address)?;

            to_json_binary(&Empty {})?
        }
        QueryMsg::ValidateKeyType { key_type } => {
            chain_codec_api::validate_key_type(key_type, crate::evm::SUPPORTED_KEY_TYPES)?;

            to_json_binary(&Empty {})?
        }
        QueryMsg::ValidateStoresPublicKeys { key_type } => {
            if !evm_gateway::stores_pub_keys(key_type) {
                return Err(Error::PublicKeysNotStored(key_type).into());
            }

            to_json_binary(&Empty {})?
        }
        QueryMsg::PayloadDigest {
            domain_separator,
            verifier_set,
            payload,
            full_message_payloads: _, // we don't need this here
        } => to_json_binary(&HexBinary::from(crate::evm::payload_digest(
            &domain_separator,
            &verifier_set,
            &payload,
        )?))?,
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

        assert!(validate(KeyType::Ecdsa).is_ok());
        assert!(validate(KeyType::MlDsa65).is_ok());
        assert!(validate(KeyType::Ed25519)
            .unwrap_err()
            .to_string()
            .contains("does not support signatures of key type"));
    }

    #[test]
    fn validate_stores_public_keys_accepts_only_ml_dsa_65() {
        let deps = mock_dependencies();
        let validate = |key_type| {
            query(
                deps.as_ref(),
                mock_env(),
                QueryMsg::ValidateStoresPublicKeys { key_type },
            )
        };

        assert!(validate(KeyType::MlDsa65).is_ok());
        assert!(validate(KeyType::Ecdsa)
            .unwrap_err()
            .to_string()
            .contains("does not store public keys of key type"));
        assert!(validate(KeyType::Ed25519).is_err());
    }
}
