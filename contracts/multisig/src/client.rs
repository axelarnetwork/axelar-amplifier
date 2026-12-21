use std::collections::HashMap;

use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, CosmosMsg, HexBinary, Uint64};
use error_stack::{Result, ResultExt};
use router_api::ChainName;

use crate::key::{KeyType, PublicKey};
use crate::msg::{ExecuteMsg, QueryMsg};
use crate::multisig::Multisig;
use crate::verifier_set::VerifierSet;

#[derive(thiserror::Error)]
#[cw_serde]
pub enum Error {
    #[error("failed to query multisig contract for multisig session id {0}")]
    MultisigSession(Uint64),

    #[error("failed to query multisig contract for verifier set id {0}")]
    VerifierSet(String),

    #[error("failed to query multisig contract for verifier address {verifier_address} with public key type {key_type}")]
    PublicKey {
        verifier_address: String,
        key_type: KeyType,
    },

    #[error("failed to query multisig contract address {contract_address} for caller authorization with chain {chain_name}")]
    IsCallerAuthorized {
        contract_address: String,
        chain_name: ChainName,
    },

    #[error("failed to query authorized callers for chain {chain_name}")]
    AuthorizedCallersForChain { chain_name: ChainName },

    #[error("failed to query signing parameters")]
    SigningParameters,
}

impl<'a> From<client::ContractClient<'a, ExecuteMsg, QueryMsg>> for Client<'a> {
    fn from(client: client::ContractClient<'a, ExecuteMsg, QueryMsg>) -> Self {
        Client { client }
    }
}

impl Error {
    fn for_query(value: QueryMsg) -> Self {
        match value {
            QueryMsg::Multisig { session_id } => Error::MultisigSession(session_id),
            QueryMsg::ProofSignatures { session_id } => Error::MultisigSession(session_id),
            QueryMsg::VerifierSet { verifier_set_id } => Error::VerifierSet(verifier_set_id),
            QueryMsg::PublicKey {
                verifier_address,
                key_type,
            } => Error::PublicKey {
                verifier_address,
                key_type,
            },
            QueryMsg::IsCallerAuthorized {
                contract_address,
                chain_name,
            } => Error::IsCallerAuthorized {
                contract_address,
                chain_name,
            },
            QueryMsg::AuthorizedCaller { chain_name } => {
                Error::AuthorizedCallersForChain { chain_name }
            }
            QueryMsg::SigningParameters => Error::SigningParameters,
        }
    }
}

pub struct Client<'a> {
    client: client::ContractClient<'a, ExecuteMsg, QueryMsg>,
}

impl Client<'_> {
    pub fn start_signing_session(
        &self,
        verifier_set_id: String,
        msg: HexBinary,
        chain_name: ChainName,
    ) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::StartSigningSession {
            verifier_set_id,
            msg,
            chain_name,
        })
    }

    pub fn submit_signature(&self, session_id: Uint64, signature: HexBinary) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::SubmitSignature {
            session_id,
            signature,
        })
    }

    pub fn register_verifier_set(&self, verifier_set: VerifierSet) -> CosmosMsg {
        self.client
            .execute(&ExecuteMsg::RegisterVerifierSet { verifier_set })
    }

    pub fn register_public_key(
        &self,
        public_key: PublicKey,
        signed_sender_address: HexBinary,
    ) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::RegisterPublicKey {
            public_key,
            signed_sender_address,
        })
    }

    pub fn authorize_callers(&self, contracts: HashMap<String, ChainName>) -> CosmosMsg {
        self.client
            .execute(&ExecuteMsg::AuthorizeCallers { contracts })
    }

    pub fn authorize_callers_from_proxy(
        &self,
        original_sender: Addr,
        contracts: HashMap<String, ChainName>,
    ) -> CosmosMsg {
        self.client
            .execute_as_proxy(original_sender, ExecuteMsg::AuthorizeCallers { contracts })
    }

    pub fn unauthorize_callers(&self, contracts: Vec<String>) -> CosmosMsg {
        self.client
            .execute(&ExecuteMsg::UnauthorizeCallers { contracts })
    }

    pub fn disable_signing(&self) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::DisableSigning)
    }

    pub fn enable_signing(&self) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::EnableSigning)
    }

    pub fn multisig(&self, session_id: Uint64) -> Result<Multisig, Error> {
        let msg = QueryMsg::Multisig { session_id };
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn verifier_set(&self, verifier_set_id: String) -> Result<VerifierSet, Error> {
        let msg = QueryMsg::VerifierSet { verifier_set_id };
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn public_key(
        &self,
        verifier_address: String,
        key_type: KeyType,
    ) -> Result<PublicKey, Error> {
        let msg = QueryMsg::PublicKey {
            verifier_address,
            key_type,
        };
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn is_caller_authorized(
        &self,
        contract_address: String,
        chain_name: ChainName,
    ) -> Result<bool, Error> {
        let msg = QueryMsg::IsCallerAuthorized {
            contract_address,
            chain_name,
        };
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn authorized_callers(&self, chain_name: ChainName) -> Result<Addr, Error> {
        let msg = QueryMsg::AuthorizedCaller { chain_name };
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn update_signing_parameters(
        &self,
        block_expiry: Option<axelar_wasm_std::nonempty::Uint64>,
    ) -> CosmosMsg {
        self.client
            .execute(&ExecuteMsg::UpdateSigningParameters { block_expiry })
    }

    pub fn signing_parameters(&self) -> Result<crate::msg::SigningParameters, Error> {
        let msg = QueryMsg::SigningParameters;
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashMap;

    use cosmwasm_std::testing::MockQuerier;
    use cosmwasm_std::{
        from_json, to_json_binary, Addr, CosmosMsg, QuerierWrapper, SystemError, Uint64, WasmMsg,
        WasmQuery,
    };
    use router_api::{chain_name, cosmos_addr, ChainName};

    use crate::client::Client;
    use crate::key::{KeyType, PublicKey, Signature};
    use crate::msg::QueryMsg;
    use crate::multisig::Multisig;
    use crate::test::common::{
        build_verifier_set, ecdsa_test_data, ed25519_test_data, signature_test_data, TestSigner,
    };
    use crate::types::MultisigState;

    const ETHEREUM: &str = "ethereum";
    const VERIFIER: &str = "verifier";
    const PROVER: &str = "prover";

    #[test]
    fn query_multisig_session_returns_error_when_query_errors() {
        let (querier, addr) = setup_queries_to_fail();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let session_id: Uint64 = 1u64.into();
        let res = client.multisig(session_id);
        assert!(res.is_err());
        goldie::assert!(res.unwrap_err().to_string());
    }

    #[test]
    fn query_multisig_session_returns_session() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let session_id: Uint64 = 1u64.into();
        let res = client.multisig(session_id);
        assert!(res.is_ok());
        goldie::assert_json!(res.unwrap());
    }

    #[test]
    fn query_verifier_set_returns_error_when_query_errors() {
        let (querier, addr) = setup_queries_to_fail();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let verifier_set_id = "my_set".to_string();
        let res = client.verifier_set(verifier_set_id.clone());
        assert!(res.is_err());
        goldie::assert!(res.unwrap_err().to_string());
    }

    #[test]
    fn query_verifier_set_returns_verifier_set() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let verifier_set_id = "my_set".to_string();
        let res = client.verifier_set(verifier_set_id.clone());
        assert!(res.is_ok());
        goldie::assert_json!(res.unwrap());
    }

    #[test]
    fn query_public_key_returns_error_when_query_errors() {
        let (querier, addr) = setup_queries_to_fail();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let verifier_address = cosmos_addr!(VERIFIER).to_string();
        let key_type = crate::key::KeyType::Ecdsa;
        let res = client.public_key(verifier_address.clone(), key_type);
        assert!(res.is_err());
        goldie::assert!(res.unwrap_err().to_string());
    }

    #[test]
    fn query_public_key_returns_public_key() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let verifier_address = cosmos_addr!(VERIFIER).to_string();
        let key_type = crate::key::KeyType::Ecdsa;
        let res = client.public_key(verifier_address.clone(), key_type);
        assert!(res.is_ok());
        goldie::assert_json!(res.unwrap());
    }

    #[test]
    fn query_is_caller_authorized_returns_error_when_query_errors() {
        let (querier, addr) = setup_queries_to_fail();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let contract_address = cosmos_addr!(PROVER).to_string();
        let chain_name = chain_name!(ETHEREUM);
        let res = client.is_caller_authorized(contract_address, chain_name);
        assert!(res.is_err());
        goldie::assert!(res.unwrap_err().to_string());
    }

    #[test]
    fn query_is_caller_authorized_returns_caller_authorization() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let contract_address = cosmos_addr!(PROVER).to_string();
        let chain_name = chain_name!(ETHEREUM);
        let res = client.is_caller_authorized(contract_address, chain_name);
        assert!(res.is_ok());
        goldie::assert_json!(res.unwrap());
    }

    #[test]
    fn query_authorized_caller_returns_authorized_prover_address() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let chain_name = chain_name!(ETHEREUM);
        let res = client.authorized_callers(chain_name);
        assert!(res.is_ok());
        goldie::assert_json!(res.unwrap());
    }

    fn setup_queries_to_fail() -> (MockQuerier, Addr) {
        const ADDR: &str = "multisig";

        let mut querier = MockQuerier::default();
        querier.update_wasm(move |msg| match msg {
            WasmQuery::Smart {
                contract_addr,
                msg: _,
            } if contract_addr == cosmos_addr!(ADDR).as_str() => {
                Err(SystemError::Unknown {}).into() // simulate cryptic error seen in production
            }
            _ => panic!("unexpected query: {:?}", msg),
        });

        (querier, cosmos_addr!(ADDR))
    }

    fn setup_queries_to_succeed() -> (MockQuerier, Addr) {
        const ADDR: &str = "multisig";

        let mut querier = MockQuerier::default();
        querier.update_wasm(move |msg| match msg {
            WasmQuery::Smart { contract_addr, msg }
                if contract_addr == cosmos_addr!(ADDR).as_str() =>
            {
                let msg = from_json::<QueryMsg>(msg).unwrap();
                match msg {
                    QueryMsg::Multisig { session_id: _ } => Ok(to_json_binary(&Multisig {
                        state: MultisigState::Completed { completed_at: 1 },
                        verifier_set: build_verifier_set(
                            crate::key::KeyType::Ecdsa,
                            &ecdsa_test_data::signers(),
                        ),

                        signatures: ecdsa_test_data::signers()
                            .into_iter()
                            .map(|signer| {
                                (
                                    signer.address.to_string(),
                                    Signature::try_from((KeyType::Ecdsa, signer.signature))
                                        .unwrap(),
                                )
                            })
                            .collect(),
                    })
                    .into())
                    .into(),
                    QueryMsg::ProofSignatures { session_id: _ } => {
                        Ok(to_json_binary(&None::<crate::msg::ProofSignatures>).into()).into()
                    }
                    QueryMsg::VerifierSet { verifier_set_id: _ } => Ok(to_json_binary(
                        &build_verifier_set(KeyType::Ecdsa, &ecdsa_test_data::signers()),
                    )
                    .into())
                    .into(),
                    QueryMsg::PublicKey {
                        verifier_address: _,
                        key_type: _,
                    } => Ok(to_json_binary(
                        &PublicKey::try_from((KeyType::Ecdsa, ecdsa_test_data::pub_key())).unwrap(),
                    )
                    .into())
                    .into(),
                    QueryMsg::IsCallerAuthorized {
                        contract_address: _,
                        chain_name: _,
                    } => Ok(to_json_binary(&true).into()).into(),
                    QueryMsg::AuthorizedCaller { chain_name: _ } => {
                        Ok(to_json_binary(&cosmos_addr!("prover")).into()).into()
                    }
                    QueryMsg::SigningParameters => {
                        Ok(to_json_binary(&crate::msg::SigningParameters {
                            block_expiry: 100u64.try_into().unwrap(),
                        })
                        .into())
                        .into()
                    }
                }
            }
            _ => panic!("unexpected query: {:?}", msg),
        });

        (querier, cosmos_addr!(ADDR))
    }

    fn signing_keys() -> (String, String) {
        (
            build_verifier_set(KeyType::Ecdsa, &ecdsa_test_data::signers()).id(),
            build_verifier_set(KeyType::Ed25519, &ed25519_test_data::signers()).id(),
        )
    }

    fn validate_submit_signature_msgs_construction(
        client: &Client,
        session_id: Uint64,
        signers: Vec<TestSigner>,
    ) -> Vec<WasmMsg> {
        signers
            .into_iter()
            .map(
                |signer| match client.submit_signature(session_id, signer.signature) {
                    CosmosMsg::Wasm(msg) => msg,
                    _ => panic!("cannot deserialize wasm message"),
                },
            )
            .collect::<Vec<WasmMsg>>()
    }

    fn validate_register_public_key_msgs_construction(
        client: &Client,
        key_type: KeyType,
        signers: Vec<TestSigner>,
    ) -> Vec<WasmMsg> {
        signers
            .into_iter()
            .map(|signer| {
                let pub_key = match key_type {
                    KeyType::Ecdsa => PublicKey::Ecdsa(signer.pub_key),
                    KeyType::Ed25519 => PublicKey::Ed25519(signer.pub_key),
                    KeyType::MlDsa65 => PublicKey::MlDsa65(signer.pub_key),
                };

                match client.register_public_key(pub_key, signer.signed_address) {
                    CosmosMsg::Wasm(msg) => msg,
                    _ => panic!("cannot deserialize wasm message"),
                }
            })
            .collect::<Vec<WasmMsg>>()
    }

    #[test]
    fn construct_submit_signature_msg() {
        let (ecdsa_subkey, ed25519_subkey) = signing_keys();

        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        goldie::assert_json!(&signature_test_data(&ecdsa_subkey, &ed25519_subkey)
            .into_iter()
            .flat_map(
                |(_, _, signers, session_id)| validate_submit_signature_msgs_construction(
                    &client, session_id, signers
                )
            )
            .collect::<Vec<WasmMsg>>());
    }

    #[test]
    fn construct_register_public_key_msg() {
        let (ecdsa_subkey, ed25519_subkey) = signing_keys();

        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        goldie::assert_json!(&signature_test_data(&ecdsa_subkey, &ed25519_subkey)
            .into_iter()
            .flat_map(
                |(key_type, _, signers, _)| validate_register_public_key_msgs_construction(
                    &client, key_type, signers
                )
            )
            .collect::<Vec<WasmMsg>>());
    }

    #[test]
    fn construct_authorize_callers_msg() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let contracts: HashMap<String, ChainName> =
            HashMap::from([(cosmos_addr!(PROVER).to_string(), chain_name!(ETHEREUM))]);

        match client.authorize_callers(contracts) {
            CosmosMsg::Wasm(msg) => goldie::assert_json!(&msg),
            _ => panic!("cannot deserialize wasm message"),
        }
    }

    #[test]
    fn construct_unauthorize_callers_msg() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let contracts: Vec<String> = vec![cosmos_addr!(PROVER).to_string()];

        match client.unauthorize_callers(contracts) {
            CosmosMsg::Wasm(msg) => goldie::assert_json!(&msg),
            _ => panic!("cannot deserialize wasm message"),
        }
    }

    #[test]
    fn construct_disable_signing_msg() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        match client.disable_signing() {
            CosmosMsg::Wasm(msg) => goldie::assert_json!(&msg),
            _ => panic!("cannot deserialize wasm message"),
        }
    }

    #[test]
    fn construct_enable_signing_msg() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        match client.enable_signing() {
            CosmosMsg::Wasm(msg) => goldie::assert_json!(&msg),
            _ => panic!("cannot deserialize wasm message"),
        }
    }

    #[test]
    fn construct_update_signing_parameters_msg() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let block_expiry: axelar_wasm_std::nonempty::Uint64 = 150u64.try_into().unwrap();

        match client.update_signing_parameters(Some(block_expiry)) {
            CosmosMsg::Wasm(msg) => goldie::assert_json!(&msg),
            _ => panic!("cannot deserialize wasm message"),
        }
    }

    #[test]
    fn query_signing_parameters() {
        let (querier, addr) = setup_queries_to_succeed();
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let params = client.signing_parameters().unwrap();
        assert_eq!(params.block_expiry, 100u64.try_into().unwrap());
    }
}
