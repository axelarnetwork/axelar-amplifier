use cosmwasm_schema::serde::de::DeserializeOwned;
use cosmwasm_std::{CosmosMsg, HexBinary, Uint64};
use error_stack::{Result, ResultExt};

use crate::msg::{ExecuteMsg, QueryMsg};

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("could not query the signature verifier contract with {signature}, {message}, {public_key}, {signer_address}, {session_id}")]
    VerifySignature {
        signature: HexBinary,
        message: HexBinary,
        public_key: HexBinary,
        signer_address: String,
        session_id: Uint64,
    },
}

impl Error {
    fn for_query(value: QueryMsg) -> Self {
        match value {
            QueryMsg::VerifySignature {
                signature,
                message,
                public_key,
                signer_address,
                session_id,
            } => Error::VerifySignature {
                signature,
                message,
                public_key,
                signer_address,
                session_id,
            },
        }
    }
}

pub struct Client<'a> {
    client: client::ContractClient<'a, ExecuteMsg, QueryMsg>,
}

impl<'a> From<client::ContractClient<'a, ExecuteMsg, QueryMsg>> for Client<'a> {
    fn from(client: client::ContractClient<'a, ExecuteMsg, QueryMsg>) -> Self {
        Client { client }
    }
}

impl Client<'_> {
    pub fn verify_signature(
        &self,
        signature: HexBinary,
        message: HexBinary,
        public_key: HexBinary,
        signer_address: String,
        session_id: Uint64,
    ) -> CosmosMsg {
        self.client.execute(&ExecuteMsg::VerifySignature {
            signature,
            message,
            public_key,
            signer_address,
            session_id,
        })
    }

    fn query<U: DeserializeOwned + 'static>(&self, msg: QueryMsg) -> Result<U, Error> {
        self.client
            .query(&msg)
            .change_context_lazy(|| Error::for_query(msg))
    }

    pub fn verify_signature_query(
        &self,
        signature: HexBinary,
        message: HexBinary,
        public_key: HexBinary,
        signer_address: String,
        session_id: Uint64,
    ) -> Result<bool, Error> {
        self.query(QueryMsg::VerifySignature {
            signature,
            message,
            public_key,
            signer_address,
            session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use cosmwasm_std::testing::{MockApi, MockQuerier};
    use cosmwasm_std::{
        from_json, to_json_binary, Addr, HexBinary, QuerierWrapper, SystemError, Uint64, WasmQuery,
    };

    use crate::client::{Client, Error};
    use crate::msg::QueryMsg;

    #[test]
    fn verify_signature_query_should_return_error_when_query_errors() {
        let addr = MockApi::default().addr_make("signature_verifier");
        let querier = setup_queries_to_fail(addr.clone());
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let res = verify_signature_query(&client);

        goldie::assert!(res.unwrap_err().to_string());
    }

    #[test]
    fn verify_signature_query_should_return_verification_result() {
        let addr = MockApi::default().addr_make("signature_verifier");
        let querier = setup_queries_to_succeed(addr.clone());
        let client: Client =
            client::ContractClient::new(QuerierWrapper::new(&querier), &addr).into();

        let res = verify_signature_query(&client);

        assert!(res.unwrap());
    }

    fn query_msg() -> QueryMsg {
        QueryMsg::VerifySignature {
            signature: HexBinary::from(vec![1; 4]),
            message: HexBinary::from(vec![2; 4]),
            public_key: HexBinary::from(vec![3; 4]),
            signer_address: "signer".to_string(),
            session_id: Uint64::new(7),
        }
    }

    fn verify_signature_query(client: &Client) -> error_stack::Result<bool, Error> {
        let QueryMsg::VerifySignature {
            signature,
            message,
            public_key,
            signer_address,
            session_id,
        } = query_msg();

        client.verify_signature_query(signature, message, public_key, signer_address, session_id)
    }

    fn setup_queries_to_fail(addr: Addr) -> MockQuerier {
        let mut querier = MockQuerier::default();
        querier.update_wasm(move |msg| match msg {
            WasmQuery::Smart { contract_addr, .. } if contract_addr == addr.as_str() => {
                Err(SystemError::Unknown {}).into()
            }
            _ => panic!("unexpected query: {:?}", msg),
        });

        querier
    }

    fn setup_queries_to_succeed(addr: Addr) -> MockQuerier {
        let mut querier = MockQuerier::default();
        querier.update_wasm(move |msg| match msg {
            WasmQuery::Smart { contract_addr, msg } if contract_addr == addr.as_str() => {
                assert_eq!(from_json::<QueryMsg>(msg).unwrap(), query_msg());
                Ok(to_json_binary(&true).into()).into()
            }
            _ => panic!("unexpected query: {:?}", msg),
        });

        querier
    }
}
