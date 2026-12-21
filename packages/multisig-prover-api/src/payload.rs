use cosmwasm_schema::cw_serde;
use cosmwasm_std::{HexBinary, StdResult};
use cw_storage_plus::{Key, KeyDeserialize, PrimaryKey};
use multisig::verifier_set::VerifierSet;
use router_api::{CrossChainId, Message, FIELD_DELIMITER};
use sha3::{Digest, Keccak256};

#[cw_serde]
pub enum Payload {
    Messages(Vec<Message>),
    VerifierSet(VerifierSet),
}

impl Payload {
    /// id returns the unique identifier for the payload, which can be either
    /// - Hash of 0 followed by '_' separated message ids
    /// - Hash of 1 followed by the verifier set hash
    pub fn id(&self) -> PayloadId {
        let hash = match self {
            Payload::Messages(msgs) => {
                let message_ids: Vec<String> =
                    msgs.iter().map(|msg| msg.cc_id.to_string()).collect();

                message_ids.join(&FIELD_DELIMITER.to_string()).into()
            }
            Payload::VerifierSet(verifier_set) => verifier_set.hash().to_vec(),
        };

        let mut id = vec![self.variant_to_u8()];
        id.extend(hash);

        Keccak256::digest(id).to_vec().into()
    }

    fn variant_to_u8(&self) -> u8 {
        match self {
            Payload::Messages(_) => 0,
            Payload::VerifierSet(_) => 1,
        }
    }

    pub fn message_ids(&self) -> Option<Vec<CrossChainId>> {
        match &self {
            Payload::Messages(msgs) => Some(msgs.iter().map(|msg| msg.cc_id.clone()).collect()),
            Payload::VerifierSet(_) => None,
        }
    }
}

#[cw_serde]
pub struct PayloadId(HexBinary);

impl From<Vec<u8>> for PayloadId {
    fn from(id: Vec<u8>) -> Self {
        Self(id.into())
    }
}

impl PrimaryKey<'_> for PayloadId {
    type Prefix = ();
    type SubPrefix = ();
    type Suffix = PayloadId;
    type SuperSuffix = PayloadId;

    fn key(&self) -> Vec<Key<'_>> {
        vec![Key::Ref(self.0.as_slice())]
    }
}

impl KeyDeserialize for PayloadId {
    type Output = PayloadId;
    const KEY_ELEMS: u16 = 1;

    fn from_vec(value: Vec<u8>) -> StdResult<Self::Output> {
        Ok(value.into())
    }
}

impl KeyDeserialize for &PayloadId {
    type Output = PayloadId;
    const KEY_ELEMS: u16 = PayloadId::KEY_ELEMS;

    fn from_vec(value: Vec<u8>) -> StdResult<Self::Output> {
        PayloadId::from_vec(value)
    }
}

#[cfg(test)]
mod test {
    use cosmwasm_std::testing::MockStorage;
    use cosmwasm_std::{Order, StdResult};
    use cw_storage_plus::Map;

    use super::{Payload, PayloadId};
    use crate::test::test_data;

    #[test]
    fn payload_id_key_round_trips_through_storage() {
        let id = Payload::Messages(test_data::messages()).id();
        let map: Map<&PayloadId, ()> = Map::new("payload");
        let mut storage = MockStorage::new();
        map.save(&mut storage, &id, &()).unwrap();

        let keys: Vec<_> = map
            .keys(&storage, None, None, Order::Ascending)
            .collect::<StdResult<_>>()
            .unwrap();

        assert_eq!(keys, vec![id]);
    }

    #[test]
    fn payload_messages_id_unchanged() {
        let payload = Payload::Messages(test_data::messages());

        goldie::assert_json!(payload.id());
    }

    #[test]
    fn payload_verifier_set_id_unchanged() {
        let payload = Payload::VerifierSet(test_data::curr_verifier_set());

        goldie::assert_json!(payload.id());
    }
}
