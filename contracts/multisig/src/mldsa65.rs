//! ML-DSA-65 signatures as specified in [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204).
//!
//! The encoding matches what tofnd produces and axelar-core verifies:
//! - public keys and signatures are the raw FIPS 204 encodings (`pkEncode`, `sigEncode`)
//! - signatures are pure ML-DSA (not HashML-DSA) with an empty context string
//! - the signed message is the 32-byte digest as is
//!
//! There is no CosmWasm host function for ML-DSA, so verification runs inside the contract's wasm.
use error_stack::Report;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

use crate::ContractError;

/// Byte length of an encoded ML-DSA-65 public key (`pkEncode`).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// Byte length of an encoded ML-DSA-65 signature (`sigEncode`).
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// The FIPS 204 context string; empty, as agreed with tofnd and axelar-core.
const CONTEXT: &[u8] = &[];

/// Every byte string of [MLDSA65_PUBLIC_KEY_LEN] bytes is a valid encoded public key, so only the length is checked.
pub fn check_public_key_format(pub_key: &[u8]) -> error_stack::Result<(), ContractError> {
    if pub_key.len() != MLDSA65_PUBLIC_KEY_LEN {
        return Err(Report::new(ContractError::InvalidPublicKey));
    }
    Ok(())
}

/// Returns `Ok(false)` for a signature that does not verify, including a malformed one,
/// and an error for a public key or signature of the wrong length.
pub fn mldsa65_verify(msg: &[u8], sig: &[u8], pub_key: &[u8]) -> Result<bool, ContractError> {
    let pub_key: [u8; MLDSA65_PUBLIC_KEY_LEN] =
        pub_key
            .try_into()
            .map_err(|_| ContractError::SignatureVerificationFailed {
                reason: format!(
                    "invalid ml-dsa-65 public key length {}, expected {}",
                    pub_key.len(),
                    MLDSA65_PUBLIC_KEY_LEN
                ),
            })?;

    if sig.len() != MLDSA65_SIGNATURE_LEN {
        return Err(ContractError::SignatureVerificationFailed {
            reason: format!(
                "invalid ml-dsa-65 signature length {}, expected {}",
                sig.len(),
                MLDSA65_SIGNATURE_LEN
            ),
        });
    }

    // sigDecode rejects a malformed hint or an out-of-range z; such a signature does not verify.
    let Ok(sig) = Signature::<MlDsa65>::try_from(sig) else {
        return Ok(false);
    };

    let verifying_key =
        VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::from(pub_key));

    Ok(verifying_key.verify_with_context(msg, CONTEXT, &sig))
}

#[cfg(test)]
mod test {
    use cosmwasm_std::HexBinary;

    use super::*;
    use crate::test::common::mldsa65_test_data;

    #[test]
    fn go_crypto_mldsa_vector_verifies() {
        let vector = mldsa65_test_data::go_vector();

        assert!(mldsa65_verify(
            vector.message.as_slice(),
            vector.signature.as_slice(),
            vector.pub_key.as_slice()
        )
        .unwrap());
    }

    #[test]
    fn go_crypto_mldsa_vector_key_matches_seed() {
        let vector = mldsa65_test_data::go_vector();
        let signing_key = mldsa65_test_data::signing_key(&vector.seed);

        assert_eq!(
            mldsa65_test_data::encoded_pub_key(&signing_key),
            vector.pub_key
        );
        // signing is deterministic on both sides, so the signature is reproduced byte for byte
        assert_eq!(
            mldsa65_test_data::sign(&signing_key, vector.message.as_slice()),
            vector.signature
        );
    }

    #[test]
    fn should_not_verify_other_message() {
        let vector = mldsa65_test_data::go_vector();
        let mut message = vector.message.to_vec();
        message[0] ^= 1;

        assert!(!mldsa65_verify(
            &message,
            vector.signature.as_slice(),
            vector.pub_key.as_slice()
        )
        .unwrap());
    }

    #[test]
    fn should_not_verify_tampered_signature() {
        let vector = mldsa65_test_data::go_vector();
        let mut signature = vector.signature.to_vec();
        signature[0] ^= 1;

        assert!(!mldsa65_verify(
            vector.message.as_slice(),
            &signature,
            vector.pub_key.as_slice()
        )
        .unwrap());
    }

    #[test]
    fn should_not_verify_malformed_signature() {
        let vector = mldsa65_test_data::go_vector();
        // an all-ones hint section is not a valid hint encoding, so sigDecode fails
        let signature = vec![0xff; MLDSA65_SIGNATURE_LEN];

        assert!(!mldsa65_verify(
            vector.message.as_slice(),
            &signature,
            vector.pub_key.as_slice()
        )
        .unwrap());
    }

    #[test]
    fn should_not_verify_with_other_key() {
        let vector = mldsa65_test_data::go_vector();
        let other_key = mldsa65_test_data::encoded_pub_key(&mldsa65_test_data::signing_key(
            &HexBinary::from([7u8; 32].as_slice()),
        ));

        assert!(!mldsa65_verify(
            vector.message.as_slice(),
            vector.signature.as_slice(),
            other_key.as_slice()
        )
        .unwrap());
    }

    #[test]
    fn should_fail_sig_verification_instead_of_truncating() {
        let vector = mldsa65_test_data::go_vector();
        let mut signature = vector.signature.to_vec();
        signature.push(0);

        assert!(matches!(
            mldsa65_verify(
                vector.message.as_slice(),
                &signature,
                vector.pub_key.as_slice()
            ),
            Err(ContractError::SignatureVerificationFailed { .. })
        ));
    }

    #[test]
    fn should_fail_sig_verification_with_wrong_key_length() {
        let vector = mldsa65_test_data::go_vector();

        assert!(matches!(
            mldsa65_verify(
                vector.message.as_slice(),
                vector.signature.as_slice(),
                &vector.pub_key.as_slice()[1..]
            ),
            Err(ContractError::SignatureVerificationFailed { .. })
        ));
    }

    #[test]
    fn public_key_format() {
        assert!(check_public_key_format(&[0; MLDSA65_PUBLIC_KEY_LEN]).is_ok());
        assert!(check_public_key_format(&[0; MLDSA65_PUBLIC_KEY_LEN - 1]).is_err());
        assert!(check_public_key_format(&[0; MLDSA65_PUBLIC_KEY_LEN + 1]).is_err());
        assert!(check_public_key_format(&[]).is_err());
    }
}
