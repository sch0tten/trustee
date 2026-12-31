// SPDX-License-Identifier: Apache-2.0

//! Experimental post-quantum/traditional hybrid key wrap for the KBS
//! resource-response JWE path.
//!
//! Implements `HPKE-10-KE` (ML-KEM-1024 with P-384, SHAKE256, AES-256-GCM) per
//! draft-ietf-jose-hpke-pq-pqt-02, in the Key Encryption mode of
//! draft-ietf-jose-hpke-encrypt-22 section 6. An attacker has to break both
//! ML-KEM-1024 and P-384 to open a response.

use ::hpke::{
    Deserializable, Kem, OpModeS, Serializable, aead::AesGcm256, kdf::KdfShake256,
    kem::MlKem1024P384, single_shot_seal,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{AeadInOut, Generate},
};
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kbs_types::{ProtectedHeader, Response};
use serde_json::{Map, json};
use zeroize::Zeroizing;

use super::AES_GCM_256_ALGORITHM;

pub const HPKE_10_KE_ALGORITHM: &str = "HPKE-10-KE";

/// `Recipient_structure` of draft-ietf-jose-hpke-encrypt-22 section 6.1, for
/// the only content encryption that KBS uses, `A256GCM`.
const RECIPIENT_STRUCTURE: &[u8] = b"JOSE-HPKE rcpt\xffA256GCM\xff";

/// Encrypt `payload_data` to an `AKP` public key for `HPKE-10-KE`.
pub fn hpke_10_ke(pub_key_b64: &str, mut payload_data: Vec<u8>) -> Result<Response> {
    let public_key = URL_SAFE_NO_PAD
        .decode(pub_key_b64)
        .context("base64 decode AKP pub_key failed")?;
    let public_key = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&public_key)
        .map_err(|e| anyhow!("invalid {HPKE_10_KE_ALGORITHM} public key: {e}"))?;

    let cek = Zeroizing::new(<[u8; 32]>::generate());
    let (encapsulated, encrypted_key) = single_shot_seal::<AesGcm256, KdfShake256, MlKem1024P384>(
        &OpModeS::Base,
        &public_key,
        RECIPIENT_STRUCTURE,
        cek.as_slice(),
        b"",
    )
    .map_err(|e| anyhow!("HPKE seal failed: {e}"))?;

    let mut other_fields = Map::new();
    other_fields.insert(
        "ek".to_string(),
        json!(URL_SAFE_NO_PAD.encode(encapsulated.to_bytes())),
    );
    let protected = ProtectedHeader {
        alg: HPKE_10_KE_ALGORITHM.to_string(),
        enc: AES_GCM_256_ALGORITHM.to_string(),
        other_fields,
    };

    let cipher = Aes256Gcm::new_from_slice(cek.as_slice())
        .map_err(|e| anyhow!("invalid AES key length: {e}"))?;
    let iv = <[u8; 12]>::generate();
    let aad = protected.generate_aad().context("Generate JWE AAD")?;
    let tag = cipher
        .encrypt_inout_detached(&Nonce::from(iv), &aad, payload_data.as_mut_slice().into())
        .map_err(|e| anyhow!("AES-GCM encrypt failed: {e}"))?;

    Ok(Response {
        protected,
        encrypted_key,
        iv: iv.into(),
        ciphertext: payload_data,
        aad: None,
        tag: tag.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::hpke::{OpModeR, single_shot_open};

    #[test]
    fn hpke_10_ke_roundtrip() {
        let (private_key, public_key) = MlKem1024P384::gen_keypair();
        let public_key = URL_SAFE_NO_PAD.encode(public_key.to_bytes());
        let response = hpke_10_ke(&public_key, b"resource".to_vec()).expect("encrypt");
        assert_eq!(response.protected.alg, HPKE_10_KE_ALGORITHM);

        let ek = response.protected.other_fields["ek"].as_str().unwrap();
        let ek = URL_SAFE_NO_PAD.decode(ek).unwrap();
        let cek = single_shot_open::<AesGcm256, KdfShake256, MlKem1024P384>(
            &OpModeR::Base,
            &private_key,
            &<MlKem1024P384 as Kem>::EncappedKey::from_bytes(&ek).unwrap(),
            RECIPIENT_STRUCTURE,
            &response.encrypted_key,
            b"",
        )
        .expect("unwrap CEK");

        let mut plaintext = response.ciphertext;
        let aad = response.protected.generate_aad().unwrap();
        Aes256Gcm::new_from_slice(&cek)
            .unwrap()
            .decrypt_inout_detached(
                &Nonce::try_from(response.iv.as_slice()).unwrap(),
                &aad,
                plaintext.as_mut_slice().into(),
                &response.tag.as_slice().try_into().unwrap(),
            )
            .expect("decrypt payload");
        assert_eq!(plaintext, b"resource");
    }

    #[test]
    fn hpke_10_ke_rejects_bad_public_key() {
        let short = URL_SAFE_NO_PAD.encode([0u8; 16]);
        assert!(hpke_10_ke(&short, b"x".to_vec()).is_err());
    }
}
