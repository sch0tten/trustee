// SPDX-License-Identifier: Apache-2.0

//! Experimental post-quantum/traditional hybrid key wraps for the KBS
//! resource-response JWE path.
//!
//! Implements `HPKE-8-KE` (ML-KEM-768 with P-256), `HPKE-9-KE` (ML-KEM-768 with
//! X25519) and `HPKE-10-KE` (ML-KEM-1024 with P-384), all with SHAKE256 and
//! AES-256-GCM, per draft-ietf-jose-hpke-pq-pqt-02, in the Key Encryption mode
//! of draft-ietf-jose-hpke-encrypt-22 section 6. An attacker has to break both
//! ML-KEM and the curve to open a response.

use ::hpke::{
    Deserializable, Kem, OpModeS, Serializable, aead::AesGcm256, kdf::KdfShake256, single_shot_seal,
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

pub const HPKE_8_KE_ALGORITHM: &str = "HPKE-8-KE";
pub const HPKE_9_KE_ALGORITHM: &str = "HPKE-9-KE";
pub const HPKE_10_KE_ALGORITHM: &str = "HPKE-10-KE";

/// `Recipient_structure` of draft-ietf-jose-hpke-encrypt-22 section 6.1, for
/// the only content encryption that KBS uses, `A256GCM`.
const RECIPIENT_STRUCTURE: &[u8] = b"JOSE-HPKE rcpt\xffA256GCM\xff";

/// Encrypt `payload_data` to an `AKP` public key for `alg`, whose KEM is `K`.
pub fn encrypt<K: Kem>(
    alg: &str,
    pub_key_b64: &str,
    mut payload_data: Vec<u8>,
) -> Result<Response> {
    let public_key = URL_SAFE_NO_PAD
        .decode(pub_key_b64)
        .context("base64 decode AKP pub_key failed")?;
    let public_key = K::PublicKey::from_bytes(&public_key)
        .map_err(|e| anyhow!("invalid {alg} public key: {e}"))?;

    let cek = Zeroizing::new(<[u8; 32]>::generate());
    let (encapsulated, encrypted_key) = single_shot_seal::<AesGcm256, KdfShake256, K>(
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
        alg: alg.to_string(),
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
    use super::super::jwe;
    use super::*;
    use ::hpke::{
        OpModeR,
        kem::{MlKem768P256, MlKem1024P384, XWing},
        single_shot_open,
    };
    use kbs_types::TeePubKey;

    fn open<K: Kem>(private_key: &K::PrivateKey, response: Response) -> Result<Vec<u8>> {
        let ek = response.protected.other_fields["ek"].as_str().unwrap();
        let ek = URL_SAFE_NO_PAD.decode(ek).unwrap();
        let cek = single_shot_open::<AesGcm256, KdfShake256, K>(
            &OpModeR::Base,
            private_key,
            &K::EncappedKey::from_bytes(&ek).unwrap(),
            RECIPIENT_STRUCTURE,
            &response.encrypted_key,
            b"",
        )
        .map_err(|e| anyhow!("{e}"))?;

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
            .map_err(|e| anyhow!("{e}"))?;
        Ok(plaintext)
    }

    fn tee_key(alg: &str, public_key: &[u8]) -> TeePubKey {
        TeePubKey::AKP {
            alg: alg.to_string(),
            public_key: URL_SAFE_NO_PAD.encode(public_key),
        }
    }

    fn roundtrip<K: Kem>(alg: &str) {
        let (private_key, public_key) = K::gen_keypair();
        let seal = || jwe(tee_key(alg, &public_key.to_bytes()), b"resource".to_vec()).unwrap();
        assert_eq!(seal().protected.alg, alg);
        assert_eq!(open::<K>(&private_key, seal()).unwrap(), b"resource");

        let mut changed = seal();
        changed.encrypted_key[0] ^= 1;
        assert!(open::<K>(&private_key, changed).is_err());
        assert!(open::<K>(&K::gen_keypair().0, seal()).is_err());
    }

    #[test]
    fn hpke_ke_roundtrip() {
        roundtrip::<MlKem768P256>(HPKE_8_KE_ALGORITHM);
        roundtrip::<XWing>(HPKE_9_KE_ALGORITHM);
        roundtrip::<MlKem1024P384>(HPKE_10_KE_ALGORITHM);
    }

    #[test]
    fn hpke_ke_rejects_bad_public_key() {
        for alg in [
            HPKE_8_KE_ALGORITHM,
            HPKE_9_KE_ALGORITHM,
            HPKE_10_KE_ALGORITHM,
        ] {
            assert!(jwe(tee_key(alg, &[0u8; 16]), b"x".to_vec()).is_err());
        }
    }

    #[test]
    fn weaker_or_unknown_algorithms_are_refused() {
        let (_, public_key) = MlKem768P256::gen_keypair();
        for alg in ["ML-KEM-512", "ML-KEM-512+A128KW", "HPKE-7-KE", "HPKE-8"] {
            let error = jwe(tee_key(alg, &public_key.to_bytes()), b"x".to_vec()).unwrap_err();
            assert!(error.to_string().contains(alg));
        }
    }
}
