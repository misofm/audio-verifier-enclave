use fastcrypto::{groups::bls12381::G2Element, serde_helpers::ToFromByteArray as _};
use seal_crypto::{EncryptionInput, IBEPublicKeys, ObjectID, seal_encrypt};
use walrus_core::{
    BlobId, DEFAULT_ENCODING, EncodingType,
    encoding::{EncodingConfig, EncodingFactory as _},
};

#[cfg(feature = "mainnet")]
pub use self::mainnet::*;
#[cfg(not(feature = "mainnet"))]
pub use self::testnet::*;
use crate::tink::KEY_BYTES;

pub mod testnet {
    use std::num::NonZeroU16;

    pub const RECORDING_MASTER_ACCESS_PACKAGE: &str =
        "0x192a6e2f8cd7fbd40bedd4e0101fb371e5824a3fd9df6bb34281047b80f447b0";

    pub const AUDIO_VERIFIER_POLICY: &str =
        "0x09efc256dd069c475bdc828016ff01e5915b3664613ca4c93270bfbeb111de3f";

    pub const WALRUS_N_SHARDS: NonZeroU16 = NonZeroU16::new(1000).unwrap();

    pub const SEAL_KEY_SERVER: &str =
        "0xb012378c9f3799fb5b1a7083da74a4069e3c3f1c93de0b27212a5799ce1e1e98";

    pub const SEAL_KEY_SERVER_PK: &str = "b8068e916e76791ec188624be83cabe2563719ed991a9732e54e8a\
        04271037bc5f3b35356b2f9e22b3f5aa84856800f219bc7472422ffcaced0c921f43b4f192662deb294c063\
        9dbf0e2d00ade5483bcae7c70b25f9c8a1d3d21130ce441febe";
}

pub mod mainnet {
    use std::num::NonZeroU16;

    pub const RECORDING_MASTER_ACCESS_PACKAGE: &str =
        "0x82ffb3f8b1bb24e25d3611b9b8c8778b548fb38b123e714629031f18e34cab9e";

    pub const AUDIO_VERIFIER_POLICY: &str =
        "0x7d5d2a995a4b243c408c3cf09f8f037211161494c3636f668696c844031fda1e";

    pub const WALRUS_N_SHARDS: NonZeroU16 = NonZeroU16::new(1000).unwrap();

    pub const SEAL_KEY_SERVER: &str =
        "0x686098f1439237fff9f36b99c7329683c22979d2005c2465cb891acb012a7595";

    pub const SEAL_KEY_SERVER_PK: &str = "aa2bc42ff27451d38d83f491d05ca200b20a0bf5704e48c4b02fdd\
        4d33397556b4e3e8a2467cd129b469ae314879dee817a804590d4aeca548124da68cc8f4d90cc3fdacc3b30\
        936a393938eb4bb2315e91b0dc8ab704ceae22c314c6ef91198";
}

pub const WALRUS_ENCODING: EncodingType = EncodingType::RS2;

pub const SEAL_THRESHOLD: u8 = 1;

pub const MASTER_ASSOCIATED_DATA: &[u8] = b"";

#[derive(Debug, Clone)]
pub struct Pins {
    pub package: ObjectID,
    pub key_server: ObjectID,
    pub key_server_pk: G2Element,
    pub walrus: EncodingConfig,
}

fn object_id(hex_id: &str) -> ObjectID {
    let bytes = hex::decode(hex_id.trim_start_matches("0x")).expect("a pinned ID is hex");
    ObjectID::new(bytes.try_into().expect("a pinned ID is 32 bytes"))
}

impl Pins {
    pub fn pinned() -> Self {
        Self::with_package(RECORDING_MASTER_ACCESS_PACKAGE)
    }

    pub fn with_package(package: &str) -> Self {
        let pk: [u8; 96] = hex::decode(SEAL_KEY_SERVER_PK)
            .expect("the pinned key is hex")
            .try_into()
            .expect("the pinned key is 96 bytes");
        Self {
            package: object_id(package),
            key_server: object_id(SEAL_KEY_SERVER),
            key_server_pk: G2Element::from_byte_array(&pk).expect("the pinned key is on G2"),
            walrus: EncodingConfig::new(WALRUS_N_SHARDS),
        }
    }

    pub fn blob_id(&self, blob: &[u8]) -> Result<BlobId, String> {
        debug_assert_eq!(WALRUS_ENCODING, DEFAULT_ENCODING);
        self.walrus
            .get_for_type(WALRUS_ENCODING)
            .compute_blob_id(blob)
            .map_err(|error| error.to_string())
    }

    pub fn seal_dek(
        &self,
        recording_id: &[u8; 32],
        blob_id: &BlobId,
        dek: &[u8; KEY_BYTES],
    ) -> Result<Vec<u8>, String> {
        let (object, _) = seal_encrypt(
            self.package,
            identity(recording_id, blob_id).to_vec(),
            vec![self.key_server],
            &IBEPublicKeys::BonehFranklinBLS12381(vec![self.key_server_pk]),
            SEAL_THRESHOLD,
            EncryptionInput::Aes256Gcm {
                data: dek.to_vec(),
                aad: Some(Vec::new()),
            },
        )
        .map_err(|error| format!("Seal encryption failed: {error}"))?;
        bcs::to_bytes(&object).map_err(|error| error.to_string())
    }
}

pub fn identity(recording_id: &[u8; 32], blob_id: &BlobId) -> [u8; 64] {
    let mut id = [0; 64];
    id[..32].copy_from_slice(recording_id);
    id[32..].copy_from_slice(&blob_id.0);
    id
}

pub fn u256_le_decimal(bytes: &[u8; 32]) -> String {
    let mut limbs: Vec<u8> = bytes.iter().rev().copied().collect();
    let mut digits = Vec::new();
    while limbs.iter().any(|limb| *limb != 0) {
        let mut remainder = 0u16;
        for limb in &mut limbs {
            let value = (remainder << 8) | u16::from(*limb);
            *limb = (value / 10) as u8;
            remainder = value % 10;
        }
        digits.push(b'0' + remainder as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII digits")
}

pub const KNOWN_BLOB_IDS: [(&str, &[u8], &str); 3] = [
    (
        "s16_stereo_44100.flac",
        include_bytes!("../../audio-verifier/tests/fixtures/s16_stereo_44100.flac"),
        "L7_e5aB1GgkP_trnaMES1iktg_BBrF09OMa6_oemifM",
    ),
    (
        "s24_stereo_48000.flac",
        include_bytes!("../../audio-verifier/tests/fixtures/s24_stereo_48000.flac"),
        "7UuQqm0upnQTTclUgYdJwxw2APcE3L8uJuZO1QahDgM",
    ),
    (
        "s16_mono_96000.flac",
        include_bytes!("../../audio-verifier/tests/fixtures/s16_mono_96000.flac"),
        "zxBXsxzcZCNnKrU5nvFnrgqZX1k2zrw5kBktCPsel-0",
    ),
];

#[cfg(test)]
mod tests {
    use seal_crypto::{
        Ciphertext, EncryptedObject, IBEEncryptions, IBEUserSecretKeys, create_full_id, ibe,
        seal_decrypt,
    };

    use super::*;

    #[test]
    fn blob_ids_match_the_walrus_cli() {
        let pins = Pins::pinned();
        for (name, bytes, expected) in KNOWN_BLOB_IDS {
            assert_eq!(
                pins.blob_id(bytes).expect(name).to_string(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn a_sealed_dek_opens_with_the_identitys_key() {
        let (master_key, pk) = ibe::generate_key_pair(&mut rand::thread_rng());
        let pins = Pins {
            key_server_pk: pk,
            ..Pins::with_package(SEAL_KEY_SERVER)
        };
        let blob_id = BlobId([0x5a; 32]);
        let dek = [9u8; 32];
        let sealed = pins.seal_dek(&[0x77; 32], &blob_id, &dek).expect("seal");
        let object: EncryptedObject = bcs::from_bytes(&sealed).expect("BCS");
        let full_id = create_full_id(&pins.package.into_inner(), &identity(&[0x77; 32], &blob_id));
        let keys = |id: &[u8]| {
            IBEUserSecretKeys::BonehFranklinBLS12381(
                [(pins.key_server, ibe::extract(&master_key, id))].into(),
            )
        };
        let public = IBEPublicKeys::BonehFranklinBLS12381(vec![pk]);
        assert_eq!(
            seal_decrypt(&object, &keys(&full_id), Some(&public)).expect("opens"),
            dek
        );
        for other in [blob_id.0.to_vec(), identity(&[0x78; 32], &blob_id).to_vec()] {
            let other = create_full_id(&pins.package.into_inner(), &other);
            assert!(seal_decrypt(&object, &keys(&other), Some(&public)).is_err());
        }
    }

    #[test]
    fn u256_decimal_matches_known_values() {
        assert_eq!(u256_le_decimal(&[0; 32]), "0");
        let mut one = [0; 32];
        one[0] = 1;
        assert_eq!(u256_le_decimal(&one), "1");
        let mut word = [0; 32];
        word[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(u256_le_decimal(&word), u64::MAX.to_string());
        assert_eq!(
            u256_le_decimal(&[0xff; 32]),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        let mut high = [0; 32];
        high[31] = 1;
        assert_eq!(
            u256_le_decimal(&high),
            "452312848583266388373324160190187140051835877600158453279131187530910662656"
        );
    }

    #[test]
    fn the_pins_parse() {
        let pins = Pins::pinned();
        assert_eq!(pins.package, object_id(RECORDING_MASTER_ACCESS_PACKAGE));
        assert_eq!(pins.key_server, object_id(SEAL_KEY_SERVER));
        assert_eq!(pins.walrus.n_shards(), WALRUS_N_SHARDS);
        assert_eq!(WALRUS_ENCODING, DEFAULT_ENCODING);
    }

    #[test]
    fn both_networks_pins_parse() {
        let networks = [
            (
                testnet::RECORDING_MASTER_ACCESS_PACKAGE,
                testnet::AUDIO_VERIFIER_POLICY,
                testnet::SEAL_KEY_SERVER,
                testnet::SEAL_KEY_SERVER_PK,
                testnet::WALRUS_N_SHARDS,
            ),
            (
                mainnet::RECORDING_MASTER_ACCESS_PACKAGE,
                mainnet::AUDIO_VERIFIER_POLICY,
                mainnet::SEAL_KEY_SERVER,
                mainnet::SEAL_KEY_SERVER_PK,
                mainnet::WALRUS_N_SHARDS,
            ),
        ];
        let mut ids = Vec::new();
        for (package, policy, key_server, key_server_pk, n_shards) in networks {
            for id in [package, policy, key_server] {
                assert_eq!(id.len(), 66, "{id}");
                assert!(id.starts_with("0x"), "{id}");
                ids.push(object_id(id));
            }
            let pk: [u8; 96] = hex::decode(key_server_pk).unwrap().try_into().unwrap();
            G2Element::from_byte_array(&pk).expect("on G2");
            assert_eq!(n_shards.get(), 1000);
        }
        ids.sort_by_key(|id| id.into_inner());
        ids.dedup();
        assert_eq!(ids.len(), 6, "no ID is shared or repeated");
        assert_ne!(testnet::SEAL_KEY_SERVER_PK, mainnet::SEAL_KEY_SERVER_PK);
    }

    #[cfg(not(feature = "mainnet"))]
    #[test]
    fn the_default_build_pins_testnet() {
        assert_eq!(
            RECORDING_MASTER_ACCESS_PACKAGE,
            testnet::RECORDING_MASTER_ACCESS_PACKAGE
        );
        assert_eq!(AUDIO_VERIFIER_POLICY, testnet::AUDIO_VERIFIER_POLICY);
        assert_eq!(SEAL_KEY_SERVER, testnet::SEAL_KEY_SERVER);
        assert_eq!(SEAL_KEY_SERVER_PK, testnet::SEAL_KEY_SERVER_PK);
    }

    #[cfg(feature = "mainnet")]
    #[test]
    fn the_mainnet_build_pins_mainnet() {
        assert_eq!(
            RECORDING_MASTER_ACCESS_PACKAGE,
            mainnet::RECORDING_MASTER_ACCESS_PACKAGE
        );
        assert_eq!(AUDIO_VERIFIER_POLICY, mainnet::AUDIO_VERIFIER_POLICY);
        assert_eq!(SEAL_KEY_SERVER, mainnet::SEAL_KEY_SERVER);
        assert_eq!(SEAL_KEY_SERVER_PK, mainnet::SEAL_KEY_SERVER_PK);
    }

    #[test]
    fn the_identity_is_the_recording_then_the_blob() {
        let blob_id: BlobId = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA"
            .parse()
            .expect("blob ID");
        assert_eq!(
            hex::encode(identity(&[0xc0; 32], &blob_id)),
            "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0\
             1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
        );
    }

    #[test]
    fn the_sealed_dek_names_the_package_identity_server_and_threshold() {
        let package = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let pins = Pins::with_package(package);
        let blob_id = BlobId([0xab; 32]);
        let bytes = pins
            .seal_dek(&[0xcd; 32], &blob_id, &[5; 32])
            .expect("seal");
        let object: EncryptedObject = bcs::from_bytes(&bytes).expect("EncryptedObject");
        assert_eq!(object.version, 0);
        assert_eq!(object.package_id, object_id(package));
        assert_eq!(object.id, [[0xcd; 32], [0xab; 32]].concat());
        assert_eq!(object.services, vec![(object_id(SEAL_KEY_SERVER), 1)]);
        assert_eq!(object.threshold, 1);
        let IBEEncryptions::BonehFranklinBLS12381 {
            encrypted_shares, ..
        } = &object.encrypted_shares;
        assert_eq!(encrypted_shares.len(), 1);
        let Ciphertext::Aes256Gcm { blob, aad } = &object.ciphertext else {
            panic!("AES-256-GCM DEM");
        };
        assert_eq!(blob.len(), 32 + 16);
        assert_eq!(aad.as_deref(), Some(&[][..]));
        assert_ne!(
            pins.seal_dek(&[0xcd; 32], &blob_id, &[5; 32])
                .expect("seal"),
            bytes
        );
    }
}
