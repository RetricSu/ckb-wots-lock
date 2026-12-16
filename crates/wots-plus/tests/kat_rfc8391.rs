//! Official Known Answer Tests (KAT) generated from `XMSS/xmss-reference`
//! (`XMSS-SHA2_10_256` parameters: `n = 32`, `w = 16`, `len = 67`).

use sha2::{Digest, Sha256};
use wots_plus::{
    LOCK_ARGS_BYTES, N, SIG_BYTES, keygen, recover_lock_args, recover_pk_root, sign, verify,
};

fn decode_hex<const K: usize>(hex: &str) -> [u8; K] {
    assert_eq!(hex.len(), K * 2);
    let mut out = [0u8; K];
    let bytes = hex.as_bytes();
    for i in 0..K {
        let hi = hex_nibble(bytes[2 * i]);
        let lo = hex_nibble(bytes[2 * i + 1]);
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn kat_seeds() -> ([u8; N], [u8; N]) {
    let mut sk_seed = [0u8; N];
    let mut pub_seed = [0u8; N];
    for i in 0..N {
        sk_seed[i] = (i as u8).wrapping_mul(17).wrapping_add(1);
        pub_seed[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    (sk_seed, pub_seed)
}

#[test]
fn test_kat_xmss_reference_case1_standard_full_sig() {
    let (sk_seed, pub_seed) = kat_seeds();
    let mut msg = [0u8; N];
    for (i, byte) in msg.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(13).wrapping_add(5);
    }

    let expected_pk_root: [u8; N] =
        decode_hex("0248e6ee501afca7347d2b8d0a6c1f4a36b337a14e1e393b622072123b8c2f8f");
    let expected_lock_args: [u8; LOCK_ARGS_BYTES] =
        decode_hex("6259d091602f4fa46223715c1990a1c988d725d5435a92f0b84198159a6a42b1");
    let expected_sig_sha256: [u8; 32] =
        decode_hex("22c4ce4fa07a551a666d371ce6c4502fcfec6f0489e4996d328ea55473cdddc2");
    let expected_sig: [u8; SIG_BYTES] = decode_hex(concat!(
        "5a2ddfe0f0b3ea857f1bd049e13be005290cacd06b755420a9ccfb042c5695d8",
        "ef2fb5a01fd383d3bb308c691a9a43ee9e44042b4591854322e763122226a278",
        "ff299a24773be81adab4420c7936ad4bab78c3b028a6e08b3b158ededc525a6f",
        "59f055711fe5c0451866a9877ed7e2f7e9b7e391602d1c2963a0f87a476f7e26",
        "0a6f15860e3848555135084023309f0d235a37961d20d28e87c7e1980ef382bb",
        "46e34e42a9b902a42adcaa6400a914691056d334deba83c283c3c42be2818df6",
        "15c7e10e256a0c36ca6741506554265c9dce95a555ce8986e5f6fd94736aa630",
        "7daf726ef41858363575786d8acc21f2c34fbbc0da59be0ba9ce3cea61ad772d",
        "c9e82ff84a48f68ede169544da537101764a89bdfe2c43de99e753bd9eac9709",
        "b01b510fd686f3d9073703f3ae22abebc2a2ef72c47b6ce4c0cf971d506b4772",
        "d0c5e0d38ad9afe363d305873ae58a9d345219f903d4927ab2e3d83323147c2e",
        "83dd434ce104a656fa9e6d4615d3512b677f92acbb5019b83bcc22a421076243",
        "1dc38445d002fcfa4fd000ebcc77b1a49f64f60573ef7483d90ce7cac73bda1b",
        "429e15d978306e5e8947dbf310891c2685f0e8e4f1feabe4e383461334acdd27",
        "0d5f84deb9d65990ec8913562c0c797e494e8c18860f1bda5ce4be97d793e2d2",
        "c19156a4ccf222eba4bc0f997b9a0970190a8dc6531cf0217f75df960167a6b2",
        "c9363b5454a1b57133404614f1c651f42b89c7d5d599b9ded5718a56de84efbd",
        "8a03174567a798ec6aa6e1a75ee0c678f667899fd3f7e0072bb481ef4f10fdae",
        "cd14f22aa265550f4e6c4af3373374f0ecc4ed1500f3cc2a5f3211bd4c089a72",
        "7854602dfddbdc34f0faeb05cfd0469c7f209b09b562003a9fa93e75ebc683d0",
        "cb5f79bc5a38a56a0f1371d937beebb5404e6a4d4d517260a946423855c350d5",
        "3718f7aff1a01bd52c0a626c09d8ec171f8a5c048eeb9b4c90f083d3a59e2c73",
        "917be88e3830126f07ad626d184e634146d432765a8d3d10487a459fb458e105",
        "cfc4856729000d2c182177f31b616b122d3b68d66986c94aed4333c0f5f7eb74",
        "fed09d98d45e36b0eaa8383927ef00d7b8ae6e659e309684b9bc6a3e9a890633",
        "170e5ed887a130adc8ba00359f217a5bb524deac60e169719f3e5baccbfb2fa6",
        "1a7aa470aca5eb9c1d13b119039fa08df3810f9324cb35ba8a82893e13307c1c",
        "ae5e7e1a8a8547c7c1005e6f7d65a86efefe49a9cd2f673ac66e0ffc30d95c1c",
        "db198ea6218878b1293ccce82b598a57308a6b28b495e2b7de8ce2ecf0c42e4d",
        "81c1e7b848161ad829caa871820be3397e54849bb8855e182c2fea07e7bf0ce6",
        "87d1a41a4c41c20bbfb8a289784449c26be93d986ab550c866354c98103d860a",
        "6b36c29984812b076e73c7185903d3c4a2035c6440a694ec6681282948e4a880",
        "d6a77ae50e06d93e4807d68f23a4411f5c79490acea2aa642830575c63f6f5d9",
        "79a01a57e8c11cc95218b21ed6812432bad1e1e6bcc566c4c0ac8d98ae4fdc41",
        "74dfd3d01d2f47e8d525fb0e2652ffaec85b601804cd41a82731bd6cc550e62f",
        "55ec460f6ffb5a5ed82fd91cdb1a77c4a35d76186263a7553f3114e482142056",
        "882f6771e569fdf6f0bc5d4a1264f99b06021b9edc2d37ca52dc279c907a3043",
        "25e4c806510e784511baad12d027d6aa7437176655d9b65ce766eb6072319efa",
        "e8cd4340b00bf2e69a8fc8711bd3c5b3e358333ff851f1c846a9816f4540a0c7",
        "9c66977b31952c970338af5093cbe2c8bec4db7f69da1128f740bad493105210",
        "5b49d7ea14b010a298c3a92c8db5080ee9e27f4812a818674f1cb3ad0dbf6560",
        "e24c8bee04324da60d78c18f5ba3ce8b651e6f2b0c7fe4e85042a9b66a26dbeb",
        "e477ffedfb8bd096c5d142b3514e8df727570790f11fad4ad9ecbb9f6d1c8fef",
        "1803d585bd2f56420aeb8742e68b370c871229f266ec0c9fd09c7dcf626b71e2",
        "fc28c67d98aafdae121b5b30a3ee5fe216701900ea2f285059bd065839a8c51a",
        "6864612717566cc56002488db848235785f72e0aa531759e78021339fdf0cafb",
        "9a1e4e4c9c036617695a63dbbce8d7fa7a95aa6aab613a19ee89dc72f06ebfd5",
        "da933d22fc1705db7a91669e3cf6ce99e9b4609dc922339206528aad8d606694",
        "93c2321341d2f88d1b27f49006058f6eb26c19a4c6bc560d9cb283ac6a59e794",
        "6d2474f918ac37a2a56696f84079c8b3c3bc6f33fd11d8466e114f4a0e0c30eb",
        "2f22fa4fef23779a153d0730888078f4a8715f81ff8a4b155520d02be13b9a91",
        "08d8dfc8770dbb9ba86d6eae96f160a240c49635b9f35bba97fba6241da512b7",
        "02c951333889c7af70e40810a18d47b66e927695f1b43984c76bb78c5a9d1a8b",
        "d8bb56da893c9bcc02b0acaa2c79cf8096ae3e55b6af015ceba4e5d435a9ca2d",
        "f9c52ce3ed30e370fdc8a22c310074756f601c365ad8ba82730b7cf3eea9a341",
        "5be4afc29c88135c63adc130f8ee3cad1ecf55bea9374b4e7d0453302a1ede8d",
        "159170357f6d7600e8062acdb3f2f70cb4486deb6f33aae811170ae1b60047f5",
        "a290f889cc54a60ead1f9afbb2c65e9be7f79c081855e784db9ee18a3b63b2fa",
        "877bb311239ff756207d24e69f754040ab808de34e3063511ee4e4e657992c08",
        "70362bb2322f6f78e18c0685c713c1d4227eed70f2c729b1f2a94c244335b6db",
        "22babd56b635d32bbb71df8df703634aabca0781ddce02a045f102d1c835efad",
        "8d9ea9da10d3cc39ed126640cdb8cd052d6e8745d241fb960d3e8e2b77116d78",
        "4a916f4c60677620052e8101f4d8c79bb3b20ee3fbc514ed6fd7277bffd0b25f",
        "289006a9fd4f118f14efd279a24aa66665b3483dc86f4f63216a6ff74cfd0f42",
        "34868e0e4b1d2851757a9d387c2003b14fac68029bd8d109c37eb4a09f0728ab",
        "1eadcfb01c692d57cd08b75af21feb53c5888d5a10c542d21af695a01b02a465",
        "c682ace1a244098fb75e2bd1968f06739102b8c6cf58d6f1e34a389b2504aa25",
    ));

    let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
    assert_eq!(pk_root, expected_pk_root);
    assert_eq!(lock_args, expected_lock_args);

    let sig = sign(&sk_seed, &pub_seed, &msg);
    assert_eq!(sig, expected_sig);
    assert_eq!(sha256_bytes(&sig), expected_sig_sha256);

    assert_eq!(recover_pk_root(&pub_seed, &sig, &msg), expected_pk_root);
    assert_eq!(recover_lock_args(&pub_seed, &sig, &msg), expected_lock_args);
    assert!(verify(&expected_lock_args, &pub_seed, &sig, &msg));
}

#[test]
fn test_kat_xmss_reference_case2_all_zero() {
    let (sk_seed, pub_seed) = kat_seeds();
    let msg = [0x00u8; N];

    let expected_pk_root: [u8; N] =
        decode_hex("0248e6ee501afca7347d2b8d0a6c1f4a36b337a14e1e393b622072123b8c2f8f");
    let expected_lock_args: [u8; LOCK_ARGS_BYTES] =
        decode_hex("6259d091602f4fa46223715c1990a1c988d725d5435a92f0b84198159a6a42b1");
    let expected_sig_sha256: [u8; 32] =
        decode_hex("0b889269da581cec6dc8d18d8dd1c3fb9008e96f685bc0dcab328a46d0a7607a");
    let expected_chain_0: [u8; N] =
        decode_hex("5a2ddfe0f0b3ea857f1bd049e13be005290cacd06b755420a9ccfb042c5695d8");
    let expected_chain_66: [u8; N] =
        decode_hex("637ecba35ac77a393aa0574011159fe3034ccca9fe33626130c7d2c60baec8b9");

    let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
    assert_eq!(pk_root, expected_pk_root);
    assert_eq!(lock_args, expected_lock_args);

    let sig = sign(&sk_seed, &pub_seed, &msg);
    assert_eq!(sha256_bytes(&sig), expected_sig_sha256);
    assert_eq!(&sig[..N], &expected_chain_0);
    assert_eq!(&sig[66 * N..67 * N], &expected_chain_66);
    assert!(verify(&expected_lock_args, &pub_seed, &sig, &msg));
}

#[test]
fn test_kat_xmss_reference_case3_all_ff() {
    let (sk_seed, pub_seed) = kat_seeds();
    let msg = [0xffu8; N];

    let expected_pk_root: [u8; N] =
        decode_hex("0248e6ee501afca7347d2b8d0a6c1f4a36b337a14e1e393b622072123b8c2f8f");
    let expected_lock_args: [u8; LOCK_ARGS_BYTES] =
        decode_hex("6259d091602f4fa46223715c1990a1c988d725d5435a92f0b84198159a6a42b1");
    let expected_sig_sha256: [u8; 32] =
        decode_hex("4a0fbbdf22cb28357cfaa445fd3645b2285dda1bcf054363bd800797996c7b73");
    let expected_chain_0: [u8; N] =
        decode_hex("b48982c373153d42f2297d9e79683ec21519c7bae4df0ec4385e46ab8c4c02e9");
    let expected_chain_66: [u8; N] =
        decode_hex("637ecba35ac77a393aa0574011159fe3034ccca9fe33626130c7d2c60baec8b9");

    let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
    assert_eq!(pk_root, expected_pk_root);
    assert_eq!(lock_args, expected_lock_args);

    let sig = sign(&sk_seed, &pub_seed, &msg);
    assert_eq!(sha256_bytes(&sig), expected_sig_sha256);
    assert_eq!(&sig[..N], &expected_chain_0);
    assert_eq!(&sig[66 * N..67 * N], &expected_chain_66);
    assert!(verify(&expected_lock_args, &pub_seed, &sig, &msg));
}
