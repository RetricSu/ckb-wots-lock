use std::env;
use wots_plus::{encode_witness_lock, keygen, sign};
use wots_vault_lib::vault::{decode_hex_32, derive_vault_seeds, encode_0x};

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let master = decode_hex_32(&args[2]).expect("master seed");
            let idx: u32 = args[3].parse().expect("index");
            let (sk_seed, pub_seed) = derive_vault_seeds(&master, idx);
            let (pk_root, lock_args) = keygen(&sk_seed, &pub_seed);
            println!(
                "{{\"lockArgsHex\":\"{}\",\"pkRootHex\":\"{}\",\"pubSeedHex\":\"{}\"}}",
                encode_0x(&lock_args),
                encode_0x(&pk_root),
                encode_0x(&pub_seed)
            );
        }
        Some("sign") => {
            let master = decode_hex_32(&args[2]).expect("master seed");
            let idx: u32 = args[3].parse().expect("index");
            let msg = decode_hex_32(&args[4]).expect("msg");
            let (sk_seed, pub_seed) = derive_vault_seeds(&master, idx);
            let sig = sign(&sk_seed, &pub_seed, &msg);
            let witness_lock = encode_witness_lock(&pub_seed, &sig);
            println!("{{\"witnessLockHex\":\"{}\"}}", encode_0x(&witness_lock));
        }
        _ => {
            eprintln!("usage: wots_cli <keygen|sign> <master_seed_hex> <index> [msg_hex]");
            std::process::exit(1);
        }
    }
}
