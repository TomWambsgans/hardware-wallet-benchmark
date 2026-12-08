//! Oracle for the C core (ledger-app/src/crypto/ls_*.c): leanVM's leanSPHINCS at the shape of
//! this build's params.rs, with its intermediate values. Built by tests/native/ls_oracle/build.sh
//! on a private copy of the `signatures` crate whose items are all public.
//!
//!   ls_oracle gen N      N records (key i, message i): every value the C tests compare
//!   ls_oracle verify     stdin lines "pk msg sig" (hex) -> "ok" or "err: ..." per line

use signatures::lean_sphincs::*;
use std::io::{self, BufRead, Write};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Record `i`'s `SK.seed` and message: fixed formulas, so the C side can recompute them.
fn seed_of(i: usize) -> Seed {
    std::array::from_fn(|j| (37 * j + 11 + 101 * i) as u8)
}

fn message_of(i: usize) -> Message {
    std::array::from_fn(|j| (7 * j + 3 + 59 * i) as u8)
}

fn record(i: usize, out: &mut impl Write) {
    let seed = seed_of(i);
    let msg = message_of(i);
    let sk = expand_key(&seed);
    let (pk, _top) = keygen(&sk);
    let sig = sign_with(&sk, &msg).unwrap();
    assert!(verify(&pk, &msg, &sig).is_ok());

    // The randomizer grind of scheme.rs sign_with, replayed for its attempt count and opt_rand.
    let kept_bits = H - LAYER_HEIGHTS[LAYERS - 1] + TOP_KEPT_BITS;
    let mut attempt: u64 = 0;
    let (opt_rand, digest) = loop {
        let mut opt_rand = sk.pk_seed;
        for (byte, delta) in opt_rand.iter_mut().zip(attempt.to_le_bytes()) {
            *byte ^= delta;
        }
        let r = prf_msg(&sk.sk_prf, &opt_rand, &msg);
        let digest = h_msg(&r, &pk.pk_seed, &pk.root, &msg);
        let (idx, _) = digest_fields(&digest);
        if digest_zero_fields(&digest) && idx >> kept_bits == 0 {
            assert_eq!(r, sig.randomizer);
            break (opt_rand, digest);
        }
        attempt += 1;
    };
    let (idx, leaves) = digest_fields(&digest);

    let pk_seed = &pk.pk_seed;
    let roots: Vec<Digest> = (0..FORS_TREES)
        .map(|c| {
            let (s, tree) = (leaves[c], &sig.fors[c]);
            let leaf = fors_leaf(pk_seed, idx, c, s, &tree.secret);
            signatures::path_fold(
                leaf,
                s,
                &tree.path,
                |_| (),
                |z, j, pair| fors_node(pk_seed, idx, c, z, j, pair),
            )
        })
        .collect();
    let fors_pk = fors_recover(pk_seed, idx, &leaves, &sig.fors, |_| ());
    assert_eq!(fors_pk, fors_key(pk_seed, idx, &roots.clone().try_into().unwrap()));

    let key = OtsKey::of_index(0, idx);
    let layer = &sig.layers[0];
    let mut enc = encoder(pk_seed, &key, &fors_pk);
    enc.update(&layer.counter.to_be_bytes());
    let enc_hash = signatures::truncate(enc.finalize());
    let (digits, leaf) = wots_leaf(pk_seed, &key, &fors_pk, layer.counter, &layer.wots).unwrap();
    let root = tree_fold(pk_seed, &key, leaf, sig.path(0), |_| ());
    assert_eq!(root, pk.root);
    let wots_secret0 = wots_secrets(&sk, &key)[0];
    let fors_secret0 = fors_secret(&sk, idx, 0, leaves[0]);
    assert_eq!(fors_secret0, sig.fors[0].secret);
    let leaves_be: Vec<u8> = leaves.iter().flat_map(|&s| (s as u16).to_be_bytes()).collect();

    writeln!(out, "begin={:08x}", i).unwrap();
    writeln!(out, "sk_seed={}", hex(&seed)).unwrap();
    writeln!(out, "pk_seed={}", hex(&sk.pk_seed)).unwrap();
    writeln!(out, "sk_prf={}", hex(&sk.sk_prf)).unwrap();
    writeln!(out, "pk={}", hex(&pk.to_bytes())).unwrap();
    writeln!(out, "msg={}", hex(&msg)).unwrap();
    writeln!(out, "attempt={:08x}", attempt).unwrap();
    writeln!(out, "opt_rand={}", hex(&opt_rand)).unwrap();
    writeln!(out, "randomizer={}", hex(&sig.randomizer)).unwrap();
    writeln!(out, "digest={}", hex(&digest[..DIGEST_BYTES])).unwrap();
    writeln!(out, "idx={:08x}", idx).unwrap();
    writeln!(out, "fors_leaves={}", hex(&leaves_be)).unwrap();
    writeln!(out, "fors_secret0={}", hex(&fors_secret0)).unwrap();
    writeln!(out, "fors_roots={}", hex(roots.as_flattened())).unwrap();
    writeln!(out, "fors_pk={}", hex(&fors_pk)).unwrap();
    writeln!(out, "counter={:08x}", layer.counter).unwrap();
    writeln!(out, "enc_hash={}", hex(&enc_hash)).unwrap();
    writeln!(out, "digits={}", hex(&digits)).unwrap();
    writeln!(out, "wots_secret0={}", hex(&wots_secret0)).unwrap();
    writeln!(out, "wots_leaf={}", hex(&leaf)).unwrap();
    writeln!(out, "root={}", hex(&root)).unwrap();
    writeln!(out, "sig={}", hex(&sig.to_bytes())).unwrap();
    writeln!(out, "end={:08x}", i).unwrap();
}

fn verify_lines() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 {
            println!("err: expected 3 fields");
            continue;
        }
        let (pk, msg, sig) = (unhex(parts[0]), unhex(parts[1]), unhex(parts[2]));
        if pk.len() != PUB_KEY_SIZE || msg.len() != MESSAGE_LEN || sig.len() != SIG_SIZE {
            println!("err: lengths {} {} {}", pk.len(), msg.len(), sig.len());
            continue;
        }
        let pk = LeanSphincsPublicKey::from_bytes(&pk.try_into().unwrap());
        let sig = LeanSphincsSignature::from_bytes(&sig.try_into().unwrap());
        match verify(&pk, &msg.try_into().unwrap(), &sig) {
            Ok(()) => println!("ok"),
            Err(e) => println!("err: {e}"),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("gen") => {
            let n: usize = args[2].parse().unwrap();
            let stdout = io::stdout();
            let mut out = stdout.lock();
            writeln!(
                out,
                "shape=h{} k{} a{} T{} kept{} sig{} digest{} perms{}",
                H, FORS_TREES, FORS_HEIGHT, TARGET_SUM, TOP_KEPT_BITS, SIG_SIZE, DIGEST_BYTES, EXPECT_VERIFY_PERMUTATIONS
            )
            .unwrap();
            for i in 0..n {
                record(i, &mut out);
            }
        }
        Some("verify") => verify_lines(),
        _ => {
            eprintln!("usage: ls_oracle gen N | ls_oracle verify < lines");
            std::process::exit(2);
        }
    }
}
