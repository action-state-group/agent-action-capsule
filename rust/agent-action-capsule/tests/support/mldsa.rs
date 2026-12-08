// SPDX-License-Identifier: BSD-3-Clause
//! Real ML-DSA Producer Envelopes for tests.

use agent_action_capsule::cosekey::{self, Key, ThumbprintHash};
use agent_action_capsule::envelope::CONTENT_TYPE;
use ml_dsa::{MlDsa65, MlDsa87, Seed, SigningKey};

/// A CBOR head in its shortest form.
fn head(out: &mut Vec<u8>, major: u8, n: usize) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        _ => out.extend_from_slice(&[m | 25, (n >> 8) as u8, n as u8]),
    }
}

fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len());
    out.extend_from_slice(b);
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84, 0x6a];
    out.extend_from_slice(b"Signature1");
    bytes(&mut out, protected);
    out.push(0x40);
    bytes(&mut out, payload);
    out
}

type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A Producer Envelope for `capsule_id` under an ML-DSA key from `seed`,
/// returning the envelope, the key and the thumbprint used as kid.
pub fn mldsa_envelope(
    alg: i64,
    seed: u8,
    kid_hash: ThumbprintHash,
    capsule_id: &str,
) -> (Vec<u8>, Key, Vec<u8>) {
    let seed = Seed::from([seed; 32]);
    let (public, sign): (Vec<u8>, Signer) = if alg == cosekey::ALG_MLDSA65 {
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let public = ml_dsa::signature::Keypair::verifying_key(&sk)
            .encode()
            .to_vec();
        (
            public,
            Box::new(move |m| {
                sk.expanded_key()
                    .sign_deterministic(m, &[])
                    .expect("sign")
                    .encode()
                    .to_vec()
            }),
        )
    } else {
        let sk = SigningKey::<MlDsa87>::from_seed(&seed);
        let public = ml_dsa::signature::Keypair::verifying_key(&sk)
            .encode()
            .to_vec();
        (
            public,
            Box::new(move |m| {
                sk.expanded_key()
                    .sign_deterministic(m, &[])
                    .expect("sign")
                    .encode()
                    .to_vec()
            }),
        )
    };
    let key = Key {
        kty: cosekey::KTY_AKP,
        alg,
        crv: 0,
        public,
    };
    let kid = cosekey::thumbprint(&key, kid_hash).expect("thumbprint");
    // {1: alg, 3: content type, 4: kid}
    let mut protected = vec![0xa3, 0x01, 0x38, (-1 - alg) as u8, 0x03];
    head(&mut protected, 3, CONTENT_TYPE.len());
    protected.extend_from_slice(CONTENT_TYPE.as_bytes());
    protected.push(0x04);
    bytes(&mut protected, &kid);
    let payload = hex::decode(capsule_id).expect("hex");
    let signature = sign(&sig_structure(&protected, &payload));
    let mut envelope = vec![0xd2, 0x84];
    bytes(&mut envelope, &protected);
    envelope.push(0xa0);
    bytes(&mut envelope, &payload);
    bytes(&mut envelope, &signature);
    (envelope, key, kid)
}
