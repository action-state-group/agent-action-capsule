//! `vectors/evidence-request/history-card-mldsa.json` (ER -03 history_card/2
//! Verifying, check 4): the Ed25519-only `cll_material::check_history_card_2`
//! on every case that records `expect_unkeyed` under its `log_keys`, the
//! result Go, Python and TypeScript assert on the same file. A non-text CWT
//! `iss` or `sub` is `checkpoint_invalid` in all four.

// `cll_material` is behind the `cll` feature, which is off by default.
#![cfg(feature = "cll")]

use evidence_request::cll_material::{
    check_history_card_2, check_history_card_2_with_keys, TrustedKey,
};
use serde_json::Value;
use std::path::PathBuf;

fn corpus() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/evidence-request/history-card-mldsa.json");
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("parse")
}

#[test]
fn the_unkeyed_check_on_every_recorded_case() {
    let c = corpus();
    let mut checked = 0;
    let mut non_text = 0;
    for case in c["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let Some(log_keys) = case["log_keys"].as_array() else {
            assert!(case.get("expect_unkeyed").is_none(), "{id}");
            continue;
        };
        let keys: Vec<String> = log_keys
            .iter()
            .map(|k| k.as_str().unwrap().to_string())
            .collect();
        let got = check_history_card_2(&case["card"], case["anchor"].as_str().unwrap(), &keys);
        assert_eq!(got, case["expect_unkeyed"].as_str(), "{id}");
        checked += 1;
        if id.starts_with("alg-8-") && id.ends_with("-not-text") {
            assert_eq!(got, Some("checkpoint_invalid"), "{id}");
            non_text += 1;
        }
    }
    assert!(checked > 0);
    assert_eq!(non_text, 2, "alg-8-iss-not-text and alg-8-sub-not-text");
}

/// ER -05 §8.1.2 check 4 with ML-DSA, whose signatures over one statement
/// differ: a checkpoint signed twice is still one checkpoint.
#[test]
fn a_checkpoint_signed_twice_is_listed_once() {
    let c = corpus();
    let mut checked = 0;
    for case in c["cases"].as_array().unwrap() {
        if !case["id"].as_str().unwrap().contains("equal-size") {
            continue;
        }
        let keys: Vec<TrustedKey> = case["trusted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| TrustedKey {
                log_id: t["log_id"].as_str().unwrap().into(),
                public_key: hex::decode(c["keys"][t["key"].as_str().unwrap()].as_str().unwrap())
                    .unwrap(),
            })
            .collect();
        let anchor = case["anchor"].as_str().unwrap();
        let got = check_history_card_2_with_keys(&case["card"], anchor, &keys);
        assert_eq!(got, case["expect"].as_str(), "{}", case["id"]);
        checked += 1;
    }
    assert_eq!(checked, 2);
}
