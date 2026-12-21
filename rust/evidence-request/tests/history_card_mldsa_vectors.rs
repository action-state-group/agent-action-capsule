//! `vectors/evidence-request/history-card-mldsa.json` (ER -03 history_card/2
//! Verifying, check 4): the Ed25519-only `cll_material::check_history_card_2`
//! on every case that records `expect_unkeyed` under its `log_keys`, the
//! result Go, Python and TypeScript assert on the same file. A non-text CWT
//! `iss` or `sub` is `checkpoint_invalid` in all four.

// `cll_material` is behind the `cll` feature, which is off by default.
#![cfg(feature = "cll")]

use evidence_request::cll_material::check_history_card_2;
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
