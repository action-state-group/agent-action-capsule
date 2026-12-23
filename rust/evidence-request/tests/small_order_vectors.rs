// SPDX-License-Identifier: BSD-3-Clause

//! #322: `vectors/evidence-request/refusal-small-order-key.json`.

use evidence_request::refusal::check;
use serde_json::Value;

#[test]
fn small_order_key_refusals() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/evidence-request/refusal-small-order-key.json"
    );
    let corpus: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("parse");
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 3);
    assert_eq!(corpus["count"], 3);
    for case in cases {
        assert_eq!(
            check(&case["refusal"]).signature_valid,
            case["expect"]["signature"] == "valid",
            "{}",
            case["id"]
        );
    }
}
