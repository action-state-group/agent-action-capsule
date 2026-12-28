//! `vectors/cross-language/duplicate-member-names.json`: the decoder refuses
//! JSON text in which an object, at any depth, holds one member name twice, as
//! Go, Python and TypeScript do.

use agent_action_capsule::verify::decode_capsule_json;
use serde_json::Value;

#[test]
fn a_repeated_member_name_is_refused() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/cross-language/duplicate-member-names.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let text = case["json"].as_str().unwrap();
        let decoded = decode_capsule_json(text.as_bytes());
        if case["accept"].as_bool().unwrap() {
            let value = decoded.unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(value, serde_json::from_str::<Value>(text).unwrap(), "{id}");
        } else {
            assert!(decoded.is_err(), "{id} was read");
        }
    }
}
