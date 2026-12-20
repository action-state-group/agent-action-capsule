//! `vectors/json-encoding/` (#1043): a JSON text is UTF-8 with no byte order
//! mark. The decoder and the Bundle fragment reader refuse a leading EF BB BF,
//! UTF-16, UTF-32 and invalid UTF-8, and read the accepted cases as the value
//! in the file, as Go, Python and TypeScript do.

use agent_action_capsule::verify::decode_capsule_json;
use serde_json::Value;

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/json-encoding/cases.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn json_encoding_vectors() {
    let all = cases();
    assert_eq!(all.len(), 15);
    for case in all {
        let id = case["id"].as_str().unwrap();
        let data = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        let decoded = decode_capsule_json(&data);
        if case["accept"].as_bool().unwrap() {
            let value = decoded.unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(value, case["value"], "{id}");
        } else {
            assert!(decoded.is_err(), "{id} was read");
        }
    }
}

#[cfg(feature = "bundle")]
#[test]
fn json_encoding_vectors_as_bundle_fragments() {
    use agent_action_capsule::bundle::decode_fragment;
    for case in cases() {
        let id = case["id"].as_str().unwrap();
        let decoded = decode_fragment(case["fragment"].as_str().unwrap());
        if case["accept"].as_bool().unwrap() {
            let value = decoded.unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(value, case["value"], "{id}");
        } else {
            assert!(decoded.is_err(), "{id} was read as a fragment");
        }
    }
}
