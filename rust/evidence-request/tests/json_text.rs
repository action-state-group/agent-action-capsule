//! `vectors/json-encoding/` (#1044) through the profile's strict JSON reader
//! (reached as `acceptance::parse`): a JSON text is UTF-8 with no byte order
//! mark, so the reader returns nothing for a leading EF BB BF, UTF-16, UTF-32
//! and invalid UTF-8, and reads the accepted cases.

use evidence_request::acceptance::parse;
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn strict_json_reader_reads_the_encoding_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/json-encoding/cases.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let read = parse(&unhex(case["hex"].as_str().unwrap()));
        assert_eq!(read.is_some(), case["accept"].as_bool().unwrap(), "{id}");
    }
}
