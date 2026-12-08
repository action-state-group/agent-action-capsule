// SPDX-License-Identifier: BSD-3-Clause
//! Runs `vectors/pq-mldsa/same-key/` (bundle -04, `composed/v1` Joins: a
//! `same_key` join compares the key that verified, so the SHA-256 and SHA-384
//! thumbprints of one ML-DSA-87 key join), as
//! `go/bundle/pq_same_key_vectors_test.go` does.

use agent_action_capsule::bundle::{verify_composed_with_keys, BundleOptions};
use agent_action_capsule::cosekey::{self, Key};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::Value;

fn text(v: &Value) -> &str {
    v.as_str().expect("string")
}

#[test]
fn pq_same_key_corpus() {
    let path = format!(
        "{}/../../vectors/pq-mldsa/same-key/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let corpus = decode_capsule_json(&std::fs::read(path).expect("read")).expect("json");
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 6);
    assert_eq!(corpus["count"].as_u64(), Some(cases.len() as u64));

    for case in cases {
        let id = text(&case["id"]);
        let keys: Vec<Key> = case["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| cosekey::parse(&hex::decode(text(k)).expect("hex")).expect("key"))
            .collect();
        let got = verify_composed_with_keys(&case["composed"], &BundleOptions::default(), &keys);
        let want = &case["expect"];

        let digest = got.composed_digest.as_ref().expect("composed digest");
        assert!(digest.matches, "{id}");
        assert_eq!(digest.recomputed, text(&want["composed_digest"]), "{id}");

        let members = want["members"].as_array().expect("members");
        assert_eq!(got.members.len(), members.len(), "{id}");
        for (g, w) in got.members.iter().zip(members) {
            assert_eq!(g.id, text(&w["id"]), "{id}");
            assert_eq!(g.body, text(&w["body"]), "{id} {}", g.id);
            assert_eq!(g.digest, text(&w["digest"]), "{id} {}", g.id);
        }
        let closure = got.composition_closure.as_ref().expect("closure");
        assert_eq!(closure.status, text(&want["composition_closure"]), "{id}");

        let joins = want["joins"].as_array().expect("joins");
        assert_eq!(got.joins.len(), joins.len(), "{id}: {:?}", got.findings);
        for (g, w) in got.joins.iter().zip(joins) {
            let members: Vec<&str> = w["members"]
                .as_array()
                .expect("members")
                .iter()
                .map(text)
                .collect();
            assert_eq!(
                g.members.iter().map(String::as_str).collect::<Vec<_>>(),
                members,
                "{id}"
            );
            assert_eq!(g.declared, text(&w["declared"]), "{id}");
            // `derived` is absent when the join is not derivable.
            assert_eq!(g.derived.as_deref(), w["derived"].as_str(), "{id}");
            assert_eq!(g.result, text(&w["result"]), "{id}");
            let sources: Vec<(&str, &str)> = w["key_sources"]
                .as_array()
                .expect("key_sources")
                .iter()
                .map(|s| (text(&s["member"]), text(&s["source"])))
                .collect();
            let got_sources: Vec<(&str, &str)> = g
                .key_sources
                .iter()
                .map(|s| (s.member.as_str(), s.source.as_str()))
                .collect();
            assert_eq!(got_sources, sources, "{id}");
            let reported: Vec<(&str, &str)> = w
                .get("keys")
                .and_then(Value::as_array)
                .map(|keys| {
                    keys.iter()
                        .map(|k| (text(&k["member"]), text(&k["key"])))
                        .collect()
                })
                .unwrap_or_default();
            let got_reported: Vec<(&str, &str)> = g
                .keys
                .iter()
                .map(|k| (k.member.as_str(), k.key.as_str()))
                .collect();
            assert_eq!(got_reported, reported, "{id}");
        }
        if let Some(wanted) = want.get("corroboration").and_then(Value::as_array) {
            assert_eq!(got.corroboration.len(), wanted.len(), "{id}");
            for (g, w) in got.corroboration.iter().zip(wanted) {
                let reasons: Vec<&str> = w
                    .get("reasons")
                    .and_then(Value::as_array)
                    .map(|r| r.iter().map(text).collect())
                    .unwrap_or_default();
                assert_eq!(g.result, text(&w["result"]), "{id}");
                assert_eq!(g.reasons, reasons, "{id}");
                assert_eq!(g.report.as_deref(), w["report"].as_str(), "{id}");
                assert_eq!(g.qualifier.as_deref(), w["qualifier"].as_str(), "{id}");
            }
        }
    }
}
