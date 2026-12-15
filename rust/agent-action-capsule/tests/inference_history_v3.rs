// SPDX-License-Identifier: Apache-2.0
//! `inference-service-history/3` (ISH §4.1, §8.2, §8.4): the definition's
//! `reads`, the artifact member `witness_named`, and `/2`'s rules kept.

#![cfg(feature = "inference-history")]

use agent_action_capsule::inference_history::{
    artifact, artifact_with_verdicts, artifact_with_verdicts_witnessed, artifact_witnessed,
    check_artifact, period_counts, verdict_counts, Cut, Definition, Refusal, PROFILE_2, PROFILE_3,
    WITNESS_READ,
};
use serde_json::{json, Map, Value};

const ANCHOR: &str = "anchor-digest";
const STREAM: &str = "stream-id";

fn definition(profile: &str, reads_tail: &[&str]) -> Value {
    let mut reads = vec![json!("node: checkpoints"), json!("node: period counts")];
    reads.extend(reads_tail.iter().map(|r| json!(r)));
    json!({
        "profile": profile,
        "name": "service_history_example/3",
        "kind": "projection",
        "level": "standard",
        "embeds": ["history_card/1"],
        "subjects": ["full_history"],
        "excludes": ["requester identity"],
        "spec": "inference-service-history-profile-v0",
        "coverage_declaration": {"kind": "stream_interval", "rule": "all_records"},
        "period_policy": {
            "epoch": "2026-10-01T00:00:00Z", "floor": 5, "length_s": 86400,
            "min_length_s": 86400, "suppression": "complementary"
        },
        "members": [
            {"name": "history_card", "required": true, "derivation": "history_card/1",
             "reads": ["node: checkpoints"],
             "units": [{"where": "history", "unit": "checkpoints"}]},
            {"name": "period_counts", "required": true, "reads": ["node: period counts"],
             "units": [{"where": "periods[].cells[]", "unit": "exchanges_served"}]},
        ],
        "reads": reads,
    })
}

fn def(profile: &str, tail: &[&str]) -> Result<Definition, String> {
    Definition::from_document(&definition(profile, tail))
}

#[test]
fn a_3_definition_reads_end_with_the_witness_reads() {
    assert_eq!(
        def(PROFILE_3, &[WITNESS_READ]).unwrap().profile(),
        PROFILE_3
    );
    assert!(def(PROFILE_3, &[]).is_err(), "/3 without the witness reads");
    assert!(
        def(PROFILE_2, &[WITNESS_READ]).is_err(),
        "/2 never lists them"
    );
    assert_eq!(def(PROFILE_2, &[]).unwrap().profile(), PROFILE_2);
    let mut early = definition(PROFILE_3, &[WITNESS_READ]);
    early["reads"] = json!([WITNESS_READ, "node: checkpoints", "node: period counts"]);
    assert!(
        Definition::from_document(&early).is_err(),
        "the witness reads come last"
    );
}

#[test]
fn a_3_definition_has_no_member_named_witness_named() {
    let mut d = definition(PROFILE_3, &["node: host flag", WITNESS_READ]);
    d["members"].as_array_mut().unwrap().push(json!({
        "name": "witness_named", "required": false, "reads": ["node: host flag"],
        "units": [{"where": "witness_named", "unit": "records"}]}));
    assert!(Definition::from_document(&d).is_err());
}

struct Run {
    card: Vec<u8>,
    counts: Value,
}

fn run(d: &Definition) -> Run {
    // A card is the host's, and its octets must be its own canonical form.
    let card = format!(
        r#"{{"anchor":"{ANCHOR}","derivation":"history_card/1","evidence_stream":"{STREAM}","history":[],"subject":{{"full_history":null}}}}"#
    )
    .into_bytes();
    let chain = [
        Cut {
            timestamp: "2026-10-02T00:00:00Z",
            leaves: 3,
        },
        Cut {
            timestamp: "2026-10-03T00:00:00Z",
            leaves: 4,
        },
    ];
    let counts = period_counts(d, &chain, &|_| Some("m1".to_string())).unwrap();
    Run { card, counts }
}

const CHAIN: [Cut<'static>; 2] = [
    Cut {
        timestamp: "2026-10-02T00:00:00Z",
        leaves: 3,
    },
    Cut {
        timestamp: "2026-10-03T00:00:00Z",
        leaves: 4,
    },
];

fn parsed(octets: &[u8]) -> Map<String, Value> {
    serde_json::from_slice::<Value>(octets)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

#[test]
fn a_3_artifact_carries_witness_named_outside_declared() {
    let d = def(PROFILE_3, &[WITNESS_READ]).unwrap();
    let r = run(&d);
    for named in [true, false] {
        let octets = artifact_witnessed(
            &d,
            &r.card,
            r.counts.clone(),
            Some(named),
            ANCHOR,
            STREAM,
            4,
        )
        .unwrap();
        let art = parsed(&octets);
        assert_eq!(art["witness_named"], json!(named));
        assert_eq!(art["declared"], json!(["history_card", "period_counts"]));
        let checked = check_artifact(&d, &art, &CHAIN, ANCHOR, STREAM).unwrap();
        assert_eq!(checked.witness_named, Some(named));
    }
}

#[test]
fn a_3_answer_without_the_witness_state_is_refused_whole() {
    let d = def(PROFILE_3, &[WITNESS_READ]).unwrap();
    let r = run(&d);
    assert_eq!(
        artifact_witnessed(&d, &r.card, r.counts.clone(), None, ANCHOR, STREAM, 4),
        Err(Refusal::PolicyDeclined)
    );
    // The /2 entry point has no value to carry: never a guess from the config.
    assert_eq!(
        artifact(&d, &r.card, r.counts.clone(), ANCHOR, STREAM, 4),
        Err(Refusal::PolicyDeclined)
    );
}

#[test]
fn an_earlier_revision_takes_no_witness_state_and_carries_none() {
    let d = def(PROFILE_2, &[]).unwrap();
    let r = run(&d);
    assert_eq!(
        artifact_witnessed(&d, &r.card, r.counts.clone(), Some(true), ANCHOR, STREAM, 4),
        Err(Refusal::CapacityExceeded)
    );
    let octets = artifact(&d, &r.card, r.counts.clone(), ANCHOR, STREAM, 4).unwrap();
    let art = parsed(&octets);
    assert!(!art.contains_key("witness_named"));
    assert_eq!(
        check_artifact(&d, &art, &CHAIN, ANCHOR, STREAM)
            .unwrap()
            .witness_named,
        None
    );
}

#[test]
fn check_artifact_enforces_witness_named_by_revision() {
    let d3 = def(PROFILE_3, &[WITNESS_READ]).unwrap();
    let r = run(&d3);
    let good = parsed(
        &artifact_witnessed(
            &d3,
            &r.card,
            r.counts.clone(),
            Some(true),
            ANCHOR,
            STREAM,
            4,
        )
        .unwrap(),
    );
    let with = |f: &dyn Fn(&mut Map<String, Value>)| {
        let mut a = good.clone();
        f(&mut a);
        check_artifact(&d3, &a, &CHAIN, ANCHOR, STREAM)
    };
    assert!(with(&|_| {}).is_ok());
    assert!(with(&|a| {
        a.remove("witness_named");
    })
    .unwrap_err()
    .starts_with("artifact_form"));
    assert!(with(&|a| {
        a.insert("witness_named".into(), json!("yes"));
    })
    .unwrap_err()
    .starts_with("artifact_form"));
    assert!(with(&|a| {
        a.insert("witness_named".into(), Value::Null);
    })
    .is_err());
    assert!(with(&|a| {
        a.insert(
            "declared".into(),
            json!(["history_card", "period_counts", "witness_named"]),
        );
    })
    .is_err());
    // A /2 definition may not be answered with one.
    let d2 = def(PROFILE_2, &[]).unwrap();
    let mut a2 = good.clone();
    a2.insert("derivation".into(), json!(d2.digest()));
    assert!(check_artifact(&d2, &a2, &CHAIN, ANCHOR, STREAM)
        .unwrap_err()
        .starts_with("artifact_form"));
}

/// `/3` keeps `/2`'s floor rules (ISH §6.2 item 6): a table that pins a
/// withheld cell through its total is refused, one that leaves two or more
/// values is accepted, under both revisions.
#[test]
fn a_3_keeps_the_floor_rules_of_2() {
    let cell = |dimension: Value, v: Value, why: Option<&str>| {
        let mut c = json!({"dimension": dimension, "label": "self_reported",
                           "unit": "exchanges_served", "value": v});
        if let Some(why) = why {
            c["suppressed"] = json!(why);
        }
        c
    };
    let table = |models: u64, total: u64| {
        json!([
            cell(json!({"model": "m0"}), Value::Null, Some("below_floor")),
            cell(json!({"model": "m1"}), Value::Null, Some("complementary")),
            cell(json!({"model": "m2"}), json!(models), None),
            cell(Value::Null, json!(total), None),
        ])
    };
    for profile in [PROFILE_2, PROFILE_3] {
        let tail: &[&str] = if profile == PROFILE_3 {
            &[WITNESS_READ]
        } else {
            &[]
        };
        let d = def(profile, tail).unwrap();
        let r = run(&d);
        let answer = |cells: Value| {
            let mut counts = r.counts.clone();
            counts["periods"][0]["cells"] = cells;
            let octets = if profile == PROFILE_3 {
                artifact_witnessed(&d, &r.card, counts, Some(false), ANCHOR, STREAM, 4)
            } else {
                artifact(&d, &r.card, counts, ANCHOR, STREAM, 4)
            }
            .unwrap();
            check_artifact(&d, &parsed(&octets), &CHAIN, ANCHOR, STREAM)
        };
        // 3, 6 and 6 beside 15 leaves two values; 1, 5 and 9 beside 15 pins the 5.
        assert!(answer(table(6, 15)).is_ok(), "{profile}");
        let err = answer(table(9, 15)).unwrap_err();
        assert!(err.starts_with("period_floor"), "{profile}: {err}");
    }
}

fn verdict_definition(profile: &str, tail: &[&str]) -> Definition {
    let mut d = definition(profile, &[]);
    d["members"].as_array_mut().unwrap().push(json!({
        "name": "verdict_counts", "required": true, "reads": ["node: verdicts"],
        "units": [{"where": "periods[].cells[]", "unit": "referee_verdicts"}]}));
    d["reads"]
        .as_array_mut()
        .unwrap()
        .push(json!("node: verdicts"));
    d["reads"]
        .as_array_mut()
        .unwrap()
        .extend(tail.iter().map(|r| json!(r)));
    Definition::from_document(&d).unwrap()
}

#[test]
fn a_3_artifact_with_verdicts_carries_witness_named_too() {
    let hash = "a".repeat(64);
    let d = verdict_definition(PROFILE_3, &[WITNESS_READ]);
    let r = run(&d);
    let verdicts = verdict_counts(&d, &CHAIN, &|_| {
        Some((hash.clone(), "corroborated".to_string()))
    })
    .unwrap();
    let built = |named| {
        artifact_with_verdicts_witnessed(
            &d,
            &r.card,
            r.counts.clone(),
            verdicts.clone(),
            named,
            ANCHOR,
            STREAM,
            4,
        )
    };
    let art = parsed(&built(Some(true)).unwrap());
    assert_eq!(art["witness_named"], json!(true));
    assert_eq!(
        art["declared"],
        json!(["history_card", "period_counts", "verdict_counts"])
    );
    let checked = check_artifact(&d, &art, &CHAIN, ANCHOR, STREAM).unwrap();
    assert_eq!(checked.witness_named, Some(true));
    assert!(checked.verdicts.is_some());
    // No value held: refused whole, by either entry point of a /3 definition.
    assert_eq!(built(None), Err(Refusal::PolicyDeclined));
    assert_eq!(
        artifact_with_verdicts(
            &d,
            &r.card,
            r.counts.clone(),
            verdicts.clone(),
            ANCHOR,
            STREAM,
            4
        ),
        Err(Refusal::PolicyDeclined)
    );
    // An earlier revision, or a definition without verdict_counts, is not this entry point's.
    let d2 = verdict_definition(PROFILE_2, &[]);
    assert_eq!(
        artifact_with_verdicts_witnessed(
            &d2,
            &r.card,
            r.counts.clone(),
            verdicts.clone(),
            Some(true),
            ANCHOR,
            STREAM,
            4
        ),
        Err(Refusal::CapacityExceeded)
    );
    let plain = def(PROFILE_3, &[WITNESS_READ]).unwrap();
    assert_eq!(
        artifact_with_verdicts_witnessed(
            &plain,
            &r.card,
            r.counts.clone(),
            verdicts,
            Some(true),
            ANCHOR,
            STREAM,
            4
        ),
        Err(Refusal::CapacityExceeded)
    );
}
