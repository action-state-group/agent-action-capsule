// SPDX-License-Identifier: Apache-2.0
//! `inference-service-history/3` (ISH §4.1, §8.2, §8.4): the definition's
//! `reads`, the artifact member `witness_named`, and `/2`'s rules kept.

#![cfg(feature = "inference-history")]

use agent_action_capsule::inference_history::{
    artifact, artifact_with_members, artifact_with_verdicts, artifact_with_verdicts_witnessed,
    artifact_witnessed, check_artifact, period_counts, receipt_audit_counts, verdict_counts,
    CheckKind, Cut, Definition, Refusal, KINDS, PROFILE_2, PROFILE_3, PROFILE_4, RECEIPT_AUDIT,
    REFEREE_VERDICT, WITNESS_READ,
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

// ---------------------------------------------------------------------
// The closed list of check kinds (agent-action-capsule#990)
// ---------------------------------------------------------------------

type Members = Vec<(&'static CheckKind, Value)>;

/// A definition of `profile` counting the referee verdicts and/or the receipt
/// audits; the audit member is `/4`'s only.
fn kinds_definition_at(profile: &str, referee: bool, audit: bool) -> Result<Definition, String> {
    let mut d = definition(profile, &[]);
    let members = d["members"].as_array_mut().unwrap();
    if referee {
        members.push(json!({
            "name": "verdict_counts", "required": true, "reads": ["node: verdicts"],
            "units": [{"where": "periods[].cells[]", "unit": "referee_verdicts"}]}));
    }
    if audit {
        members.push(json!({
            "name": "receipt_audit_counts", "required": true, "reads": ["node: audits"],
            "units": [{"where": "periods[].cells[]", "unit": "receipt_audits"}]}));
    }
    let reads = d["reads"].as_array_mut().unwrap();
    if referee {
        reads.push(json!("node: verdicts"));
    }
    if audit {
        reads.push(json!("node: audits"));
    }
    if profile == PROFILE_3 || profile == PROFILE_4 {
        reads.push(json!(WITNESS_READ));
    }
    Definition::from_document(&d)
}

/// The `/4` definition, the revision that has the audit member.
fn kinds_definition(referee: bool, audit: bool) -> Result<Definition, String> {
    kinds_definition_at(PROFILE_4, referee, audit)
}

fn referee_member(d: &Definition) -> Value {
    verdict_counts(d, &CHAIN, &|_| {
        Some(("a".repeat(64), "corroborated".to_string()))
    })
    .unwrap()
}

/// Four leaves under a floor of five: every audit cell is withheld.
fn audit_member(d: &Definition) -> Value {
    receipt_audit_counts(d, &CHAIN, &|i| {
        Some(if i % 2 == 0 { "passed" } else { "failed" }.to_string())
    })
    .unwrap()
}

fn built(d: &Definition, members: Members) -> Result<Vec<u8>, Refusal> {
    let r = run(d);
    artifact_with_members(d, &r.card, r.counts, members, Some(true), ANCHOR, STREAM, 4)
}

#[test]
fn the_list_of_check_kinds_is_closed_and_each_kind_has_its_own_member_unit_and_results() {
    let names: Vec<_> = KINDS
        .iter()
        .map(|k| (k.check, k.member, k.unit, k.signed_by))
        .collect();
    assert_eq!(
        names,
        [
            (
                "receipt_audit",
                "receipt_audit_counts",
                "receipt_audits",
                "requesting_node"
            ),
            (
                "referee_verdict",
                "verdict_counts",
                "referee_verdicts",
                "checker"
            ),
        ]
    );
    assert_eq!(RECEIPT_AUDIT.results, ["passed", "failed"]);
    assert_eq!(
        REFEREE_VERDICT.results,
        [
            "corroborated",
            "contradicted",
            "inconclusive",
            "not_comparable"
        ]
    );
}

#[test]
fn the_audit_member_is_the_revision_4s_only() {
    for profile in [PROFILE_2, PROFILE_3] {
        assert!(
            kinds_definition_at(profile, false, true)
                .unwrap_err()
                .starts_with("definition_form"),
            "{profile}"
        );
    }
    assert!(kinds_definition_at(PROFILE_4, false, true).is_ok());
    // /4 without the member is /3's rules, and its referee member is unchanged.
    assert!(kinds_definition_at(PROFILE_4, true, false).is_ok());
    let d = kinds_definition(false, false).unwrap();
    assert!(!d.has_receipt_audit_counts() && !d.has_verdict_counts());
}

#[test]
fn an_audit_only_and_an_audit_plus_referee_history_check_and_leave_the_referee_count_alone() {
    let both = kinds_definition(true, true).unwrap();
    let referee_only = kinds_definition(true, false).unwrap();
    let audit_only = kinds_definition(false, true).unwrap();
    // Adding audit counts leaves the referee member byte for byte as it was.
    assert_eq!(referee_member(&both), referee_member(&referee_only));

    let with_both = parsed(
        &built(
            &both,
            vec![
                (&REFEREE_VERDICT, referee_member(&both)),
                (&RECEIPT_AUDIT, audit_member(&both)),
            ],
        )
        .unwrap(),
    );
    assert_eq!(
        with_both["declared"],
        json!([
            "history_card",
            "period_counts",
            "receipt_audit_counts",
            "verdict_counts"
        ])
    );
    let checked = check_artifact(&both, &with_both, &CHAIN, ANCHOR, STREAM).unwrap();
    let referee_alone = parsed(
        &built(
            &referee_only,
            vec![(&REFEREE_VERDICT, referee_member(&referee_only))],
        )
        .unwrap(),
    );
    let referee_checked =
        check_artifact(&referee_only, &referee_alone, &CHAIN, ANCHOR, STREAM).unwrap();
    assert_eq!(checked.verdicts, referee_checked.verdicts);
    assert!(checked.audits.is_some() && referee_checked.audits.is_none());
    let audits = checked.audits.unwrap();

    let only = parsed(
        &built(
            &audit_only,
            vec![(&RECEIPT_AUDIT, audit_member(&audit_only))],
        )
        .unwrap(),
    );
    let c = check_artifact(&audit_only, &only, &CHAIN, ANCHOR, STREAM).unwrap();
    assert!(c.verdicts.is_none());
    assert_eq!(c.audits, Some(audits));
}

#[test]
fn a_definition_with_another_kind_or_the_wrong_unit_is_refused() {
    let mut d = definition(PROFILE_4, &[]);
    d["members"].as_array_mut().unwrap().push(json!({
        "name": "other_counts", "required": true, "reads": [],
        "units": [{"where": "periods[].cells[]", "unit": "referee_verdicts"}]}));
    d["reads"].as_array_mut().unwrap().push(json!(WITNESS_READ));
    assert!(Definition::from_document(&d)
        .unwrap_err()
        .starts_with("definition_form"));

    // The audit member counting the referee unit (and the reverse) is not the kind's own.
    for (member, unit) in [
        ("receipt_audit_counts", "referee_verdicts"),
        ("verdict_counts", "receipt_audits"),
    ] {
        let mut d = definition(PROFILE_4, &[]);
        d["members"].as_array_mut().unwrap().push(json!({
            "name": member, "required": true, "reads": [],
            "units": [{"where": "periods[].cells[]", "unit": unit}]}));
        d["reads"].as_array_mut().unwrap().push(json!(WITNESS_READ));
        assert!(
            Definition::from_document(&d)
                .unwrap_err()
                .starts_with("definition_form"),
            "{member}"
        );
    }
}

#[test]
fn a_kind_is_refused_in_another_kinds_slot_or_with_a_foreign_signer_or_shape() {
    let both = kinds_definition(true, true).unwrap();
    let referee = referee_member(&both);
    let audit = audit_member(&both);
    let check = |referee: Value, audit: Value| {
        let octets = built(
            &both,
            vec![(&REFEREE_VERDICT, referee), (&RECEIPT_AUDIT, audit)],
        )
        .unwrap();
        check_artifact(&both, &parsed(&octets), &CHAIN, ANCHOR, STREAM)
    };
    assert!(check(referee.clone(), audit.clone()).is_ok());
    // Swapped members.
    let err = check(audit.clone(), referee.clone()).unwrap_err();
    assert!(
        err.starts_with("artifact_form: verdict_counts: not a count of referee verdicts"),
        "{err}"
    );
    // A foreign signer, or a check naming another kind.
    for (key, value) in [
        ("signed_by", "checker"),
        ("signed_by", "node"),
        ("check", "referee_verdict"),
    ] {
        let mut wrong = audit.clone();
        wrong[key] = json!(value);
        assert!(
            check(referee.clone(), wrong)
                .unwrap_err()
                .starts_with("artifact_form: receipt_audit_counts"),
            "{key} {value}"
        );
    }
    let mut wrong = referee.clone();
    wrong["signed_by"] = json!("requesting_node");
    assert!(check(wrong, audit.clone())
        .unwrap_err()
        .starts_with("artifact_form: verdict_counts"));
    // A foreign shape or result in the audit member's cells.
    fn cell(m: &mut Value) -> &mut Value {
        &mut m["periods"][0]["cells"][0]
    }
    type Mutation = (&'static str, Box<dyn Fn(&mut Value)>);
    let mutations: Vec<Mutation> = vec![
        (
            "a referee result",
            Box::new(|m| cell(m)["dimension"] = json!({"result": "corroborated"})),
        ),
        (
            "a model dimension",
            Box::new(|m| {
                cell(m)["dimension"] = json!({"result": "passed", "model_hash": "a".repeat(64)})
            }),
        ),
        (
            "the referee unit",
            Box::new(|m| cell(m)["unit"] = json!("referee_verdicts")),
        ),
        (
            "a stronger label",
            Box::new(|m| cell(m)["label"] = json!("peer_confirmed")),
        ),
        (
            "a value under the floor",
            Box::new(|m| {
                cell(m)["value"] = json!(4);
                cell(m).as_object_mut().unwrap().remove("suppressed");
            }),
        ),
        (
            "complementary",
            Box::new(|m| cell(m)["suppressed"] = json!("complementary")),
        ),
        (
            "a withheld cell with a value",
            Box::new(|m| cell(m)["value"] = json!(2)),
        ),
        (
            "a total cell",
            Box::new(|m| {
                m["periods"][0]["cells"].as_array_mut().unwrap().push(json!({"dimension": {"result": "passed"}, "label": "self_reported", "unit": "receipt_audits", "value": 9}))
            }),
        ),
        (
            "results out of order",
            Box::new(|m| m["periods"][0]["cells"].as_array_mut().unwrap().swap(0, 1)),
        ),
        (
            "a result dropped",
            Box::new(|m| {
                m["periods"][0]["cells"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "another policy",
            Box::new(|m| m["policy"] = json!("0".repeat(64))),
        ),
        (
            "a period dropped",
            Box::new(|m| {
                m["periods"].as_array_mut().unwrap().clear();
            }),
        ),
    ];
    for (name, mutate) in &mutations {
        let mut wrong = audit.clone();
        mutate(&mut wrong);
        assert!(check(referee.clone(), wrong).is_err(), "{name}");
    }
    // A kind this definition does not carry, or a missing one, is not built.
    let referee_only = kinds_definition(true, false).unwrap();
    assert_eq!(
        built(&referee_only, vec![(&RECEIPT_AUDIT, audit.clone())]),
        Err(Refusal::CapacityExceeded)
    );
    assert_eq!(
        built(&both, vec![(&REFEREE_VERDICT, referee)]),
        Err(Refusal::CapacityExceeded)
    );
    // An artifact lacking a declared member fails the form check.
    let mut art = parsed(
        &built(
            &both,
            vec![
                (&REFEREE_VERDICT, referee_member(&both)),
                (&RECEIPT_AUDIT, audit),
            ],
        )
        .unwrap(),
    );
    art.remove("receipt_audit_counts");
    assert!(check_artifact(&both, &art, &CHAIN, ANCHOR, STREAM)
        .unwrap_err()
        .starts_with("artifact_form"));
}

#[test]
fn the_older_entry_points_refuse_a_definition_that_also_counts_audits() {
    let both = kinds_definition(true, true).unwrap();
    let r = run(&both);
    assert_eq!(
        artifact_with_verdicts_witnessed(
            &both,
            &r.card,
            r.counts.clone(),
            referee_member(&both),
            Some(true),
            ANCHOR,
            STREAM,
            4
        ),
        Err(Refusal::CapacityExceeded)
    );
    assert_eq!(
        artifact_witnessed(&both, &r.card, r.counts, Some(true), ANCHOR, STREAM, 4),
        Err(Refusal::CapacityExceeded)
    );
    // The audit counts of an earlier revision's definition are not derived.
    let earlier = kinds_definition_at(PROFILE_3, true, false).unwrap();
    assert_eq!(
        receipt_audit_counts(&earlier, &CHAIN, &|_| Some("passed".to_string())),
        Err(Refusal::CapacityExceeded)
    );
}

// What a referee-only definition built, digested and refused before the list of
// kinds, taken from f83c10c4 (the parent of this change) for the same inputs.
#[test]
fn a_referee_only_definition_keeps_its_digest_artifact_and_diagnostics() {
    use sha2::{Digest, Sha256};
    let d = kinds_definition_at(PROFILE_3, true, false).unwrap();
    assert_eq!(
        d.digest(),
        "01d387de450f6a9155d36e05f700dee145f67d4bdd8a8335deb1caa8b001cb2f"
    );
    let octets = built(&d, vec![(&REFEREE_VERDICT, referee_member(&d))]).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&octets)),
        "77516aafe942c7dcc87034049b1f1ea79c41e54a452ef75b3966bc9bdaac798b"
    );

    // The diagnostics a referee-only definition's refusals have always had.
    let mut other = definition(PROFILE_3, &[]);
    other["members"].as_array_mut().unwrap().push(json!({
        "name": "other_counts", "required": true, "reads": [],
        "units": [{"where": "periods[].cells[]", "unit": "referee_verdicts"}]}));
    other["reads"]
        .as_array_mut()
        .unwrap()
        .push(json!(WITNESS_READ));
    assert_eq!(
        Definition::from_document(&other).unwrap_err(),
        "definition_form: members are not a required history_card and a required period_counts counting exchanges_served, with an optional verdict_counts"
    );
    let mut art = parsed(&octets);
    art["verdict_counts"]["periods"][0]["cells"]
        .as_array_mut()
        .unwrap()
        .push(json!({"dimension": {"result": "other"}}));
    assert_eq!(
        check_artifact(&d, &art, &CHAIN, ANCHOR, STREAM).unwrap_err(),
        "artifact_form: verdict_counts: a cell is for no result of a referee verdict, or out of order"
    );
    let mut art = parsed(&octets);
    art["verdict_counts"]["signed_by"] = json!("node");
    assert_eq!(
        check_artifact(&d, &art, &CHAIN, ANCHOR, STREAM).unwrap_err(),
        "artifact_form: verdict_counts: not a count of referee verdicts signed by the checker"
    );
}

#[test]
fn audit_counts_are_counted_per_result_above_the_floor_and_withheld_below_it() {
    // 24 leaves over two periods: the first holds leaves 0..12, the second 12..24.
    let chain = [
        Cut {
            timestamp: "2026-10-02T00:00:00Z",
            leaves: 12,
        },
        Cut {
            timestamp: "2026-10-03T00:00:00Z",
            leaves: 24,
        },
    ];
    // Period 1: 7 passed and 5 failed (both published). Period 2: 4 passed
    // (withheld), 6 failed (published), 2 unverified (never counted, so no
    // record at all for the closure).
    let held = |i: u64| match i {
        0..=6 => Some("passed".to_string()),
        7..=11 => Some("failed".to_string()),
        12..=15 => Some("passed".to_string()),
        16..=21 => Some("failed".to_string()),
        _ => None,
    };
    let d = kinds_definition(false, true).unwrap();
    let card = run(&d).card;
    let counts = period_counts(&d, &chain, &|_| Some("m1".to_string())).unwrap();
    let member = receipt_audit_counts(&d, &chain, &held).unwrap();
    assert_eq!(member["check"], json!("receipt_audit"));
    assert_eq!(member["signed_by"], json!("requesting_node"));
    let octets = artifact_with_members(
        &d,
        &card,
        counts.clone(),
        vec![(&RECEIPT_AUDIT, member.clone())],
        Some(true),
        ANCHOR,
        STREAM,
        24,
    )
    .unwrap();
    let checked = check_artifact(&d, &parsed(&octets), &chain, ANCHOR, STREAM).unwrap();
    let cells: Vec<Vec<AuditCell>> = checked
        .audits
        .unwrap()
        .iter()
        .map(|p| {
            p.cells
                .iter()
                .map(|c| (c.result.clone(), c.model_hash.clone(), c.value.clone()))
                .collect()
        })
        .collect();
    let published = |r: &str, n: u64| (r.to_string(), None, Ok(n));
    let withheld = |r: &str| (r.to_string(), None, Err("below_floor".to_string()));
    assert_eq!(
        cells,
        vec![
            vec![published("passed", 7), published("failed", 5)],
            vec![withheld("passed"), published("failed", 6)],
        ]
    );
    // A cell has exactly the dimension, label, unit and value (or suppression).
    assert_eq!(
        member["periods"][1]["cells"][0],
        json!({"dimension": {"result": "passed"}, "label": "self_reported", "unit": "receipt_audits", "value": null, "suppressed": "below_floor"})
    );
    // /4 refuses an answer without witness_named, as /3 does.
    assert_eq!(
        artifact_with_members(
            &d,
            &card,
            counts,
            vec![(&RECEIPT_AUDIT, member)],
            None,
            ANCHOR,
            STREAM,
            24
        ),
        Err(Refusal::PolicyDeclined)
    );
}

type AuditCell = (String, Option<String>, Result<u64, String>);
