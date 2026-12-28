// SPDX-License-Identifier: BSD-3-Clause

//! The typed document against the vectors it must be able to write.

mod support;

use evidence_result::document::*;
use evidence_result::{validate, BigUint};
use serde_json::json;
use support::load;

fn digest(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn claim(id: &str, body: ClaimBody) -> Claim {
    Claim {
        id: id.to_string(),
        body,
        contract_ref: "ec:example-org@1".to_string(),
        requirement_ref: format!("req-{id}"),
        tier: Tier::Recomputed,
        grade: Grade::SelfAttested,
        sufficiency: Sufficiency::Satisfied,
        verdict: Verdict::Met,
        evidence: vec![DigestRef::sha256(digest('a'))],
        proofs: vec![ProofRef::sha256(ProofKind::Receipt, digest('b'))],
        presentation: Presentation::Disclosure {
            status: DisclosedStatus::Satisfied,
            evidence: vec![DigestRef::sha256(digest('a'))],
        },
        out_of_scope_allowed: false,
        applies_from: None,
        reason: None,
        subject_bundle: None,
        extensions: Extensions::default(),
    }
}

fn document(claims: Vec<Claim>) -> ResultDocument {
    let met = claims.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
    ResultDocument {
        result_version: ResultVersion::V0,
        generated_at: "2026-09-22T00:00:00Z".to_string(),
        applicability_as_of: None,
        aggregate: Aggregate {
            coverage: Coverage {
                evaluated_population: met.len() as u64,
                ..Coverage::default()
            },
            buckets: Buckets {
                met,
                ..Buckets::default()
            },
            coverage_declaration: None,
        },
        claims,
        view: None,
        coverage_report: None,
        dataset: None,
        extensions: Extensions::default(),
    }
}

#[test]
fn every_member_a_producer_sets_validates() {
    let period = Period {
        start: "2026-09-01T00:00:00Z".to_string(),
        end: "2026-10-01T00:00:00Z".to_string(),
    };
    let mut requirement = claim("claim-1", ClaimBody::Requirement);
    requirement.reason = Some("a_reason".to_string());
    requirement.applies_from = Some("2026-01-01".to_string());
    requirement.out_of_scope_allowed = true;
    requirement.subject_bundle = Some(DigestRef::sha256(digest('c')));
    requirement
        .extensions
        .insert("x-note", json!({"n": 1.5}))
        .expect("an x- name");
    let reconcile = claim(
        "claim-2",
        ClaimBody::Reconcile {
            reconcile: ReconcileBody {
                join_key: "exchange_id".to_string(),
                peer: "example-org-sor".to_string(),
                period: period.clone(),
                tallies: ReconcileTallies {
                    matched: 408,
                    ..ReconcileTallies::default()
                },
                state_of_record: StateOfRecord::Neither,
            },
        },
    );
    let record = json!({"book_id": "example-org"});
    let close_digest = agent_action_capsule::canonical::json_digest(&record).expect("digestible");
    let mut close = claim(
        "claim-3",
        ClaimBody::Close {
            close: CloseBody {
                period,
                close_state: CloseState::Unilateral,
                close_ref: DigestRef::sha256(close_digest.clone()),
                peer: None,
                peer_close_ref: None,
            },
        },
    );
    close.evidence = vec![DigestRef::sha256(close_digest)];
    let mut doc = document(vec![requirement, reconcile, close]);
    doc.applicability_as_of = Some("2026-09-22".to_string());
    doc.aggregate.buckets.out_of_scope = Some(Vec::new());
    doc.aggregate.coverage.requirements_covered = Some(
        doc.claims
            .iter()
            .map(|c| RequirementRef {
                contract_ref: c.contract_ref.clone(),
                requirement_ref: c.requirement_ref.clone(),
            })
            .collect(),
    );
    doc.aggregate.coverage_declaration = Some(CoverageDeclaration {
        kind: CoverageKind::HolderSelected,
    });
    doc.view = Some(View {
        title: Some("A title".to_string()),
        ..View::default()
    });
    doc.dataset = Some(Dataset {
        plan_ref: DigestRef::sha256(digest('d')),
        dataset_ref: DigestRef::sha256(digest('e')),
    });
    doc.extensions
        .insert("x-producer", json!("example-org"))
        .expect("an x- name");

    let value = doc.to_value();
    assert!(value["claims"][0].get("type").is_none());
    assert_eq!(value["claims"][1]["type"], "reconcile");
    let claims = validate(&value, &[record]).expect("validates");
    assert_eq!(claims.len(), 3);
    assert_eq!(
        claims[1].reconcile.as_ref().expect("a body").tallies["matched"],
        BigUint::from(408u32)
    );
}

/// The typed form writes the claims vector exactly.
#[test]
fn a_vector_is_written_exactly() {
    let (vector, _) = load("pos-example-org-claims-result");
    let refs = |digest: &str| vec![DigestRef::sha256(digest)];
    let claims = [
        (
            "claim-1",
            Tier::Recomputed,
            Grade::Witnessed,
            Sufficiency::Satisfied,
            Verdict::Met,
            "087f64cf513c5007850428f20b7cd483877c46d549e28972ffcff465492ecd14",
            ProofRef::sha256(
                ProofKind::InclusionProof,
                "5c6575f42edc922190df6f50077e10911611995aa53655826987e3ab081017f9",
            ),
        ),
        (
            "claim-2",
            Tier::Judged,
            Grade::SelfAttested,
            Sufficiency::Satisfied,
            Verdict::NotMet,
            "cfd3f745cc8da13cfb750bafd6cbaf23413ee80eb8258f5b1e86115d04999b2c",
            ProofRef::sha256(
                ProofKind::Receipt,
                "19d9408c32f6f2f08ff932c7c445ff935eba93f248a807864efde7390acc34ac",
            ),
        ),
        (
            "claim-3",
            Tier::Recomputed,
            Grade::Countersigned,
            Sufficiency::Gap,
            Verdict::NotEvaluable,
            "d405f27ff65be6899ae4746d3bfac30242cb6efdaaf61516e49ba479e8a62fe2",
            ProofRef::sha256(
                ProofKind::InclusionProof,
                "1f7c7b00c4cada364ff9f8288748c35f139096fd8a3e372269ed5025db366ad8",
            ),
        ),
    ]
    .map(|(id, tier, grade, sufficiency, verdict, evidence, proof)| {
        let mut claim = claim(id, ClaimBody::Requirement);
        claim.contract_ref = "ec:example-org-claims-eval:2026-09-22@1".to_string();
        claim.tier = tier;
        claim.grade = grade;
        claim.sufficiency = sufficiency;
        claim.verdict = verdict;
        claim.evidence = refs(evidence);
        claim.proofs = vec![proof];
        claim.presentation = if id == "claim-3" {
            Presentation::Analysis {
                status: EvidenceStatus::Withheld,
                summary: "EXAMPLE-ORG counterparty confirmed the evidence exists but declined disclosure under its own policy; adjudicator could not verify the underlying content.".to_string(),
            }
        } else {
            Presentation::Disclosure {
                status: DisclosedStatus::Satisfied,
                evidence: refs(evidence),
            }
        };
        claim
    });
    let mut doc = document(claims.to_vec());
    doc.aggregate.coverage.excluded_not_applicable = 1;
    doc.aggregate.buckets = Buckets {
        met: vec!["claim-1".to_string()],
        not_met: vec!["claim-2".to_string()],
        not_evaluable: vec!["claim-3".to_string()],
        out_of_scope: None,
    };
    doc.view = Some(View {
        producer_name: Some("EXAMPLE-ORG".to_string()),
        title: Some("EXAMPLE-ORG Claims Result -- Round 0".to_string()),
        ..View::default()
    });
    assert_eq!(doc.to_value(), vector);
}

#[test]
fn extension_names_begin_x() {
    let mut extensions = Extensions::default();
    assert!(extensions.insert("claims", json!([])).is_err());
    assert!(extensions.insert("X-upper", json!(1)).is_err());
}

/// A Result, unlike a Capsule, is read with the last of two members that have
/// one name, as Go and TypeScript read it.
#[test]
fn a_repeated_member_name_keeps_the_last_value() {
    let read = evidence_result::decode(br#"{"claims":[],"claims":[1]}"#).expect("decodes");
    assert_eq!(read, json!({"claims": [1]}));
}
