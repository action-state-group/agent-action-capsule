// SPDX-License-Identifier: BSD-3-Clause

//! The cross-element rules, as `go/evidenceresult/rules.go`: what the schema
//! cannot express over a schema-valid document.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use agent_action_capsule::canonical::{jcs, json_digest};
use num_bigint::BigUint;
use serde_json::{Map, Value};

use crate::dates::{calendar_date, utc_date};
use crate::{
    CheckedClaim, Close, Reconcile, Record, TYPE_CALIBRATION, TYPE_CLOSE, TYPE_REQUIREMENT,
};

static NULL: Value = Value::Null;

/// The member of an object; null when absent or `value` is no object.
fn get<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.get(name).unwrap_or(&NULL)
}

/// The string member of an object, or empty.
fn text(value: &Value, name: &str) -> String {
    get(value, name).as_str().unwrap_or_default().to_string()
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn member<'a>(doc: &'a Map<String, Value>, name: &str) -> &'a Value {
    doc.get(name).unwrap_or(&NULL)
}

/// Section 4: claim ids are unique within a Result (normative, not
/// schema-enforced).
pub(crate) fn read_claims(doc: &Map<String, Value>) -> (Vec<CheckedClaim>, Vec<String>) {
    let mut claims = Vec::new();
    let mut findings = Vec::new();
    let mut first: HashMap<String, usize> = HashMap::new();
    for (index, object) in items(member(doc, "claims")).iter().enumerate() {
        let digests = |refs: &Value| items(refs).iter().map(|r| text(r, "digest")).collect();
        let period = |body: &Value| {
            let period = get(body, "period");
            (text(period, "start"), text(period, "end"))
        };
        let presentation = get(object, "presentation");
        let close = object.get("close").map(|body| {
            let (period_start, period_end) = period(body);
            Close {
                state: text(body, "close_state"),
                close_ref: text(get(body, "close_ref"), "digest"),
                peer: text(body, "peer"),
                peer_ref: text(get(body, "peer_close_ref"), "digest"),
                period_start,
                period_end,
            }
        });
        let reconcile = object.get("reconcile").map(|body| {
            let (period_start, period_end) = period(body);
            // The schema admits any integer value (7, 7.0, 1e100), so a tally
            // is read exactly, never truncated to a machine word.
            let tallies = get(body, "tallies")
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(state, n)| Some((state.clone(), integer(n)?)))
                .collect();
            Reconcile {
                peer: text(body, "peer"),
                tallies,
                period_start,
                period_end,
            }
        });
        let claim = CheckedClaim {
            index,
            id: text(object, "id"),
            claim_type: get(object, "type")
                .as_str()
                .unwrap_or(TYPE_REQUIREMENT)
                .to_string(),
            contract_ref: text(object, "contract_ref"),
            requirement_ref: text(object, "requirement_ref"),
            sufficiency: text(object, "sufficiency"),
            verdict: text(object, "verdict"),
            applies_from: text(object, "applies_from"),
            in_force: true,
            out_of_scope_allowed: get(object, "out_of_scope_allowed") == &Value::Bool(true),
            reason: text(object, "reason"),
            subject_bundle: text(get(object, "subject_bundle"), "digest"),
            evidence: digests(get(object, "evidence")),
            carrier_evidence: if get(presentation, "kind") == "disclosure" {
                digests(get(presentation, "evidence"))
            } else {
                Vec::new()
            },
            close,
            reconcile,
        };
        match first.get(&claim.id) {
            Some(at) => findings.push(format!(
                "claims[{index}].id {:?} duplicates claims[{at}]; claim ids are unique within a Result",
                claim.id
            )),
            None => {
                first.insert(claim.id.clone(), index);
            }
        }
        claims.push(claim);
    }
    (claims, findings)
}

/// Sections 3, 4.2 and 4.3's rules over buckets, rows, counts and dates. Sets
/// each claim's `in_force`.
pub(crate) fn revision_findings(
    doc: &Map<String, Value>,
    claims: &mut [CheckedClaim],
) -> Vec<String> {
    let mut out = Vec::new();
    let aggregate = member(doc, "aggregate");
    let coverage = get(aggregate, "coverage");

    let mut later = BTreeSet::new();
    let dated = claims.iter().any(|c| !c.applies_from.is_empty());
    let stated_as_of = member(doc, "applicability_as_of").as_str();
    if dated || stated_as_of.is_some() {
        let generated_at = member(doc, "generated_at").as_str().unwrap_or_default();
        let Some(mut as_of) = utc_date(generated_at) else {
            return vec![format!(
                "generated_at {generated_at:?} is not an RFC 3339 date-time with an offset"
            )];
        };
        // The as-of date (section 4.3): applicability_as_of when present, no
        // later than the UTC date of generated_at.
        if let Some(stated) = stated_as_of {
            let Some(date) = calendar_date(stated) else {
                return vec![format!(
                    "applicability_as_of {stated:?} is not a calendar date"
                )];
            };
            if date > as_of {
                out.push(format!(
                    "applicability_as_of {stated} is after the UTC date of generated_at {generated_at}"
                ));
            }
            as_of = date;
        }
        for claim in claims.iter().filter(|c| !c.applies_from.is_empty()) {
            match calendar_date(&claim.applies_from) {
                None => out.push(format!(
                    "{}: applies_from {:?} is not a calendar date",
                    claim.id, claim.applies_from
                )),
                Some(applies) if applies > as_of => {
                    later.insert(claim.id.clone());
                }
                Some(_) => {}
            }
        }
    }
    for claim in claims.iter_mut() {
        claim.in_force = !later.contains(&claim.id);
    }

    // The bucket partition: every in-force claim in exactly the bucket of its
    // verdict, a later claim in none, and no entry naming no claim.
    let mut placed: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let buckets: BTreeMap<&String, &Value> = get(aggregate, "buckets")
        .as_object()
        .into_iter()
        .flatten()
        .collect();
    for (key, ids) in buckets {
        for id in items(ids) {
            placed
                .entry(id.as_str().unwrap_or_default())
                .or_default()
                .push(key);
        }
    }
    for claim in claims.iter() {
        let places = placed.remove(claim.id.as_str());
        let listed = places.is_some();
        let places = places.unwrap_or_default();
        let buckets = places.join(" ");
        if later.contains(&claim.id) {
            if listed {
                out.push(format!(
                    "{} is not yet in force but is in buckets [{buckets}]",
                    claim.id
                ));
            }
        } else if places != [claim.verdict.as_str()] {
            out.push(format!(
                "{} ({}) is in buckets [{buckets}]",
                claim.id, claim.verdict
            ));
        }
    }
    for id in placed.keys() {
        out.push(format!("buckets name {id:?}, which has no claim"));
    }

    // One value per requirement: its claims copy the same switch and date.
    let mut order: Vec<(&str, &str)> = Vec::new();
    let mut rows: HashMap<(&str, &str), Vec<&CheckedClaim>> = HashMap::new();
    for claim in claims.iter() {
        let key = (claim.contract_ref.as_str(), claim.requirement_ref.as_str());
        let row = rows.entry(key).or_default();
        if row.is_empty() {
            order.push(key);
        }
        row.push(claim);
    }
    for key in &order {
        let members = &rows[key];
        let first = members[0];
        if members
            .iter()
            .any(|c| c.out_of_scope_allowed != first.out_of_scope_allowed)
        {
            out.push(format!(
                "{} {}: its claims disagree on out_of_scope_allowed",
                key.0, key.1
            ));
        }
        if members.iter().any(|c| c.applies_from != first.applies_from) {
            out.push(format!(
                "{} {}: its claims disagree on applies_from",
                key.0, key.1
            ));
        }
    }

    let in_force = claims.iter().filter(|c| c.in_force).count();
    let unknown = claims
        .iter()
        .filter(|c| c.in_force && c.sufficiency == "UNKNOWN")
        .count();
    let population = get(coverage, "evaluated_population");
    if !equals(population, in_force) {
        out.push(format!(
            "evaluated_population {}, but {in_force} in-force claim(s)",
            display(population)
        ));
    }
    let unknown_count = get(coverage, "unknown_count");
    if !equals(unknown_count, unknown) {
        out.push(format!(
            "unknown_count {}, but {unknown} in-force UNKNOWN claim(s)",
            display(unknown_count)
        ));
    }
    let stated = coverage.get("not_yet_in_force");
    if !later.is_empty() && !equals(stated.unwrap_or(&NULL), later.len()) {
        out.push(format!(
            "not_yet_in_force {}, but {} later claim(s)",
            display(stated.unwrap_or(&NULL)),
            later.len()
        ));
    }
    if later.is_empty() && stated.is_some() {
        out.push("not_yet_in_force is present, but no claim is later".to_string());
    }

    // Section 3's requirements_covered: every claimed requirement listed, and
    // the listed ones no claim cites at most excluded_not_applicable.
    if let Some(covered) = get(coverage, "requirements_covered").as_array() {
        let listed: BTreeSet<(String, String)> = covered
            .iter()
            .map(|r| (text(r, "contract_ref"), text(r, "requirement_ref")))
            .collect();
        let mut missing: Vec<String> = order
            .iter()
            .filter(|(contract, requirement)| {
                !listed.contains(&(contract.to_string(), requirement.to_string()))
            })
            .map(|(contract, requirement)| {
                format!("{contract} {requirement}: a claim cites it, but requirements_covered does not list it")
            })
            .collect();
        missing.sort();
        out.extend(missing);
        let unclaimed = listed
            .iter()
            .filter(|(c, r)| !rows.contains_key(&(c.as_str(), r.as_str())))
            .count();
        let excluded = get(coverage, "excluded_not_applicable");
        if integer(excluded).is_none_or(|n| BigUint::from(unclaimed) > n) {
            out.push(format!(
                "requirements_covered lists {unclaimed} requirement(s) no claim cites, but excluded_not_applicable is {}",
                display(excluded)
            ));
        }
    }
    out
}

/// Section 7.1's rules over a `coverage_report`.
pub(crate) fn coverage_findings(doc: &Map<String, Value>) -> Vec<String> {
    let Some(report) = doc.get("coverage_report").filter(|r| r.is_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let claims: HashMap<String, &Value> = items(member(doc, "claims"))
        .iter()
        .map(|claim| (text(claim, "id"), claim))
        .collect();
    let rows = items(get(report, "requirements"));
    let (mut satisfied, mut with_gaps, mut gaps, mut without_remedy) = (0, 0, 0, 0);
    for row in rows {
        let requirement = text(row, "requirement_ref");
        for id in items(get(row, "claim_ids")) {
            let name = id.as_str().unwrap_or_default();
            match claims.get(name) {
                None => out.push(format!(
                    "{requirement}: claim_ids names {name:?}, which has no claim"
                )),
                Some(claim)
                    if get(claim, "requirement_ref") != requirement.as_str()
                        || get(claim, "contract_ref") != get(report, "contract_ref") =>
                {
                    out.push(format!(
                        "{requirement}: claim {name:?} is for another requirement or contract"
                    ));
                }
                Some(_) => {}
            }
        }
        let mut distinct = BTreeSet::new();
        for source in items(get(row, "sources")) {
            let name = display(get(source, "source"));
            let evidence = items(get(source, "evidence"));
            let parts = [
                get(source, "contemporaneous_count"),
                get(source, "backfilled_count"),
            ];
            let count = get(source, "record_count");
            if integer(count).is_none() || integer(count) != sum(&parts) {
                out.push(format!(
                    "{requirement}/{name}: contemporaneous + backfilled != record_count"
                ));
            }
            if !equals(count, evidence.len()) {
                out.push(format!(
                    "{requirement}/{name}: evidence digests != record_count"
                ));
            }
            distinct.extend(evidence.iter().map(|d| text(d, "digest")));
        }
        let independence = get(row, "independence");
        let independent = get(independence, "independent_producers");
        let required = get(independence, "required_producers");
        let reached = matches!(
            (integer(independent), integer(required)),
            (Some(have), Some(need)) if have >= need
        );
        let counted: BigUint = [
            "independent_producers",
            "correlated_records",
            "unattributed_records",
        ]
        .iter()
        .filter_map(|name| integer(get(independence, name)))
        .sum();
        if counted != BigUint::from(distinct.len()) {
            out.push(format!(
                "{requirement}: independent_producers + correlated_records + unattributed_records != {} distinct records",
                distinct.len()
            ));
        }
        let basis = get(independence, "producer_basis");
        if (basis == "none") != equals(independent, 0) {
            out.push(format!(
                "{requirement}: producer_basis {} disagrees with independent_producers",
                display(basis)
            ));
        }
        let met = get(independence, "met") == &Value::Bool(true);
        if met != reached {
            out.push(format!(
                "{requirement}: independence.met is {met} but {} producer(s) against {} required -- records from one producer correlate, they do not corroborate",
                display(independent),
                display(required)
            ));
        }
        if get(row, "status") == "SATISFIED" {
            satisfied += 1;
        }
        let row_gaps = items(get(row, "gaps"));
        if !row_gaps.is_empty() {
            with_gaps += 1;
        }
        gaps += row_gaps.len();
        without_remedy += row_gaps
            .iter()
            .filter(|gap| get(gap, "remedy").is_null())
            .count();
    }
    let expected = BTreeMap::from([
        ("requirements", rows.len()),
        ("satisfied", satisfied),
        ("with_gaps", with_gaps),
        ("gaps", gaps),
        ("gaps_without_remedy", without_remedy),
    ]);
    let summary = get(report, "summary");
    let recomputes = summary
        .as_object()
        .is_some_and(|s| s.len() == expected.len())
        && expected
            .iter()
            .all(|(key, want)| equals(get(summary, key), *want));
    if !recomputes {
        let expected: Vec<String> = expected.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        out.push(format!(
            "summary {} does not recompute; expected map[{}]",
            display(summary),
            expected.join(" ")
        ));
    }
    out
}

/// The records a Result is checked against, keyed by the digest they are
/// cited by, with each digest once in the order first supplied.
pub(crate) struct RecordIndex<'a> {
    by_digest: HashMap<&'a str, &'a Record>,
    order: Vec<&'a str>,
}

/// Keys each record the bundle carries directly by its JSON digest (section
/// 4.1, the reference checkers' input); a record that cannot be digested is a
/// finding.
pub(crate) fn direct_records(records: &[Value]) -> (Vec<Record>, Vec<String>) {
    let mut out = Vec::with_capacity(records.len());
    let mut findings = Vec::new();
    for (i, record) in records.iter().enumerate() {
        match json_digest(record) {
            Ok(digest) => out.push(Record::disclosed(digest, record.clone())),
            Err(e) => findings.push(format!("records[{i}] cannot be digested: {e}")),
        }
    }
    (out, findings)
}

/// A digest supplied twice is one record when both entries agree; entries that
/// disagree (two payloads, or one withheld and one disclosed) are a finding,
/// never resolved by order, since keeping either could drop a disclosed
/// rebuttal or summary.
pub(crate) fn index_records(records: &[Record]) -> (RecordIndex<'_>, Vec<String>) {
    let mut index = RecordIndex {
        by_digest: HashMap::new(),
        order: Vec::new(),
    };
    let mut out = Vec::new();
    let mut first: HashMap<&str, usize> = HashMap::new();
    for (i, record) in records.iter().enumerate() {
        let digest = record.digest.as_str();
        if record.withheld && !record.payload.is_null() {
            out.push(format!(
                "records[{i}] ({}...) is marked withheld but carries a payload",
                prefix(digest)
            ));
            continue;
        }
        let Some(seen) = index.by_digest.get(digest) else {
            index.by_digest.insert(digest, record);
            index.order.push(digest);
            first.insert(digest, i);
            continue;
        };
        if seen.withheld != record.withheld || !json_equal(&seen.payload, &record.payload) {
            out.push(format!(
                "records[{}] and records[{i}] are both cited as {}... but disagree on its payload",
                first[digest],
                prefix(digest)
            ));
        }
    }
    (index, out)
}

/// The link types that make a Close's state (section 4.1).
const LINK_ACKNOWLEDGES: &str = "acknowledges";
const LINK_REBUTS: &str = "rebuts";

/// The record-header member naming the store a record was committed in; the
/// counterparty rule keys on it.
const COUNTERPARTY_FIELD: &str = "book_id";

/// Section 4.1: every reconcile claim's sufficiency is the one its tallies
/// give: INSUFFICIENT > 0 is GAP, else UNRESOLVED > 0 is UNKNOWN, else
/// SATISFIED. A later claim (section 4.3) is held to its tallies too.
pub(crate) fn reconcile_findings(claims: &[CheckedClaim]) -> Vec<String> {
    let mut out = Vec::new();
    for claim in claims {
        let Some(body) = &claim.reconcile else {
            continue;
        };
        let positive = |state: &str| {
            body.tallies
                .get(state)
                .is_some_and(|n| *n > BigUint::default())
        };
        let derived = if positive("insufficient") {
            "GAP"
        } else if positive("unresolved") {
            "UNKNOWN"
        } else {
            "SATISFIED"
        };
        if claim.sufficiency != derived {
            out.push(format!(
                "claims[{}].sufficiency is asserted {} but the claim's tallies give {derived}",
                claim.index, claim.sufficiency
            ));
        }
    }
    out
}

/// Every close claim's state recomputed from the inbound links at the Close
/// it cites. Any counterparty `rebuts` link reads CONTESTED, else any
/// counterparty `acknowledges` link AGREED, else UNILATERAL. A link counts
/// only from a record whose `book_id` is present, differs from the Close's,
/// and equals the claim's named peer; a Close with no `book_id` accepts no
/// linker.
pub(crate) fn close_findings(
    doc: &Map<String, Value>,
    claims: &[CheckedClaim],
    records: &RecordIndex<'_>,
) -> Vec<String> {
    let mut out = Vec::new();
    for claim in claims.iter().filter(|c| c.claim_type == TYPE_CLOSE) {
        let Some(c) = &claim.close else { continue };
        let body = items(member(doc, "claims"))
            .get(claim.index)
            .map_or(&NULL, |object| get(object, "close"));
        let at = claim.index;

        for (field, digest) in [("close_ref", &c.close_ref), ("peer_close_ref", &c.peer_ref)] {
            if !digest.is_empty() && !claim.evidence.contains(digest) {
                out.push(format!(
                    "claims[{at}].close.{field} ({}...) does not resolve inside the claim's evidence[]",
                    prefix(digest)
                ));
            }
        }
        let Some(cited) = records.by_digest.get(c.close_ref.as_str()) else {
            out.push(format!(
                "claims[{at}].close.close_ref names no record among the records supplied; its state cannot be recomputed"
            ));
            continue;
        };
        if cited.withheld {
            out.push(format!(
                "claims[{at}].close.close_ref names a record whose payload is withheld; its state cannot be recomputed"
            ));
            continue;
        }

        let close_book = get(&cited.payload, COUNTERPARTY_FIELD);
        let mut linking: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for digest in &records.order {
            let record = &records.by_digest[digest].payload;
            let book = get(record, COUNTERPARTY_FIELD);
            let counterparty = !close_book.is_null()
                && !book.is_null()
                && !json_equal(book, close_book)
                && json_equal(book, get(body, "peer"));
            if !counterparty {
                continue;
            }
            for link in items(get(record, "links")) {
                let kind = get(link, "type").as_str().unwrap_or_default();
                if get(link, "target") != c.close_ref.as_str()
                    || (kind != LINK_ACKNOWLEDGES && kind != LINK_REBUTS)
                {
                    continue;
                }
                linking.entry(digest).or_default().insert(kind);
            }
        }
        let linked = |kind| linking.values().any(|kinds| kinds.contains(kind));
        let derived = if linked(LINK_REBUTS) {
            "CONTESTED"
        } else if linked(LINK_ACKNOWLEDGES) {
            "AGREED"
        } else {
            "UNILATERAL"
        };
        if derived != c.state {
            out.push(format!(
                "claims[{at}].close.close_state is asserted {} but the cited Close's counterparty links read {derived}",
                c.state
            ));
            continue;
        }
        if derived == "CONTESTED" && claim.verdict == "met" {
            out.push(format!(
                "claims[{at}] is CONTESTED by the cited Close's inbound links but carries verdict `met` -- a contested Close never counts as met"
            ));
        }
        if derived != "UNILATERAL" {
            let wanted = if derived == "CONTESTED" {
                LINK_REBUTS
            } else {
                LINK_ACKNOWLEDGES
            };
            let carries = linking
                .get(c.peer_ref.as_str())
                .is_some_and(|kinds| kinds.contains(wanted));
            if !carries {
                out.push(format!(
                    "claims[{at}].close.peer_close_ref is not the digest of a counterparty record carrying the `{wanted}` link that makes this Close {derived}"
                ));
            }
        }
    }
    out
}

/// The record versions a calibration claim cites (section 4.1).
const CALIBRATION_SUMMARY: &str = "calibration-summary/v1";
const HUMAN_RATING: &str = "human-rating/v1";

/// Every calibration claim's `evidence[]` cites exactly one
/// `calibration-summary/v1` record and otherwise only `human-rating/v1`
/// records, each read by its `record_version`. A digest cited twice is one
/// citation; a withheld record is checked only for its presence.
pub(crate) fn calibration_findings(
    claims: &[CheckedClaim],
    records: &RecordIndex<'_>,
) -> Vec<String> {
    let mut out = Vec::new();
    for claim in claims.iter().filter(|c| c.claim_type == TYPE_CALIBRATION) {
        let at = claim.index;
        let mut seen = BTreeSet::new();
        let mut summaries = 0;
        for digest in claim.evidence.iter().filter(|d| seen.insert(d.as_str())) {
            let Some(record) = records.by_digest.get(digest.as_str()) else {
                out.push(format!(
                    "claims[{at}] cites {}..., which names no record among the records supplied; its kind cannot be read",
                    prefix(digest)
                ));
                continue;
            };
            if record.withheld {
                continue;
            }
            let kind = get(&record.payload, "record_version");
            if kind == CALIBRATION_SUMMARY {
                summaries += 1;
            } else if kind != HUMAN_RATING {
                out.push(format!(
                    "claims[{at}] cites {}..., a record of kind {}; a calibration claim cites only {CALIBRATION_SUMMARY} and {HUMAN_RATING} records",
                    prefix(digest),
                    display(kind)
                ));
            }
        }
        if summaries != 1 {
            out.push(format!(
                "claims[{at}] cites {summaries} {CALIBRATION_SUMMARY} record(s); a calibration claim cites exactly one"
            ));
        }
    }
    out
}

/// The first 12 characters of a digest.
fn prefix(digest: &str) -> &str {
    digest
        .char_indices()
        .nth(12)
        .map_or(digest, |(end, _)| &digest[..end])
}

/// Compares two JSON values by their canonical form; one that has none (a
/// float, an unsafe integer) equals nothing.
fn json_equal(a: &Value, b: &Value) -> bool {
    if a.is_null() || b.is_null() {
        return a.is_null() && b.is_null();
    }
    matches!((jcs(a), jcs(b)), (Ok(x), Ok(y)) if x == y)
}

/// A non-negative JSON integer, read exactly and compared by value, as the
/// Python reference compares counts: 3, 3.0 and 3e0 are the same count.
/// Every count these rules read is one in a schema-valid document. An exponent
/// past a million reads as no number, about where Go's `big.Rat` stops.
fn integer(value: &Value) -> Option<BigUint> {
    const MAX_EXPONENT: i64 = 1_000_000;
    let Value::Number(n) = value else { return None };
    let text = n.to_string();
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.as_str()),
    };
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (text, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_end_matches('0');
    // Zero is zero under any exponent, as Go reads it.
    if significant.is_empty() {
        return Some(BigUint::ZERO);
    }
    // The bound is on the exponent once the fraction is taken into it, as Go
    // applies it: 0.1e1000001 is 1e1000000.
    let adjusted = exponent.checked_sub(fraction.len() as i64)?;
    if !(-MAX_EXPONENT..=MAX_EXPONENT).contains(&adjusted) {
        return None;
    }
    let trailing = (digits.len() - significant.len()) as i64;
    let scale = u32::try_from(exponent - fraction.len() as i64 + trailing).ok()?;
    if negative {
        return None;
    }
    let value = BigUint::parse_bytes(significant.as_bytes(), 10)?;
    Some(value * BigUint::from(10u8).pow(scale))
}

fn equals(value: &Value, want: usize) -> bool {
    integer(value) == Some(BigUint::from(want))
}

fn sum(parts: &[&Value]) -> Option<BigUint> {
    parts.iter().map(|part| integer(part)).sum()
}

/// A JSON value in a finding, spelled as Go's `%v` spells the decoded value,
/// so both gates word a finding alike.
fn display(value: &Value) -> String {
    match value {
        Value::Null => "<nil>".to_string(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(display).collect();
            format!("[{}]", items.join(" "))
        }
        Value::Object(members) => {
            let sorted: BTreeMap<&String, &Value> = members.iter().collect();
            let members: Vec<String> = sorted
                .iter()
                .map(|(k, v)| format!("{k}:{}", display(v)))
                .collect();
            format!("map[{}]", members.join(" "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_zero_under_any_exponent() {
        let value: Value = serde_json::from_str("0e1000001").unwrap();
        assert_eq!(integer(&value), Some(BigUint::ZERO));
    }

    #[test]
    fn the_exponent_bound_applies_after_the_fraction() {
        let read = |text: &str| integer(&serde_json::from_str(text).unwrap());
        assert!(read("0.1e1000001").is_some());
        assert!(read("1e1000001").is_none());
    }

    fn read(text: &str) -> Option<BigUint> {
        integer(&serde_json::from_str(text).expect("a number"))
    }

    #[test]
    fn integers_are_read_by_value() {
        for (text, want) in [
            ("0", "0"),
            ("-0", "0"),
            ("3", "3"),
            ("3.0", "3"),
            ("3e0", "3"),
            ("300e-2", "3"),
            ("0.3E1", "3"),
            ("9223372036854775808", "9223372036854775808"),
            ("1e30", "1000000000000000000000000000000"),
        ] {
            let got = read(text).map(|n| n.to_string());
            assert_eq!(got.as_deref(), Some(want), "{text}");
        }
        for text in ["3.5", "1e-1", "-1", "1e1000001"] {
            assert_eq!(read(text), None, "{text}");
        }
    }
}
