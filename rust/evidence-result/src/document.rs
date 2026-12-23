// SPDX-License-Identifier: BSD-3-Clause

//! The typed form of a Result document, for a producer. Build a
//! [`ResultDocument`], serialize it with [`ResultDocument::to_value`] (or any
//! `serde` serializer), and check it with [`crate::validate`]: the types hold
//! the document's shape, not its rules.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Serialize, Serializer};
use serde_json::Value;

/// A SHA-256 digest reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DigestRef {
    pub digest_alg: DigestAlg,
    /// 64 lowercase hex digits.
    pub digest: String,
}

impl DigestRef {
    pub fn sha256(digest: impl Into<String>) -> Self {
        DigestRef {
            digest_alg: DigestAlg::Sha256,
            digest: digest.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DigestAlg {
    #[serde(rename = "SHA-256")]
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    InclusionProof,
    Receipt,
}

/// An inclusion proof or receipt, by digest only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofRef {
    pub kind: ProofKind,
    pub digest_alg: DigestAlg,
    pub digest: String,
}

impl ProofRef {
    pub fn sha256(kind: ProofKind, digest: impl Into<String>) -> Self {
        ProofRef {
            kind,
            digest_alg: DigestAlg::Sha256,
            digest: digest.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Recomputed,
    Judged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Grade {
    SelfAttested,
    Witnessed,
    Countersigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Sufficiency {
    Satisfied,
    Gap,
    Insufficient,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Met,
    NotMet,
    NotEvaluable,
    OutOfScope,
}

/// The status of an `analysis` or `story` carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceStatus {
    Satisfied,
    Insufficient,
    NotFound,
    NotCommitted,
    Withheld,
    Contradicted,
    NotApplicable,
    Unknown,
}

/// The status of a `disclosure` carrier: [`EvidenceStatus`] without
/// `WITHHELD` and `NOT_COMMITTED` (section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisclosedStatus {
    Satisfied,
    Insufficient,
    NotFound,
    Contradicted,
    NotApplicable,
    Unknown,
}

/// A claim's carrier (section 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Presentation {
    Disclosure {
        status: DisclosedStatus,
        evidence: Vec<DigestRef>,
    },
    Analysis {
        status: EvidenceStatus,
        summary: String,
    },
    Story {
        status: EvidenceStatus,
        narrative: String,
    },
}

/// The half-open window `[start, end)`, RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Period {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StateOfRecord {
    A,
    B,
    #[serde(rename = "none")]
    Neither,
}

/// Counts over the six reconcile states; every one is stated, zero included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconcileTallies {
    pub matched: u64,
    pub a_only: u64,
    pub b_only: u64,
    pub conflicting: u64,
    pub insufficient: u64,
    pub unresolved: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileBody {
    pub join_key: String,
    pub peer: String,
    pub period: Period,
    pub tallies: ReconcileTallies,
    pub state_of_record: StateOfRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CloseState {
    Unilateral,
    Agreed,
    Contested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloseBody {
    pub period: Period,
    pub close_state: CloseState,
    pub close_ref: DigestRef,
    /// Required when `close_state` is `AGREED` or `CONTESTED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Required when `close_state` is `AGREED` or `CONTESTED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_close_ref: Option<DigestRef>,
}

/// A claim's type and, for reconcile and close, its body (section 4.1). A
/// requirement claim is written without a `type` member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClaimBody {
    #[default]
    Requirement,
    Reconcile {
        reconcile: ReconcileBody,
    },
    Close {
        close: CloseBody,
    },
    Calibration,
}

impl ClaimBody {
    fn is_requirement(&self) -> bool {
        matches!(self, ClaimBody::Requirement)
    }
}

/// Extension members (section 8a): names beginning `x-`, which every verifier
/// ignores.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Extensions(BTreeMap<String, Value>);

/// A name that does not begin `x-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionName(pub String);

impl fmt::Display for ExtensionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "extension member {:?} does not begin with x-", self.0)
    }
}

impl std::error::Error for ExtensionName {}

impl Extensions {
    pub fn insert(&mut self, name: impl Into<String>, value: Value) -> Result<(), ExtensionName> {
        let name = name.into();
        if !name.starts_with("x-") {
            return Err(ExtensionName(name));
        }
        self.0.insert(name, value);
        Ok(())
    }
}

impl Serialize for Extensions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One claim (section 1).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Claim {
    /// Unique within the Result.
    pub id: String,
    #[serde(flatten, skip_serializing_if = "ClaimBody::is_requirement")]
    pub body: ClaimBody,
    /// `<contract_id>@<version>`.
    pub contract_ref: String,
    pub requirement_ref: String,
    pub tier: Tier,
    pub grade: Grade,
    pub sufficiency: Sufficiency,
    pub verdict: Verdict,
    /// At least one.
    pub evidence: Vec<DigestRef>,
    pub proofs: Vec<ProofRef>,
    pub presentation: Presentation,
    /// The requirement's copied out_of_scope switch (section 4.2).
    #[serde(skip_serializing_if = "is_false")]
    pub out_of_scope_allowed: bool,
    /// `YYYY-MM-DD` (section 4.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applies_from: Option<String>,
    /// Section 4.4; display-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Section 4.5; display-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_bundle: Option<DigestRef>,
    #[serde(flatten)]
    pub extensions: Extensions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequirementRef {
    pub contract_ref: String,
    pub requirement_ref: String,
}

/// Section 3's counts, mandatory on every aggregate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub evaluated_population: u64,
    pub excluded_not_applicable: u64,
    pub unknown_count: u64,
    /// Stated exactly when a claim is later (section 4.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_yet_in_force: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirements_covered: Option<Vec<RequirementRef>>,
}

/// Claim ids grouped by verdict (section 3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Buckets {
    pub met: Vec<String>,
    pub not_met: Vec<String>,
    pub not_evaluable: Vec<String>,
    /// Present exactly when a claim carries `out_of_scope_allowed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_of_scope: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageKind {
    HolderSelected,
    StreamInterval,
    SourceAuthoritative,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageDeclaration {
    pub kind: CoverageKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Aggregate {
    pub coverage: Coverage,
    pub buckets: Buckets,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_declaration: Option<CoverageDeclaration>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum ViewVersion {
    #[default]
    #[serde(rename = "presentation/v1")]
    V1,
}

/// Presentation hints, never data (section 8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct View {
    pub spec_version: ViewVersion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_data_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// The dataset a population was selected by (section 7.3): both or neither.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dataset {
    pub plan_ref: DigestRef,
    pub dataset_ref: DigestRef,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum ResultVersion {
    #[default]
    #[serde(rename = "evidence-result-v0")]
    V0,
}

/// An Evidence Result document.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultDocument {
    pub result_version: ResultVersion,
    /// RFC 3339.
    pub generated_at: String,
    /// `YYYY-MM-DD` (section 4.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability_as_of: Option<String>,
    /// At least one.
    pub claims: Vec<Claim>,
    pub aggregate: Aggregate,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
    /// Section 7.1's `coverage-report/v0` (proposed), as JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_report: Option<Value>,
    #[serde(flatten)]
    pub dataset: Option<Dataset>,
    #[serde(flatten)]
    pub extensions: Extensions,
}

impl ResultDocument {
    /// The document as JSON, what [`crate::validate`] reads and a producer
    /// commits to.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("every map key is a string")
    }
}
