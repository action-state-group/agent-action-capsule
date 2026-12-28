// SPDX-License-Identifier: BSD-3-Clause
//! The log floor is 0.19.0 because below it one Bundle could get two verdicts by installed version.
//! The Bundle and the two signed checkpoints are those of
//! `go/bundle/checkpoint_encoding_test.go`.
#![cfg(feature = "bundle")]

use agent_action_capsule::bundle::verify_bundle;
use serde_json::Value;

#[test]
fn the_checkpoint_verdict_the_log_floor_fixes() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../ts/test/fixtures-checkpoint-encoding.json"
    ))
    .unwrap();
    for (claim, status) in [("first", "pass"), ("second", "fail")] {
        let mut bundle = fixture["bundle"].clone();
        bundle["checkpoint"]["cose"] = fixture[claim].clone();
        let result = verify_bundle(&bundle);
        assert_eq!(result.interval_coverage.status, status, "{claim}");
    }
}
