// SPDX-License-Identifier: BSD-3-Clause

package bundle

// The members the Bundle format fixes, read from the decoded objects by their
// exact names. The objects themselves go to digests and signing inputs
// unchanged, unknown members included. Each value is kept as carried; the
// reader of a member checks its type.

// member is one member of a decoded object.
type member struct {
	value   interface{}
	present bool
}

func memberOf(object map[string]interface{}, name string) member { //nolint:antislop // reads one named member of a decoded object; its other members are unknown to the caller
	value, present := object[name]
	return member{value, present}
}

// bundleObject is a Bundle as decoded. Each method reads its member when asked,
// so what a caller's key or signature callback changes is read as changed.
type bundleObject struct {
	raw map[string]interface{} //nolint:antislop // the Bundle as decoded: its digest covers every member but countersignatures, unknown ones included
}

// isV2 reports whether the Bundle states bundle_version "2" and the v2 kind.
func (b bundleObject) isV2() bool {
	return b.raw["bundle_version"] == "2" && b.raw["bundle_kind"] == bundleKind
}

func (b bundleObject) completeness() completenessMembers {
	return completenessOf(b.raw["completeness"])
}

func (b bundleObject) certificate() certificateMembers {
	return certificateOf(b.raw["completeness_certificate"])
}

func (b bundleObject) checkpoint() statedCheckpoint {
	return statedCheckpointOf(b.raw["checkpoint"])
}

// completenessMembers are the members of completeness.
type completenessMembers struct {
	object                           bool
	recordsMode, payloadsMode        interface{}
	closureDepth, missing, selection member
}

func completenessOf(v interface{}) completenessMembers {
	m, object := v.(map[string]interface{})
	return completenessMembers{
		object: object, recordsMode: m["records_mode"], payloadsMode: m["payloads_mode"],
		closureDepth: memberOf(m, "closure_depth"), missing: memberOf(m, "missing"), selection: memberOf(m, "selection"),
	}
}

// certificateMembers are the members of completeness_certificate. empty is true
// for an object with no member and for anything that is not an object.
type certificateMembers struct {
	object, empty                                                      bool
	rangeRoot, firstSeq, lastSeq, rangeProof, bodyDigests, memberships interface{}
	logID, nonRecordLeaves, leaf                                       member
}

func certificateOf(v interface{}) certificateMembers {
	m, object := v.(map[string]interface{})
	return certificateMembers{
		object: object, empty: len(m) == 0,
		rangeRoot: m["range_root"], firstSeq: m["first_seq"], lastSeq: m["last_seq"], rangeProof: m["range_proof"],
		bodyDigests: m["body_digests"], memberships: m["memberships"],
		logID: memberOf(m, "log_id"), nonRecordLeaves: memberOf(m, "non_record_leaves"), leaf: memberOf(m, "leaf"),
	}
}

// statedCheckpoint are the members of a stated checkpoint object: the signed
// COSE form and the JSON copies of its claims.
type statedCheckpoint struct {
	object                                                           bool
	logID, mmrSize, root, keyID, timestamp, prevSize, prevRoot, cose member
}

func statedCheckpointOf(v interface{}) statedCheckpoint {
	m, object := v.(map[string]interface{})
	return statedCheckpoint{
		object: object, logID: memberOf(m, "log_id"), mmrSize: memberOf(m, "mmr_size"), root: memberOf(m, "root"),
		keyID: memberOf(m, "key_id"), timestamp: memberOf(m, "timestamp"),
		prevSize: memberOf(m, "prev_size"), prevRoot: memberOf(m, "prev_root"), cose: memberOf(m, "cose"),
	}
}

// membershipMembers are one certificate.memberships entry: object when the entry
// is one, located when its log_coordinates is one.
type membershipMembers struct {
	object, located                       bool
	logID, seq, leafIndex, inclusionProof interface{}
}

func membershipOf(v interface{}) membershipMembers {
	m, object := v.(map[string]interface{})
	coordinates, located := m["log_coordinates"].(map[string]interface{})
	return membershipMembers{
		object: object, located: located,
		logID: coordinates["log_id"], seq: coordinates["seq"], leafIndex: coordinates["leaf_index"],
		inclusionProof: m["inclusion_proof"],
	}
}
