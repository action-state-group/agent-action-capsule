// SPDX-License-Identifier: BSD-3-Clause

package disclosure

import "regexp"

// CommitmentSaltedPair is the commitment mark of a digest taken over a
// {"salt", "value"} pair (registry section 10, commitment marks).
const CommitmentSaltedPair = "salted-pair/1"

var saltRE = regexp.MustCompile(`^(?:[0-9a-f]{2}){16,}$`)

// Marked reports whether the capsule carries a commitment mark for member.
func Marked(capsule interface{}, member string) bool {
	_, marked := commitmentMark(capsule, member)
	return marked
}

// The mark is the member as encoding/json.Unmarshal left it: any JSON value,
// so a mark that is not a string still counts as present and unknown.
func commitmentMark(capsule interface{}, member string) (interface{}, bool) {
	current, _ := capsule.(map[string]interface{})
	attestation, _ := current["model_attestation"].(map[string]interface{})
	compute, _ := attestation["compute_attestation"].(map[string]interface{})
	mark, marked := compute[member+"_commitment"]
	return mark, marked
}

// CommitmentFinding is what a commitment mark refuses before any digest is
// computed: Unchecked for a mark this reader does not know, Mismatch for a
// marked member disclosed as anything but a pair, "" otherwise.
func CommitmentFinding(capsule interface{}, member string, value interface{}) string {
	mark, marked := commitmentMark(capsule, member)
	switch {
	case !marked:
		return ""
	case mark != CommitmentSaltedPair:
		return Unchecked
	case !saltedPair(value):
		return Mismatch
	}
	return ""
}

func saltedPair(value interface{}) bool {
	pair, ok := value.(map[string]interface{})
	if !ok || len(pair) != 2 {
		return false
	}
	salt, ok := pair["salt"].(string)
	_, hasValue := pair["value"]
	return ok && hasValue && saltRE.MatchString(salt)
}
