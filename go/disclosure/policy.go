// SPDX-License-Identifier: BSD-3-Clause
package disclosure

import (
	"fmt"
	"sort"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/registries"
)

// Disclosure policy file refusal codes, shared with the Python and TypeScript
// entry points. The policy file is non-normative tooling: it adds no member or
// vocabulary to the Disclosure Envelope profile and only chooses among its
// disclosure-eligible members. A recipient id is a label the producer chooses,
// not an identity; the file binds no id to a key or an organization.
const (
	// PolicyMalformed: the policy text is not a valid policy file. A repeated
	// object name (a recipient named twice is ambiguous) is refused with it.
	PolicyMalformed = "policy_malformed"
	// PolicyRecipientRequired: no recipient was named.
	PolicyRecipientRequired = "policy_recipient_required"
	// PolicyUnknownRecipient: the recipient is not named exactly by the policy.
	PolicyUnknownRecipient = "policy_unknown_recipient"
	// PolicyMemberNotInRecord: the recipient is allowed a member the record
	// does not hold.
	PolicyMemberNotInRecord = "policy_member_not_in_record"
)

// PolicyFormatVersion is the only policy file format version.
const PolicyFormatVersion = "1"

// ParsePolicy validates a policy file's text and returns each recipient's
// member list. The text is one UTF-8 string. A byte order mark, a lone
// surrogate, a repeated object name, over-deep nesting, an unknown key, an
// unsupported format_version, and a repeated or non-eligible member name all
// refuse the whole policy, so a policy is never read partially.
func ParsePolicy(policyText string) (map[string][]string, error) {
	value, err := evidencerequest.DecodeJSON([]byte(policyText))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", PolicyMalformed, err)
	}
	top, ok := value.(map[string]any)
	if !ok || len(top) != 2 || top["format_version"] == nil || top["recipients"] == nil {
		return nil, malformed("the policy must be an object with exactly format_version and recipients")
	}
	if version, _ := top["format_version"].(string); version != PolicyFormatVersion {
		return nil, malformed("unsupported format_version")
	}
	recipients, ok := top["recipients"].(map[string]any)
	if !ok || len(recipients) == 0 {
		return nil, malformed("recipients must be a non-empty object")
	}
	result := make(map[string][]string, len(recipients))
	// Sorted, so the first refusal is the same in every language.
	names := make([]string, 0, len(recipients))
	for recipient := range recipients {
		names = append(names, recipient)
	}
	sort.Strings(names)
	for _, recipient := range names {
		raw := recipients[recipient]
		if recipient == "" {
			return nil, malformed("a recipient id must not be empty")
		}
		entry, ok := raw.(map[string]any)
		if !ok || len(entry) != 1 || entry["disclose"] == nil {
			return nil, malformed(fmt.Sprintf("recipient %q must be an object with exactly disclose", recipient))
		}
		list, ok := entry["disclose"].([]any)
		if !ok {
			return nil, malformed(fmt.Sprintf("disclose for %q must be a list of member names", recipient))
		}
		seen := make(map[string]bool, len(list))
		members := make([]string, 0, len(list))
		for _, item := range list {
			member, ok := item.(string)
			if !ok {
				return nil, malformed(fmt.Sprintf("disclose for %q must be a list of member names", recipient))
			}
			if seen[member] {
				return nil, malformed(fmt.Sprintf("disclose for %q repeats a member", recipient))
			}
			seen[member] = true
			members = append(members, member)
		}
		for _, member := range members {
			if _, eligible := registries.DisclosureEligibleFields[member]; !eligible {
				return nil, fmt.Errorf("%s: %s", Ineligible, member)
			}
		}
		result[recipient] = members
	}
	return result, nil
}

func malformed(detail string) error { return fmt.Errorf("%s: %s", PolicyMalformed, detail) }

// BuildFromPolicy builds the one Disclosure Envelope the policy allows
// recipient. record maps a member name to the preimage the producer holds;
// only the members the policy lists for recipient are copied from it (default
// deny). The call is refused, with a nil envelope, when the policy is
// malformed or ambiguous, the recipient is empty or not named exactly, or a
// listed member is missing from record (never a quiet drop: the recipient
// would get less than the policy promises). Build still runs DE-1 through
// DE-3 on the selected members.
func BuildFromPolicy(capsule map[string]interface{}, record map[string]interface{}, policyText string, recipient string) (map[string]interface{}, error) {
	policy, err := ParsePolicy(policyText)
	if err != nil {
		return nil, err
	}
	if recipient == "" {
		return nil, fmt.Errorf("%s: name one recipient", PolicyRecipientRequired)
	}
	members, named := policy[recipient]
	if !named {
		return nil, fmt.Errorf("%s: %s", PolicyUnknownRecipient, recipient)
	}
	sort.Strings(members)
	selected := make(map[string]interface{}, len(members))
	for _, member := range members {
		value, held := record[member]
		if !held {
			return nil, fmt.Errorf("%s: %s", PolicyMemberNotInRecord, member)
		}
		selected[member] = value
	}
	// One member at a time in sorted order so the first refusal is the same in
	// every language; the final call builds the envelope.
	for _, member := range members {
		if _, err := Build(capsule, map[string]interface{}{member: selected[member]}); err != nil {
			return nil, err
		}
	}
	return Build(capsule, selected)
}
