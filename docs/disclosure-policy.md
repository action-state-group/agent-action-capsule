# Plain disclosure policy file

Non-normative tooling. No specification owns this file, and it adds no member or
vocabulary to the Disclosure Envelope profile
(`spec/draft-mih-agent-disclosure-envelope-00.md`): it only chooses among that
profile's disclosure-eligible members (`spec/REGISTRY.md`, today `agent_input` and
`agent_output`). A future specification section may adopt it.

One plain file says who sees which fields. The code in this repository builds the
Disclosure Envelope from it; nothing else is needed.

```json
{
  "format_version": "1",
  "recipients": {
    "auditor": { "disclose": ["agent_input", "agent_output"] },
    "customer": { "disclose": ["agent_output"] }
  }
}
```

- `format_version`: the string `"1"`.
- `recipients`: an object, at least one entry, keyed by recipient id. Each entry is
  `{ "disclose": [...] }` and nothing else.
- A recipient id is a label you choose, not an identity. The file binds no id to a
  key or an organization, and no id vocabulary is defined.
- A member not listed for a recipient is withheld (default deny). An empty list gives
  the recipient the Capsule alone.
- Each listed name must be a disclosure-eligible member in `spec/REGISTRY.md`. Readers
  check the names against the registry when they load the file, so a member added to
  the registry needs no new `format_version`.

[`schemas/disclosure-policy-v1.json`](../schemas/disclosure-policy-v1.json) checks the
structure. Readers also refuse what a schema cannot express: an object name repeated
anywhere in the text (a recipient named twice is ambiguous), text that starts with a
byte order mark or holds a lone surrogate, a recipient that was not asked for, and a
listed member the record does not hold.

## Build an envelope

Each entry point takes the Capsule, the record (member name to the preimage you hold),
the policy file text and one recipient id. It selects exactly that recipient, copies
only the members the policy lists for it, and then runs the same checks as the
existing builder (DE-1 eligibility, DE-2 committed digest, DE-3 digest match). Any
refusal produces no envelope.

| Language | Entry point |
|---|---|
| Python | `agent_action_capsule.build_disclosure_envelope_from_policy(capsule, record, policy_text, recipient)` |
| Go | `disclosure.BuildFromPolicy(capsule, record, policyText, recipient)` |
| TypeScript | `buildDisclosureEnvelopeFromPolicy(capsule, record, policyText, recipient)` |
| Rust | `agent_action_capsule::disclosure::build_from_policy(capsule, &record, policy_text, recipient)` |

Refusals carry a stable code before the first colon: `policy_malformed` (which also covers a repeated object name),
`policy_recipient_required`, `policy_unknown_recipient`,
`policy_member_not_in_record`, and the existing `disclosure_ineligible_field`,
`disclosure_no_committed_digest`, `disclosure_mismatch` and `disclosure_unchecked` (the
record seals the member in a form this reader does not know, so the value was not
compared with it: not a pass; strict Bundle verification reads it as `INCOMPLETE`
when nothing else fails). With several failing
members the refusal is for the first member in sorted order, the same in every language.

### Limits

- **Nesting.** The envelope's own JSON text nests at most 128 levels, the limit the
  capsule draft sets for any JSON text a producer emits
  (`spec/draft-mih-scitt-agent-action-capsule-06.md`, Conventions). The envelope object and
  `disclosures` add two levels around a preimage, so a preimage may nest at most 126
  levels; the Capsule gets one level less than the limit, at most 127. A deeper preimage
  is refused as `disclosure_mismatch: <member>` (the code for a preimage that cannot be
  digested) and a deeper Capsule as `disclosure_mismatch: capsule`, so every envelope a
  builder makes can be read back by a strict reader at the 128-level limit. The check
  runs after the member's DE-1 to DE-3 checks, in sorted order, and the Capsule's last.
- **Integers.** No member of a policy is an integer. One in a recipient's `disclose` list, however
  many digits it has, is read as an integer and refused as `policy_malformed` only
  when that recipient is reached in sorted order, so an earlier recipient's refusal still
  comes first in every language. An integer in the top-level structure (`format_version`, say) refuses
  the whole policy before any recipient is checked.
- **Inputs.** The Capsule and the record's preimages must be plain decoded JSON values
  (in Go, Python and TypeScript, the types a JSON decoder produces; in Rust, a
  `serde_json::Value`). The builders refuse other types where that is cheap. A value that
  runs its own code when it is read or serialized is the caller's own code, running with
  the caller's own rights, so the builders do not guard against it.

The vectors are in [`vectors/disclosure-policy/`](../vectors/disclosure-policy/).
