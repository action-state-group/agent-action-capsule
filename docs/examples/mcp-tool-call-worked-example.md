# One MCP `tools/call`, end to end

A worked example, not part of any draft. It follows one MCP `tools/call` through four situations: both sides hold a matching capsule, one side's capsule is missing, an evidence request is refused or answered after the record was deleted under retention, and the authority grant had already been revoked when the action ran.

Every byte quoted here is in a file you can recompute. The files are in [`vectors/interop/composition/mcp-example/`](../../vectors/interop/composition/mcp-example/) and the case directories beside it; `vectors/interop/composition/check_revoked_grant.py` rebuilds them from `generate_revoked_grant.py` and checks that the quoted values below equal the file bytes, except the arguments digest, which has its own command. Bytes that an earlier vector already holds are cited by path and commit, `c661ceb73aad1e9d5bf9336a8268850247e02c42` (`c661ceb7`).

**Status.** The revoked-grant case (scenario 4) is a **candidate**. The grant, the revocation and the time receipt are formats local to that case; no spec text defines them. A run by a draft's co-author is not an independent run (`CONFORMANCE.md`, "Gaps"). The seeds in the generator are test-only.

## The call

The agent asks an MCP server to run one tool. The JSON-RPC message (`mcp-example/tools-call-application.json`):

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"set_load_limit","arguments":{"facility":"site-west-04.example","target_delta_kw":"12.0"}}}
```

The message is shortened: MCP version 2026-07-28, which the evidence request below uses, also requires the protocol version and the client capabilities in `params._meta`, as shown there.

### What the capsule binds to, and what it does not

The capsule does not carry the JSON-RPC `id` (7). For an evidence request carried over MCP, the interop profile lists the JSON-RPC `id` among the fields a carriage adds, says none of them is signed, and says they must not influence the artifact (`spec/interop-profile-v3.md`, section 11.4.1, item 4). No spec text defines a capsule field that names the request id, and this example does not add one. The `id` would not identify the call either: each client numbers its own requests, so the same `id` can come back on another connection.

What a `tools/call` gives both sides is the **tool name and the arguments**, as sent in the message. They join on those: the same tool name, and the same digest of the arguments, SHA-256 of their JCS. For the call above:

```
arguments digest = ba130ec454da763aa003aa89fe62cc94d99f98ee7017176d891f9eb4bf0a8f1d
```

To recompute it from the file, with `agent-action-capsule` installed:

```
python3 -c 'import json; from agent_action_capsule import json_digest; print(json_digest(json.load(open("vectors/interop/composition/mcp-example/tools-call-application.json"))["params"]["arguments"]))'
```

Two calls of the same tool with the same arguments have the same join value, so the join does not say which of them a record is about.

Values that differ do not prove two different calls either, when a record holds something other than what was sent:

- **The name.** An agent host may show a tool under a name of its own. goose puts the name of the extension in front: the tool `cancel` of the MCP server `orders` is `orders__cancel` in [a recorded goose run](https://github.com/action-state-group/capsule-evidence/blob/main/examples/goose-hooks-capsule/TRANSCRIPT.md).
- **The arguments.** A record made inside the tool function can hold them after the server filled in a default, converted a type or dropped an argument that it does not know.

The sample capsules here carry neither value, so you cannot do this join with the two files. Each side's record has to carry both, or the arguments themselves. In the [runnable Go example](https://github.com/action-state-group/capsule-evidence/tree/main/examples/mcp-tool-call-go) the payload of the caller's record has them as `tool` and `input_digest`, the digest written with the prefix `jcs-sha256:`; the tool host's payload has the name and the arguments, and the requester computes the digest.

What the two sample capsules do share is the **action digest**: SHA-256 of the JCS of the action, `{action_type, tool, arguments, requested_at}`. The transport's `id` is not in it. The caller's `requested_at` is, and the message above does not carry it, so a tool host can compute this digest only when the caller has handed it the whole action. These samples assume that; no spec text in this repository says how it is done over MCP. A tool host that fills in its own time gets another digest.

```
subject_digest = 5bd6bceacdc9f4d517e97f17552bfccef694a5b85631413a92f2c00401b42595
```

A capsule carries it as `model_attestation.compute_attestation.subject_digest` (`capsule-caller.json`, `capsule-tool-host.json`). The authorization decision behind the call is joined on the same digest: the grant names it as `action_digest`, and the capsule names the grant by digest in `disposition.authority`.

## Scenario 1: both sides hold a matching capsule

The caller's capsule (`mcp-example/capsule-caller.json`) records the decision to call; the tool host's capsule (`mcp-example/capsule-tool-host.json`) records receiving it. Each verifies on its own. Here the caller had handed over the whole action, `requested_at` included, so the join is the equal action digest. With the `tools/call` message alone the tool host could not compute that digest, and the two sides join on the tool name and the arguments digest.

| Field | Caller | Tool host |
|---|---|---|
| `operator` | `site-agent.example` | `tool-host.example` |
| `capsule_id` | `46f9df989999cc630ff2855ad3beab17b3d8a88482f251ee06efef952720617f` | `d7965fb076dd745abe6454042115efa89046bc94c40c615bd0fa9e675c8ad8aa` |
| `subject_digest` | `5bd6bceacdc9f4d517e97f17552bfccef694a5b85631413a92f2c00401b42595` | `5bd6bceacdc9f4d517e97f17552bfccef694a5b85631413a92f2c00401b42595` |
| `disposition.authority` | `grant:6818cefdfe5dce1a3bc3df0bf8a5dd5fd3c531be5119f148bdc4604b32f29580` | none |

The existing composition pack joins a capsule to an authorization record the same way: `vectors/interop/composition/pos-composition-grid-curtailment@c661ceb7`.

## Scenario 2: one side's capsule is missing

Suppose the tool host holds no capsule. The caller's capsule still verifies, and its digest is still the call's. What is missing is the other side's record, not a verdict about the call. The caller can ask for it with an evidence request for the tool host's capsule, if it has learned that capsule's id and a checkpoint of the tool host's log from the tool host; the join gives neither. This example assumes that it has both (`mcp-example/evidence-request.json`), here as JSON and naming the interop profile it asks under:

```
{"coverage":{"expected_pin":"6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202"},"nonce":"mcp-call-0007","profile":"evidence-interop/3","subject":{"record":"d7965fb076dd745abe6454042115efa89046bc94c40c615bd0fa9e675c8ad8aa"}}
```

The interop profile carries it over MCP through the `evidence_request` tool: `request` is the request octets in base64url without padding, and `media_type` is required (`spec/interop-profile-v3.md`, section 11.4.5). The `tools/call` (`mcp-example/tools-call-evidence-request.json`, `id` 8):

```json
{"id":8,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"arguments":{"media_type":"application/json","request":"eyJjb3ZlcmFnZSI6eyJleHBlY3RlZF9waW4iOiI2NDQxMzcwOTU1ZDJiNDA4ODg0NzkzOTYyYTY2NGRhZWM2YmIyNWUwNmQ3NmEyZjUzZDhhODBmNjZhNjc1MjAyIn0sIm5vbmNlIjoibWNwLWNhbGwtMDAwNyIsInByb2ZpbGUiOiJldmlkZW5jZS1pbnRlcm9wLzMiLCJzdWJqZWN0Ijp7InJlY29yZCI6ImQ3OTY1ZmIwNzZkZDc0NWFiZTY0NTQwNDIxMTVlZmE4OTA0NmJjOTRjNDBjNjE1YmQwZmE5ZTY3NWM4YWQ4YWEifX0"},"name":"evidence_request"}}
```

The request digest is over the decoded octets, so it is the same over any carriage; the `_meta` members and the JSON-RPC `id` are carriage and not in it (section 11.4.1, item 4):

```
request digest = b6fe2754b9fa564562116b451e9d82ce9735b4ee12ede38533cf0cfefbdf957e
```

The evidence-request carriage vector shows the same rule on other bytes: `vectors/evidence-request/carriage.json@c661ceb7`, case `carry-mcp-request-argument`.

## Scenario 3: refused, or deleted under retention

The tool host can answer that one request in two different signed ways. They are alternatives for the same call (`id` 8). Neither is silence, and neither is the other. Each is returned as a complete MCP result whose `structuredContent.reply` is the base64url of the reply octets (section 11.4.5).

**3a. A signed refusal** (`mcp-example/refusal-policy-declined.json`). The responder declines and says why. The signing body is the JCS of `issued_at`, `reason` and `request_digest`:

```
{"issued_at":"2026-12-01T10:05:00Z","reason":"policy_declined","request_digest":"b6fe2754b9fa564562116b451e9d82ce9735b4ee12ede38533cf0cfefbdf957e"}
```

```json
{"id":8,"jsonrpc":"2.0","result":{"content":[],"isError":false,"resultType":"complete","structuredContent":{"media_type":"application/json","reply":"eyJpc3N1ZWRfYXQiOiIyMDI2LTEyLTAxVDEwOjA1OjAwWiIsImtleV9pZCI6ImU4NGZlZDgxOTBhNjExNjAxNmJmNjhlZjJmYzE3ODBhOTE5ZTllZDJkOWY4OGVmYjg5NWE5NTRmZmQ3ZjAxMTciLCJyZWFzb24iOiJwb2xpY3lfZGVjbGluZWQiLCJyZXF1ZXN0X2RpZ2VzdCI6ImI2ZmUyNzU0YjlmYTU2NDU2MjExNmI0NTFlOWQ4MmNlOTczNWI0ZWUxMmVkZTM4NTMzY2YwY2ZlZmJkZjk1N2UiLCJzaWciOiJiMmU3NzdhMzFkMTI3OGUzNzBhZjQ1MjA3NGU5NTdmZmE4YmE2OTMxNWMzZmY4ZTUzYmI4MTRjMTBjMTg2MTM2NWJmMTAwNjhiNjQ4YWY3ZTNlMTg1ZTczMmE0YjNjZGE4ODhlZWVkZGJmNjAyYjhmMDJhMTQyOWQ1MjM5M2YwNyJ9"}}}
```

```
key_id = e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117
sig    = b2e777a31d1278e370af452074e957ffa8ba69315c3ff8e53bb814c10c1861365bf10068b648af7e3e185e732a4b3cda888eeeddbf602b8f02a1429d52393f07
```

**3b. The record was deleted under a retention commitment** (`mcp-example/answer-retention-expired.json`). The responder had committed to keep the record until a time, that time has passed, and it answers with the registered reason `retention_expired`, signed:

```
{"issued_at":"2026-12-01T10:06:00Z","reason":"retention_expired","request_digest":"b6fe2754b9fa564562116b451e9d82ce9735b4ee12ede38533cf0cfefbdf957e"}
```

```json
{"id":8,"jsonrpc":"2.0","result":{"content":[],"isError":false,"resultType":"complete","structuredContent":{"media_type":"application/json","reply":"eyJpc3N1ZWRfYXQiOiIyMDI2LTEyLTAxVDEwOjA2OjAwWiIsImtleV9pZCI6ImU4NGZlZDgxOTBhNjExNjAxNmJmNjhlZjJmYzE3ODBhOTE5ZTllZDJkOWY4OGVmYjg5NWE5NTRmZmQ3ZjAxMTciLCJyZWFzb24iOiJyZXRlbnRpb25fZXhwaXJlZCIsInJlcXVlc3RfZGlnZXN0IjoiYjZmZTI3NTRiOWZhNTY0NTYyMTE2YjQ1MWU5ZDgyY2U5NzM1YjRlZTEyZWRlMzg1MzNjZjBjZmVmYmRmOTU3ZSIsInNpZyI6ImNhNDE4YjY4MWMyYTQ1YTQ3ODAwYzk2ODVjY2VhOWQ0MWI0YmY3MmIzNWQyNzk3OGQ0MGE2NDg0MThmYjM3OWRmMDlkZGQ2ZWQ4NmM5M2Q1Y2YxZjRlN2E2MzA4YzE4ZDRiNDZmMzc2N2ZmZGZkZWNjYzAxZjdhY2Y4NGNjYzA0In0"}}}
```

```
key_id = e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117
sig    = ca418b681c2a45a47800c9685ccea9d41b4bf72b35d27978d40a648418fb379df09ddd6ed86c93d5cf1f4e7a6308c18d4b46f3767ffdfdeccc01f7acf84ccc04
```

Both use the signature profile of `vectors/evidence-request/refusal.json@c661ceb7` and its `primary` test key. The reason `retention_expired` is correct only after the commitment lapses: after `until` it is classed `correct`, and inside `until` the same refusal is a breach (`vectors/evidence-request/retention.json@c661ceb7`, `ret-after-retention_expired`; the reason's own signed case is `pos-reason-retention_expired` in `refusal.json@c661ceb7`). A responder that says nothing is a different outcome, an absence, covered only by a signed unavailable-window statement (`vectors/evidence-request/unavailable-window.json@c661ceb7`, `uw-class-outage`).

## Scenario 4: the grant was revoked before the action ran

The capsule verifies. The question moves to the authority leg: was the action permitted when it ran? Three records answer it, all in `vectors/interop/composition/pos-composition-grant-revoked-before-action/input.json`:

- the **grant**, signed by the issuer: `grant_id` `grant-0001`, `subject` `site-agent.example` (the capsule's `operator`), `action_digest` equal to the call's `subject_digest`, valid from `2026-11-01T00:00:00Z` to `2027-05-01T00:00:00Z`;
- the **revocation**, signed by the same issuer: it names the grant by digest `6818cefdfe5dce1a3bc3df0bf8a5dd5fd3c531be5119f148bdc4604b32f29580` and is signed at `revoked_at` `2026-12-01T09:00:00Z`;
- a **time receipt** over the capsule, signed by a time attestor that is neither the issuer nor the capsule's producer: `issued_at` `2026-12-01T10:00:30Z`.

### What fixes the order

The case compares the capsule's **receipted time** (the time receipt's `issued_at`) with the revocation's **signed time** (`revoked_at`). The capsule's own `timestamp` (`2026-12-01T10:00:00Z`) is the producer's clock. A producer's clock alone never establishes "before", so it is not compared. The nearest existing rule is for controller-binding revocations: they count by `revoked_at` alone (`spec/controller-binding-v0.md@c661ceb7`, section 5), and open pull request 681 would add that a revocation counts against a record only when a third party's attestation puts it no later than the record's attested time (its section 5.2, not in the spec at that commit). This case applies the same idea to a grant; it is not that rule.

Result: receipted time `10:00:30` is after the revocation at `09:00:00`, so the grant was already revoked. **The capsule verifies; permitted: no.**

### The twins

A checker that always answers "no" would pass the case above. Two twins prevent that:

| Case | Evidence | permitted |
|---|---|---|
| `pos-composition-grant-revoked-before-action` | revocation signed `09:00:00`, receipted time `10:00:30` | **no** |
| `pos-composition-grant-revoked-after-action` (twin a) | revocation signed `11:00:00`, receipted time `10:00:30` | **yes** |
| `pos-composition-grant-order-undecided` (twin b) | revocation signed `10:30:00`, no time receipt; the capsule's own clock says `10:00:00` | **undecided** |

In twin (b) the producer's clock would suggest "before", and a checker that trusted it would say yes. With no receipt, order is not established. The answer is undecided, never no.

### Evidence that decides nothing

Fifteen further cases, `neg-composition-grant-*`, `neg-composition-receipt-*` and `neg-composition-revocation-*`, must fail at their own named stage and give no answer. Thirteen are validly signed: a grant for another action, another principal or an expired window; a revocation of another grant, by a stranger, or with a time that is not a real time; a receipt over another capsule, from an unpinned signer, from the issuer itself (also under an uppercase spelling of its key, or with a newline after it), or with a time that is not a real time (a revocation also with full-width digits). Two were changed after signing: a grant and a receipt time. A key is exactly 64 lowercase hex characters and a time is ASCII; another spelling is not a second key. Run:

```
python3 vectors/interop/composition/verify_revoked_grant.py vectors/interop/composition/pos-composition-grant-revoked-before-action/input.json
python3 vectors/interop/composition/check_revoked_grant.py
```
