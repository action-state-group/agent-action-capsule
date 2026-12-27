# Evidence Bundle verification cases

Cases the Go, Python, TypeScript and Rust verifiers share, in `vectors.json`:

| List | What it pins |
|---|---|
| `empty_history_strict` | Strict verification of a Bundle with no records, including one whose `checkpoint` is present and not an object (a string, `null` or an array), which is malformed, not absent (#960): its plain graph closure fails with `checkpoint_authentication_invalid` (`plain_graph_closure_findings`) and it has no history. |
| `repeated_seq` | Records that repeat a log position. |
| `chain_parent` | The `chain.parent_capsule_id` link rules. |
| `earlier_form_checkpoint` | Bundles whose checkpoints are in the draft -01 claims form, signature valid: they still pass, and the claims and derived joins that rest on such a checkpoint carry `checkpoint_earlier_form`; a History anchor checkpoint reads `earlier-form`. Needs a checkpointed-local-log with the named read. |

Each case carries its input and its `expect`. The file is hand-written, not
generated. `SHA256SUMS` pins every file here except itself.
