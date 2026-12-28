### Fixed (python): a record's text no longer breaks a line of the printed report

- `agent-action-capsule verify` and `python -m agent_action_capsule.registry_conformance` print control and format characters from a record or a file name as escapes (`\n`, `\x1b`, `\u202e`). A line break in a member used to split the report's line. `--json` output, results and exit codes are unchanged ([#1226](https://github.com/action-state-group/agent-action-capsule/issues/1226)).
- For library users: a finding's `detail` can still hold such characters, so escape them before you print it. The Python, TypeScript and Rust documentation of `Finding` now says so.
