<!-- changelog: rust/agent-action-capsule/CHANGELOG.md -->
- The canonicalizer's float and unsafe-integer errors name the field's JSON path (`float at $.a.b[1]: ...`); before, the path was empty. The same holds in Go (`go/canonical`). ([capsule-evidence#1204](https://github.com/action-state-group/capsule-evidence/issues/1204))
