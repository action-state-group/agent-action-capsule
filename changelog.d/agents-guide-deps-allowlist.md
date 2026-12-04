- Docs: AGENTS.md is the guide for coding agents and new contributors: each tree's prerequisites
  and test commands, the conformance vectors, the spec build, and the neutrality, leak-lint, DCO
  and changelog checks. CLAUDE.md now points to it. GOVERNANCE.md describes the capsule-anchor
  instance and the website that Action State Group runs as one operator's deployments, outside
  the project's code and specification, and no longer lists them among what transfers to a
  foundation.
- CI: the neutrality workflow's new `dependencies` job fails a manifest (`go.mod`, `Cargo.toml`,
  `pyproject.toml`, `package.json`, or a Python script's inline metadata) that depends on an
  action-state-group repository outside `.github/neutrality_dependencies.json`. A pull request is
  checked against the allowlist on its base branch as well as its own, so adding such a
  dependency takes a separate allowlist pull request first.
