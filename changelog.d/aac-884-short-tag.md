- Release workflows: the Python and TypeScript publishers check out the triggering event's full tag ref
  and SHA, and Release · Tag dispatches them on `refs/tags/<tag>`, so a branch named like a release tag
  cannot be built or published in its place (agent-action-capsule#884).
