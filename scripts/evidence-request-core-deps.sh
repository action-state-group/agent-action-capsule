#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fails when evidence-request's core (no default features, normal edges)
# depends on checkpointed-local-log. cargo tree prints each workspace crate
# with its absolute path, so the match is on the package name at the start
# of the line, never anywhere in it: a checkout under a directory named
# checkpointed-local-log must not fail the check (#740).
set -euo pipefail
cd "$(dirname "$0")/../rust"
tree="$(cargo tree --locked -p evidence-request --no-default-features -e normal --prefix none --format '{p}')"
if grep -q '^checkpointed-local-log ' <<<"$tree"; then
  echo "evidence-request's core depends on checkpointed-local-log" >&2
  exit 1
fi
