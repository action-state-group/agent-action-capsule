#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# govulncheck.sh -- scan the Go module in the current directory for reachable
# vulnerabilities on each platform, since a vulnerable symbol can be reachable on
# one platform and not another. Fails when a scan finds one or cannot run, the
# vulnerability database being unreachable included. The form is
# capsule-evidence's capsulectl/scripts/govulncheck.sh.
set -euo pipefail
TARGETS=(linux/amd64 linux/arm64 darwin/arm64)

bin=$(mktemp -d)
trap 'rm -rf -- "$bin"' EXIT
# Built for this machine, then run once per target. Its version is fixed here and
# verified against the Go checksum database when it is downloaded.
GOBIN="$bin" go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
for target in "${TARGETS[@]}"; do
  echo "== $target"
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 "$bin/govulncheck" ./...
done
