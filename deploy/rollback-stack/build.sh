#!/usr/bin/env sh
# Cross-build the rollback executor for the box (linux/amd64) into ./bin.
# Run from this directory. The executor imports the private interpose module via
# a local replace, so it builds from the sdk-go workspace, not a standalone image.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

mkdir -p "$here/bin"
cd "$repo"
GOWORK=off GOOS="${GOOS:-linux}" GOARCH="${GOARCH:-amd64}" CGO_ENABLED=0 \
  go build -o "$here/bin/executor" ./cmd/executor

echo "built $here/bin/executor (${GOOS:-linux}/${GOARCH:-amd64})"
