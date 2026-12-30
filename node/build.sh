#!/usr/bin/env bash
# One reproducible userspace binary, no compiler or kernel modules on the VPS.
set -euo pipefail
out="$(realpath -m "$1")"
arch="${2:-amd64}"
cd "$(dirname "$0")"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out" .
