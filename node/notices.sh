#!/usr/bin/env bash
# Redistribute the notices for every module actually linked into the Linux helper.
set -euo pipefail
cd "$(dirname "$0")"
printf 'Veiltrium node helper. Project license follows.\n\n'
cat ../LICENSE
printf '\n\nGo runtime and standard library\n\n'
cat "$(go env GOROOT)/LICENSE"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -mod=readonly -deps \
    -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}{{end}}' . \
    | LC_ALL=C sort -u | while read -r module version dir; do
        [[ -n "$module" ]] || continue
        printf '\n\n%s %s\n\n' "$module" "$version"
        cat "$dir/LICENSE"
    done
