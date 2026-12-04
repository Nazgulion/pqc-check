#!/usr/bin/env bash
# Prints the license of everything compiled into pqc-check, for every release
# platform: the Go standard library and each third-party module. BSD-style
# licenses require these notices to ship with binary distributions.
set -euo pipefail
cd "$(dirname "$0")/.."
go mod download

notice() { # title directory
  local f
  for f in LICENSE LICENSE.txt LICENSE.md COPYING; do
    if [ -f "$2/$f" ]; then
      printf '%s\n%s\n%s\n\n' "================================================================================" "$1" "================================================================================"
      cat "$2/$f"
      echo
      return
    fi
  done
  echo "third_party_licenses.sh: no license file found for $1 in $2" >&2
  exit 1
}

echo "pqc-check is built from the following third-party software."
echo
notice "Go standard library and runtime ($(go env GOVERSION))" "$(go env GOROOT)"
for os in linux darwin windows; do
  GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/pqc-check
done | sort -u | while read -r path version; do
  notice "$path $version" "$(go list -m -f '{{.Dir}}' "$path")"
done
