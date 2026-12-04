#!/usr/bin/env bash
# Builds the release archives for every supported platform into dist/:
#   pqc-check_<version>_<os>_<arch>.tar.gz   (.zip for Windows)
#   pqc-domain-check.SKILL.md                 (the Claude skill, standalone)
#   SHA256SUMS
# Same layout as .goreleaser.yaml, for releases built without GoReleaser.
# Usage: scripts/dist.sh 1.0.0
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:?usage: scripts/dist.sh VERSION}
VERSION=${VERSION#v}
PLATFORMS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"
# Fixed timestamps make the archives reproducible.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}

rm -rf dist
mkdir -p dist
scripts/third_party_licenses.sh > dist/THIRD_PARTY_LICENSES.txt

for p in $PLATFORMS; do
  os=${p%/*} arch=${p#*/}
  name=pqc-check_${VERSION}_${os}_${arch}
  stage=dist/$name
  bin=pqc-check
  [ "$os" = windows ] && bin=pqc-check.exe
  mkdir -p "$stage/skill/pqc-domain-check"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X github.com/Nazgulion/pqc-check/internal/scan.Version=$VERSION" -o "$stage/$bin" ./cmd/pqc-check
  cp README.md LICENSE dist/THIRD_PARTY_LICENSES.txt "$stage/"
  cp skill/pqc-domain-check/SKILL.md "$stage/skill/pqc-domain-check/"
  find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  if [ "$os" = windows ]; then
    (cd dist && find "$name" | LC_ALL=C sort | zip -qX -@ "$name.zip")
  else
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
      -C dist -cf - "$name" | gzip -n -9 > "dist/$name.tar.gz"
  fi
  rm -rf "$stage"
done

cp skill/pqc-domain-check/SKILL.md dist/pqc-domain-check.SKILL.md
rm dist/THIRD_PARTY_LICENSES.txt
(cd dist && sha256sum -- *.tar.gz *.zip pqc-domain-check.SKILL.md > SHA256SUMS)
ls -l dist
