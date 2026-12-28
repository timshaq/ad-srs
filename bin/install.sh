#!/usr/bin/env bash
# Install the official Linux amd64 release into the project only.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat config/sing-box.version)
archive=sing-box-$version-linux-amd64
digest=4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec
tmp=$(mktemp -d .build-XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 --max-time 180 --proto '=https' \
  "https://github.com/SagerNet/sing-box/releases/download/v$version/$archive.tar.gz" -o "$tmp/release.tar.gz"
echo "$digest  $tmp/release.tar.gz" | sha256sum --check
tar -xzf "$tmp/release.tar.gz" -C "$tmp" "$archive/sing-box"
mkdir -p .tools
install -m 755 "$tmp/$archive/sing-box" .tools/sing-box
.tools/sing-box version
