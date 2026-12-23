#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

version="${1:-0.2.0}"
root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
base="$root/tmp/release"
stage="$base/tinyvrrp-$version"

rm -rf "$base"
mkdir -p "$stage"

for entry in LICENSE Makefile README.md SPEC.md src tests examples; do
	cp -a "$root/$entry" "$stage/"
done

find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
chmod 0755 "$stage/tests/integration.sh" "$stage/examples/notify-dhcp.sh"

tar --sort=name --mtime='UTC 2020-01-01' --owner=0 --group=0 --numeric-owner \
	-C "$base" -cf - "tinyvrrp-$version" |
	gzip -n -9 > "$base/tinyvrrp-$version.tar.gz"

rm -rf "$stage"
sha256sum "$base/tinyvrrp-$version.tar.gz"
