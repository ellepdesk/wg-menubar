#!/usr/bin/env bash
# test.sh — compile and run the process-helper tests against the real run()
# implementation, spliced out of WireGuardMenu.swift so the app stays one file.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

awk '/^\/\/ MARK: - Shell helper/{f=1} /^\/\/ MARK: - Model/{f=0} f' "$HERE/WireGuardMenu.swift" > "$OUT/helper.swift"
grep -q 'func run(' "$OUT/helper.swift" || { echo "could not extract run() from WireGuardMenu.swift"; exit 1; }

cat "$OUT/helper.swift" "$HERE/tests/run_helper_test.swift" > "$OUT/main.swift"
swiftc -O "$OUT/main.swift" -o "$OUT/test"
"$OUT/test"
