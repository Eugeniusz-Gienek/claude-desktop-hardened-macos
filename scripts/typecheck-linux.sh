#!/usr/bin/env bash
# Type-checks the macOS app sources on Linux against stand-in AppKit,
# ServiceManagement, UniformTypeIdentifiers and CryptoKit modules
# (Tests/stubs), and builds and runs the core tests. Catches mistakes in
# Claude Hardened's own code before a macOS build; it cannot catch a wrong
# use of Apple's own interfaces, which only the macOS build checks.
#
# Needs a Swift toolchain for Linux (swift.org), plus bash, curl and python3
# for the core tests.  Usage: scripts/typecheck-linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."
command -v swiftc >/dev/null || { echo "swiftc not found (install a Swift toolchain from swift.org)" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
mods="${work}/modules"
mkdir -p "${mods}"

echo "== core tests"
swiftc -swift-version 5 -Onone Sources/Core/*.swift Tests/main.swift -o "${work}/core-tests"
"${work}/core-tests"

echo "== stand-in modules"
swiftc -swift-version 5 -parse-as-library -emit-module -module-name AppKit \
	-emit-module-path "${mods}/AppKit.swiftmodule" Tests/stubs/AppKit.swift
awk -v dir="${work}" '/^\/\/ MODULE /{f=dir "/" $3 ".swift"; next} f{print > f}' Tests/stubs/Others.swift
for m in ServiceManagement UniformTypeIdentifiers CryptoKit; do
	swiftc -swift-version 5 -parse-as-library -I "${mods}" -emit-module -module-name "${m}" \
		-emit-module-path "${mods}/${m}.swiftmodule" "${work}/${m}.swift"
done

echo "== app sources"
# No Objective-C runtime on Linux: @objc and #selector are taken out here
# only, and URLSession lives in FoundationNetworking.
mkdir -p "${work}/app"
for f in Sources/App/*.swift Sources/main.swift; do
	{ echo "import FoundationNetworking"
	  sed -e 's/@objc //' -e 's/#selector(ActionTarget.fire(_:))/Selector("fire:")/' "${f}"
	} >"${work}/app/$(basename "${f}")"
done
swiftc -swift-version 5 -typecheck -I "${mods}" -import-objc-header Sources/Shim/shim.h \
	Sources/Core/*.swift "${work}"/app/*.swift
echo "== all checks passed"
