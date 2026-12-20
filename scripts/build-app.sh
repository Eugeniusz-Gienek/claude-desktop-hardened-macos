#!/usr/bin/env bash
# Builds "Claude Hardened.app" into build/ - one program for Apple silicon and
# Intel Macs (macOS 13 or newer). Run on a Mac with Xcode or the Command Line
# Tools; the GitHub workflow runs it on a macOS runner.
#
#   scripts/build-app.sh [VERSION]
#
# Signing: ad-hoc by default (free; macOS asks once before the first start,
# see README.md). With CH_SIGN_IDENTITY set to a "Developer ID Application:
# ..." identity from the keychain, the app is signed with it, with the
# hardened runtime and a secure timestamp, as notarization requires.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

version=${1:-}
if [[ -z ${version} ]]; then
	version=$(git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//' || true)
	version=${version:-0.1.0}
fi
build=$(git rev-list --count HEAD 2>/dev/null || echo 1)
out=build
app="${out}/Claude Hardened.app"
min=13.0

rm -rf "${out}"
mkdir -p "${app}/Contents/MacOS" "${app}/Contents/Resources"

for arch in arm64 x86_64; do
	mkdir -p "${out}/${arch}"
	echo "== compiling for ${arch}"
	clang -target "${arch}-apple-macos${min}" -O2 -Wall -Wextra \
		-c Sources/Shim/shim.c -o "${out}/${arch}/shim.o"
	swiftc -target "${arch}-apple-macos${min}" -swift-version 5 -O -whole-module-optimization \
		-import-objc-header Sources/Shim/shim.h \
		Sources/Core/*.swift Sources/App/*.swift Sources/main.swift "${out}/${arch}/shim.o" \
		-o "${out}/${arch}/claude-hardened"
done
lipo -create -output "${app}/Contents/MacOS/claude-hardened" \
	"${out}/arm64/claude-hardened" "${out}/x86_64/claude-hardened"

sed -e "s/@VERSION@/${version}/" -e "s/@BUILD@/${build}/" Resources/Info.plist >"${app}/Contents/Info.plist"
plutil -lint "${app}/Contents/Info.plist"
printf 'APPL????' >"${app}/Contents/PkgInfo"
cp Resources/hardened.conf Resources/reviewed-claude.txt "${app}/Contents/Resources/"
cp docs/hardened.html "${app}/Contents/Resources/hardened.html"

echo "== icon"
iconset="${out}/AppIcon.iconset"
mkdir -p "${iconset}"
for s in 16 32 128 256 512; do
	sips -z "${s}" "${s}" Resources/AppIcon-1024.png --out "${iconset}/icon_${s}x${s}.png" >/dev/null
	sips -z $((s * 2)) $((s * 2)) Resources/AppIcon-1024.png --out "${iconset}/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "${iconset}" -o "${app}/Contents/Resources/AppIcon.icns"

echo "== signing"
identity=${CH_SIGN_IDENTITY:-}
if [[ -z ${identity} || ${identity} == - ]]; then
	codesign --force --sign - --timestamp=none "${app}"
	echo "signed ad-hoc (no Developer ID): macOS asks once before the first start"
else
	codesign --force --sign "${identity}" --options runtime --timestamp "${app}"
	echo "signed with ${identity}"
fi
codesign --verify --strict --verbose=2 "${app}"
lipo -info "${app}/Contents/MacOS/claude-hardened"
echo "built ${app} ${version} (build ${build})"
