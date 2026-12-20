#!/usr/bin/env bash
# Packs build/Claude Hardened.app into build/ClaudeHardened-VERSION.dmg (drag
# to Applications) and build/ClaudeHardened-VERSION.zip. With CH_SIGN_IDENTITY
# set, the disk image is signed too.
#
#   scripts/make-dmg.sh
set -euo pipefail
cd "$(dirname "$0")/.."
app="build/Claude Hardened.app"
[[ -d ${app} ]] || { echo "build the app first: scripts/build-app.sh" >&2; exit 1; }
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${app}/Contents/Info.plist")
name="ClaudeHardened-${version}"

stage=$(mktemp -d)
trap 'rm -rf "${stage}"' EXIT
cp -R "${app}" "${stage}/"
ln -s /Applications "${stage}/Applications"
cat >"${stage}/Read me first.txt" <<'EOF'
Claude Hardened starts the official Claude app in a macOS sandbox.

1. Install Claude itself from https://claude.ai/download (Claude Hardened
   does not include it).
2. Drag "Claude Hardened" onto "Applications".
3. Open Claude Hardened from Applications. If macOS says it cannot verify
   the app: open System Settings > Privacy & Security, scroll down and choose
   "Open Anyway" next to Claude Hardened (needed once, because this build is
   not notarized by Apple).
4. Use Claude Hardened instead of the normal Claude icon. The green shield
   in the menu bar shows what Claude may access.

Full description: the shield menu > About Hardened Mode.
EOF

rm -f "build/${name}.dmg" "build/${name}.zip"
hdiutil create -volname "Claude Hardened ${version}" -srcfolder "${stage}" -ov -format UDZO "build/${name}.dmg"
if [[ -n ${CH_SIGN_IDENTITY:-} && ${CH_SIGN_IDENTITY} != - ]]; then
	codesign --force --sign "${CH_SIGN_IDENTITY}" --timestamp "build/${name}.dmg"
fi
ditto -c -k --sequesterRsrc --keepParent "${app}" "build/${name}.zip"
( cd build && shasum -a 256 "${name}.dmg" "${name}.zip" >SHA256SUMS )
cat build/SHA256SUMS
