#!/usr/bin/env bash
# Installs the official Claude app from Anthropic into /Applications, after
# checking that it is signed by Anthropic (team Q6L2SF6YDW) and notarized.
# Used by the GitHub workflow; on your own Mac, install Claude from
# claude.ai/download instead.
#
#   scripts/fetch-claude.sh
set -euo pipefail
url=https://claude.ai/api/desktop/darwin/universal/dmg/latest/redirect
team=Q6L2SF6YDW
work=$(mktemp -d)
trap 'hdiutil detach -force "${work}/mnt" >/dev/null 2>&1 || true; rm -rf "${work}"' EXIT

echo "== where the latest Claude disk image is"
curl -sSI "${url}" | grep -iE '^(HTTP|location)' || true
echo "== downloading"
curl -fsSL --retry 3 -o "${work}/Claude.dmg" "${url}"
ls -l "${work}/Claude.dmg"
mkdir "${work}/mnt"
hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "${work}/mnt" "${work}/Claude.dmg" >/dev/null
src="${work}/mnt/Claude.app"
[[ -d ${src} ]] || { ls -la "${work}/mnt"; echo "no Claude.app in the disk image" >&2; exit 1; }

req="anchor apple generic and identifier \"com.anthropic.claudefordesktop\" and certificate leaf[subject.OU] = \"${team}\""
codesign --verify --deep --strict "-R=${req}" "${src}"
spctl --assess --type execute -vv "${src}"
rm -rf /Applications/Claude.app
ditto "${src}" /Applications/Claude.app
echo "installed Claude $(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Claude.app/Contents/Info.plist)"
codesign -dv --verbose=2 /Applications/Claude.app 2>&1 | grep -E '^(Identifier|TeamIdentifier|Authority=Developer)'
