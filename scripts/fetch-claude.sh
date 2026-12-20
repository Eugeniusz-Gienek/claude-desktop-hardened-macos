#!/usr/bin/env bash
# Installs the official Claude app from Anthropic into /Applications, after
# checking that it is signed by Anthropic (team Q6L2SF6YDW) and notarized.
# Used by the GitHub workflow; on your own Mac, install Claude from
# claude.ai/download instead.
#
# The archive comes from Anthropic's release feed for macOS, the feed that
# Claude's own updater and Homebrew use. claude.ai's download page is behind
# a bot check that refuses build machines.
#
#   scripts/fetch-claude.sh
set -euo pipefail
feed=https://downloads.claude.ai/releases/darwin/universal/RELEASES.json
team=Q6L2SF6YDW
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
get() { curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 "$@"; }

echo "== release feed"
get -o "${work}/releases.json" "${feed}"
read -r version url < <(python3 - "${work}/releases.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
cur = d["currentRelease"]
entry = next((r for r in d["releases"] if r.get("version") == cur), d["releases"][-1])
print(cur, entry["updateTo"]["url"])
PY
)
echo "current release: ${version}"
echo "archive: ${url}"
case "${url}" in
	https://downloads.claude.ai/*.zip) ;;
	*) echo "unexpected archive address" >&2; exit 1 ;;
esac

echo "== downloading"
get -o "${work}/Claude.zip" "${url}"
ls -l "${work}/Claude.zip"
mkdir "${work}/x"
ditto -x -k "${work}/Claude.zip" "${work}/x"
src="${work}/x/Claude.app"
[[ -d ${src} ]] || { ls -la "${work}/x"; echo "no Claude.app in the archive" >&2; exit 1; }

echo "== checking"
req="anchor apple generic and identifier \"com.anthropic.claudefordesktop\" and certificate leaf[subject.OU] = \"${team}\""
codesign --verify --deep --strict "-R=${req}" "${src}"
spctl --assess --type execute -vv "${src}"
rm -rf /Applications/Claude.app
ditto "${src}" /Applications/Claude.app
echo "installed Claude $(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Claude.app/Contents/Info.plist)"
codesign -dv --verbose=2 /Applications/Claude.app 2>&1 | grep -E '^(Identifier|TeamIdentifier|Authority=Developer)'
