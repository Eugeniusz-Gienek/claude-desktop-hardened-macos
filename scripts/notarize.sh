#!/usr/bin/env bash
# Sends a signed disk image to Apple's notary service and staples the ticket.
# Only for builds signed with a Developer ID (CH_SIGN_IDENTITY). Needs an App
# Store Connect API key:
#   CH_NOTARY_KEY      path to the AuthKey_XXXXXXXXXX.p8 file
#   CH_NOTARY_KEY_ID   its key ID
#   CH_NOTARY_ISSUER   the issuer ID of your team
#
#   scripts/notarize.sh build/ClaudeHardened-1.0.0.dmg
set -euo pipefail
file=${1:?usage: notarize.sh FILE.dmg}
: "${CH_NOTARY_KEY:?}" "${CH_NOTARY_KEY_ID:?}" "${CH_NOTARY_ISSUER:?}"
xcrun notarytool submit "${file}" --key "${CH_NOTARY_KEY}" --key-id "${CH_NOTARY_KEY_ID}" \
	--issuer "${CH_NOTARY_ISSUER}" --wait --timeout 30m
xcrun stapler staple "${file}"
spctl --assess --type open --context context:primary-signature -vv "${file}"
