#!/bin/sh
# Signs an app built here and puts it on a connected iPhone (SIGN_ONLY=1: only signs).
#   install.sh <.app> <bundle id> <device id from "xcrun devicectl list devices"> <wildcard development profile> <certificate hash>
set -e
APP=$1 ID=$2
T=$(mktemp -d)
cp "$4" "$APP/embedded.mobileprovision"
security cms -D -i "$4" > "$T/p.plist"
/usr/libexec/PlistBuddy -x -c 'Print :Entitlements' "$T/p.plist" > "$T/e.plist"
TEAM=$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.team-identifier' "$T/e.plist")
/usr/libexec/PlistBuddy -c "Set :application-identifier $TEAM.$ID" "$T/e.plist"
/usr/libexec/PlistBuddy -c 'Delete :keychain-access-groups' "$T/e.plist" 2> /dev/null || true
/usr/libexec/PlistBuddy -c 'Add :keychain-access-groups array' -c "Add :keychain-access-groups:0 string $TEAM.$ID" "$T/e.plist"
for f in "$APP"/Frameworks/* "$APP"/*.dylib; do [ ! -e "$f" ] || codesign -f -s "$5" "$f"; done
codesign -f -s "$5" --entitlements "$T/e.plist" "$APP"
[ -z "$SIGN_ONLY" ] || exit 0
xcrun devicectl device install app --device "$3" "$APP"
xcrun devicectl device process launch --console --device "$3" "$ID"
