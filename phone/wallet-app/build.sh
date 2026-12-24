#!/bin/sh
# Builds the test wallet from files already on this computer; nothing is downloaded.
#   RN=<Expo project with node_modules>  PODS=<CocoaPods' Pods/External cache>  build.sh <iphonesimulator|iphoneos>
# Everything happens in phone/out/wallet. RN is only copied from.
set -e
SDK=$1; HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); W=$ROOT/phone/out/wallet
export LANG=en_US.UTF-8
mkdir -p "$W/ios" "$W/tarballs"
if [ ! -d "$W/node_modules" ]; then
   cp -Rc "$RN/node_modules" "$W/node_modules" # clones: no extra room on APFS
   for p in "$ROOT"/node_modules/@*/* "$ROOT/node_modules/bn.js" "$ROOT/node_modules/pako"; do
      n=${p#"$ROOT/node_modules/"}; rm -rf "$W/node_modules/$n"; cp -Rc "$p" "$W/node_modules/$n"
   done
fi
sh "$ROOT/react-native-pq/build.sh" > /dev/null
rm -rf "$W/node_modules/react-native-pq-prototype"; cp -R "$ROOT/react-native-pq" "$W/node_modules/react-native-pq-prototype"
cp "$HERE"/*.js "$HERE"/*.json "$W/"; cp "$HERE"/ios/* "$W/ios/"
cd "$W"
T=$W/tarballs
[ -f "$T/hermes.tar.gz" ] || tar -C "$PODS"/hermes-engine/* -czf "$T/hermes.tar.gz" .
[ -f "$T/core.tar.gz" ] || tar -C "$PODS"/React-Core-prebuilt/*/React.xcframework -czf "$T/core.tar.gz" .
[ -f "$T/deps.tar.gz" ] || tar -C "$PODS"/ReactNativeDependencies/* -czf "$T/deps.tar.gz" framework
export HERMES_ENGINE_TARBALL_PATH=$T/hermes.tar.gz RCT_TESTONLY_RNCORE_TARBALL_PATH=$T/core.tar.gz RCT_USE_LOCAL_RN_DEP=$T/deps.tar.gz
export RCT_USE_RN_DEP=1 RCT_USE_PREBUILT_RNCORE=1 RCT_NEW_ARCH_ENABLED=1
# a proxy that does not exist: whatever tries to download fails instead
export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 all_proxy=http://127.0.0.1:9 COCOAPODS_DISABLE_STATS=1 CP_HOME_DIR=$W/cocoapods
CI=1 EXPO_OFFLINE=1 EXPO_NO_TELEMETRY=1 EXPO_NO_DOTENV=1 node node_modules/expo/bin/cli export:embed --entry-file index.js --platform ios --dev false --minify false --bundle-output ios/main.jsbundle --reset-cache > bundle.log 2>&1 || { tail -30 bundle.log; exit 1; }
"$PODS"/hermes-engine/*/destroot/bin/hermesc -O -emit-binary -w -out ios/main.hbc ios/main.jsbundle && mv ios/main.hbc ios/main.jsbundle
# CocoaPods wants a catalogue even when every pod is local: an empty one
[ -d specs ] || { mkdir -p specs/Specs; touch specs/Specs/.keep; git -C specs init -q; git -C specs add .; git -C specs -c user.name=x -c user.email=x@example.invalid commit -qm empty; }
export SPECS=file://$W/specs
cd ios
[ -d PQWallet.xcodeproj ] || GEM_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v pod)")")")/libexec "$(brew --prefix ruby)/bin/ruby" project.rb
pod install > ../pod.log 2>&1 || { tail -40 ../pod.log; exit 1; }
xcodebuild -workspace PQWallet.xcworkspace -scheme PQWallet -configuration Debug -sdk $SDK -derivedDataPath ../build -jobs 4 \
   ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=$([ $SDK = iphonesimulator ] && echo YES || echo NO) CODE_SIGN_IDENTITY=- > ../xcode.log 2>&1 || { grep -E "error:|fatal" ../xcode.log | sort -u | head -30; tail -5 ../xcode.log; exit 1; }
echo "built $W/build/Build/Products/Debug-$SDK/PQWallet.app"
