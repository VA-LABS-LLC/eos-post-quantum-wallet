#!/bin/sh
# Builds the test app, unsigned: build-app.sh <iphonesimulator|iphoneos>  -> phone/out/<sdk>/PQSign.app
#   RN=<a React Native project with node_modules>  HERMES=<hermes-engine's destroot, as CocoaPods unpacks it>
set -e
SDK=$1; cd "$(dirname "$0")/.."
OUT=phone/out/$SDK APP=phone/out/$SDK/PQSign.app
case $SDK in
iphonesimulator) TARGET=arm64-apple-ios15.1-simulator SLICE=ios-arm64_x86_64-simulator ;;
iphoneos) TARGET=arm64-apple-ios15.1 SLICE=ios-arm64 ;;
esac
FW=$HERMES/Library/Frameworks/universal/hermes.xcframework/$SLICE
sh phone/native/build.sh $SDK $OUT
node phone/bundle.mjs phone/out/bundle.js > phone/out/bundle.log 2>&1 || { cat phone/out/bundle.log; exit 1; }
mkdir -p $APP/Frameworks
"$HERMES/bin/hermesc" -O -emit-binary -w -out $APP/bundle.hbc phone/out/bundle.js
xcrun --sdk $SDK clang++ -target $TARGET -std=c++20 -O2 -fobjc-arc -fmodules -Iphone/native -I"$HERMES/include" -F"$FW" \
   phone/app/main.mm $OUT/libpq.a -framework hermes -framework UIKit -framework Security -framework Foundation \
   -Wl,-rpath,@executable_path/Frameworks -o $APP/PQSign
cp -R "$FW/hermes.framework" $APP/Frameworks/
cp phone/app/Info.plist $APP/Info.plist
echo "built $APP"
