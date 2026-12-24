#!/bin/sh
# Fills in what git does not hold: lib/ (the wallet's JavaScript) and vendor/ (the algorithms for iPhone and simulator).
set -e
cd "$(dirname "$0")"
rm -rf lib vendor; mkdir -p lib vendor
cp ../src/install.js ../src/algorithms.js ../src/base58.js lib/
for sdk in iphoneos iphonesimulator; do sh ../phone/native/build.sh $sdk ../phone/out/$sdk > /dev/null; done
xcodebuild -create-xcframework -library ../phone/out/iphoneos/libpq.a -library ../phone/out/iphonesimulator/libpq.a -output vendor/pq.xcframework > /dev/null
cp ../phone/native/pq_native.h ios/pq_native.h
ls lib vendor
