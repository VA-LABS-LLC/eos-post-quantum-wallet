#!/bin/sh
# Builds libpq.a for arm64.
#   build.sh <macosx|iphonesimulator|iphoneos> <output directory>
# FNDSA, MLDSA, OQS: source trees as in wasm/build.sh, MLDSA being libfc's copy of mldsa-native; used unchanged,
# except that slhdsa-c's SHA-256 compression gives way to sha256_arm.c.
# Every scheme is linked into one object that shows only its own three or four functions, because they bring functions
# of the same name (SHAKE above all).
set -e
SDK=$1 OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$HERE/../../..
FNDSA=${FNDSA:-$ROOT/eos-post-quantum-spring/libraries/libfc/libraries/c-fn-dsa}
MLDSA=${MLDSA:-$ROOT/eos-post-quantum-spring/libraries/libfc/libraries/mldsa-native}
OQS=${OQS:-$ROOT/vendor-src/oqs}
case $SDK in
macosx) TARGET=arm64-apple-macos13.0 PLATFORM="macos 13.0" ;;
iphonesimulator) TARGET=arm64-apple-ios15.1-simulator PLATFORM="ios-simulator 15.1" ;;
iphoneos) TARGET=arm64-apple-ios15.1 PLATFORM="ios 15.1" ;;
*) echo "which SDK?"; exit 1 ;;
esac
VERSION=$(xcrun --sdk $SDK --show-sdk-version)
CC="xcrun --sdk $SDK clang -target $TARGET -std=c11 -O2 -w"
W=$(mktemp -d)
mkdir -p "$OUT" "$W/inc/oqs"
cp "$OQS/src/common/aes/aes_ops.h" "$W/inc/oqs/"
for f in fips202.h randombytes.h oqs/common.h; do cp "$HERE/../../wasm/include/$f" "$W/inc/$f"; done
printf '#pragma once\n#define OQS_API\n' > "$W/inc/oqs/oqs.h"
# scheme <NAME> <flags> -- <files>: compiles them with shim.c and hides everything but the scheme's own functions
scheme() {
   NAME=$1 FLAGS=$2; shift 2
   D=$W/$NAME; mkdir "$D"; i=0
   for f in "$@"; do i=$((i + 1)); $CC $FLAGS -c "$f" -o "$D/$i.o"; done
   $CC $FLAGS -I"$HERE" -Dkeygen=pq_${NAME}_keygen -Dsign=pq_${NAME}_sign -Dverify=pq_${NAME}_verify -Dpublickey=pq_${NAME}_publickey \
      -c "$HERE/../../wasm/shim.c" -o "$D/shim.o"
   printf '_pq_%s_*\n' "$NAME" > "$D/show"
   xcrun --sdk $SDK ld -r -arch arm64 -platform_version $PLATFORM $VERSION -exported_symbols_list "$D/show" "$D"/*.o -o "$W/$NAME.o"
}
F=""; for f in codec mq sha3 util kgen kgen_fxp kgen_gauss kgen_mp31 kgen_ntru kgen_poly kgen_zint31 sign sign_core \
               sign_fpoly sign_fpr sign_sampler vrfy; do F="$F $FNDSA/$f.c"; done
for n in 9 10; do scheme FNDSA$((1 << n)) "-DFNDSA_LOGN=$n -I$FNDSA" $F; done
M=""; for f in ct debug packing poly poly_kl polyvec polyvec_lazy sign; do M="$M $MLDSA/mldsa/src/$f.c"; done
for s in 44 65 87; do
   scheme MLDSA$s "-DMLDSA=FC_MLDSA${s}_C -DMLD_CONFIG_FILE=\"fc_mldsa_config.h\" -DMLD_CONFIG_PARAMETER_SET=$s -DMLD_CONFIG_NAMESPACE_PREFIX=FC_MLDSA${s}_C -I$MLDSA/glue -I$MLDSA/mldsa/src -I$FNDSA" $M $FNDSA/sha3.c
done
S=$OQS/src/sig/slh_dsa/slh_dsa_c
sed 's/^void sha2_256_compress(void/void sha2_256_compress_portable(void/' "$S/sha2_256.c" > "$W/sha2_256.c"
scheme SLHDSA128S "-DSLHDSA -I$S -I$W/inc -march=armv8-a+sha2" $S/slh_dsa.c $S/slh_sha2.c $S/slh_shake.c $W/sha2_256.c $HERE/sha256_arm.c $S/sha2_512.c $S/sha3_api.c $S/sha3_f1600.c
for n in 1 2; do
   SRC=$OQS/src/sig/mayo/pqmayo_mayo-${n}_opt
   X="-DMAYO_VARIANT=MAYO_$n -DMAYO_BUILD_TYPE_OPT -DHAVE_RANDOMBYTES_NORETVAL -I$SRC -I$FNDSA -I$W/inc"
   [ $n = 1 ] && X="$X -DHAVE_STACKEFFICIENT"
   scheme MAYO$n "$X" $SRC/api.c $SRC/arithmetic.c $SRC/mayo.c $SRC/params.c $OQS/src/common/aes/aes_c.c $FNDSA/sha3.c
done
$CC -c "$HERE/pq_native.c" -o "$W/pq_native.o"
$CC -c "$HERE/base58.c" -o "$W/base58.o"
rm -f "$OUT/libpq.a"
xcrun ar rcs "$OUT/libpq.a" "$W"/*.o
ls -l "$OUT/libpq.a"
