#!/bin/sh
# Builds fndsa512, fndsa1024, mayo1 and mayo2 (.wasm) with the clang 9 and wasm-ld of CDT 4.1.1 (run in its image).
#   build.sh <c-fn-dsa of libfc/libraries> <liboqs 0.17.0 source tree> <output directory>
# All source trees are used unchanged; include/ holds the few headers they need, shim.c the rest.
set -e
FNDSA=$1 OQS=$2 OUT=$3
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=/usr/opt/cdt/4.1.1/bin
W=$(mktemp -d)
CC="$BIN/clang-9 --target=wasm32 -std=c11 -O2 -ffreestanding -fno-builtin -nostdinc -w -I$HERE/include"
LD="$BIN/wasm-ld --entry apply --only-export apply:function --import-memory --strip-all -z stack-size=1048576 --allow-undefined"
# --allow-undefined: for the two functions that JavaScript provides; with any other missing, the module does not load
# --import-memory: this linker does not export the memory
mkdir -p "$OUT" "$W/inc/oqs"
cp "$OQS/src/common/aes/aes_ops.h" "$W/inc/oqs/"   # liboqs installs it under oqs/
# FN-DSA: the files of the node's own library, except its system random generator
for n in 9 10; do
   mkdir "$W/f$n"
   for f in codec mq sha3 util kgen kgen_fxp kgen_gauss kgen_mp31 kgen_ntru kgen_poly kgen_zint31 sign sign_core \
            sign_fpoly sign_fpr sign_sampler vrfy; do
      $CC -I"$FNDSA" -c "$FNDSA/$f.c" -o "$W/f$n/$f.o"
   done
   $CC -DFNDSA_LOGN=$n -I"$FNDSA" -c "$HERE/shim.c" -o "$W/f$n/shim.o"
   $LD "$W"/f$n/*.o -o "$OUT/fndsa$((1 << n)).wasm"
done
for n in 1 2; do
   SRC=$OQS/src/sig/mayo/pqmayo_mayo-${n}_opt
   F="-DMAYO_VARIANT=MAYO_$n -DMAYO_BUILD_TYPE_OPT -DHAVE_RANDOMBYTES_NORETVAL -I$SRC"
   [ $n = 1 ] && F="$F -DHAVE_STACKEFFICIENT"
   mkdir "$W/m$n"
   for f in api arithmetic mayo params; do $CC $F -c "$SRC/$f.c" -o "$W/m$n/$f.o"; done
   $CC -c "$OQS/src/common/aes/aes_c.c" -I"$W/inc" -o "$W/m$n/aes_c.o"
   $CC -I"$FNDSA" -c "$FNDSA/sha3.c" -o "$W/m$n/sha3.o"
   $CC $F -I"$FNDSA" -c "$HERE/shim.c" -o "$W/m$n/shim.o"
   $LD "$W"/m$n/*.o -o "$OUT/mayo$n.wasm"
done
ls -l "$OUT"
