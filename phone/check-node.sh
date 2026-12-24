#!/bin/sh
# The app's signatures against the node's C++ code:  check-node.sh <cleos> < Documents/vectors.txt
# Each transaction must give back the key that signed it; with one changed field it must not.
CLEOS=$1 OK=0 BAD=0
while read -r line; do
   eval "$(printf '%s' "$line" | python3 -I -c '
import json,sys
v = json.loads(sys.stdin.read())
assert v["type"].isalnum() and v["chain"].isalnum() and v["pub"].replace("_", "").isalnum()
json.dump(v["transaction"], open("/tmp/pq-tx.json", "w"))
v["transaction"]["ref_block_num"] ^= 1
json.dump(v["transaction"], open("/tmp/pq-tx-changed.json", "w"))
print("TYPE=%s CHAIN=%s PUB=%s" % (v["type"], v["chain"], v["pub"]))')"
   case $TYPE in K1) ;; *)
      if "$CLEOS" --no-auto-keosd validate signatures /tmp/pq-tx.json -c "$CHAIN" 2>&1 | grep -q "$PUB" &&
         ! "$CLEOS" --no-auto-keosd validate signatures /tmp/pq-tx-changed.json -c "$CHAIN" 2>&1 | grep -q "$PUB"; then
         OK=$((OK + 1)); echo "[PASS] $TYPE"; else BAD=$((BAD + 1)); echo "[FAIL] $TYPE"; "$CLEOS" --no-auto-keosd validate signatures /tmp/pq-tx.json -c "$CHAIN" 2>&1 | head -c 400; fi ;;
   esac
done
echo "$OK passed, $BAD failed"
