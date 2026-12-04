#!/bin/bash
# usage: pqc_host_test.sh <tarball of tf-psa-crypto/> <name under ~/pqc> [cmake args...]
# env: PQC_FULL=1 (config.py full), PQC_CONFIG="OPT ..." (config.py set)
set -u
tar_in=$1; w="$HOME/pqc/$2"; shift 2
rm -rf "$w"; mkdir -p "$w"; tar -xf "$tar_in" -C "$w"
cd "$w/tf-psa-crypto"
sed -i 's|^# add_subdirectory(framework)$|add_subdirectory(framework)|' CMakeLists.txt
mkdir -p "$w/shim/mbedtls"
if [ -n "${PQC_FULL:-}" ]; then python3 scripts/config.py full; fi
if [ -n "${PQC_CONFIG:-}" ]; then for o in $PQC_CONFIG; do python3 scripts/config.py set $o; done; fi
for h in bignum ecp; do echo "#include \"mbedtls/private/$h.h\"" > "$w/shim/mbedtls/$h.h"; done
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="-I$w/shim" "$@" > "$w/cmake.log" 2>&1 || { echo CMAKE_FAIL; tail -20 "$w/cmake.log"; exit 2; }
cmake --build build -j12 > "$w/build.log" 2>&1 || { echo BUILD_FAIL; grep -E 'error|Error' "$w/build.log" | head -20; exit 3; }
cd build && ctest -j12 -E "storage|psa_its|persistent_key|slot_management" --output-on-failure > "$w/ctest.log" 2>&1; rc=$?
ctest -j1 -R "storage|psa_its|persistent_key|slot_management" --output-on-failure >> "$w/ctest.log" 2>&1 || rc=1
grep -E 'tests passed|tests failed' "$w/ctest.log"; grep -E '^\s*[0-9]+ - .*(Failed|SEGFAULT|Timeout)' "$w/ctest.log" | head -20
exit $rc
