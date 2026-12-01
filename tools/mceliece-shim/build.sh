set -eu
: "Build the test-only Classic McEliece shims: PQCLEAN=/path/to/PQClean sh tools/mceliece-shim/build.sh [outDir]"
: "${PQCLEAN:?set PQCLEAN to a PQClean checkout}"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/bin"}
CC=${CC:-cc}
mkdir -p "$OUT"
for SET in 348864 460896 6688128 6960119 8192128; do
  DIR="$PQCLEAN/crypto_kem/mceliece$SET/clean"
  NS="PQCLEAN_MCELIECE${SET}_CLEAN_"
  $CC -O2 -std=c99 -DNS="$NS" -I"$DIR" -I"$PQCLEAN/common" \
    "$HERE/shim.c" $(ls "$DIR"/*.c) "$PQCLEAN/common/fips202.c" "$PQCLEAN/common/aes.c" \
    -o "$OUT/mceliece$SET"
  echo "built $OUT/mceliece$SET: $("$OUT/mceliece$SET" sizes)"
done
