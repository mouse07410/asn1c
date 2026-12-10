#!/bin/sh
#
# Standalone test runner for oversized INTEGER constraint support and the
# -finteger-native-type / -flong-size code-generation options.
#
# Usage:
#   ./run.sh [ASN1C_BINARY] [SKELETONS_DIR]
#
# Defaults assume an in-tree build. Pass the compiler path explicitly for a
# separate build directory. An optional second path overrides the skeletons:
#   ASN1C_BINARY  = ../../asn1c/asn1c
#   SKELETONS_DIR = ../../skeletons
#
set -e

if [ "$#" -gt 2 ]; then
    echo "usage: $0 [ASN1C_BINARY] [SKELETONS_DIR]" >&2
    exit 2
fi

caller_dir=$(pwd -P)
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ASN1C="${1:-$here/../../asn1c/asn1c}"
SKELDIR="${2:-$here/../../skeletons}"

# Keep both paths usable after changing into a generated-code directory.
case "$ASN1C" in /*) ;; *) ASN1C="$caller_dir/$ASN1C" ;; esac
case "$SKELDIR" in /*) ;; *) SKELDIR="$caller_dir/$SKELDIR" ;; esac

if [ ! -f "$ASN1C" ] || [ ! -x "$ASN1C" ]; then
    echo "error: ASN1C_BINARY is not executable: $ASN1C" >&2
    exit 2
fi
if [ ! -d "$SKELDIR" ]; then
    echo "error: SKELETONS_DIR is not a directory: $SKELDIR" >&2
    exit 2
fi
CC="${CC:-cc}"
ASN1="$here/oversized-integers.asn1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "asn1c   : $ASN1C"
echo "skeleton: $SKELDIR"
echo

fail=0

# ---------------------------------------------------------------------------
# 1. Command-line option parsing
# ---------------------------------------------------------------------------
echo "== option parsing =="
for m in auto int32 uint32 int64 uint64; do
    if "$ASN1C" -finteger-native-type=$m -E "$ASN1" >/dev/null 2>&1; then
        echo "ok: accepts -finteger-native-type=$m"
    else
        echo "FAIL: rejected -finteger-native-type=$m"; fail=1
    fi
done
if "$ASN1C" -finteger-native-type=bogus -E "$ASN1" >/dev/null 2>&1; then
    echo "FAIL: accepted -finteger-native-type=bogus"; fail=1
else
    echo "ok: rejects -finteger-native-type=bogus"
fi
for s in 32 64; do
    if "$ASN1C" -flong-size=$s -E "$ASN1" >/dev/null 2>&1; then
        echo "ok: accepts -flong-size=$s"
    else
        echo "FAIL: rejected -flong-size=$s"; fail=1
    fi
done
if "$ASN1C" -flong-size=bogus -E "$ASN1" >/dev/null 2>&1; then
    echo "FAIL: accepted -flong-size=bogus"; fail=1
else
    echo "ok: rejects -flong-size=bogus"
fi
echo

# ---------------------------------------------------------------------------
# 2. Generated storage type per mode (the T1..T8 table)
# ---------------------------------------------------------------------------
echo "== generated storage types =="
check_storage() {  # $1=mode $2=type $3=expected
    d="$work/g_$1"; rm -rf "$d"; mkdir -p "$d"
    ( cd "$d" && "$ASN1C" -S "$SKELDIR" -gen-UPER -fwide-types \
        -finteger-native-type=$1 "$ASN1" >/dev/null 2>&1 )
    got=$(grep -hE "typedef.* $2_t" "$d/$2.h" | head -1 \
          | sed -E "s/typedef[[:space:]]+(.*)[[:space:]]+$2_t.*/\1/" \
          | tr '\t' ' ' | tr -s ' ' | sed -E 's/^ +| +$//g')
    if [ "$got" = "$3" ]; then echo "ok: $1 $2 = $got"
    else echo "FAIL: $1 $2 = '$got' (expected '$3')"; fail=1; fi
}
#            mode    type expected
# auto preserves the traditional storage decision (long / unsigned long /
# INTEGER_t); fixed-width types are only produced by the explicit modes.
check_storage auto   T1   "long"
check_storage auto   T2   "long"
check_storage auto   T3   "unsigned long"
check_storage auto   T4   "INTEGER_t"
check_storage auto   T5   "INTEGER_t"
check_storage auto   T7   "INTEGER_t"
check_storage int32  T1   "int32_t"
check_storage int32  T2   "int32_t"
check_storage int32  T3   "INTEGER_t"
check_storage int32  T4   "INTEGER_t"
check_storage int64  T4   "int64_t"
check_storage int64  T5   "INTEGER_t"
check_storage uint32 T2   "INTEGER_t"
check_storage uint32 T3   "uint32_t"
check_storage uint64 T2   "INTEGER_t"
check_storage uint64 T5   "uint64_t"

check_long_size() {  # $1=long-size $2=type $3=expected
    d="$work/long_$1_$2"; rm -rf "$d"; mkdir -p "$d"
    ( cd "$d" && "$ASN1C" -S "$SKELDIR" -gen-UPER -fwide-types \
        -flong-size=$1 "$ASN1" >/dev/null 2>&1 )
    got=$(grep -hE "typedef.* $2_t" "$d/$2.h" | head -1 \
          | sed -E "s/typedef[[:space:]]+(.*)[[:space:]]+$2_t.*/\1/" \
          | tr '\t' ' ' | tr -s ' ' | sed -E 's/^ +| +$//g')
    if [ "$got" = "$3" ]; then echo "ok: long-size=$1 $2 = $got"
    else echo "FAIL: long-size=$1 $2 = '$got' (expected '$3')"; fail=1; fi
}
check_long_size 32 T3 "unsigned long"
check_long_size 32 T4 "INTEGER_t"
check_long_size 64 T3 "long"
check_long_size 64 T4 "long"
check_long_size 64 T5 "unsigned long"
echo

# ---------------------------------------------------------------------------
# 3. Compiler-internal bigint unit test
# ---------------------------------------------------------------------------
echo "== bigint unit test =="
$CC -I"$here/../../libasn1compiler" "$here/test_bigint.c" \
    "$here/../../libasn1compiler/asn1c_bigint.c" -o "$work/test_bigint"
"$work/test_bigint" || fail=1
echo

# ---------------------------------------------------------------------------
# 4. Runtime helper tests (storage-agnostic): asn_cval_t + asn_ulong2INTEGER.
#    Generated with auto (default); test_cval only needs asn_constraint_value.h
#    and the INTEGER runtime.
# ---------------------------------------------------------------------------
echo "== runtime helper tests (asn_cval_t, asn_ulong2INTEGER) =="
gen="$work/gen"; rm -rf "$gen"; mkdir -p "$gen"
( cd "$gen" && "$ASN1C" -S "$SKELDIR" "$ASN1" >/dev/null 2>&1 )
cp "$here/test_cval.c" "$gen/"
( cd "$gen"
  for f in $(ls *.c | grep -vxE 'converter-example.c|test_cval.c'); do
      $CC -I. -c "$f" -o "${f%.c}.o" 2>/dev/null || echo "compile failed: $f"
  done
  $CC -I. test_cval.c *.o -lm -o test_cval
)
"$gen/test_cval" || fail=1
echo

# ---------------------------------------------------------------------------
# 5. Fixed-width generated-code tests.  Generate the module under explicit
#    modes so the native storage type is deterministic, then exercise
#    encode/decode round-trips and constraint enforcement through the
#    width-aware NativeInteger codec.  Oversized types (T7/T8) stay INTEGER_t.
# ---------------------------------------------------------------------------
build_and_run() {  # $1=mode $2=test-source
    mode="$1"; src="$2"; g="$work/gen_$mode"
    rm -rf "$g"; mkdir -p "$g"
    ( cd "$g" && "$ASN1C" -S "$SKELDIR" -finteger-native-type=$mode "$ASN1" >/dev/null 2>&1 )
    cp "$here/$src" "$g/"
    ( cd "$g"
      for f in $(ls *.c | grep -vxE "converter-example.c|$src"); do
          $CC -I. -c "$f" -o "${f%.c}.o" 2>/dev/null || echo "compile failed: $f"
      done
      $CC -I. "$src" *.o -lm -o test_prog
    )
    "$g/test_prog" || fail=1
}
echo "== fixed-width generated-code tests (uint64 mode) =="
build_and_run uint64 test_constraints.c
echo
echo "== fixed-width generated-code tests (int32 mode) =="
build_and_run int32 test_int32.c
echo

# ---------------------------------------------------------------------------
# 6. GitHub issue #590: same-named constrained native INTEGER members nested
#    in both CHOICE alternatives need distinct descriptors under compound
#    naming.  Assert the two references resolve to two suffixed definitions,
#    then compile and link all generated code in unsigned fixed-width modes.
# ---------------------------------------------------------------------------
run_issue590_mode() {  # $1=integer-native-type mode
    mode="$1"; g="$work/issue590_$1"
    rm -rf "$g"; mkdir -p "$g"
    if ! ( cd "$g" && "$ASN1C" -S "$SKELDIR" -fcompound-names \
        -finteger-native-type="$mode" "$here/issue-590.asn1" >/dev/null 2>&1 ); then
        echo "FAIL: issue #590 generation failed in $mode mode"; fail=1; return
    fi

    refs=$(grep -oE '&asn_DEF_direction_[0-9]+' "$g/MyChoice.c" \
        | sed 's/^&//' | sort -u || true)
    defs=$(grep -oE 'asn_TYPE_descriptor_t asn_DEF_direction_[0-9]+' \
        "$g/MyChoice.c" | sed 's/^asn_TYPE_descriptor_t //' | sort -u || true)
    ref_count=$(printf '%s\n' "$refs" | sed '/^$/d' | wc -l | tr -d ' ')
    if [ "$ref_count" -ne 2 ] || [ "$refs" != "$defs" ]; then
        echo "FAIL: issue #590 expected two distinct suffixed direction references in $mode mode"
        echo "  referenced: ${refs:-<none>}"
        echo "  defined:    ${defs:-<none>}"
        fail=1
    elif grep -Eq '(^|[^[:alnum:]_])asn_DEF_direction([;,[:space:]]|$)' \
        "$g/MyChoice.c"; then
        echo "FAIL: issue #590 emitted an unsuffixed direction descriptor in $mode mode"
        fail=1
    else
        echo "ok: issue #590 has two distinct suffixed direction descriptors in $mode mode"
    fi

    cp "$here/test_issue590.c" "$g/"
    if ! ( cd "$g" &&
        for f in *.c; do
            case "$f" in converter-example.c|test_issue590.c) continue;; esac
            if ! $CC -I. -c "$f" -o "${f%.c}.o"; then
                echo "compile failed: $f ($mode mode)" >&2
                exit 1
            fi
        done &&
        $CC -I. test_issue590.c *.o -lm -o test_issue590 ); then
        echo "FAIL: issue #590 generated sources did not compile and link in $mode mode"
        fail=1
        return
    fi
    if ! "$g/test_issue590"; then
        echo "FAIL: issue #590 runtime descriptor check failed in $mode mode"
        fail=1
    else
        echo "ok: issue #590 generated code compiles, links, and runs in $mode mode"
    fi
}

echo "== issue #590 repeated nested INTEGER descriptors =="
run_issue590_mode uint32
run_issue590_mode uint64
echo

# ---------------------------------------------------------------------------
# 7. GitHub issue #591: unconstrained INTEGER DEFAULT members may use
#    INTEGER_t even when their default value fits in a C long. Compile the
#    generated C and exercise each callback in all storage policies.
# ---------------------------------------------------------------------------
run_issue591_mode() {  # $1=integer-native-type mode
    mode="$1"; g="$work/issue591_$1"
    mkdir -p "$g"
    if ! ( cd "$g" && "$ASN1C" -S "$SKELDIR" -fcompound-names \
        -finteger-native-type="$mode" -no-gen-example -no-gen-random-fill \
        "$here/issue-591.asn1" >/dev/null 2>&1 ); then
        echo "FAIL: issue #591 generation failed in $mode mode"
        fail=1
        return
    fi

    cp "$here/test_issue591.c" "$g/"
    if ! ( cd "$g" &&
        for f in *.c; do
            case "$f" in test_issue591.c) continue;; esac
            if ! $CC -I. -c "$f" -o "${f%.c}.o"; then
                echo "compile failed: $f ($mode mode)" >&2
                exit 1
            fi
        done &&
        $CC -I. test_issue591.c *.o -lm -o test_issue591 ); then
        echo "FAIL: issue #591 generated sources did not compile and link in $mode mode"
        fail=1
        return
    fi
    if ! "$g/test_issue591"; then
        echo "FAIL: issue #591 DEFAULT callbacks failed in $mode mode"
        fail=1
    else
        echo "ok: issue #591 DEFAULT callbacks compile and run in $mode mode"
    fi
}

echo "== issue #591 INTEGER DEFAULT storage =="
for mode in auto int32 uint32 int64 uint64; do
    run_issue591_mode "$mode"
done
echo

if [ "$fail" = 0 ]; then echo "=== ALL TESTS PASSED ==="; else echo "=== FAILURES ==="; fi
exit $fail
