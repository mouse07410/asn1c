#!/bin/sh
# Build a small two-PDU driver and verify its list options using real descriptors.
# Arguments are the test source/build directories and top source/build directories.
set -eu

srcdir=$1 abs_builddir=$2 abs_top_srcdir=$3 abs_top_builddir=$4
export srcdir abs_builddir abs_top_srcdir abs_top_builddir
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/asn1c-pdu-options.XXXXXX")
trap 'rm -rf "$work_dir"' EXIT
trap 'exit 1' HUP INT TERM

cd "$work_dir"
if ! GENERATE_CORPUS=no LIBFUZZER_CFLAGS= RNDTEMP=.tmp.random \
    "$srcdir/check-bundles.sh" --asn1c -pdu=all -e ber -t \
    'T ::= INTEGER (0..10) U ::= BOOLEAN -- PDUS=T,U' >build.log 2>&1; then
    cat build.log >&2
    exit 1
fi

driver="./.tmp.random/random-test-driver"

# Repeated options accumulate names, so both PDUs must pass the exact assertion.
"$driver" -c -e ber -p T -p U -E T -E U -n 1

# Purpose: Assert an explicit empty or delimiter-only list is a usage error.
# Source: PR #635. Version/date: 2026-12-10, initial regression.
# Inputs: option name and its invalid value. Returns: zero on the expected error.
# Exceptions: exits the script on failure. Responsible party: asn1c maintainers.
# History: added for the shared PDU list parser. Example: expect_usage -E ','.
expect_usage() {
    status=0
    "$driver" -c -e ber "$1" "$2" -n 1 >driver.log 2>&1 || status=$?
    if [ "$status" -ne 64 ] || ! grep -q -- "$1 requires" driver.log; then
        cat driver.log >&2
        printf 'Expected EX_USAGE for %s, got %s\n' "$1" "$status" >&2
        exit 1
    fi
}

whitespace=$(printf ' \t\r\n\014\013 ')
for option in -p -E; do
    expect_usage "$option" ''
    expect_usage "$option" ','
    expect_usage "$option" "$whitespace"
done

echo 'PASS: generated driver PDU options'
