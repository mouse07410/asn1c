#!/bin/sh
# Regression: OBJECT IDENTIFIER/RELATIVE-OID object-set values longer than
# 256 encoded bytes.
#
# Javier (mr-j0nes), PR #638, 2026-12-16. Check complete encodings above
# 256 bytes, then exercise the numeric arc and arc-count limits.
set -eu

top_builddir=${top_builddir:-../..}
top_srcdir=${top_srcdir:-../..}

path_from_testdir() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '../%s\n' "$1" ;;
    esac
}

ASN1C="$(path_from_testdir "${top_builddir}")/asn1c/asn1c"
SKELETONS_DIR="$(path_from_testdir "${top_srcdir}")/skeletons"

testdir=$(mktemp -d "$(pwd)/test-IOC-long-oid.XXXXXX")
trap 'rm -rf "${testdir}"' 0
cd "${testdir}"

# Repeat token $2 exactly $1 times with spaces. Example: repeat_token 2 0
# prints " 0 0". Returns awk's exit status. No files or exceptions.
# ASN.1C maintainers, 2026-12-16, factors PR #638's repetitive fixture.
repeat_token() {
    awk -v count="$1" -v token="$2" 'BEGIN { for (i = 0; i < count; i++) printf " %s", token }'
}

# Write an object-set fixture to input.asn for type $1 and numeric arcs $2.
# Returns the file write status. Example: write_schema "OBJECT IDENTIFIER" "1 2".
# ASN.1C maintainers, 2026-12-16, adapted from Javier's PR #638.
write_schema() {
    cat > input.asn <<ASN
OidObjects DEFINITIONS ::= BEGIN
ID-CLASS ::= CLASS { &id $1 UNIQUE, &Type }
S ID-CLASS ::= { { &id { $2 }, &Type UTF8String } }
A ::= SEQUENCE { oidid ID-CLASS.&id ({S}), oidval ID-CLASS.&Type ({S}{@oidid}) }
END
ASN
}

# Check file $1 for the complete initializer $3 and use $2 in failures.
# Exits nonzero on failure. Example: check_value A.c "one byte" "(uint8_t[]){ 42}, 1".
# Javier (mr-j0nes), PR #638, 2026-12-16.
check_value() {
    file=$1
    label=$2
    expected=$3
    if [ ! -s "${file}" ]; then
        echo "FAIL: ${file} was not generated" >&2
        exit 1
    fi
    case "$(cat "${file}")" in
        *"${expected}"*) ;;
        *)
            echo "FAIL: ${file} does not contain the expected ${label} value" >&2
            exit 1
            ;;
    esac
}

# Each 2^60 arc occupies nine bytes. The absolute OID adds the byte for 1.2.
long_arcs=$(repeat_token 30 1152921504606846976)
long_bytes=$(repeat_token 30 '144, 128, 128, 128, 128, 128, 128, 128, 0,')
write_schema "OBJECT IDENTIFIER" "1 2${long_arcs}"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
check_value A.c "271-byte OBJECT IDENTIFIER" "(uint8_t[]){ 42,${long_bytes%,}}, 271"

write_schema RELATIVE-OID "${long_arcs}"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
check_value A.c "270-byte RELATIVE-OID" "(uint8_t[]){${long_bytes%,}}, 270"

# Check zero, a base-128 boundary, and the full ten-byte unsigned range.
write_schema RELATIVE-OID "0 127 128 18446744073709551615"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
check_value A.c "unsigned arc boundaries" \
    "(uint8_t[]){ 0, 127, 129, 0, 129, 255, 255, 255, 255, 255, 255, 255, 255, 127}, 14"

write_schema "OBJECT IDENTIFIER" "1 . 2.840"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
check_value A.c "dotted OBJECT IDENTIFIER" "(uint8_t[]){ 42, 134, 72}, 3"

# Check the largest encodable combined root, and the exact arc-count limit.
write_schema "OBJECT IDENTIFIER" "2 18446744073709551535"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
check_value A.c "maximum combined root" "(uint8_t[]){ 129, 255, 255, 255, 255, 255, 255, 255, 255, 127}, 10"

write_schema RELATIVE-OID "$(repeat_token 64 0)"
"${ASN1C}" -S "${SKELETONS_DIR}" input.asn
zero_bytes=$(repeat_token 64 '0,')
check_value A.c "64-arc RELATIVE-OID" "(uint8_t[]){${zero_bytes%,}}, 64"

# Expect type $1 and arc text $2 to fail with diagnostic $3, with no new A.c.
# Exits nonzero on failure. Example: reject_value RELATIVE-OID -1 "Invalid numeric".
# ASN.1C maintainers, 2026-12-16, tests validation in the C emitter.
reject_value() {
    write_schema "$1" "$2"
    rm -f A.c
    if "${ASN1C}" -S "${SKELETONS_DIR}" input.asn > output.log 2>&1 \
        || ! grep -F "$3" output.log >/dev/null || [ -e A.c ]; then
        cat output.log >&2
        echo "FAIL: expected compiler rejection of $1 { $2 }" >&2
        exit 1
    fi
}

reject_value RELATIVE-OID "18446744073709551616" "Invalid numeric RELATIVE-OID"
reject_value RELATIVE-OID "$(repeat_token 65 0)" "Invalid numeric RELATIVE-OID"
reject_value RELATIVE-OID "1.." "Invalid numeric RELATIVE-OID"
reject_value "OBJECT IDENTIFIER" "1" "Invalid numeric OBJECT IDENTIFIER"
reject_value "OBJECT IDENTIFIER" "3 0" "Invalid first two arcs"
reject_value "OBJECT IDENTIFIER" "1 40" "Invalid first two arcs"
reject_value "OBJECT IDENTIFIER" "2 18446744073709551536" "subidentifier in object set exceeds 64 bits"

echo "PASS: C object-set OID encoding and numeric validation"
