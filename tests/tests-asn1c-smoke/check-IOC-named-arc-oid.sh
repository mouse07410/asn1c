#!/bin/sh
# Regression: standard OBJECT IDENTIFIER/RELATIVE-OID value forms
# (X.680 §32.3-§32.6/§33.3, X.660 Annex A, X.690 §8.19.2/§8.19.4/§8.20)
# and defined object class references (X.681 §9.1-§9.2).
set -eu

top_builddir=${top_builddir:-../..}
top_srcdir=${top_srcdir:-../..}

TOP_BUILD_ABS=$(cd "${top_builddir}" && pwd)
TOP_SRC_ABS=$(cd "${top_srcdir}" && pwd)
ASN1C="${TOP_BUILD_ABS}/asn1c/asn1c"
SKELETONS_DIR="${TOP_SRC_ABS}/skeletons"
SCHEMA_SRC="${TOP_SRC_ABS}/tests/tests-asn1c-compiler/612-ioc-named-arc-oid-OK.asn1"

testdir=$(mktemp -d "$(pwd)/test-IOC-named-arc-oid.XXXXXX")
trap 'rm -rf "${testdir}"' 0
cd "${testdir}"

repeat_token() {
    awk -v count="$1" -v token="$2" \
        'BEGIN { for (i = 0; i < count; i++) printf " %s", token }'
}

check_generated() {
    file=$1
    expected=$2
    if ! grep -F -- "${expected}" "${file}" >/dev/null; then
        echo "FAIL: ${file} does not contain: ${expected}" >&2
        sed -n '1,120p' "${file}" >&2
        exit 1
    fi
}

# Positive matrix: generated C bytes for every standard value form.
mkdir positive
(
    cd positive
    "${ASN1C}" -S "${SKELETONS_DIR}" "${SCHEMA_SRC}" >asn1c.log 2>&1
)

check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 47}, 1 }; /* { iso 7 } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 49}, 1 }; /* { iso arcNine } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 43, 4}, 2 }; /* { iso(1) identifiedorganization(3) example(4) } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 43, 9}, 2 }; /* { iso(1) identifiedorganization(arcThree) example(arcNine) } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 43, 11}, 2 }; /* { iso(1) identifiedorganization(arcThree) 11 } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 43, 3}, 2 }; /* { iso(1) identifiedorganization(3) arcThree } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 42, 3}, 2 }; /* { 1 2 3 } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 43, 0}, 2 }; /* { prefixOid example(0) } */'
check_generated positive/AllFormsSeq.c \
    '(uint8_t[]){ 45, 6, 0}, 3 }; /* { iso relComponent example(0) } */'
check_generated positive/NamedEquivSeq.c \
    '(uint8_t[]){ 43, 0}, 2 }; /* { iso(1) identifiedorganization(3) example(0) } */'
check_generated positive/NumericEquivSeq.c \
    '(uint8_t[]){ 43, 0}, 2 }; /* { 1 3 0 } */'
check_generated positive/RelNamedSeq.c \
    '(uint8_t[]){ 9, 8, 9}, 3 }; /* { arcNine 8 example(arcNine) } */'
check_generated positive/RelNumericSeq.c \
    '(uint8_t[]){ 9, 8, 9}, 3 }; /* { 9 8 9 } */'
check_generated positive/RelDefinedSeq.c \
    '(uint8_t[]){ 5, 6, 7}, 3 }; /* { relComponent 7 } */'
check_generated positive/RelDefinedSeq.c \
    '(uint8_t[]){ 5, 6, 8}, 3 }; /* { 5 6 8 } */'
check_generated positive/RootNameSeq.c \
    '(uint8_t[]){ 3}, 1 }; /* { itu-t 3 } */'
check_generated positive/RootNameSeq.c \
    '(uint8_t[]){ 4}, 1 }; /* { ccitt 4 } */'
check_generated positive/RootNameSeq.c \
    '(uint8_t[]){ 45}, 1 }; /* { iso 5 } */'
check_generated positive/RootNameSeq.c \
    '(uint8_t[]){ 81}, 1 }; /* { joint-iso-itu-t 1 } */'
check_generated positive/RootNameSeq.c \
    '(uint8_t[]){ 82}, 1 }; /* { joint-iso-ccitt 2 } */'
check_generated positive/ImportedSeq.c \
    '(uint8_t[]){ 43, 1}, 2 }; /* { prefixOid example(1) } */'
check_generated positive/ImportedRelSeq.c \
    '(uint8_t[]){ 5, 6, 4}, 3 }; /* { relComponent 4 } */'
check_generated positive/ChainUse.c \
    '(uint8_t[]){ 43, 42}, 2 }; /* { iso 3 42 } */'

# Parameterized ObjectClassAssignment (X.681 §9.2) is a class reference too:
# the shared C path must compile the corpus schema without runtime artifacts.
param_dir="param-class"
mkdir -p "${param_dir}/out"
if ! "${ASN1C}" -S "${SKELETONS_DIR}" -D "${param_dir}/out" \
    "${TOP_SRC_ABS}/tests/tests-asn1c-compiler/112-param-class-OK.asn1" \
    >"${param_dir}/log" 2>&1; then
    echo "FAIL: parameterized object class assignment did not compile" >&2
    cat "${param_dir}/log" >&2
    exit 1
fi
for reference in SCLASS PCLASS; do
    if [ -e "${param_dir}/out/${reference}.c" ] \
       || [ -e "${param_dir}/out/${reference}.h" ]; then
        echo "FAIL: parameterized class reference generated ${reference} C files" >&2
        exit 1
    fi
    if grep -R -F -- "asn_DEF_${reference}" "${param_dir}/out" \
        >/dev/null 2>&1; then
        echo "FAIL: parameterized class reference generated asn_DEF_${reference}" >&2
        exit 1
    fi
done

# Defined object class references must not produce type files or descriptors.
for reference in SINGLE-REF CHAIN-MID CHAIN-TOP; do
    sym=$(printf '%s' "${reference}" | tr '-' '_')
    if [ -e "positive/${reference}.c" ] || [ -e "positive/${reference}.h" ]; then
        echo "FAIL: defined object class reference generated ${reference} C files" >&2
        exit 1
    fi
    if [ -e "positive/${sym}.c" ] || [ -e "positive/${sym}.h" ]; then
        echo "FAIL: defined object class reference generated ${sym} C files" >&2
        exit 1
    fi
    if grep -R -F -- "asn_DEF_${sym}" \
        positive/Makefile.am.libasncodec positive/pdu_collection.c \
        positive/*.c positive/*.h >/dev/null 2>&1; then
        echo "FAIL: defined object class reference generated asn_DEF_${sym}" >&2
        exit 1
    fi
    if grep -R -F -- "${reference}.h" positive/*.c positive/*.h >/dev/null 2>&1 \
       || grep -R -F -- "${sym}.h" positive/*.c positive/*.h >/dev/null 2>&1; then
        echo "FAIL: generated C refers to ${reference} header" >&2
        exit 1
    fi
done

# Compile the generated positive module and exercise selectors and fields.
(
    cd positive
    "${MAKE:-make}" -f converter-example.mk libasncodec.a >make.log 2>&1
)

cat > positive/smoke_oid.c <<'CODE'
#undef NDEBUG
#include <assert.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <AllFormsSeq.h>
#include <RootNameSeq.h>
#include <NamedEquivSeq.h>
#include <NumericEquivSeq.h>
#include <RelNamedSeq.h>
#include <RelNumericSeq.h>
#include <RelDefinedSeq.h>
#include <SingleUse.h>
#include <ChainUse.h>
#include <ImportedSeq.h>

#include <OBJECT_IDENTIFIER.h>
#include <RELATIVE-OID.h>
#include <UTF8String.h>
#include <OCTET_STRING.h>
#include <VisibleString.h>
#include <constr_TYPE.h>

static const asn_TYPE_member_t *
find_member(const asn_TYPE_descriptor_t *td, const char *name) {
    size_t i;
    assert(td && td->elements);
    for(i = 0; i < td->elements_count; i++) {
        if(td->elements[i].name && strcmp(td->elements[i].name, name) == 0)
            return &td->elements[i];
    }
    return NULL;
}

static asn_type_selector_result_t
select_oid(const asn_TYPE_descriptor_t *td, const char *id_name,
           const char *val_name, const unsigned char *bytes, size_t len,
           asn_TYPE_descriptor_t *id_type) {
    const asn_TYPE_member_t *idm = find_member(td, id_name);
    const asn_TYPE_member_t *vm = find_member(td, val_name);
    unsigned char *parent;
    OBJECT_IDENTIFIER_t *oid;
    asn_type_selector_result_t result;

    assert(idm != NULL);
    assert(idm->type == id_type);
    assert(vm != NULL);
    assert(vm->type_selector != NULL);
    parent = calloc(1, (size_t)idm->memb_offset + sizeof(*oid));
    assert(parent != NULL);
    oid = (OBJECT_IDENTIFIER_t *)(void *)(parent + idm->memb_offset);
    oid->buf = (uint8_t *)(void *)bytes;
    oid->size = len;
    result = (*vm->type_selector)(td, parent);
    free(parent);
    return result;
}

int
main(void) {
    static const unsigned char oid_equal[] = { 43, 0 };
    static const unsigned char oid_other[] = { 43, 1 };
    static const unsigned char rel_equal[] = { 9, 8, 9 };
    static const unsigned char rel_other[] = { 9, 8, 8 };
    static const unsigned char chain_oid[] = { 43, 42 };
    static const unsigned char chain_other[] = { 43, 43 };
    static const unsigned char splice_oid[] = { 45, 6, 0 };
    static const unsigned char bare_int_ref[] = { 43, 3 };
    static const unsigned char quoted_oid[] = { 42, 3 };
    static const unsigned char quoted_rel[] = { 5, 6, 8 };
    static const unsigned char joint_itu_root[] = { 81 };
    static const unsigned char imported_oid[] = { 43, 1 };
    asn_type_selector_result_t selected;

    selected = select_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
                          splice_oid, sizeof(splice_oid),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_VisibleString);
    assert(selected.presence_index == 7);
    selected = select_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
                          bare_int_ref, sizeof(bare_int_ref),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    assert(selected.presence_index == 8);
    selected = select_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
                          quoted_oid, sizeof(quoted_oid),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    assert(selected.presence_index == 9);
    selected = select_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
                          joint_itu_root, sizeof(joint_itu_root),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_IA5String);
    assert(selected.presence_index == 4);

    selected = select_oid(&asn_DEF_NamedEquivSeq, "namedId", "namedVal",
                          oid_equal, sizeof(oid_equal),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    selected = select_oid(&asn_DEF_NumericEquivSeq, "numericId", "numericVal",
                          oid_equal, sizeof(oid_equal),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    selected = select_oid(&asn_DEF_NamedEquivSeq, "namedId", "namedVal",
                          oid_other, sizeof(oid_other),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == NULL);
    selected = select_oid(&asn_DEF_NumericEquivSeq, "numericId", "numericVal",
                          oid_other, sizeof(oid_other),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == NULL);

    selected = select_oid(&asn_DEF_RelNamedSeq, "relNamedId", "relNamedVal",
                          rel_equal, sizeof(rel_equal),
                          &asn_DEF_RELATIVE_OID);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    selected = select_oid(&asn_DEF_RelNumericSeq, "relNumericId",
                          "relNumericVal", rel_equal, sizeof(rel_equal),
                          &asn_DEF_RELATIVE_OID);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    selected = select_oid(&asn_DEF_RelNamedSeq, "relNamedId", "relNamedVal",
                          rel_other, sizeof(rel_other),
                          &asn_DEF_RELATIVE_OID);
    assert(selected.type_descriptor == NULL);
    selected = select_oid(&asn_DEF_RelDefinedSeq, "relDefinedId",
                          "relDefinedVal", quoted_rel, sizeof(quoted_rel),
                          &asn_DEF_RELATIVE_OID);
    assert(selected.type_descriptor == &asn_DEF_VisibleString);
    assert(selected.presence_index == 2);

    selected = select_oid(&asn_DEF_SingleUse, "singleId", "singleVal",
                          chain_oid, sizeof(chain_oid),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_OCTET_STRING);
    selected = select_oid(&asn_DEF_ChainUse, "chainId", "chainVal",
                          chain_oid, sizeof(chain_oid),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    selected = select_oid(&asn_DEF_ChainUse, "chainId", "chainVal",
                          chain_other, sizeof(chain_other),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == NULL);

    selected = select_oid(&asn_DEF_ImportedSeq, "importedId", "importedVal",
                          imported_oid, sizeof(imported_oid),
                          &asn_DEF_OBJECT_IDENTIFIER);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    return 0;
}
CODE

(
    cd positive
    "${CC:-cc}" -I. -o smoke_oid smoke_oid.c libasncodec.a -lm
    ./smoke_oid
)

# Reject invalid value forms with pinned diagnostics and exit status.
reject_oid() {
    name=$1
    expected=$2
    expected_status=$3
    body=$4
    dir="oid-${name}"
    mkdir -p "${dir}/out"
    cat > "${dir}/input.asn1" <<EOF
NegCase DEFINITIONS AUTOMATIC TAGS ::= BEGIN
${body}
OO ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &rid RELATIVE-OID UNIQUE, &Type }
S OO ::= { { &id oidVal, &rid relVal, &Type INTEGER } }
A ::= SEQUENCE {
    id OO.&id ({S}),
    rid OO.&rid ({S}),
    val OO.&Type ({S}{@id})
}
END
EOF
    set +e
    "${ASN1C}" -S "${SKELETONS_DIR}" -D "${dir}/out" \
        "${dir}/input.asn1" >"${dir}/log" 2>&1
    status=$?
    set -e
    if [ "${status}" -ne "${expected_status}" ]; then
        echo "FAIL: oid ${name}: expected exit ${expected_status}, got ${status}" >&2
        cat "${dir}/log" >&2
        exit 1
    fi
    if ! grep -F -- "${expected}" "${dir}/log" >/dev/null; then
        echo "FAIL: oid ${name}: missing diagnostic: ${expected}" >&2
        cat "${dir}/log" >&2
        exit 1
    fi
    if [ -e "${dir}/out/A.c" ] || [ -e "${dir}/out/A.h" ]; then
        echo "FAIL: oid ${name}: generated C after rejected value" >&2
        exit 1
    fi
}

reject_oid nameform-standard \
    'Unsupported NameForm in OBJECT IDENTIFIER in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { standard 1 2 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid nameform-member-body \
    'Unsupported NameForm in OBJECT IDENTIFIER in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso member-body 3 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid relative-nameform \
    'Unsupported NameForm in RELATIVE-OID in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 2 }
relVal RELATIVE-OID ::= { 5 6 standard }'
reject_oid prefix-only \
    'Malformed OBJECT IDENTIFIER value in object set' \
    70 'baseOid OBJECT IDENTIFIER ::= { 1 2 }
oidVal OBJECT IDENTIFIER ::= { baseOid }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid single-arc \
    'Malformed OBJECT IDENTIFIER value in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid wrong-type-prefix \
    'Incompatible value reference type in OBJECT IDENTIFIER in object set' \
    70 'relVal RELATIVE-OID ::= { 5 6 }
oidVal OBJECT IDENTIFIER ::= { relVal example(0) }'
reject_oid wrong-kind-component-oid \
    'Incompatible value reference type in OBJECT IDENTIFIER in object set' \
    70 'oidRef OBJECT IDENTIFIER ::= { 1 2 }
oidVal OBJECT IDENTIFIER ::= { iso 1 oidRef }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid wrong-kind-component-bool \
    'Incompatible value reference type in OBJECT IDENTIFIER in object set' \
    70 'flag BOOLEAN ::= TRUE
oidVal OBJECT IDENTIFIER ::= { iso 1 flag }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid wrong-kind-relative-oid \
    'Incompatible value reference type in RELATIVE-OID in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 2 }
oidRef OBJECT IDENTIFIER ::= { 1 2 }
relVal RELATIVE-OID ::= { oidRef 1 }'
reject_oid wrong-kind-relative-bool \
    'Incompatible value reference type in RELATIVE-OID in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 2 }
flag BOOLEAN ::= TRUE
relVal RELATIVE-OID ::= { 5 6 flag }'
reject_oid wrong-kind-number-ref \
    'Incompatible value reference type in OBJECT IDENTIFIER in object set' \
    70 'flag BOOLEAN ::= TRUE
oidVal OBJECT IDENTIFIER ::= { iso 1 example(flag) }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid unresolved-number-ref \
    'Unresolved value reference in OBJECT IDENTIFIER in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso 1 example(missingInt) }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid unresolved-name \
    'Unsupported NameForm in OBJECT IDENTIFIER in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { missingName 1 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid cycle \
    'Cyclic value reference in OBJECT IDENTIFIER in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { cycA 1 }
cycA OBJECT IDENTIFIER ::= { cycB 1 }
cycB OBJECT IDENTIFIER ::= { cycA 1 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid overflow-named \
    'OBJECT IDENTIFIER arc in object set exceeds 64 bits' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso 1 example(18446744073709551616) }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid overflow-numeric-relative \
    'Invalid numeric RELATIVE-OID in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 2 }
relVal RELATIVE-OID ::= { 18446744073709551616 }'
reject_oid first-subidentifier-overflow \
    'First OBJECT IDENTIFIER subidentifier in object set exceeds 64 bits' \
    70 'oidVal OBJECT IDENTIFIER ::= { 2 18446744073709551536 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid invalid-first-arcs-a \
    'Invalid first two arcs of OBJECT IDENTIFIER in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 3 0 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid invalid-first-arcs-b \
    'Invalid first two arcs of OBJECT IDENTIFIER in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 40 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid empty-relative \
    'Invalid numeric RELATIVE-OID in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 2 }
relVal RELATIVE-OID ::= { }'
reject_oid comment-form \
    'Malformed OBJECT IDENTIFIER value in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso 1 -- note }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid quoted-form \
    'Malformed OBJECT IDENTIFIER value in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso(1) "2" }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid malformed-dots \
    'Malformed OBJECT IDENTIFIER value in object set' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso(1).. 2 }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid misplaced-root-name-a \
    'Unsupported NameForm in OBJECT IDENTIFIER in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { iso 0 iso }
relVal RELATIVE-OID ::= { 5 6 }'
reject_oid misplaced-root-name-b \
    'Unsupported NameForm in OBJECT IDENTIFIER in object set; use the number form' \
    70 'oidVal OBJECT IDENTIFIER ::= { 1 iso }
relVal RELATIVE-OID ::= { 5 6 }'

extra_arcs=$(repeat_token 64 0)
reject_oid too-many-named-arcs \
    'Too many arcs in OBJECT IDENTIFIER in object set (expected at most 64 unsigned 64-bit arcs)' \
    70 "oidVal OBJECT IDENTIFIER ::= { iso ${extra_arcs} }
relVal RELATIVE-OID ::= { 5 6 }"

many_zero=$(repeat_token 65 0)
reject_oid too-many-numeric-arcs \
    'Invalid numeric RELATIVE-OID in object set' \
    70 "oidVal OBJECT IDENTIFIER ::= { 1 2 }
relVal RELATIVE-OID ::= { ${many_zero} }"

# Reject classes used where a Type is required, with pinned diagnostics.
reject_class() {
    name=$1
    expected=$2
    expected_status=$3
    body=$4
    dir="class-${name}"
    mkdir -p "${dir}/out"
    cat > "${dir}/input.asn1" <<EOF
NegClass DEFINITIONS AUTOMATIC TAGS ::= BEGIN
${body}
END
EOF
    set +e
    "${ASN1C}" -S "${SKELETONS_DIR}" -D "${dir}/out" \
        "${dir}/input.asn1" >"${dir}/log" 2>&1
    status=$?
    set -e
    if [ "${status}" -ne "${expected_status}" ]; then
        echo "FAIL: class ${name}: expected exit ${expected_status}, got ${status}" >&2
        cat "${dir}/log" >&2
        exit 1
    fi
    if ! grep -F -- "${expected}" "${dir}/log" >/dev/null; then
        echo "FAIL: class ${name}: missing diagnostic: ${expected}" >&2
        cat "${dir}/log" >&2
        exit 1
    fi
    if [ -n "$(find "${dir}/out" -type f \( -name '*.c' -o -name '*.h' \) -print)" ]; then
        echo "FAIL: class ${name}: generated C after rejected class use" >&2
        exit 1
    fi
}

class_body='SomeClass ::= CLASS {
    &id OBJECT IDENTIFIER UNIQUE,
    &Type
}'

reject_class member \
    'Defined object class reference SomeClass cannot be used as a type' \
    70 "${class_body}
T ::= SEQUENCE { x SomeClass }"
reject_class member-alias \
    'Defined object class reference SomeAlias cannot be used as a type' \
    70 "${class_body}
SomeAlias ::= SomeClass
T ::= SEQUENCE { x SomeAlias }"
param_class_body='PCLASS {Type, INTEGER:value, INTEGER:ValueSet} ::= CLASS {
    &valueField1 Type,
    &valueField2 INTEGER DEFAULT value,
    &valueField3 INTEGER ({ValueSet}),
    &ValueSetField INTEGER DEFAULT {ValueSet}
} WITH SYNTAX {
    &valueField1, &valueField2, &valueField3, &ValueSetField
}'
reject_class member-parameterized \
    'Defined object class reference PCLASS cannot be used as a type' \
    70 "${param_class_body}
T ::= SEQUENCE { x PCLASS {REAL, 111, {1 | 2 | 3}} }"
reject_class sequence-of \
    'Defined object class reference SomeClass cannot be used as a type' \
    70 "${class_body}
U ::= SEQUENCE OF SomeClass"
reject_class set-of \
    'Defined object class reference SomeClass cannot be used as a type' \
    70 "${class_body}
U ::= SET OF SomeClass"
reject_class choice \
    'Defined object class reference SomeClass cannot be used as a type' \
    70 "${class_body}
V ::= CHOICE { a SomeClass }"
reject_class cyclic-chain \
    'Circular defined object class reference' \
    65 'A ::= B
B ::= A
Ref ::= SEQUENCE { f A.&id }'

# The fixer must report a cyclic object class chain once, not once per pass.
diag_dir="class-diagnostic-once"
mkdir -p "${diag_dir}"
cat > "${diag_dir}/input.asn1" <<'EOF'
CycleOnce DEFINITIONS ::= BEGIN
A ::= B
B ::= A
Use ::= SEQUENCE { id A.&id, typ A.&Type }
END
EOF
set +e
"${ASN1C}" -S "${SKELETONS_DIR}" -E -F "${diag_dir}/input.asn1" \
    >"${diag_dir}/stdout" 2>"${diag_dir}/stderr"
status=$?
set -e
if [ "${status}" -ne 65 ]; then
    echo "FAIL: cyclic class chain expected exit 65, got ${status}" >&2
    cat "${diag_dir}/stderr" >&2
    exit 1
fi
circular_count=$(grep -c -F 'Circular defined object class reference' \
    "${diag_dir}/stderr" || true)
if [ "${circular_count}" -ne 1 ]; then
    echo "FAIL: cyclic class chain reported ${circular_count} circular diagnostics" >&2
    cat "${diag_dir}/stderr" >&2
    exit 1
fi
if ! grep -F 'Circular defined object class reference A at line 3' \
    "${diag_dir}/stderr" >/dev/null; then
    echo "FAIL: cyclic class chain diagnostic missing or changed" >&2
    cat "${diag_dir}/stderr" >&2
    exit 1
fi

# Over-deep class-reference chains must reach and propagate the shared helper
# error through compile and dependency-marking modes without raw stderr.
deep_dir="class-deep-chain"
mkdir -p "${deep_dir}"
{
    echo "DeepChain DEFINITIONS ::= BEGIN"
    echo "CLASSBASE ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type }"
    i=1
    while [ "${i}" -le 65 ]; do
        j=$((i + 1))
        echo "A${i} ::= A${j}"
        i=$((i + 1))
    done
    echo "A66 ::= CLASSBASE"
    echo "END"
} > "${deep_dir}/input.asn1"

check_deep_failure() {
    label=$1
    expected_status=$2
    shift 2
    rm -rf "${deep_dir}/out"
    mkdir -p "${deep_dir}/out"
    set +e
    "${ASN1C}" -S "${SKELETONS_DIR}" "$@" \
        "${deep_dir}/input.asn1" >"${deep_dir}/${label}.log" 2>&1
    status=$?
    set -e
    if [ "${status}" -ne "${expected_status}" ]; then
        echo "FAIL: deep class ${label}: expected exit ${expected_status}, got ${status}" >&2
        cat "${deep_dir}/${label}.log" >&2
        exit 1
    fi
    if ! grep -F 'Defined object class reference chain too deep' \
        "${deep_dir}/${label}.log" >/dev/null; then
        echo "FAIL: deep class ${label}: missing helper diagnostic" >&2
        cat "${deep_dir}/${label}.log" >&2
        exit 1
    fi
    if [ -n "$(find "${deep_dir}/out" -type f \
        \( -name '*.c' -o -name '*.h' \) -print)" ]; then
        echo "FAIL: deep class ${label}: generated artifacts after failure" >&2
        exit 1
    fi
}

check_deep_failure compile 70 -D "${deep_dir}/out"
check_deep_failure list-deps 70 -flist-deps -pdu=all
check_deep_failure gen-only-deps 70 -fgen-only-pdu-deps -pdu=all -D "${deep_dir}/out"

echo "PASS: named-arc OBJECT IDENTIFIER/RELATIVE-OID values and defined object class references"
