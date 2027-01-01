/*
 * Standard OID value forms and defined object class references.
 *
 * Compiles with 612-ioc-named-arc-oid-OK.asn1. The generated object-set
 * values are compared by the C runtime selectors against explicit expected
 * X.690 §8.19.2/§8.19.4/§8.20 bytes, and against equivalent numeric values.
 * Also checks that single-hop and chained defined object class references
 * produce resolvable fields and object sets without runtime type files.
 */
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
#include <ImportedRelSeq.h>

#include <OBJECT_IDENTIFIER.h>
#include <RELATIVE-OID.h>
#include <UTF8String.h>
#include <OCTET_STRING.h>
#include <BOOLEAN.h>
#include <IA5String.h>
#include <PrintableString.h>
#include <NumericString.h>
#include <VisibleString.h>
#include <constr_TYPE.h>

/*
 * Return the member named name in descriptor td, or NULL.
 */
static const asn_TYPE_member_t *
find_member(const asn_TYPE_descriptor_t *td, const char *name) {
    size_t i;

    assert(td);
    assert(td->elements);
    for(i = 0; i < td->elements_count; i++) {
        if(td->elements[i].name && strcmp(td->elements[i].name, name) == 0)
            return &td->elements[i];
    }
    return NULL;
}

/*
 * Build a parent buffer holding an OBJECT_IDENTIFIER_t at id_name's member
 * offset, run val_name's selector and release the temporary buffer. The
 * bytes are borrowed from the caller.
 */
static asn_type_selector_result_t
select_oid(const asn_TYPE_descriptor_t *td, const char *id_name,
           const char *val_name, const unsigned char *bytes, size_t len) {
    const asn_TYPE_member_t *idm = find_member(td, id_name);
    const asn_TYPE_member_t *vm = find_member(td, val_name);
    unsigned char *parent;
    OBJECT_IDENTIFIER_t *oid;
    asn_type_selector_result_t result;

    assert(idm != NULL);
    assert(idm->type == &asn_DEF_OBJECT_IDENTIFIER);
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

/*
 * Same as select_oid() for a RELATIVE-OID constraining member.
 */
static asn_type_selector_result_t
select_relative_oid(const asn_TYPE_descriptor_t *td, const char *id_name,
                    const char *val_name, const unsigned char *bytes,
                    size_t len) {
    const asn_TYPE_member_t *idm = find_member(td, id_name);
    const asn_TYPE_member_t *vm = find_member(td, val_name);
    unsigned char *parent;
    RELATIVE_OID_t *oid;
    asn_type_selector_result_t result;

    assert(idm != NULL);
    assert(idm->type == &asn_DEF_RELATIVE_OID);
    assert(vm != NULL);
    assert(vm->type_selector != NULL);

    parent = calloc(1, (size_t)idm->memb_offset + sizeof(*oid));
    assert(parent != NULL);
    oid = (RELATIVE_OID_t *)(void *)(parent + idm->memb_offset);
    oid->buf = (uint8_t *)(void *)bytes;
    oid->size = len;

    result = (*vm->type_selector)(td, parent);
    free(parent);
    return result;
}

static void
expect_oid(const asn_TYPE_descriptor_t *td, const char *id_name,
           const char *val_name, const unsigned char *bytes, size_t len,
           asn_TYPE_descriptor_t *descriptor, size_t presence_index) {
    asn_type_selector_result_t selected =
        select_oid(td, id_name, val_name, bytes, len);

    assert(selected.type_descriptor == descriptor);
    assert(selected.presence_index == presence_index);
}

static void
expect_relative(const asn_TYPE_descriptor_t *td, const char *id_name,
                const char *val_name, const unsigned char *bytes, size_t len,
                asn_TYPE_descriptor_t *descriptor, size_t presence_index) {
    asn_type_selector_result_t selected =
        select_relative_oid(td, id_name, val_name, bytes, len);

    assert(selected.type_descriptor == descriptor);
    assert(selected.presence_index == presence_index);
}

int
main(void) {
    static const unsigned char root_name[] = { 47 };
    static const unsigned char root_precedence[] = { 49 };
    static const unsigned char name_number[] = { 43, 4 };
    static const unsigned char int_ref_name_number[] = { 43, 9 };
    static const unsigned char name_form_int_ref[] = { 43, 11 };
    static const unsigned char bare_int_ref[] = { 43, 3 };
    static const unsigned char prefix_component[] = { 43, 0 };
    static const unsigned char abs_rel_splice[] = { 45, 6, 0 };
    static const unsigned char quoted_oid[] = { 42, 3 };
    static const unsigned char itu_root[] = { 3 };
    static const unsigned char ccitt_root[] = { 4 };
    static const unsigned char iso_root[] = { 45 };
    static const unsigned char joint_itu_root[] = { 81 };
    static const unsigned char joint_ccitt_root[] = { 82 };
    static const unsigned char other_root[] = { 46 };
    static const unsigned char named_numeric[] = { 43, 0 };
    static const unsigned char different_oid[] = { 43, 1 };
    static const unsigned char rel_named_numeric[] = { 9, 8, 9 };
    static const unsigned char rel_different[] = { 9, 8, 8 };
    static const unsigned char rel_defined[] = { 5, 6, 7 };
    static const unsigned char quoted_rel[] = { 5, 6, 8 };
    static const unsigned char chain_oid[] = { 43, 42 };
    static const unsigned char chain_different[] = { 43, 43 };
    static const unsigned char imported_oid[] = { 43, 1 };
    static const unsigned char imported_wrong_arc[] = { 0x81, 0x0b };
    static const unsigned char imported_rel[] = { 5, 6, 4 };

    /* Every standard absolute OID form resolves to the expected bytes. */
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               root_name, sizeof(root_name),
               &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               root_precedence, sizeof(root_precedence),
               &asn_DEF_OCTET_STRING, 2);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               name_number, sizeof(name_number),
               &asn_DEF_BOOLEAN, 3);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               int_ref_name_number, sizeof(int_ref_name_number),
               &asn_DEF_IA5String, 4);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               name_form_int_ref, sizeof(name_form_int_ref),
               &asn_DEF_PrintableString, 5);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               prefix_component, sizeof(prefix_component),
               &asn_DEF_NumericString, 6);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               abs_rel_splice, sizeof(abs_rel_splice),
               &asn_DEF_VisibleString, 7);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               bare_int_ref, sizeof(bare_int_ref),
               &asn_DEF_UTF8String, 8);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               quoted_oid, sizeof(quoted_oid),
               &asn_DEF_UTF8String, 9);
    expect_oid(&asn_DEF_AllFormsSeq, "formId", "formVal",
               different_oid, sizeof(different_oid), NULL, 0);

    /* Every X.660 root secondary NameForm maps at the first arc. */
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               itu_root, sizeof(itu_root), &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               ccitt_root, sizeof(ccitt_root), &asn_DEF_OCTET_STRING, 2);
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               iso_root, sizeof(iso_root), &asn_DEF_BOOLEAN, 3);
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               joint_itu_root, sizeof(joint_itu_root),
               &asn_DEF_IA5String, 4);
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               joint_ccitt_root, sizeof(joint_ccitt_root),
               &asn_DEF_PrintableString, 5);
    expect_oid(&asn_DEF_RootNameSeq, "rootNameId", "rootNameVal",
               other_root, sizeof(other_root), NULL, 0);

    /* Named and numeric objects encode the same bytes and select alike. */
    expect_oid(&asn_DEF_NamedEquivSeq, "namedId", "namedVal",
               named_numeric, sizeof(named_numeric),
               &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_NumericEquivSeq, "numericId", "numericVal",
               named_numeric, sizeof(named_numeric),
               &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_NamedEquivSeq, "namedId", "namedVal",
               different_oid, sizeof(different_oid), NULL, 0);
    expect_oid(&asn_DEF_NumericEquivSeq, "numericId", "numericVal",
               different_oid, sizeof(different_oid), NULL, 0);

    /* Relative OID values use no combined first subidentifier. */
    expect_relative(&asn_DEF_RelNamedSeq, "relNamedId", "relNamedVal",
                    rel_named_numeric, sizeof(rel_named_numeric),
                    &asn_DEF_UTF8String, 1);
    expect_relative(&asn_DEF_RelNumericSeq, "relNumericId", "relNumericVal",
                    rel_named_numeric, sizeof(rel_named_numeric),
                    &asn_DEF_UTF8String, 1);
    expect_relative(&asn_DEF_RelNamedSeq, "relNamedId", "relNamedVal",
                    rel_different, sizeof(rel_different), NULL, 0);
    expect_relative(&asn_DEF_RelNumericSeq, "relNumericId", "relNumericVal",
                    rel_different, sizeof(rel_different), NULL, 0);
    expect_relative(&asn_DEF_RelDefinedSeq, "relDefinedId", "relDefinedVal",
                    rel_defined, sizeof(rel_defined),
                    &asn_DEF_OCTET_STRING, 1);
    expect_relative(&asn_DEF_RelDefinedSeq, "relDefinedId", "relDefinedVal",
                    quoted_rel, sizeof(quoted_rel),
                    &asn_DEF_VisibleString, 2);

    /* Single-hop and two-hop defined object class references. */
    expect_oid(&asn_DEF_SingleUse, "singleId", "singleVal",
               chain_oid, sizeof(chain_oid), &asn_DEF_OCTET_STRING, 1);
    expect_oid(&asn_DEF_ChainUse, "chainId", "chainVal",
               chain_oid, sizeof(chain_oid), &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_SingleUse, "singleId", "singleVal",
               chain_different, sizeof(chain_different), NULL, 0);
    expect_oid(&asn_DEF_ChainUse, "chainId", "chainVal",
               chain_different, sizeof(chain_different), NULL, 0);
    assert(find_member(&asn_DEF_ChainUse, "chainId")->type
           == &asn_DEF_OBJECT_IDENTIFIER);
    assert(find_member(&asn_DEF_SingleUse, "singleId")->type
           == &asn_DEF_OBJECT_IDENTIFIER);

    /* Imported values resolve nested names in their exporting module. */
    expect_oid(&asn_DEF_ImportedSeq, "importedId", "importedVal",
               imported_oid, sizeof(imported_oid),
               &asn_DEF_UTF8String, 1);
    expect_oid(&asn_DEF_ImportedSeq, "importedId", "importedVal",
               imported_wrong_arc, sizeof(imported_wrong_arc), NULL, 0);
    expect_relative(&asn_DEF_ImportedRelSeq,
                    "importedRelId", "importedRelVal",
                    imported_rel, sizeof(imported_rel),
                    &asn_DEF_OCTET_STRING, 1);

    return 0;
}
