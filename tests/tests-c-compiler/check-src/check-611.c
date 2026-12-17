/*
 * Regression test for IOC type-selector column lookup bounded by columns,
 * not rows.
 *
 * The C backend finds the constraining class column by scanning the first
 * object-set row's column table.  Its loop condition used to lack parentheses
 * around the ternary bound, so it ran while cn < rows instead of cn < columns.
 *
 * RowsLtColumns has one row and three columns with the constraining member in
 * column 1.  Before the fix the compiler stopped after column 0 and failed
 * with "Can not find referenced object class RS column &criticality".
 *
 * RowsGtColumns has four rows and three columns with the constraining member
 * in column 1.  It checks the opposite direction: the selector scans multiple
 * columns and picks each row's type from the constraining value.
 */
#undef NDEBUG
#include <assert.h>
#include <stddef.h>
#include <string.h>

#include <A.h>
#include <B.h>
#include <UTF8String.h>
#include <OCTET_STRING.h>
#include <BOOLEAN.h>
#include <IA5String.h>
#include <constr_TYPE.h>

/*
 * Find the member named name in generated descriptor td.
 * Return the member or NULL. Assertions reject a missing descriptor or
 * member array. No exceptions. Example: find_member(&asn_DEF_A, "a-val").
 * Javier (mr-j0nes), PR #640, December 2026.
 */
static const asn_TYPE_member_t *
find_member(const asn_TYPE_descriptor_t *td, const char *name) {
    size_t i;

    assert(td);
    assert(td->elements);
    for(i = 0; i < td->elements_count; i++) {
        if(td->elements[i].name && strcmp(td->elements[i].name, name) == 0) {
            return &td->elements[i];
        }
    }
    return NULL;
}

/*
 * Exercise the generated IOC type selectors. No arguments or exceptions.
 * Return zero on success. Assertions terminate on incorrect results.
 * Javier (mr-j0nes), PR #640, December 2026, extended with an absent key.
 * Example: run through the generated C compiler check suite.
 */
int
main(void) {
    const asn_TYPE_member_t *val_a;
    const asn_TYPE_member_t *val_b;
    asn_type_selector_result_t selected;
    A_t a;
    B_t b;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    /* RowsLtColumns: 1 row, 3 columns, constraining member in column 1. */
    val_a = find_member(&asn_DEF_A, "a-val");
    assert(val_a != NULL);
    assert(val_a->type_selector != NULL);

    a.crit = 7;
    selected = (*val_a->type_selector)(&asn_DEF_A, &a);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    assert(selected.presence_index == 1);

    /* RowsGtColumns: 4 rows, 3 columns, constraining member in column 1. */
    val_b = find_member(&asn_DEF_B, "b-val");
    assert(val_b != NULL);
    assert(val_b->type_selector != NULL);

    b.crit = 10;
    selected = (*val_b->type_selector)(&asn_DEF_B, &b);
    assert(selected.type_descriptor == &asn_DEF_UTF8String);
    assert(selected.presence_index == 1);

    b.crit = 20;
    selected = (*val_b->type_selector)(&asn_DEF_B, &b);
    assert(selected.type_descriptor == &asn_DEF_OCTET_STRING);
    assert(selected.presence_index == 2);

    b.crit = 30;
    selected = (*val_b->type_selector)(&asn_DEF_B, &b);
    assert(selected.type_descriptor == &asn_DEF_BOOLEAN);
    assert(selected.presence_index == 3);

    b.crit = 40;
    selected = (*val_b->type_selector)(&asn_DEF_B, &b);
    assert(selected.type_descriptor == &asn_DEF_IA5String);
    assert(selected.presence_index == 4);

    /* An unmatched key leaves the descriptor and presence index unset. */
    b.crit = 50;
    selected = (*val_b->type_selector)(&asn_DEF_B, &b);
    assert(selected.type_descriptor == NULL);
    assert(selected.presence_index == 0);

    return 0;
}
