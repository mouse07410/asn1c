#undef NDEBUG
#include <assert.h>
#include <string.h>

#include "asn1parser.h"
#include "asn1p_list.h"

/* Exercise the shared prefixes without needing the fixer to resolve names. */
static const char schema[] =
    "SOURCE DEFINITIONS ::= BEGIN\n"
    "Payload ::= INTEGER\n"
    "number INTEGER ::= 3\n"
    "END\n"
    "Target DEFINITIONS ::= BEGIN\n"
    "Template { X } ::= SEQUENCE { item X }\n"
    "Qualified ::= Template { SOURCE.Payload, SOURCE.number }\n"
    "Bare ::= Template { NULL }\n"
    "Constrained ::= Template { NULL (NULL) }\n"
    "OBJECTS ::= CLASS { &Type }\n"
    "Fields ::= CLASS { &object OBJECTS OPTIONAL, &Objects OBJECTS OPTIONAL,\n"
    "                   &typed TOP (0..7), &parameterized TEMPLATE { INTEGER } }\n"
    "END\n";

/* Mixed-case module references and uppercase class references have different syntax. */
static const char invalid_schema[] =
    "Target DEFINITIONS ::= BEGIN\n"
    "Invalid ::= MixedCase.&Type\n"
    "END\n";

/**
 * Purpose: Find a named expression in the syntax tree without fixing it.
 * Original source: parser regression test.
 * Version: 2026-11-28.
 * Parameters: tree owns the modules and name is the exact identifier.
 * Returns: A borrowed member, or NULL when absent.
 * Exceptions: None.
 * Author: asn1c maintainers.
 * History: Added to exercise grammar-prefix disambiguation.
 * Example: find_expression(tree, "Qualified") locates the instantiated type.
 */
static asn1p_expr_t *
find_expression(asn1p_t *tree, const char *name) {
    asn1p_module_t *mod;
    asn1p_expr_t *expr;

    TQ_FOR(mod, &tree->modules, mod_next) {
        TQ_FOR(expr, &mod->members, next) {
            if(expr->Identifier && strcmp(expr->Identifier, name) == 0) return expr;
        }
    }
    return NULL;
}

/**
 * Purpose: Check the AST for previously overlapping grammar productions.
 * Original source: parser regression test.
 * Version: 2026-11-28.
 * Parameters: None.
 * Returns: Zero on success.
 * Exceptions: Failed test invariants abort the test executable.
 * Author: asn1c maintainers.
 * History: Pins dotted values, NULL parameters, and class governor kinds.
 * Example: make -C libasn1parser check TESTS=check_asn1p_grammar.
 */
int
main(void) {
    asn1p_t *tree = asn1p_parse_buffer(schema, -1, "grammar.asn1", 1, A1P_NOFLAGS);
    asn1p_expr_t *expr;
    asn1p_expr_t *member;

    assert(tree);
    expr = find_expression(tree, "Qualified");
    assert(expr && expr->rhs_pspecs);
    member = TQ_FIRST(&expr->rhs_pspecs->members);
    assert(member && member->meta_type == AMT_TYPEREF);
    assert(member->reference && member->reference->comp_count == 2);
    assert(strcmp(member->reference->components[1].name, "Payload") == 0);
    member = TQ_NEXT(member, next);
    assert(member && member->meta_type == AMT_VALUE && member->value);
    assert(member->value->type == ATV_REFERENCED);
    assert(member->value->value.reference && member->value->value.reference->comp_count == 2);
    assert(strcmp(member->value->value.reference->components[1].name, "number") == 0);

    expr = find_expression(tree, "Bare");
    assert(expr && expr->rhs_pspecs);
    member = TQ_FIRST(&expr->rhs_pspecs->members);
    assert(member && member->meta_type == AMT_VALUE && member->value);
    assert(member->value->type == ATV_NULL);
    expr = find_expression(tree, "Constrained");
    assert(expr && expr->rhs_pspecs);
    member = TQ_FIRST(&expr->rhs_pspecs->members);
    assert(member && member->meta_type == AMT_TYPE && member->expr_type == ASN_BASIC_NULL);
    assert(member->constraints);

    expr = find_expression(tree, "Fields");
    assert(expr && expr->expr_type == A1TC_CLASSDEF);
    member = TQ_FIRST(&expr->members);
    assert(member && member->expr_type == A1TC_CLASSFIELD_OFS);
    member = TQ_NEXT(member, next);
    assert(member && member->expr_type == A1TC_CLASSFIELD_OSFS);
    member = TQ_NEXT(member, next);
    assert(member && member->expr_type == A1TC_CLASSFIELD_FTVFS);
    assert(TQ_FIRST(&member->members) && TQ_FIRST(&member->members)->constraints);
    member = TQ_NEXT(member, next);
    assert(member && member->expr_type == A1TC_CLASSFIELD_FTVFS);
    assert(TQ_FIRST(&member->members) && TQ_FIRST(&member->members)->rhs_pspecs);
    asn1p_delete(tree);

    tree = asn1p_parse_buffer(invalid_schema, -1, "invalid-grammar.asn1", 1, A1P_NOFLAGS);
    assert(tree == NULL);
    return 0;
}
