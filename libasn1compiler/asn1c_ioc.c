#include "asn1c_internal.h"
#include "asn1c_ioc.h"
#include "asn1c_out.h"
#include "asn1c_misc.h"
#include <asn1fix_export.h>
#include <asn1print.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#define MKID(expr) asn1c_make_identifier(AMI_USE_PREFIX, (expr), 0)

/*
 * Given the table constraint or component relation constraint
 * ({ObjectSetName}{...}) returns "ObjectSetName" as a reference.
 */
asn1p_ref_t *
asn1c_get_information_object_set_reference_from_constraint(arg_t *arg,
    const asn1p_constraint_t *ct) {

    if(!ct) return NULL;
    assert(ct->type == ACT_CA_CRC);
    assert(ct->el_count >= 1);

    DEBUG("Component Relation Constraint: %s", asn1p_constraint_string(ct));

    assert(ct->elements[0]->type == ACT_EL_VALUE);

    asn1p_value_t *val = ct->elements[0]->value;
    if(val->type == ATV_VALUESET && val->value.constraint->type == ACT_EL_TYPE) {
        asn1p_value_t *csub = val->value.constraint->containedSubtype;
        if(!csub) {
            /* Ignore */
        } else if(csub->type == ATV_REFERENCED) {
            return csub->value.reference;
        } else if(csub->type == ATV_TYPE) {
            if(csub->value.v_type->expr_type == A1TC_REFERENCE) {
                assert(csub->value.v_type->reference);
                return csub->value.v_type->reference;
            }
        }
    }
    if(val->type != ATV_REFERENCED) {
        FATAL("Set reference: %s", asn1f_printable_value(val));
        assert(val->type == ATV_REFERENCED);
    }

    return val->value.reference;
}

static asn1c_ioc_table_and_objset_t
asn1c_get_ioc_table_from_objset(arg_t *arg, const asn1p_ref_t *objset_ref, asn1p_expr_t *objset) {
    asn1c_ioc_table_and_objset_t ioc_tao = { 0, 0, 1 };

    (void)objset_ref;

    if(objset->ioc_table) {
        ioc_tao.ioct = objset->ioc_table;
        ioc_tao.objset = objset;
        ioc_tao.fatal_error = 0;
    } else {
        /* Information Object Set is empty, which is valid ASN.1.
         * This can happen with empty extension sets in protocols like GSM MAP.
         * Return a valid but empty ioc_tao structure to allow processing to continue. */
        DEBUG("Information Object Set %s contains no objects at line %d (empty set)",
              objset->Identifier, objset->_lineno);
        ioc_tao.ioct = NULL;
        ioc_tao.objset = objset;
        ioc_tao.fatal_error = 0;
    }

    return ioc_tao;
}

asn1c_ioc_table_and_objset_t
asn1c_get_ioc_table(arg_t *arg) {
    asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *memb;
    asn1p_expr_t *objset = 0;
    asn1p_ref_t *objset_ref = NULL;
    asn1c_ioc_table_and_objset_t safe_ioc_tao = {0, 0, 0};
    asn1c_ioc_table_and_objset_t failed_ioc_tao = { 0, 0, 1 };

    TQ_FOR(memb, &(expr->members), next) {
        const asn1p_constraint_t *cr_ct =
            asn1p_get_component_relation_constraint(memb->constraints);
        asn1p_ref_t *tmpref =
            asn1c_get_information_object_set_reference_from_constraint(arg,
                                                                       cr_ct);
        if(tmpref) {
            if(objset_ref && asn1p_ref_compare(objset_ref, tmpref) != 0) {
                FATAL(
                    "Object set reference on line %d differs from object set "
                    "reference on line %d",
                    objset_ref->_lineno, tmpref->_lineno);
                return failed_ioc_tao;
            }
            objset_ref = tmpref;
        }

    }

    if(!objset_ref) {
        return safe_ioc_tao;
    }

    objset = WITH_MODULE_NAMESPACE(
        arg->expr->module, expr_ns,
        asn1f_lookup_symbol_ex(arg->asn, expr_ns, arg->expr, objset_ref));
    if(!objset) {
        FATAL("Cannot found %s", asn1p_ref_string(objset_ref));
        return failed_ioc_tao;
    }

    return asn1c_get_ioc_table_from_objset(arg, objset_ref, objset);
}

/* X.680 §32.3-§32.6 / §33.3 value parsing and X.690 §8.19.2/§8.19.4/§8.20
 * encoding for OBJECT IDENTIFIER and RELATIVE-OID values. */
enum {
    IOC_OID_MAX_ARCS = ASN1C_OID_MAX_ARCS,
    IOC_OID_MAX_ARC_BYTES = (64 + 6) / 7,
    IOC_OID_MAX_REF_DEPTH = 64
};

typedef struct oid_arcs_s {
    uint64_t arcs[IOC_OID_MAX_ARCS];
    int count;
} oid_arcs_t;

typedef struct oid_resolve_stack_s {
    asn1p_expr_t *exprs[IOC_OID_MAX_REF_DEPTH];
    int depth;
} oid_resolve_stack_t;

enum oid_value_kind_e {
    OID_KIND_ABSOLUTE,
    OID_KIND_RELATIVE,
    OID_KIND_INTEGER
};

/*
 * Encode arc into dst using length bytes as specified by X.690 §8.19.2.
 * The caller passes the exact length from oid_arc_len() and reserves that
 * many writable bytes. No return value, allocation, or exceptions.
 * Example: arc 128 with length two writes 0x81, 0x00.
 * ASN.1C maintainers, 2026-12-16, adapted from the original IOC encoder.
 */
static void
oid_arc_encode(uint64_t arc, unsigned char *dst, size_t length) {
    /* Write from right to left, marking all but the final octet. */
    dst[--length] = (unsigned char)(arc & 0x7f);
    while(length > 0) {
        arc >>= 7;
        dst[--length] = (unsigned char)((arc & 0x7f) | 0x80);
    }
}

/*
 * Return the base-128 length of an unsigned 64-bit arc (for example, 0
 * takes one byte and 128 takes two). No allocation or exceptions.
 * Javier (mr-j0nes), PR #638, 2026-12-16.
 */
static size_t
oid_arc_len(uint64_t arc) {
    size_t length = 1;

    /* Each shift consumes seven bits. At most nine shifts leave a
     * nonzero value, so the result is in [1, IOC_OID_MAX_ARC_BYTES]. */
    while((arc >>= 7) != 0) length++;
    return length;
}

static int
oid_ascii_alpha(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int
oid_ascii_digit(unsigned char c) {
    return c >= '0' && c <= '9';
}

static int
oid_ascii_ident_char(unsigned char c) {
    return oid_ascii_alpha(c) || oid_ascii_digit(c) || c == '-';
}

/*
 * Return the first non-whitespace offset at or after pos in buf[0..len),
 * or len at the end. No allocation or exceptions.
 * Example: "  1" at offset zero returns two.
 */
static size_t
oid_skip_space(const char *buf, size_t len, size_t pos) {
    while(pos < len && isspace((unsigned char)buf[pos])) pos++;
    return pos;
}

static int
oid_integer_to_u64(asn1c_integer_t value, uint64_t *out) {
    if(value < 0) return 0;
#ifdef HAVE_128_BIT_INT
    if(value > (asn1c_integer_t)UINT64_MAX) return 0;
#endif
    *out = (uint64_t)value;
    return 1;
}

static asn1c_oid_status_e
oid_arc_append(oid_arcs_t *arcs, uint64_t arc) {
    if(!arcs) return ASN1C_OID_MALFORMED;
    if(arcs->count >= IOC_OID_MAX_ARCS) return ASN1C_OID_ARC_LIMIT;
    arcs->arcs[arcs->count++] = arc;
    return ASN1C_OID_OK;
}

static asn1c_oid_status_e
oid_arcs_splice(oid_arcs_t *dst, const oid_arcs_t *src) {
    if(!dst || !src) return ASN1C_OID_MALFORMED;
    if(src->count > IOC_OID_MAX_ARCS - dst->count)
        return ASN1C_OID_ARC_LIMIT;
    if(src->count > 0) {
        memcpy(dst->arcs + dst->count, src->arcs,
               (size_t)src->count * sizeof(src->arcs[0]));
        dst->count += src->count;
    }
    return ASN1C_OID_OK;
}

/*
 * Parse one unsigned decimal arc at *pos. Return MALFORMED when no digits
 * start at *pos and OVERFLOW when the value exceeds uint64_t.
 */
static asn1c_oid_status_e
oid_parse_number(const char *buf, size_t len, size_t *pos, uint64_t *out) {
    size_t i = *pos;
    uint64_t arc = 0;

    if(i >= len || !oid_ascii_digit((unsigned char)buf[i]))
        return ASN1C_OID_MALFORMED;
    while(i < len && oid_ascii_digit((unsigned char)buf[i])) {
        uint64_t digit = (uint64_t)(buf[i++] - '0');
        if(arc > (UINT64_MAX - digit) / 10)
            return ASN1C_OID_OVERFLOW;
        arc = arc * 10 + digit;
    }
    *pos = i;
    *out = arc;
    return ASN1C_OID_OK;
}

/*
 * Parse an ASN.1 identifier at *pos. Hyphens are permitted internally;
 * a leading double hyphen or trailing hyphen is malformed. Example:
 * "example-root-name" consumes the whole identifier.
 */
static asn1c_oid_status_e
oid_parse_identifier(const char *buf, size_t len, size_t *pos,
                     size_t *start_out, size_t *end_out) {
    size_t start = *pos;
    size_t i = start;
    int prev_hyphen = 0;

    if(i >= len || !oid_ascii_alpha((unsigned char)buf[i]))
        return ASN1C_OID_MALFORMED;
    while(i < len
          && oid_ascii_ident_char((unsigned char)buf[i])) {
        if(buf[i] == '-') {
            if(prev_hyphen) return ASN1C_OID_MALFORMED;
            prev_hyphen = 1;
        } else {
            prev_hyphen = 0;
        }
        i++;
    }
    if(prev_hyphen) return ASN1C_OID_MALFORMED;
    *pos = i;
    *start_out = start;
    *end_out = i;
    return ASN1C_OID_OK;
}

static int
oid_ident_equal(const char *buf, size_t start, size_t end,
                const char *literal) {
    size_t n = strlen(literal);
    return end - start == n && memcmp(buf + start, literal, n) == 0;
}

/*
 * Map the X.660 A.2.2/A.2.3 root secondary identifiers. Other X.660
 * NameForms are intentionally rejected by the caller.
 */
static int
oid_root_secondary_arc(const char *buf, size_t start, size_t end,
                       uint64_t *arc) {
    if(oid_ident_equal(buf, start, end, "itu-t")
       || oid_ident_equal(buf, start, end, "ccitt")) {
        *arc = 0;
        return 1;
    }
    if(oid_ident_equal(buf, start, end, "iso")) {
        *arc = 1;
        return 1;
    }
    if(oid_ident_equal(buf, start, end, "joint-iso-itu-t")
       || oid_ident_equal(buf, start, end, "joint-iso-ccitt")) {
        *arc = 2;
        return 1;
    }
    return 0;
}

static asn1c_oid_status_e
oid_validate_arcs(const oid_arcs_t *arcs, int relative) {
    uint64_t root;

    if(!arcs || arcs->count == 0) return ASN1C_OID_EMPTY;
    if(relative) return ASN1C_OID_OK;
    if(arcs->count < 2) return ASN1C_OID_MALFORMED;

    /* X.690 §8.19.4: X in {0,1,2}; if X < 2 then Y < 40. */
    if(arcs->arcs[0] > 2
       || (arcs->arcs[0] < 2 && arcs->arcs[1] >= 40))
        return ASN1C_OID_INVALID_FIRST_ARCS;
    root = 40 * arcs->arcs[0];
    if(arcs->arcs[1] > UINT64_MAX - root)
        return ASN1C_OID_FIRST_SUBID_OVERFLOW;
    return ASN1C_OID_OK;
}

static asn1c_oid_status_e
oid_parse_text(asn1p_t *asn, oid_resolve_stack_t *stack,
               asn1p_expr_t *context, const char *buf, size_t len,
               int relative, oid_arcs_t *out);
static asn1c_oid_status_e
oid_resolve_assignment(asn1p_t *asn, oid_resolve_stack_t *stack,
                       asn1p_expr_t *def, enum oid_value_kind_e kind,
                       oid_arcs_t *arcs_out, uint64_t *int_out);

static asn1c_oid_status_e
oid_stack_push(oid_resolve_stack_t *stack, asn1p_expr_t *expr) {
    int i;

    if(!stack || !expr) return ASN1C_OID_MALFORMED;
    for(i = 0; i < stack->depth; i++) {
        if(stack->exprs[i] == expr) return ASN1C_OID_CYCLE;
    }
    if(stack->depth >= IOC_OID_MAX_REF_DEPTH)
        return ASN1C_OID_TOO_DEEP;
    stack->exprs[stack->depth++] = expr;
    return ASN1C_OID_OK;
}

static void
oid_stack_pop(oid_resolve_stack_t *stack) {
    if(stack && stack->depth > 0) stack->depth--;
}

/*
 * Resolve the terminal declared type of a value expression in its own
 * module namespace. Never consult a caller's namespace.
 */
static asn1c_oid_status_e
oid_terminal_type(asn1p_t *asn, asn1p_expr_t *expr,
                  asn1p_expr_type_e *type_out) {
    asn1p_expr_t *terminal;

    if(!expr || !expr->module) return ASN1C_OID_MALFORMED;
    terminal = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_find_terminal_type_ex(asn, expr_ns, expr));
    if(!terminal) return ASN1C_OID_TYPE_ERROR;
    *type_out = terminal->expr_type;
    return ASN1C_OID_OK;
}

static asn1c_oid_status_e
oid_lookup_ref(asn1p_t *asn, asn1p_expr_t *context, asn1p_ref_t *ref,
               asn1p_expr_t **out) {
    int saved_errno = errno;
    int lookup_errno;

    *out = NULL;
    if(!asn || !context || !context->module || !ref)
        return ASN1C_OID_MALFORMED;
    errno = 0;
    *out = WITH_MODULE_NAMESPACE(
        context->module, expr_ns,
        asn1f_lookup_symbol_ex(asn, expr_ns, context, ref));
    lookup_errno = errno;
    if(!*out) {
        if(lookup_errno == ESRCH) {
            errno = saved_errno;
            return ASN1C_OID_UNRESOLVED;
        }
        errno = lookup_errno;
        return ASN1C_OID_LOOKUP_ERROR;
    }
    errno = saved_errno;
    return ASN1C_OID_OK;
}

static asn1c_oid_status_e
oid_lookup_name(asn1p_t *asn, asn1p_expr_t *context,
                const char *buf, size_t start, size_t end,
                asn1p_expr_t **out) {
    char *name;
    asn1p_ref_t *ref;
    asn1c_oid_status_e status;

    *out = NULL;
    if(!context || end <= start) return ASN1C_OID_MALFORMED;
    name = malloc(end - start + 1);
    if(!name) return ASN1C_OID_OOM;
    memcpy(name, buf + start, end - start);
    name[end - start] = '\0';
    ref = asn1p_ref_new(context->_lineno, context->module);
    if(asn1p_ref_add_component(ref, name, RLT_UNKNOWN) != 0) {
        free(name);
        asn1p_ref_free(ref);
        return ASN1C_OID_OOM;
    }
    status = oid_lookup_ref(asn, context, ref, out);
    free(name);
    asn1p_ref_free(ref);
    return status;
}

static asn1c_oid_status_e
oid_resolve_assignment(asn1p_t *asn, oid_resolve_stack_t *stack,
                       asn1p_expr_t *def, enum oid_value_kind_e kind,
                       oid_arcs_t *arcs_out, uint64_t *int_out) {
    asn1p_expr_type_e term;
    asn1c_oid_status_e status;
    oid_arcs_t parsed;

    if(!def || def->meta_type != AMT_VALUE) return ASN1C_OID_TYPE_ERROR;
    if(!def->value) return ASN1C_OID_EMPTY;
    status = oid_stack_push(stack, def);
    if(status != ASN1C_OID_OK) return status;

    status = oid_terminal_type(asn, def, &term);
    if(status != ASN1C_OID_OK) goto done;

    if(kind == OID_KIND_INTEGER) {
        if(term != ASN_BASIC_INTEGER) {
            status = ASN1C_OID_TYPE_ERROR;
            goto done;
        }
        switch(def->value->type) {
        case ATV_INTEGER:
            if(!oid_integer_to_u64(def->value->value.v_integer, int_out))
                status = ASN1C_OID_OVERFLOW;
            break;
        case ATV_REFERENCED: {
            asn1p_expr_t *target = NULL;
            uint64_t value = 0;
            if(!def->value->value.reference) {
                status = ASN1C_OID_MALFORMED;
                break;
            }
            status = oid_lookup_ref(asn, def,
                                    def->value->value.reference, &target);
            if(status != ASN1C_OID_OK) break;
            status = oid_resolve_assignment(asn, stack, target,
                                            OID_KIND_INTEGER, NULL, &value);
            if(status == ASN1C_OID_OK && int_out) *int_out = value;
            break;
        }
        case ATV_NOVALUE:
            status = ASN1C_OID_EMPTY;
            break;
        default:
            status = ASN1C_OID_TYPE_ERROR;
            break;
        }
        goto done;
    }

    if(term != ((kind == OID_KIND_ABSOLUTE)
                ? ASN_BASIC_OBJECT_IDENTIFIER : ASN_BASIC_RELATIVE_OID)) {
        status = ASN1C_OID_TYPE_ERROR;
        goto done;
    }

    switch(def->value->type) {
    case ATV_UNPARSED:
    case ATV_STRING: {
        const char *buf = (const char *)def->value->value.string.buf;
        int len = def->value->value.string.size;
        if(!buf || len <= 0) {
            status = ASN1C_OID_EMPTY;
            break;
        }
        memset(&parsed, 0, sizeof(parsed));
        status = oid_parse_text(asn, stack, def, buf, (size_t)len,
                                kind == OID_KIND_RELATIVE, &parsed);
        if(status == ASN1C_OID_OK)
            status = oid_arcs_splice(arcs_out, &parsed);
        break;
    }
    case ATV_REFERENCED: {
        asn1p_expr_t *target = NULL;
        if(!def->value->value.reference) {
            status = ASN1C_OID_MALFORMED;
            break;
        }
        status = oid_lookup_ref(asn, def,
                                def->value->value.reference, &target);
        if(status != ASN1C_OID_OK) break;
        memset(&parsed, 0, sizeof(parsed));
        status = oid_resolve_assignment(asn, stack, target, kind,
                                        &parsed, NULL);
        if(status == ASN1C_OID_OK)
            status = oid_arcs_splice(arcs_out, &parsed);
        break;
    }
    case ATV_NOVALUE:
        status = ASN1C_OID_EMPTY;
        break;
    default:
        status = ASN1C_OID_TYPE_ERROR;
        break;
    }

done:
    oid_stack_pop(stack);
    return status;
}

static asn1c_oid_status_e
oid_resolve_named(asn1p_t *asn, oid_resolve_stack_t *stack,
                  asn1p_expr_t *context, const char *buf,
                  size_t start, size_t end, enum oid_value_kind_e kind,
                  oid_arcs_t *arcs_out, uint64_t *int_out) {
    asn1p_expr_t *target = NULL;
    asn1c_oid_status_e status;

    status = oid_lookup_name(asn, context, buf, start, end, &target);
    if(status != ASN1C_OID_OK) return status;
    return oid_resolve_assignment(asn, stack, target, kind,
                                  arcs_out, int_out);
}

/*
 * Parse NameAndNumberForm after its opening parenthesis: NumberForm
 * (number or non-negative integer value reference) then ')'. The number,
 * not the identifier, determines the arc (X.680 §32.9).
 */
static asn1c_oid_status_e
oid_parse_name_and_number(asn1p_t *asn, oid_resolve_stack_t *stack,
                          asn1p_expr_t *context, const char *buf, size_t len,
                          size_t *pos, uint64_t *arc_out) {
    size_t i = oid_skip_space(buf, len, *pos);
    asn1c_oid_status_e status;

    if(i >= len) return ASN1C_OID_MALFORMED;
    if(oid_ascii_digit((unsigned char)buf[i])) {
        status = oid_parse_number(buf, len, &i, arc_out);
        if(status != ASN1C_OID_OK) return status;
    } else if(oid_ascii_alpha((unsigned char)buf[i])) {
        size_t start, end;
        status = oid_parse_identifier(buf, len, &i, &start, &end);
        if(status != ASN1C_OID_OK) return status;
        status = oid_resolve_named(asn, stack, context, buf,
                                   start, end, OID_KIND_INTEGER,
                                   NULL, arc_out);
        if(status != ASN1C_OID_OK) return status;
    } else {
        return ASN1C_OID_MALFORMED;
    }
    i = oid_skip_space(buf, len, i);
    if(i >= len || buf[i] != ')') return ASN1C_OID_MALFORMED;
    *pos = i + 1;
    return ASN1C_OID_OK;
}

/*
 * Dispatch a bare identifier in a component position. In absolute OID
 * position the X.660 root secondary names win (X.680 §32.8); otherwise
 * the value assignment is resolved once and dispatched by declared type
 * (X.680 §32.4/§32.6). Unresolved names in this position are NameForm
 * identifiers outside the mapped root set.
 */
static asn1c_oid_status_e
oid_parse_bare_identifier(asn1p_t *asn, oid_resolve_stack_t *stack,
                          asn1p_expr_t *context, const char *buf,
                          size_t start, size_t end, int relative,
                          int allow_prefix, oid_arcs_t *out,
                          int *was_prefix) {
    asn1p_expr_t *target = NULL;
    asn1p_expr_type_e term;
    asn1c_oid_status_e status;
    uint64_t arc = 0;
    oid_arcs_t temp;

    *was_prefix = 0;
    /* X.660 A.2.2/A.2.3 root names identify only the root/first arc. */
    if(!relative && allow_prefix
       && oid_root_secondary_arc(buf, start, end, &arc)) {
        return oid_arc_append(out, arc);
    }

    status = oid_lookup_name(asn, context, buf, start, end, &target);
    if(status == ASN1C_OID_UNRESOLVED)
        return ASN1C_OID_UNSUPPORTED_NAME_FORM;
    if(status != ASN1C_OID_OK) return status;
    if(!target || target->meta_type != AMT_VALUE)
        return ASN1C_OID_TYPE_ERROR;

    status = oid_terminal_type(asn, target, &term);
    if(status != ASN1C_OID_OK) return status;

    if(term == ASN_BASIC_INTEGER) {
        status = oid_resolve_assignment(asn, stack, target,
                                        OID_KIND_INTEGER, NULL, &arc);
        if(status != ASN1C_OID_OK) return status;
        return oid_arc_append(out, arc);
    }
    if(term == ASN_BASIC_RELATIVE_OID) {
        if(!relative && allow_prefix) return ASN1C_OID_TYPE_ERROR;
        memset(&temp, 0, sizeof(temp));
        status = oid_resolve_assignment(asn, stack, target,
                                        OID_KIND_RELATIVE, &temp, NULL);
        if(status != ASN1C_OID_OK) return status;
        return oid_arcs_splice(out, &temp);
    }
    if(!relative && term == ASN_BASIC_OBJECT_IDENTIFIER) {
        if(!allow_prefix) return ASN1C_OID_TYPE_ERROR;
        memset(&temp, 0, sizeof(temp));
        status = oid_resolve_assignment(asn, stack, target,
                                        OID_KIND_ABSOLUTE, &temp, NULL);
        if(status != ASN1C_OID_OK) return status;
        *was_prefix = 1;
        return oid_arcs_splice(out, &temp);
    }
    return ASN1C_OID_TYPE_ERROR;
}

/*
 * Parse one OBJECT IDENTIFIER or RELATIVE-OID value text. Outer braces are
 * optional for compatibility; whitespace and single dots separate
 * components. Comments and quoted forms are outside the value grammar.
 */
static asn1c_oid_status_e
oid_parse_text(asn1p_t *asn, oid_resolve_stack_t *stack,
               asn1p_expr_t *context, const char *buf, size_t len,
               int relative, oid_arcs_t *out) {
    size_t pos;
    int braced = 0;
    int prefix_seen = 0;
    int component_count = 0;
    asn1c_oid_status_e status;

    memset(out, 0, sizeof(*out));
    if(!buf || len == 0) return ASN1C_OID_EMPTY;
    pos = oid_skip_space(buf, len, 0);
    if(pos < len && buf[pos] == '{') {
        braced = 1;
        pos++;
        pos = oid_skip_space(buf, len, pos);
        if(pos < len && buf[pos] == '}') {
            pos++;
            pos = oid_skip_space(buf, len, pos);
            return pos == len ? ASN1C_OID_EMPTY : ASN1C_OID_MALFORMED;
        }
    }

    for(;;) {
        size_t after_token;

        pos = oid_skip_space(buf, len, pos);
        if(pos >= len) {
            if(braced) return ASN1C_OID_MALFORMED;
            break;
        }
        if(buf[pos] == '}') {
            if(!braced) return ASN1C_OID_MALFORMED;
            pos++;
            pos = oid_skip_space(buf, len, pos);
            if(pos != len) return ASN1C_OID_MALFORMED;
            break;
        }

        if(oid_ascii_digit((unsigned char)buf[pos])) {
            uint64_t arc = 0;
            status = oid_parse_number(buf, len, &pos, &arc);
            if(status != ASN1C_OID_OK) return status;
            status = oid_arc_append(out, arc);
            if(status != ASN1C_OID_OK) return status;
            component_count++;
        } else if(oid_ascii_alpha((unsigned char)buf[pos])) {
            size_t start, end;
            size_t look;
            status = oid_parse_identifier(buf, len, &pos, &start, &end);
            if(status != ASN1C_OID_OK) return status;
            look = oid_skip_space(buf, len, pos);
            if(look < len && buf[look] == '(') {
                uint64_t arc = 0;
                size_t inner = look + 1;
                status = oid_parse_name_and_number(
                    asn, stack, context, buf, len, &inner, &arc);
                if(status != ASN1C_OID_OK) return status;
                pos = inner;
                status = oid_arc_append(out, arc);
                if(status != ASN1C_OID_OK) return status;
                component_count++;
            } else {
                int was_prefix = 0;
                int allow_prefix = !relative && !prefix_seen
                                   && component_count == 0;
                status = oid_parse_bare_identifier(
                    asn, stack, context, buf, start, end, relative,
                    allow_prefix, out, &was_prefix);
                if(status != ASN1C_OID_OK) return status;
                if(was_prefix)
                    prefix_seen = 1;
                else
                    component_count++;
            }
        } else {
            return ASN1C_OID_MALFORMED;
        }

        after_token = pos;
        pos = oid_skip_space(buf, len, pos);
        if(pos >= len) {
            if(braced) return ASN1C_OID_MALFORMED;
            break;
        }
        if(buf[pos] == '}') {
            if(!braced) return ASN1C_OID_MALFORMED;
            pos++;
            pos = oid_skip_space(buf, len, pos);
            if(pos != len) return ASN1C_OID_MALFORMED;
            break;
        }
        if(buf[pos] == '.') {
            pos++;
            pos = oid_skip_space(buf, len, pos);
            if(pos >= len || buf[pos] == '}' || buf[pos] == '.')
                return ASN1C_OID_MALFORMED;
            continue;
        }
        if(pos == after_token) return ASN1C_OID_MALFORMED;
    }

    if(prefix_seen && component_count == 0)
        return ASN1C_OID_MALFORMED;
    if(component_count == 0 && out->count == 0)
        return ASN1C_OID_EMPTY;
    return oid_validate_arcs(out, relative);
}

enum asn1c_oid_status_e
asn1c_oid_encode_value(asn1p_t *asn, asn1p_expr_t *context,
                       const asn1p_value_t *value, int relative,
                       unsigned char **bytes_out, size_t *len_out) {
    oid_resolve_stack_t stack;
    oid_arcs_t arcs;
    asn1c_oid_status_e status;
    size_t lengths[IOC_OID_MAX_ARCS];
    size_t total = 0;
    size_t off = 0;
    unsigned char *bytes;
    int start = 0;
    int i;

    if(bytes_out) *bytes_out = NULL;
    if(len_out) *len_out = 0;
    if(!asn || !context || !context->module || !value
       || !bytes_out || !len_out)
        return ASN1C_OID_MALFORMED;

    memset(&stack, 0, sizeof(stack));
    memset(&arcs, 0, sizeof(arcs));
    if(value->type == ATV_NOVALUE) return ASN1C_OID_EMPTY;
    if(value->type == ATV_UNPARSED || value->type == ATV_STRING) {
        const char *buf = (const char *)value->value.string.buf;
        int len = value->value.string.size;
        if(!buf || len <= 0) return ASN1C_OID_EMPTY;
        status = oid_parse_text(asn, &stack, context, buf, (size_t)len,
                                relative, &arcs);
    } else if(value->type == ATV_REFERENCED) {
        asn1p_expr_t *target = NULL;
        if(!value->value.reference) return ASN1C_OID_MALFORMED;
        status = oid_lookup_ref(asn, context,
                                value->value.reference, &target);
        if(status == ASN1C_OID_OK) {
            status = oid_resolve_assignment(
                asn, &stack, target,
                relative ? OID_KIND_RELATIVE : OID_KIND_ABSOLUTE,
                &arcs, NULL);
        }
    } else {
        return ASN1C_OID_TYPE_ERROR;
    }
    if(status != ASN1C_OID_OK) return status;
    status = oid_validate_arcs(&arcs, relative);
    if(status != ASN1C_OID_OK) return status;

    if(!relative) {
        uint64_t root = 40 * arcs.arcs[0];
        arcs.arcs[1] += root;
        start = 1;
    }

    for(i = start; i < arcs.count; i++) {
        lengths[i] = oid_arc_len(arcs.arcs[i]);
        total += lengths[i];
    }
    bytes = malloc(total ? total : 1);
    if(!bytes) return ASN1C_OID_OOM;
    for(i = start; i < arcs.count; i++) {
        oid_arc_encode(arcs.arcs[i], bytes + off, lengths[i]);
        off += lengths[i];
    }
    *bytes_out = bytes;
    *len_out = total;
    return ASN1C_OID_OK;
}

static int
oid_value_text_has_alpha(const asn1p_value_t *value) {
    const char *buf;
    int len;
    int i;

    if(!value) return 0;
    if(value->type != ATV_UNPARSED && value->type != ATV_STRING) return 0;
    buf = (const char *)value->value.string.buf;
    len = value->value.string.size;
    if(!buf || len <= 0) return 0;
    for(i = 0; i < len; i++) {
        if(isalpha((unsigned char)buf[i])) return 1;
    }
    return 0;
}

/*
 * Report a failed shared OID resolution using the historical numeric
 * diagnostics where they apply, and specific diagnostics for named forms.
 */
static int
emit_ioc_oid_failure(arg_t *arg, enum asn1c_oid_status_e status,
                     const char *kind,
                     const asn1p_value_t *value) {
    int named = oid_value_text_has_alpha(value);

    switch(status) {
    case ASN1C_OID_OK:
        return 0;
    case ASN1C_OID_OOM:
        FATAL("Out of memory while encoding OID");
        break;
    case ASN1C_OID_INVALID_FIRST_ARCS:
        FATAL("Invalid first two arcs of OBJECT IDENTIFIER in object set");
        break;
    case ASN1C_OID_FIRST_SUBID_OVERFLOW:
        FATAL("First OBJECT IDENTIFIER subidentifier in object set exceeds 64 bits");
        break;
    case ASN1C_OID_ARC_LIMIT:
        if(named) {
            FATAL("Too many arcs in %s in object set (expected at most %d unsigned 64-bit arcs)",
                  kind, IOC_OID_MAX_ARCS);
        } else {
            FATAL("Invalid numeric %s in object set (expected at most %d unsigned 64-bit arcs)",
                  kind, IOC_OID_MAX_ARCS);
        }
        break;
    case ASN1C_OID_OVERFLOW:
        if(named) {
            FATAL("%s arc in object set exceeds 64 bits", kind);
        } else {
            FATAL("Invalid numeric %s in object set (expected at most %d unsigned 64-bit arcs)",
                  kind, IOC_OID_MAX_ARCS);
        }
        break;
    case ASN1C_OID_EMPTY:
    case ASN1C_OID_MALFORMED:
        if(named) {
            FATAL("Malformed %s value in object set", kind);
        } else {
            FATAL("Invalid numeric %s in object set (expected at most %d unsigned 64-bit arcs)",
                  kind, IOC_OID_MAX_ARCS);
        }
        break;
    case ASN1C_OID_UNRESOLVED:
        FATAL("Unresolved value reference in %s in object set", kind);
        break;
    case ASN1C_OID_CYCLE:
        FATAL("Cyclic value reference in %s in object set", kind);
        break;
    case ASN1C_OID_TOO_DEEP:
        FATAL("Value reference chain too deep in %s in object set", kind);
        break;
    case ASN1C_OID_TYPE_ERROR:
        FATAL("Incompatible value reference type in %s in object set", kind);
        break;
    case ASN1C_OID_UNSUPPORTED_NAME_FORM:
        FATAL("Unsupported NameForm in %s in object set; use the number form",
              kind);
        break;
    case ASN1C_OID_LOOKUP_ERROR:
        FATAL("Cannot resolve %s value reference: %s", kind, strerror(errno));
        break;
    default:
        FATAL("Invalid %s value in object set", kind);
        break;
    }
    return -1;
}

/*
 * Resolve and emit the byte array and length for an IOC OID value in arg's
 * output using the shared resolver/encoder. Return 0 on success or -1 with a
 * fatal diagnostic on invalid text or allocation/output failure.
 */
static int
emit_ioc_oid(arg_t *arg, asn1p_expr_t *context, const asn1p_value_t *value,
             asn1p_expr_type_e type) {
    int relative = type == ASN_BASIC_RELATIVE_OID;
    const char *kind = relative ? "RELATIVE-OID" : "OBJECT IDENTIFIER";
    unsigned char *bytes = NULL;
    size_t total = 0;
    enum asn1c_oid_status_e status;
    int ret;
    size_t i;

    status = asn1c_oid_encode_value(arg->asn, context, value, relative,
                                    &bytes, &total);
    if(status != ASN1C_OID_OK) {
        free(bytes);
        return emit_ioc_oid_failure(arg, status, kind, value);
    }

    ret = OUT("(uint8_t[]){");
    for(i = 0; ret == 0 && i < total; i++) {
        ret = OUT("%s%u", i ? ", " : " ", (unsigned)bytes[i]);
    }
    if(ret == 0) ret = OUT("}, %zu", total);
    free(bytes);
    if(ret != 0) {
        FATAL("Out of memory while emitting OID");
        return -1;
    }
    return ret;
}

/*
 * Emit the initializer for cell's value in objset to arg's output.
 * Return 0 on success (including absent or non-value cells) or -1 on error.
 * No exceptions. Example: a primitive INTEGER emits its decimal constant.
 * ASN.1C maintainers, 2026-12-16, routes OID cells to emit_ioc_oid().
 */
static int
emit_ioc_value(arg_t *arg, struct asn1p_ioc_cell_s *cell, asn1p_expr_t *objset) {

    if(cell->value && cell->value->meta_type == AMT_VALUE) {
        const char *prim_type = NULL;
        int primitive_representation = 0;

        asn1p_expr_t *cv_type = cell->value->module
            ? WITH_MODULE_NAMESPACE(
                  cell->value->module, expr_ns,
                  asn1f_find_terminal_type_ex(arg->asn, expr_ns, cell->value))
            : asn1f_find_terminal_type_ex(arg->asn, arg->ns, cell->value);

        switch(cv_type->expr_type) {
        case ASN_BASIC_INTEGER:
        case ASN_BASIC_ENUMERATED:
            switch(asn1c_type_fits_long(arg, cell->value /* sic */)) {
            case FL_NOTFIT:
                GEN_INCLUDE_STD("INTEGER");
                prim_type = "INTEGER_t";
                break;
            case FL_PRESUMED:
            case FL_FITS_SIGNED:
                primitive_representation = 1;
                prim_type = "long";
                break;
            case FL_FITS_UNSIGN:
                prim_type = "unsigned long";
                primitive_representation = 1;
                break;
            }
            break;
        case ASN_BASIC_OBJECT_IDENTIFIER:
            prim_type = "OBJECT_IDENTIFIER_t";
            break;
        case ASN_BASIC_RELATIVE_OID:
            prim_type = "RELATIVE_OID_t";
            break;
        case ASN_BASIC_OCTET_STRING:
            GEN_INCLUDE_STD("OCTET_STRING");
            prim_type = "OCTET_STRING_t";
            break;
        case ASN_BASIC_BIT_STRING:
            GEN_INCLUDE_STD("BIT_STRING");
            prim_type = "BIT_STRING_t";
            break;
        default: {
            char *p = strdup(MKID(cell->value));
            FATAL("Unsupported type %s for value %s",
                  asn1c_type_name(arg, cell->value, TNF_UNMODIFIED), p);
            free(p);
            return -1;
        }
        }
        char *objset_name = strdup(MKID(objset));
        OUT("static const %s asn_VAL_%s_%d_%s = ", prim_type,
            objset_name, cell->value->_type_unique_index, MKID(cell->value));
        free(objset_name);

        asn1p_expr_t *expr_value = cell->value;
        while(expr_value->value->type == ATV_REFERENCED) {
            expr_value = WITH_MODULE_NAMESPACE(
                expr_value->module, expr_ns,
                asn1f_lookup_symbol_ex(arg->asn, expr_ns, expr_value,
                                       expr_value->value->value.reference));
            if(!expr_value) {
                FATAL("Unrecognized value type for %s", MKID(cell->value));
                return -1;
            }
        }

        if(!primitive_representation) OUT("{ ");

        switch(expr_value->value->type) {
        case ATV_INTEGER:
            if(primitive_representation) {
                OUT("%s", asn1p_itoa(expr_value->value->value.v_integer));
                break;
            } else {
                asn1c_integer_t v = expr_value->value->value.v_integer;
                if(v >= 0) {
                    if(v <= 127) {
                        OUT("\"\\x%02x\", 1", (int)v);
                        break;
                    } else if(v <= 32767) {
                        OUT("\"\\x%02x\\x%02x\", 2", (int)(v >> 8), (int)(v & 0xff));
                        break;
                    }
                }
                FATAL("Unsupported value %s range for type %s",
                      asn1f_printable_value(expr_value->value),
                      MKID(cell->value));
                return -1;
            }

        case ATV_BITVECTOR:
            /* Handle BIT STRING and OCTET STRING hexadecimal/binary values */
            if(prim_type && (strcmp(prim_type, "OCTET_STRING_t") == 0 || strcmp(prim_type, "BIT_STRING_t") == 0)) {
                int is_bit_string = (strcmp(prim_type, "BIT_STRING_t") == 0);
                uint8_t *bits = expr_value->value->value.binary_vector.bits;
                int size_in_bits = expr_value->value->value.binary_vector.size_in_bits;
                
                /* Calculate size in bytes (rounded up) */
                int size_in_bytes = (size_in_bits + 7) / 8;
                
                /* Output the buffer contents */
                OUT("(uint8_t[]){");
                for(int i = 0; i < size_in_bytes; i++) {
                    OUT("%s0x%02x", (i ? ", " : " "), bits[i]);
                }
                OUT("}, %d", size_in_bytes);
                
                if(is_bit_string) {
                    /* For BIT STRING, also output bits_unused field */
                    int bits_unused = (size_in_bytes * 8) - size_in_bits;
                    OUT(", %d", bits_unused);
                }
                break;
            }
            FATAL("Inappropriate bitvector value %s for type %s",
                  asn1f_printable_value(expr_value->value), MKID(cell->value));
            return -1;

        case ATV_UNPARSED:
            if(cv_type->expr_type == ASN_BASIC_OBJECT_IDENTIFIER
               || cv_type->expr_type == ASN_BASIC_RELATIVE_OID) {
                if(emit_ioc_oid(arg, expr_value, expr_value->value,
                                cv_type->expr_type) != 0)
                    return -1;
                break;
            }
            FATAL("Inappropriate or unparsable value %s for type %s",
                  asn1f_printable_value(expr_value->value), MKID(cell->value));
            return -1;

        case ATV_STRING:
            if(cv_type->expr_type == ASN_BASIC_OBJECT_IDENTIFIER
               || cv_type->expr_type == ASN_BASIC_RELATIVE_OID) {
                if(emit_ioc_oid(arg, expr_value, expr_value->value,
                                cv_type->expr_type) != 0)
                    return -1;
                break;
            }
            FATAL("Inappropriate value %s for type %s",
                  asn1f_printable_value(expr_value->value), MKID(cell->value));
            return -1;

        default:
            FATAL("Inappropriate value %s for type %s",
                  asn1f_printable_value(expr_value->value), MKID(cell->value));
            return -1;
        }

        if(primitive_representation) {
            OUT(";\n");
        } else {
            OUT(" };");
            OUT(" /* %s */\n", asn1f_printable_value(expr_value->value));
        }
    }

    return 0;
}

/*
 * Emit a single IOC cell initializer.
 *
 * TYPE cells need two behaviors:
 *  - Constructed anonymous types (SEQUENCE OF, etc.) use a concrete
 *    suffixed descriptor generated in this TU: asn_DEF_<id>_<n>.
 *  - Built-in inline-constrained types (e.g. OCTET STRING (SIZE(3)))
 *    must use the base built-in descriptor: asn_DEF_OCTET_STRING.
 */
static int
emit_ioc_cell(arg_t *arg, struct asn1p_ioc_cell_s *cell, asn1p_expr_t *objset) {
    OUT("{ \"%s\", ", cell->field->Identifier);

    if(!cell->value) {
        /* Ignore */
    } else if(cell->value->meta_type == AMT_VALUE) {
        /* For value cells (e.g., &id): take the VALUE's terminal type and
         * use the built-in descriptor (no _t / no RSAFE here). */
        asn1p_expr_t *vt = cell->value->module
            ? WITH_MODULE_NAMESPACE(
                  cell->value->module, expr_ns,
                  asn1f_find_terminal_type_ex(arg->asn, expr_ns, cell->value))
            : asn1f_find_terminal_type_ex(arg->asn, arg->ns, cell->value);
        if(!vt) return -1;
        GEN_INCLUDE(asn1c_type_name(arg, vt, TNF_INCLUDE));
        OUT("aioc__value, &asn_DEF_%s, ", asn1c_type_name(arg, vt, TNF_SAFE));
        char *objset_name = strdup(MKID(objset));
        OUT("&asn_VAL_%s_%d_%s", objset_name, cell->value->_type_unique_index, MKID(cell->value));
        free(objset_name);

    } else if(cell->value->meta_type == AMT_TYPEREF) {
        /* Named type reference (X.680 §14): defined in its own TU,
         * use SAFE for the canonical descriptor symbol. */
        GEN_INCLUDE(asn1c_type_name(arg, cell->value, TNF_INCLUDE));
        OUT("aioc__type, &asn_DEF_%s", asn1c_type_name(arg, cell->value, TNF_SAFE));
    } else if(cell->value->meta_type == AMT_TYPE) {
        /*
         * Anonymous inline type in an IOC TYPE field (X.681 §9.3).
         *
         * Constructed types (SEQUENCE, SEQUENCE OF, …) get a local
         * asn_TYPE_descriptor_t with a unique suffix emitted in this TU;
         * reference the suffixed symbol.
         *
         * Built-in / string types with subtype constraints (X.680 §49,
         * e.g. OCTET STRING (SIZE(3))) share the base type's encoding
         * and don't get a local descriptor; reference the skeleton
         * descriptor directly (asn_DEF_OCTET_STRING, etc.).
         */
        GEN_INCLUDE(asn1c_type_name(arg, cell->value, TNF_INCLUDE));
        if(cell->value->expr_type & ASN_CONSTR_MASK) {
            OUT("aioc__type, &asn_DEF_%s_%d",
                MKID(cell->value), cell->value->_type_unique_index);
        } else {
            OUT("aioc__type, &asn_DEF_%s",
                asn1c_type_name(arg, cell->value, TNF_SAFE));
        }

    } else {
        return -1;
    }

    OUT(" }");

    return 0;
}

/*
 * Emit the Information Object Set table (X.681 §11).
 * Refer to skeletons/asn_ioc.h for the runtime representation.
 */
int
emit_ioc_table(arg_t *arg, asn1p_expr_t *context, asn1c_ioc_table_and_objset_t ioc_tao) {
    size_t columns = 0;

    (void)context;
    GEN_INCLUDE_STD("asn_ioc");

    REDIR(OT_IOC_TABLES);

    /* Handle the case where the IOC table is NULL (empty Information Object Set) */
    if(!ioc_tao.ioct) {
        return 0;
    }

    /* Emit values that are used in the Information Object Set table first */
    for(size_t rn = 0; rn < ioc_tao.ioct->rows; rn++) {
        asn1p_ioc_row_t *row = ioc_tao.ioct->row[rn];
        for(size_t cn = 0; cn < row->columns; cn++) {
            if(emit_ioc_value(arg, &row->column[cn], ioc_tao.objset)) {
                return -1;
            }
        }
    }

    if(ioc_tao.ioct->rows == 0)
        return 0;

    /* Forward-declare only constructed anonymous TYPE cell descriptors
     * (X.681 §9.3 TypeFieldSpec).  Built-in types with subtype constraints
     * (X.680 §49) use the globally-defined skeleton descriptor and must not
     * get a suffixed forward (no matching definition would be emitted).
     */
    
    for(size_t rn = 0; rn < ioc_tao.ioct->rows; rn++) {
        asn1p_ioc_row_t *row = ioc_tao.ioct->row[rn];
        for(size_t cn = 0; cn < row->columns; cn++) {
            struct asn1p_ioc_cell_s *cell = &row->column[cn];
            
            if(cell->value && cell->value->meta_type == AMT_TYPE
               && (cell->value->expr_type & ASN_CONSTR_MASK)) {
                /* Constructed anonymous type: static unless -fall-defs-global. */
                if(arg->flags & A1C_ALL_DEFS_GLOBAL) {
                    OUT("extern asn_TYPE_descriptor_t asn_DEF_%s_%d;\n",
                        MKID(cell->value), cell->value->_type_unique_index);
                } else {
                    OUT("static asn_TYPE_descriptor_t asn_DEF_%s_%d;\n",
                        MKID(cell->value), cell->value->_type_unique_index);
                }
            } else if(cell->value && cell->value->meta_type == AMT_TYPEREF) {
                /* Named type reference - defined elsewhere, always extern */
                OUT("extern asn_TYPE_descriptor_t asn_DEF_%s;\n",
                    MKID(cell->value));
            }
        }
    }
    OUT("\n");

    /* Emit the Information Object Set */
    OUT("static const asn_ioc_cell_t asn_IOS_%s_%d_rows[] = {\n",
        MKID(ioc_tao.objset), ioc_tao.objset->_type_unique_index);
    INDENT(+1);

    for(size_t rn = 0; rn < ioc_tao.ioct->rows; rn++) {
        asn1p_ioc_row_t *row = ioc_tao.ioct->row[rn];
        columns = columns ? columns : row->columns;
        if(columns != row->columns) {
            FATAL("Information Object Set %s row column mismatch on line %d",
                  ioc_tao.objset->Identifier, ioc_tao.objset->_lineno);
            return -1;
        }
        for(size_t cn = 0; cn < row->columns; cn++) {
            if(rn || cn) OUT(",\n");
            emit_ioc_cell(arg, &row->column[cn], ioc_tao.objset);
        }
    }
    OUT("\n");

    INDENT(-1);
    OUT("};\n");

    OUT("static const asn_ioc_set_t asn_IOS_%s_%d[] = {\n",
        MKID(ioc_tao.objset), ioc_tao.objset->_type_unique_index);
    INDENT(+1);
    OUT("{ %zu, %zu, asn_IOS_%s_%d_rows }\n", ioc_tao.ioct->rows, columns,
        MKID(ioc_tao.objset), ioc_tao.objset->_type_unique_index);
    INDENT(-1);
    OUT("};\n");

    return 0;
}
