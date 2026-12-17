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

/* The existing numeric IOC syntax accepts at most 64 unsigned 64-bit arcs. */
enum { IOC_OID_MAX_ARCS = 64, IOC_OID_MAX_ARC_BYTES = (64 + 6) / 7 };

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

/*
 * Read a decimal arc starting at pos in buf[0..len). Store its value in
 * out and return the next offset, or -1 if there are no digits or it
 * overflows. No allocation or exceptions. Example: "12.3" at offset
 * zero returns two and stores 12. ASN.1C maintainers, 2026-12-16.
 */
static int
parse_oid_arc(const char *buf, int len, int pos, uint64_t *out) {
    int start = pos;
    uint64_t arc = 0;

    /* Check each digit before multiplying to prevent distinct values
     * from silently wrapping to the same object-set key. */
    while(pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
        uint64_t digit = (uint64_t)(buf[pos++] - '0');
        if(arc > (UINT64_MAX - digit) / 10) return -1;
        arc = arc * 10 + digit;
    }
    if(pos == start) return -1;
    *out = arc;
    return pos;
}

/*
 * Return the first non-whitespace offset at or after pos in buf[0..len),
 * or len at the end. No allocation or exceptions. Example: "  1" at
 * offset zero returns two. ASN.1C maintainers, 2026-12-16.
 */
static int
skip_oid_space(const char *buf, int len, int pos) {
    while(pos < len && isspace((unsigned char)buf[pos])) pos++;
    return pos;
}

/*
 * Parse len bytes of numeric OID text into arcs, which has room for max_arcs
 * entries. Accept spaces or dots as separators and optional outer braces.
 * Return a positive arc count, or -1 for malformed or out-of-range text.
 * No allocation or exceptions. Example: "{ 1 2.840 }" yields three arcs.
 * ASN.1C maintainers, 2026-12-16, hardens the existing IOC text parser.
 */
static int
parse_unparsed_oid(const char *buf, int len, uint64_t arcs[], int max_arcs) {
    int n = 0;
    int i = skip_oid_space(buf, len, 0);
    int braced = i < len && buf[i] == '{';
    if(braced) i++;

    for(;;) {
        /* Skip whitespace before each arc, then enforce the array bound. */
        i = skip_oid_space(buf, len, i);
        if(n == max_arcs) return -1;
        i = parse_oid_arc(buf, len, i, &arcs[n]);
        if(i < 0) return -1;
        n++;

        /* A closing brace must match an opening brace and end the value. */
        int end_of_digits = i;
        i = skip_oid_space(buf, len, i);
        if(i == len) return braced ? -1 : n;
        if(braced && buf[i] == '}') {
            return skip_oid_space(buf, len, i + 1) == len ? n : -1;
        }

        /* A dot requires another arc, even when surrounded by whitespace. */
        if(buf[i] == '.') {
            i++;
        } else if(i == end_of_digits) {
            return -1;
        }
    }
}

/*
 * Emit the byte array and length for a numeric IOC OID value in arg's output.
 * value supplies the unparsed text, and type selects absolute or relative OID.
 * Return 0 on success or -1 with a fatal diagnostic on invalid text or
 * allocation/output failure. No exceptions. Example: absolute { 1 2 } emits
 * one byte, 42. ASN.1C maintainers, 2026-12-16, based on Javier's PR #638.
 */
static int
emit_ioc_oid(arg_t *arg, const asn1p_value_t *value, asn1p_expr_type_e type) {
    uint64_t arcs[IOC_OID_MAX_ARCS];
    int relative = type == ASN_BASIC_RELATIVE_OID;
    const char *buf = (const char *)value->value.string.buf;
    int len = value->value.string.size;
    int count = buf && len > 0 ? parse_unparsed_oid(buf, len, arcs, IOC_OID_MAX_ARCS) : -1;
    if(count < (relative ? 1 : 2)) {
        FATAL("Invalid numeric %s in object set (expected at most %d unsigned 64-bit arcs)",
              relative ? "RELATIVE-OID" : "OBJECT IDENTIFIER", IOC_OID_MAX_ARCS);
        return -1;
    }

    /* Collapse the first two absolute arcs into the first subidentifier
     * (X.690 §8.19.4) and reject values outside this encoder's range. */
    int start = 0;
    if(!relative) {
        if(arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40)) {
            FATAL("Invalid first two arcs of OBJECT IDENTIFIER in object set");
            return -1;
        }

        uint64_t root = 40 * arcs[0];
        if(arcs[1] > UINT64_MAX - root) {
            FATAL("First OBJECT IDENTIFIER subidentifier in object set exceeds 64 bits");
            return -1;
        }
        arcs[1] += root;
        start = 1;
    }

    /* The parser caps the count at 64 and each length at ten bytes.
     * Cache the lengths so sizing and writing use the same bounds. */
    size_t total = 0;
    size_t lengths[IOC_OID_MAX_ARCS];
    for(int i = start; i < count; i++) {
        lengths[i] = oid_arc_len(arcs[i]);
        total += lengths[i];
    }
    unsigned char *bytes = malloc(total);
    if(!bytes) {
        FATAL("Out of memory while encoding OID");
        return -1;
    }

    size_t off = 0;
    for(int i = start; i < count; i++) {
        oid_arc_encode(arcs[i], bytes + off, lengths[i]);
        off += lengths[i];
    }

    /* Release the temporary encoding even when the output stream fails. */
    int ret = OUT("(uint8_t[]){");
    for(size_t i = 0; ret == 0 && i < total; i++) {
        ret = OUT("%s%u", i ? ", " : " ", (unsigned)bytes[i]);
    }
    if(ret == 0) ret = OUT("}, %zu", total);
    free(bytes);
    if(ret != 0) FATAL("Out of memory while emitting OID");
    return ret;
}

/*
 * Emit the initializer for cell's value in objset to arg's output.
 * Return 0 on success (including absent or non-value cells) or -1 on error.
 * No exceptions. Example: a primitive INTEGER emits its decimal constant.
 * ASN.1C maintainers, 2026-12-16, routes numeric OIDs to emit_ioc_oid().
 */
static int
emit_ioc_value(arg_t *arg, struct asn1p_ioc_cell_s *cell, asn1p_expr_t *objset) {

    if(cell->value && cell->value->meta_type == AMT_VALUE) {
        const char *prim_type = NULL;
        int primitive_representation = 0;

        asn1p_expr_t *cv_type =
            asn1f_find_terminal_type_ex(arg->asn, arg->ns, cell->value);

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
                if(emit_ioc_oid(arg, expr_value->value, cv_type->expr_type) != 0) return -1;
                break;
            }
            FATAL("Inappropriate or unparsable value %s for type %s",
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
        asn1p_expr_t *vt =
            asn1f_find_terminal_type_ex(arg->asn, arg->ns, cell->value);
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
