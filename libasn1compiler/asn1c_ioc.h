#ifndef	ASN1_IOC_H
#define	ASN1_IOC_H

#include "asn1compiler.h"
#include "asn1p_class.h"

typedef struct asn1c_ioc_table_and_objset_s {
    asn1p_ioc_table_t *ioct;
    asn1p_expr_t *objset;
    int fatal_error; /* if ioct == NULL then specifies error or 0. */
} asn1c_ioc_table_and_objset_t;

asn1c_ioc_table_and_objset_t asn1c_get_ioc_table(arg_t *arg);

int emit_ioc_table(arg_t *arg, asn1p_expr_t *context,
                    asn1c_ioc_table_and_objset_t);

asn1p_ref_t *asn1c_get_information_object_set_reference_from_constraint(
    arg_t *arg, const asn1p_constraint_t *ct);

/*
 * Resolve and encode an OBJECT IDENTIFIER (relative == 0) or RELATIVE-OID
 * (relative != 0) value according to X.680 §32.3-§32.6/§33.3 and X.690
 * §8.19.2/§8.19.4/§8.20.
 *
 * context is the resolved value expression owning the value; all lookups run
 * in context's module namespace and follow its IMPORTS. value may be
 * ATV_UNPARSED or ATV_STRING. On success, *bytes_out receives a malloc'd
 * encoding of *len_out bytes and ASN1C_OID_OK is returned. On failure the
 * outputs are cleared and a specific status is returned; non-ESRCH lookup
 * errors preserve errno and return ASN1C_OID_LOOKUP_ERROR.
 */
typedef enum asn1c_oid_status_e {
    ASN1C_OID_OK = 0,
    ASN1C_OID_EMPTY,             /* no arcs / empty or absent text */
    ASN1C_OID_MALFORMED,         /* syntax outside the value grammar */
    ASN1C_OID_UNRESOLVED,        /* name has no defining value assignment */
    ASN1C_OID_CYCLE,             /* cyclic value reference */
    ASN1C_OID_TOO_DEEP,          /* value-reference depth bound exceeded */
    ASN1C_OID_ARC_LIMIT,         /* more than 64 arcs */
    ASN1C_OID_OVERFLOW,          /* arc does not fit uint64_t */
    ASN1C_OID_FIRST_SUBID_OVERFLOW, /* combined first subidentifier > 2^64-1 */
    ASN1C_OID_INVALID_FIRST_ARCS,    /* X.690 §8.19.4 first-arc bounds */
    ASN1C_OID_TYPE_ERROR,        /* wrong value kind or type for this form */
    ASN1C_OID_UNSUPPORTED_NAME_FORM, /* NameForm needing the number form */
    ASN1C_OID_LOOKUP_ERROR,      /* non-ESRCH lookup failure; errno set */
    ASN1C_OID_OOM
} asn1c_oid_status_e;

#define ASN1C_OID_MAX_ARCS 64

enum asn1c_oid_status_e asn1c_oid_encode_value(
    asn1p_t *asn, asn1p_expr_t *context, const asn1p_value_t *value,
    int relative, unsigned char **bytes_out, size_t *len_out);


#endif	/* ASN1_IOC_H */
