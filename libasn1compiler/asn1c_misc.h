#ifndef	ASN1_COMPILER_MISC_H
#define	ASN1_COMPILER_MISC_H

/*
 * Make the target language identifier out of one or more names.
 * The function will concatenate the names and replace unsafe characters
 * with safe ones.
 */
enum ami_flags_e {
	AMI_MASK_ONLY_SPACES	= 1,	/* Mask only spaces, everything else's safe */
	AMI_CHECK_RESERVED	= 2,	/* Check against reserved keywords */
	AMI_NODELIMITER       = 4,	/* Do not put delimiter, just concatenate */
	AMI_USE_PREFIX        = 8,	/* Use Prefix when generating identifier */
};
const char *asn1c_make_identifier(enum ami_flags_e, asn1p_expr_t *expr, ...);

/*
 * Return the type name of the specified expression.
 * The returned string is a pointer to a statically allocated buffer which is
 * going to be clobbered by the subsequent invocation of this function.
 */
enum tnfmt {
	TNF_UNMODIFIED	= 0x10,	/* Return unmodified type name */
	TNF_INCLUDE	= 0x20,	/* Format for #include <> */
	TNF_CTYPE	= 0x30,	/* Format as normal C-ish type (append "_t") */
	TNF_CONSTYPE = 0x40, /* Replace unsafe characters with _ */
	TNF_SAFE	= 0x50, /* Replace unsafe characters with _ */
	TNF_RSAFE	= 0x60,	/* Recursion-safe C type format */
};
const char *asn1c_type_name(arg_t *arg, asn1p_expr_t *expr, enum tnfmt _format);
const char *asn1c_disambiguate_generated_filename(const char *name);

/*
 * Check whether the specified INTEGER or ENUMERATED type can be represented
 * using the generic 'long' type.
 * Return values:
 * 	FL_NOTFIT:	No, it cannot be represented using long.
 * 	FL_FITS_SIGNED:	It can be represented using signed long.
 * 	FL_FITS_UNSIGN:	It can be represented using unsigned long.
 * 	FL_PRESUMED:	Probably can't, but -fwide-types is not in effect.
 */
enum asn1c_fitslong_e {
	FL_NOTFIT,
	FL_FITS_SIGNED,
	FL_FITS_UNSIGN,
	FL_PRESUMED,
};
enum asn1c_fitslong_e asn1c_type_fits_long(arg_t *arg, asn1p_expr_t *expr);

/*
 * Generated C storage selection for a (possibly constrained) ASN.1 INTEGER.
 * Answers only the storage-type question; constraint bounds are represented
 * separately (see asn_cval_t).  The decision honors the -finteger-native-type
 * policy (asn1c_integer_native_type) and the type's PER-visible range.
 */
typedef enum asn1c_integer_storage_kind_e {
	AISK_INTEGER_T = 0,	/* arbitrary precision INTEGER_t */
	AISK_LONG,		/* signed long (traditional native; auto mode) */
	AISK_ULONG,		/* unsigned long (traditional native; auto mode) */
	AISK_INT32,		/* int32_t  (explicit fixed-width modes) */
	AISK_UINT32,		/* uint32_t (explicit fixed-width modes) */
	AISK_INT64,		/* int64_t  (explicit fixed-width modes) */
	AISK_UINT64		/* uint64_t (explicit fixed-width modes) */
} asn1c_integer_storage_kind_e;

asn1c_integer_storage_kind_e
asn1c_select_integer_storage(arg_t *arg, asn1p_expr_t *expr);

enum asn1c_fitsfloat_e {
    RL_NOTFIT,
    RL_FITS_FLOAT32,
    RL_FITS_DOUBLE64
};
enum asn1c_fitsfloat_e asn1c_REAL_fits(arg_t *arg, asn1p_expr_t *expr);

/*
 * Find the parent parameterized type for a specialization.
 * When a parameterized type is instantiated with parameters, a "fork"
 * (specialization) is created. This specialization has spec_index >= 0.
 * This function searches the module for the parent parameterized type
 * that contains the given specialization.
 * Returns NULL if not found.
 */
asn1p_expr_t *asn1c_find_parent_parameterized_type(asn1p_t *asn, asn1p_expr_t *spec);

/*
 * Recognize a module-level ObjectClassAssignment to a DefinedObjectClass or
 * ParameterizedObjectClass (X.681 §9.1-§9.2), following chains of such
 * references. Returns 1 when recognized, 0 otherwise, or -1 after reporting
 * a cyclic/unresolvable chain.
 */
int asn1c_expression_is_defined_object_class_reference(arg_t *arg,
                                                       asn1p_expr_t *expr);

#endif	/* ASN1_COMPILER_MISC_H */
