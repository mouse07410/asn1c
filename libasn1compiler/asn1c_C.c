/*
 * Don't look into this file. First, because it's a mess, and second, because
 * it's a brain of the compiler, and you don't wanna mess with brains do you? ;)
 */

#include "asn1c_internal.h"
#include "asn1c_C.h"
#include "asn1c_constraint.h"
#include "asn1c_out.h"
#include "asn1c_misc.h"
#include "asn1c_ioc.h"
#include "asn1c_naming.h"
#include <stdint.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <asn1print.h>
#include <asn1fix_crange.h>	/* constraint groker from libasn1fix */
#include <asn1fix_export.h>	/* other exportables from libasn1fix */
#include <asn1parser.h>

typedef struct tag2el_s {
	struct asn1p_type_tag_s el_tag;
	int el_no;
	int toff_first;
	int toff_last;
	asn1p_expr_t *from_expr;
} tag2el_t;

typedef enum fte {
	FTE_ALLTAGS,
	FTE_CANONICAL_XER,
} fte_e;
static int _fill_tag2el_map(arg_t *arg, tag2el_t **tag2el, int *count, int el_no, fte_e flags);
static int _add_tag2el_member(arg_t *arg, tag2el_t **tag2el, int *count, int el_no, fte_e flags);
static int _tag2el_maps_emitted_equal(const tag2el_t *left,
		const tag2el_t *right, int count);
static void emit_set_mandatory_map(arg_t *arg, asn1p_expr_t *expr,
		int elements);
static void emit_set_member_map(arg_t *arg, asn1p_expr_t *expr,
		int root, int count);
static int emit_set_extension_group_adapters(arg_t *arg,
		asn1p_expr_t *expr, int group_count);
static int assign_set_extension_group_names(asn1p_expr_t *expr);

enum onc_flags {
	ONC_noflags		= 0x00,
	ONC_avoid_keywords	= 0x01,
	ONC_force_compound_name	= 0x02,
};
static int out_name_chain(arg_t *arg, enum onc_flags);
static int asn1c_lang_C_type_SEQUENCE_def(
    arg_t *arg, asn1c_ioc_table_and_objset_t *);
static int asn1c_lang_C_type_SET_def(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc);
static int asn1c_lang_C_type_CHOICE_def(arg_t *arg);
static int asn1c_lang_C_type_SEx_OF_def(arg_t *arg, int seq_of);
static int asn1c_lang_C_OpenType(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc, const char *column_name);
static int asn1c_reject_object_class_type(arg_t *arg, asn1p_expr_t *expr);
static int _print_tag(arg_t *arg, const struct asn1p_type_tag_s *tag, int member_tag);
static int compute_extensions_start(asn1p_expr_t *expr);
static int expr_break_recursion(arg_t *arg, asn1p_expr_t *expr);
static int expr_as_xmlvaluelist(arg_t *arg, asn1p_expr_t *expr);
static int expr_elements_count(arg_t *arg, asn1p_expr_t *expr);
static int emit_single_member_OER_constraint_value(arg_t *arg, asn1cnst_range_t *range);
static int emit_single_member_OER_constraint_size(arg_t *arg, asn1cnst_range_t *range);
static int emit_single_member_PER_constraint(arg_t *arg, asn1cnst_range_t *range, int juscountvalues, const char *type);
static int emit_single_member_JER_constraint_size(arg_t *arg, asn1cnst_range_t *range);
static int emit_member_OER_constraints(arg_t *arg, asn1p_expr_t *expr,
                                       const char *pfx, int suffix_index);
static int emit_member_PER_constraints(arg_t *arg, asn1p_expr_t *expr,
                                       const char *pfx, int suffix_index);
static int emit_member_JER_constraints(arg_t *arg, asn1p_expr_t *expr,
                                       const char *pfx, int suffix_index);
static int emit_member_table(arg_t *arg, asn1p_expr_t *expr,
                             asn1c_ioc_table_and_objset_t *);
static int emit_tag2member_map(arg_t *arg, tag2el_t *tag2el, int tag2el_count, const char *opt_modifier);
static int emit_include_dependencies(arg_t *arg);
static asn1p_expr_t *terminal_structable(arg_t *arg, asn1p_expr_t *expr);
static int expr_defined_recursively(arg_t *arg, asn1p_expr_t *expr);
static int asn1c_recurse(arg_t *arg, asn1p_expr_t *expr, int (*callback)(arg_t *arg, void *key), void *key);
static asn1p_expr_type_e expr_get_type(arg_t *arg, asn1p_expr_t *expr);
static int try_inline_default(arg_t *arg, asn1p_expr_t *expr, int out);
static int *compute_canonical_members_order(arg_t *arg, int el_count);
static int identifier_collides_with_ancestor(asn1p_expr_t *expr);

/* Forward typedef generation for deeply nested SEQUENCE OF members */
static int generate_typedef_for_constructed_member(arg_t *arg, asn1p_expr_t *expr, int target_embed);
static void pregenerate_nested_typedefs(arg_t *arg, asn1p_expr_t *parent_expr, int current_embed);

/* Custom XER encoder/decoder generation for ENCODING-CONTROL */
static int type_needs_custom_xer_encoder(arg_t *arg, asn1p_expr_t *expr);
static int type_needs_custom_jer_encoder(arg_t *arg, asn1p_expr_t *expr);
static int emit_custom_xer_encoder(arg_t *arg, asn1p_expr_t *expr);
static int emit_custom_xer_decoder(arg_t *arg, asn1p_expr_t *expr);
static int emit_custom_jer_encoder(arg_t *arg, asn1p_expr_t *expr);
static int emit_custom_jer_decoder(arg_t *arg, asn1p_expr_t *expr);
static int emit_custom_operation_structure(arg_t *arg, asn1p_expr_t *expr);
static const char *encoding_type_description(enum asn1p_encoding_control_type_e type);

enum tvm_compat {
	_TVM_UNAVAILABLE = -1,	/* Tag vectors could not be collected */
	_TVM_SAME	= 0,	/* tags and all_tags are same */
	_TVM_SUBSET	= 1,	/* tags are subset of all_tags */
	_TVM_DIFFERENT	= 2,	/* tags and all_tags are different */
};
static enum tvm_compat emit_tags_vectors(arg_t *arg, asn1p_expr_t *expr, int *tc, int *atc);

enum etd_spec {
	ETD_NO_SPECIFICS,
	ETD_HAS_SPECIFICS
};
static int emit_type_DEF(arg_t *arg, asn1p_expr_t *expr,
		 enum tvm_compat tv_mode, int tags_count, int all_tags_count,
		 int elements_count, enum etd_spec);
static int emit_collection_constraint(arg_t *arg, asn1p_expr_t *expr);

#define	C99_MODE	(!(arg->flags & A1C_NO_C99))
#define	UNNAMED_UNIONS	(arg->flags & A1C_UNNAMED_UNIONS)
#define	HIDE_INNER_DEFS	(arg->embed && !(arg->flags & A1C_ALL_DEFS_GLOBAL))

#define	PCTX_DEF INDENTED(		\
	OUT("\n");			\
	OUT("/* Context for parsing across buffer boundaries */\n");	\
	OUT("asn_struct_ctx_t _asn_ctx;\n"));


#define	DEPENDENCIES	do {						\
	emit_include_dependencies(arg);					\
	if(expr->expr_type == ASN_CONSTR_SET_OF)			\
		GEN_INCLUDE_STD("asn_SET_OF");				\
	if(expr->expr_type == ASN_CONSTR_SEQUENCE_OF)			\
		GEN_INCLUDE_STD("asn_SEQUENCE_OF");			\
} while(0)

/* MKID_safe() without checking for reserved keywords */
#define	MKID(expr)	(asn1c_make_identifier(AMI_USE_PREFIX, expr, 0))

/*
 * If the (possibly referenced) type resolves to an INTEGER stored in a
 * fixed-width native type, report its octet width and signedness and return
 * 1; otherwise return 0.  Used to emit and attach an asn_INTEGER_specifics_t
 * carrying field_width/field_unsigned for the width-aware native codec.
 */
static int
asn1c_int_native_specifics(arg_t *arg, asn1p_expr_t *expr,
                           int *width, int *is_unsigned) {
	switch(asn1c_select_integer_storage(arg, expr)) {
	/* Traditional unsigned long (auto): width 0 == sizeof(long), unsigned.
	 * This reproduces the historical unsigned-INTEGER specifics exactly. */
	case AISK_ULONG:  *width = 0; *is_unsigned = 1; return 1;
	case AISK_INT32:  *width = 4; *is_unsigned = 0; return 1;
	case AISK_UINT32: *width = 4; *is_unsigned = 1; return 1;
	case AISK_INT64:  *width = 8; *is_unsigned = 0; return 1;
	case AISK_UINT64: *width = 8; *is_unsigned = 1; return 1;
	/* AISK_LONG and AISK_INTEGER_T carry no per-type specifics. */
	default: return 0;
	}
}

/* Boolean convenience wrapper. */
static int
asn1c_int_has_native_specifics(arg_t *arg, asn1p_expr_t *expr) {
	int w = 0, u = 0;
	return asn1c_int_native_specifics(arg, expr, &w, &u);
}
#define	MKID_safe(expr)	(asn1c_make_identifier(AMI_CHECK_RESERVED, expr, 0))

int
asn1c_lang_C_type_REAL(arg_t *arg) {
	return asn1c_lang_C_type_SIMPLE_TYPE(arg);
}

struct value2enum {
	asn1c_integer_t	 value;
	const char	*name;
	int		 idx;
};
static int compar_enumMap_byName(const void *ap, const void *bp) {
	const struct value2enum *a = (const struct value2enum *)ap;
	const struct value2enum *b = (const struct value2enum *)bp;
	return strcmp(a->name, b->name);
}
static int compar_enumMap_byValue(const void *ap, const void *bp) {
	const struct value2enum *a = (const struct value2enum *)ap;
	const struct value2enum *b = (const struct value2enum *)bp;
	if(a->value < b->value)
		return -1;
	else if(a->value == b->value)
		return 0;
	return 1;
}

int
asn1c_lang_C_type_common_INTEGER(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int el_count = expr_elements_count(arg, expr);
	struct value2enum *v2e;
	int map_extensions = 0;
	int needs_text_map =
		(expr->expr_type == ASN_BASIC_ENUMERATED)
		|| (expr->expr_type == ASN_BASIC_INTEGER
		    && el_count
		    && expr->encoding_control.encoding_type == EC_XER_TEXT);
	int emitted_integer_specifics = 0;
	int eidx;
	int saved_target = arg->target->target;

	v2e = calloc(el_count + 1, sizeof(*v2e));
	assert(v2e);

	/*
	 * For all ENUMERATED types and for those INTEGER types which
	 * have identifiers, print out an enumeration table.
	 */
	if(expr->expr_type == ASN_BASIC_ENUMERATED || el_count) {
		eidx = 0;
		REDIR(OT_DEPS);
		OUT("typedef %s {\n", c_name(arg).members_enum);
		TQ_FOR(v, &(expr->members), next) {
			switch(v->expr_type) {
			case A1TC_UNIVERVAL:
				OUT("\t");
				OUT("%s", c_member_name(arg, v));
				OUT("\t= %s%s\n",
					asn1p_itoa(v->value->value.v_integer),
					(eidx+1 < el_count) ? "," : "");
				v2e[eidx].name = v->encoding_control.replacement
					? v->encoding_control.replacement
					: v->Identifier;
				v2e[eidx].value = v->value->value.v_integer;
				eidx++;
				break;
			case A1TC_EXTENSIBLE:
				OUT("\t/*\n");
				OUT("\t * Enumeration is extensible\n");
				OUT("\t */\n");
				if(!map_extensions)
					map_extensions = eidx + 1;
				break;
			default:
				free(v2e);
				return -1;
			}
		}
		OUT("} %s;\n", c_name(arg).members_name);
		assert(eidx == el_count);
	}

	/*
	 * For all ENUMERATED types, and for INTEGER named numbers with an
	 * explicit XER TEXT instruction, print a mapping table between
	 * identifiers and associated values.
	 */
	if(needs_text_map) {
		int fw = 0, fu = 0;

		if(expr->expr_type == ASN_BASIC_INTEGER)
			asn1c_int_native_specifics(arg, expr, &fw, &fu);

		/*
		 * Generate a enumerationName<->value map for XER codec.
		 */
		REDIR(OT_STAT_DEFS);

		OUT("static const asn_INTEGER_enum_map_t asn_MAP_%s_value2enum_%d[] = {\n",
			MKID(expr), expr->_type_unique_index);
		/*
		 * Root members and extension additions occupy disjoint
		 * segments of value2enum, delimited by map_extensions - 1
		 * (see below). Sort each segment independently by value
		 * so that the runtime's extension-boundary index (based on
		 * declaration order) keeps pointing at the segment split
		 * regardless of how root/extension values interleave
		 * numerically (X.691 #14.1: root and extension additions
		 * are indexed independently).
		 */
		if(map_extensions) {
			int root_count = map_extensions - 1;
			qsort(v2e, root_count, sizeof(v2e[0]),
				compar_enumMap_byValue);
			qsort(v2e + root_count, el_count - root_count,
				sizeof(v2e[0]), compar_enumMap_byValue);
		} else {
			qsort(v2e, el_count, sizeof(v2e[0]), compar_enumMap_byValue);
		}
		for(eidx = 0; eidx < el_count; eidx++) {
			v2e[eidx].idx = eidx;
			OUT("\t{ %s,\t%ld,\t\"%s\" }%s\n",
				asn1p_itoa(v2e[eidx].value),
				(long)strlen(v2e[eidx].name), v2e[eidx].name,
				(eidx + 1 < el_count) ? "," : "");
		}
		if(map_extensions)
			OUT("\t/* This list is extensible */\n");
		OUT("};\n");
		
        /* Strict mode uses NativeEnumerated_constraint: it validates the full
         * native long and retains standards-defined unknown PER additions.
         * The legacy enum-width switch remains a compatibility-only callback. */
        if(!(arg->flags & A1C_STRICT_MODE)
           && expr->expr_type == ASN_BASIC_ENUMERATED && asn1c_type_fits_long(arg, expr)) {
                /*
                 * Use the proper naming functions to get the enum type and
                 * constant names. c_name(arg).members_name gives us "e_xxx"
                 * which is the actual typedef name for the enum.
                 * For enum constants, we iterate over members and use c_member_name
                 * which generates the correct constant names.
                 * The function name includes the type unique index to ensure uniqueness
                 * even when multiple ENUMERATED types with the same name exist in
                 * different nested contexts (e.g., in different CHOICE branches).
                 */
                struct c_names cnames = c_name(arg);
                char *enum_type = strdup(cnames.members_name);
                char *func_name = NULL;
                int name_len = snprintf(NULL, 0, "%s_%d", MKID(expr), expr->_type_unique_index);
                if(name_len > 0) {
                    func_name = malloc(name_len + 1);
                    if(func_name) {
                        snprintf(func_name, name_len + 1, "%s_%d", MKID(expr), expr->_type_unique_index);
                    }
                }
                if(!enum_type || !func_name) {
                    free(enum_type);
                    free(func_name);
                    free(v2e);
                    return -1;
                }
                OUT("static int asn_validate_%s(const asn_TYPE_descriptor_t *td,\n", func_name);
                OUT("                       const void *sptr,\n");
                OUT("                       asn_app_constraint_failed_f *ctfailcb,\n");
                OUT("                       void* app_key) {\n");
                OUT("    if(! sptr) { return -1; }\n");
                OUT("    %s value = *(%s*)sptr;\n", enum_type, enum_type);
                OUT("    switch(value) {\n");
                /* Iterate over enum members and use c_member_name for correct constant names */
                TQ_FOR(v, &(expr->members), next) {
                    if(v->expr_type == A1TC_UNIVERVAL) {
                        OUT("    case %s:\n", c_member_name(arg, v));
                    }
                }
                OUT("        return 0;\n");
                OUT("    }\n");
                OUT("    return -1;\n");
                OUT("}\n");
                free(enum_type);
                free(func_name);
                arg->param.localvalidation_expr = expr;
                }

		OUT("static const unsigned int asn_MAP_%s_enum2value_%d[] = {\n",
			MKID(expr), expr->_type_unique_index);
		qsort(v2e, el_count, sizeof(v2e[0]), compar_enumMap_byName);
		for(eidx = 0; eidx < el_count; eidx++) {
			OUT("\t%d%s\t/* %s(%s) */\n",
				v2e[eidx].idx,
				(eidx + 1 < el_count) ? "," : "",
				v2e[eidx].name, asn1p_itoa(v2e[eidx].value));
		}
		if(map_extensions)
			OUT("\t/* This list is extensible */\n");
		OUT("};\n");

		if(!(expr->_type_referenced)) OUT("static ");
		OUT("const asn_INTEGER_specifics_t asn_SPC_%s_specs_%d = {\n",
			MKID(expr), expr->_type_unique_index);
		INDENT(+1);
		OUT("asn_MAP_%s_value2enum_%d,\t"
			"/* \"tag\" => N; sorted by tag */\n",
			MKID(expr),
			expr->_type_unique_index);
		OUT("asn_MAP_%s_enum2value_%d,\t"
			"/* N => \"tag\"; sorted by N */\n",
			MKID(expr),
			expr->_type_unique_index);
		OUT("%d,\t/* Number of elements in the maps */\n",
			el_count);
		if(map_extensions) {
			OUT("%d,\t/* Extensions before this member */\n",
				map_extensions);
		} else {
			OUT("0,\t/* Enumeration is not extensible */\n");
		}
		if(expr->expr_type == ASN_BASIC_ENUMERATED)
			OUT("1,\t/* Strict enumeration */\n");
		else
			OUT("0,\n");
		if(expr->expr_type == ASN_BASIC_ENUMERATED) {
			OUT("0,\t/* Native long size */\n");
			OUT("0\n");
		} else {
			OUT("%d,\t/* Native integer width in octets */\n", fw);
			OUT("%d\t/* %s representation */\n",
				fu, fu ? "Unsigned" : "Signed");
		}
		INDENT(-1);
		OUT("};\n");
		if(expr->expr_type == ASN_BASIC_INTEGER)
			emitted_integer_specifics = 1;
	}

	{
		int fw = 0, fu = 0;
		if(expr->expr_type == ASN_BASIC_INTEGER
		   && !emitted_integer_specifics
		   && asn1c_int_native_specifics(arg, expr, &fw, &fu)) {
			REDIR(OT_STAT_DEFS);
			if(!(expr->_type_referenced)) OUT("static ");
			OUT("const asn_INTEGER_specifics_t asn_SPC_%s_specs_%d = {\n",
				MKID(expr), expr->_type_unique_index);
			INDENT(+1);
			OUT("0,\t");
			OUT("0,\t");
			OUT("0,\t");
			OUT("0,\t");
			OUT("0,\n");
			OUT("%d,\t/* Native integer width in octets */\n", fw);
			OUT("%d\t/* %s representation */\n",
				fu, fu ? "Unsigned" : "Signed");
			INDENT(-1);
			OUT("};\n");
		}
	}

	REDIR(saved_target);

	free(v2e);
	return asn1c_lang_C_type_SIMPLE_TYPE(arg);
}

int
asn1c_lang_C_type_BIT_STRING(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int el_count = expr_elements_count(arg, expr);
	int saved_target = arg->target->target;

	if(el_count) {
		int eidx = 0;
		REDIR(OT_DEPS);
		OUT("typedef %s {\n", c_name(arg).members_enum);
		TQ_FOR(v, &(expr->members), next) {
			if(v->expr_type != A1TC_UNIVERVAL) {
				OUT("/* Unexpected BIT STRING element: %s */\n",
				v->Identifier);
				continue;
			}
			eidx++;
			OUT("\t");
			OUT("%s", c_member_name(arg, v));
			OUT("\t= %s%s\n",
				asn1p_itoa(v->value->value.v_integer),
				(eidx < el_count) ? "," : "");
		}
		OUT("} %s;\n", c_name(arg).members_name);
		assert(eidx == el_count);

		/*
		 * X.680 #22.7 permits treating trailing 0 bits as
		 * insignificant only for BIT STRING types which have a
		 * NamedBitList. Emit a per-type specifics structure so the
		 * UPER encoder (BIT_STRING_encode_uper) can tell this type
		 * apart from a plain BIT STRING, which must preserve
		 * trailing 0 bits verbatim.
		 */
		REDIR(OT_STAT_DEFS);
		if(!(expr->_type_referenced)) OUT("static ");
		OUT("const asn_OCTET_STRING_specifics_t asn_SPC_%s_specs_%d = {\n",
			c_name(arg).part_name, expr->_type_unique_index);
		INDENT(+1);
		OUT("sizeof(BIT_STRING_t),\n");
		OUT("offsetof(BIT_STRING_t, _asn_ctx),\n");
		OUT("ASN_OSUBV_BIT,\n");
		OUT("1\t/* Has NamedBitList: trailing 0 bits are insignificant */\n");
		INDENT(-1);
		OUT("};\n");
	}

	REDIR(saved_target);

	return asn1c_lang_C_type_SIMPLE_TYPE(arg);
}

/*
 * Check if it is a true open type. That is, type is taken from
 * the Information Object Set driven constraints.
 */
static int
is_open_type(arg_t *arg, asn1p_expr_t *expr, asn1c_ioc_table_and_objset_t *opt_ioc) {

    (void)arg;

    if(!opt_ioc) {
        return 0;
    }

    if(expr->meta_type == AMT_TYPEREF
       && expr->expr_type == A1TC_REFERENCE
       && expr->reference->comp_count == 2
       && expr->reference->components[1].lex_type
              == RLT_AmpUppercase) {
        DEBUG("%s is a true open type", MKID(expr));
        return 1;
    }

    return 0;
}

int
asn1c_lang_C_type_SEQUENCE(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int comp_mode = 0;	/* {root,ext=1,root,root,...} */
	int saved_target = arg->target->target;
    asn1c_ioc_table_and_objset_t ioc_tao;
	int ext_num = 1;

	DEPENDENCIES;

    ioc_tao = asn1c_get_ioc_table(arg);
    if(ioc_tao.ioct) {
        if(emit_ioc_table(arg, expr, ioc_tao)) {
            return -1;
        }
    } else if(ioc_tao.fatal_error) {
        return -1;
    }

	if(arg->embed) {

		/* Use _anonymous_type field to indicate it's called from
		 * asn1c_lang_C_type_SEx_OF() */
		if (expr->_anonymous_type) {
			if (arg->embed > 2) {
				/* For deeply nested SEQUENCE OF, just use the type name */
				OUT("%s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
					c_name(arg).compound_name);
				return asn1c_lang_C_type_SEQUENCE_def(arg, ioc_tao.ioct ? &ioc_tao : 0);
			}
			REDIR(OT_FWD_DEFS);
			OUT("typedef ");
		}
		OUT("%s {\n", c_name(arg).full_name);
	} else {
		REDIR(OT_TYPE_DECLS);
		OUT("typedef %s {\n", c_name(arg).full_name);
	}

	TQ_FOR(v, &(expr->members), next) {
		if(v->expr_type == A1TC_EXTENSIBLE)
			if(comp_mode < 3) comp_mode++;
		if(comp_mode == 1)
			v->marker.flags |= EM_OMITABLE | EM_INDIRECT;
		try_inline_default(arg, v, 1);
        if(is_open_type(arg, v, ioc_tao.ioct ? &ioc_tao : 0)) {
            arg_t tmp_arg = *arg;
            tmp_arg.embed++;
            INDENT(+1);
            tmp_arg.expr = v;
            const char *column_name = v->reference->components[1].name;
            if(asn1c_lang_C_OpenType(&tmp_arg, &ioc_tao, column_name)) {
                return -1;
            }
            OUT(" %s%s;\n", MKID_safe(v), 
                v->marker.flags & EM_OPTIONAL ? "\t/* OPTIONAL */" : "");
            INDENT(-1);
            tmp_arg.embed--;
        } else {
            char ext_name[20];

			if((v->marker.flags & EM_EXTENSION_GROUP) &&
               (v->marker.flags & EM_OPTIONAL) &&
               (v->Identifier == NULL)) {
                sprintf(ext_name, "ext%d", ext_num++);
                v->Identifier = strdup(ext_name);
            }

            EMBED_WITH_IOCT(v, ioc_tao);
        }
	}

	PCTX_DEF;

	if (arg->embed && expr->_anonymous_type && arg->embed <= 2) {
		OUT("} %s%s;\n", (expr->marker.flags & EM_INDIRECT)?"*":"",
			c_name(arg).compound_name);

		REDIR(saved_target);

		OUT("%s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
			c_name(arg).compound_name);
	} else {
		OUT("} %s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
			arg->embed ? c_name(arg).as_member : c_name(arg).short_name);
		if(!expr->_anonymous_type) OUT(";\n");
	}

	return asn1c_lang_C_type_SEQUENCE_def(arg, ioc_tao.ioct ? &ioc_tao : 0);
}

static void
emit_tag2member_reference(arg_t *arg, asn1p_expr_t *expr,
                          unsigned tag2el_count) {
    if(tag2el_count) {
        if(C99_MODE) OUT(".tag2el = ");
        OUT("asn_MAP_%s_tag2el_%d,\n", MKID(expr), expr->_type_unique_index);
        if(C99_MODE) OUT(".tag2el_count = ");
        OUT("%d,\t/* Count of tags in the map */\n", tag2el_count);
    } else {
        OUT("0,\t/* No top level tags */\n");
        OUT("0,\t/* No tags in the map */\n");
    }
}

static int
asn1c_lang_C_type_SEQUENCE_def(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int elements;	/* Number of elements */
	int first_extension = compute_extensions_start(expr);
	tag2el_t *tag2el = NULL;
	int tag2el_count = 0;
	int tags_count;
	int all_tags_count;
	enum tvm_compat tv_mode;
	int roms_count;		/* Root optional members */
	int aoms_count;		/* Additions optional members */
	int saved_target = arg->target->target;

	/*
	 * Fetch every inner tag from the tag to elements map.
	 */
	if(_fill_tag2el_map(arg, &tag2el, &tag2el_count, -1, FTE_ALLTAGS)) {
		if(tag2el) free(tag2el);
		return -1;
	}

	GEN_INCLUDE_STD("constr_SEQUENCE");
	if(!arg->embed)
		GEN_DECLARE("SEQUENCE", expr);	/* asn_DEF_xxx */

	REDIR(OT_STAT_DEFS);

	/*
	 * Print out the table according to which parsing is performed.
	 */
	if(expr_elements_count(arg, expr)) {
		int comp_mode = 0;	/* {root,ext=1,root,root,...} */

		if(!(expr->_type_referenced)) OUT("static ");
		OUT("asn_TYPE_member_t asn_MBR_%s_%d[] = {\n",
			c_name(arg).compound_name, expr->_type_unique_index);

		elements = 0;
		roms_count = 0;
		aoms_count = 0;
		INDENTED(TQ_FOR(v, &(expr->members), next) {
			if(v->expr_type == A1TC_EXTENSIBLE) {
				if((++comp_mode) == 1)
					first_extension = elements;
				continue;
			}
			if(v->marker.flags & EM_OMITABLE)
			    comp_mode == 1 ? ++aoms_count : ++roms_count;
			if(emit_member_table(arg, v, opt_ioc) < 0)
				return -1;
			elements++;
		});
		OUT("};\n");

		if((roms_count + aoms_count)
		&& (arg->flags & (A1C_GEN_OER | A1C_GEN_UPER | A1C_GEN_APER | A1C_GEN_JER))) {
			int elm = 0;
			int comma = 0;
			comp_mode = 0;
			OUT("static const int asn_MAP_%s_oms_%d[] = {",
				MKID(expr),
				expr->_type_unique_index);
			TQ_FOR(v, &(expr->members), next) {
				if(v->expr_type == A1TC_EXTENSIBLE) {
					++comp_mode;
					continue;
				}
				if((v->marker.flags & EM_OMITABLE)
				&& comp_mode != 1) {
					if(!comma) comma++;
					else OUT(",");
					OUT(" %d", elm);
				}
				++elm;
			}
			elm = 0;
			comp_mode = 0;
			TQ_FOR(v, &(expr->members), next) {
				if(v->expr_type == A1TC_EXTENSIBLE) {
					++comp_mode;
					continue;
				}
				if((v->marker.flags & EM_OMITABLE)
				&& comp_mode == 1) {
					if(!comma) comma++;
					else OUT(",");
					OUT(" %d", elm);
				}
				++elm;
			}
			OUT(" };\n");
			if(roms_count > 65536) {
				FATAL("Too many optional elements in %s "
					"at line %d!",
					arg->expr->Identifier,
					arg->expr->_lineno);
                return -1;
            }
		} else {
			roms_count = 0;
			aoms_count = 0;
		}
	} else {
		elements = 0;
		roms_count = 0;
		aoms_count = 0;
	}

	/*
	 * Print out asn_DEF_<type>_[all_]tags[] vectors.
	 */
	tv_mode = emit_tags_vectors(arg, expr, &tags_count, &all_tags_count);

	/*
	 * Tags to elements map.
	 */
	emit_tag2member_map(arg, tag2el, tag2el_count, 0);

	if(!(expr->_type_referenced)) OUT("static ");
	OUT("asn_SEQUENCE_specifics_t asn_SPC_%s_specs_%d = {\n",
		MKID(expr), expr->_type_unique_index);
	INDENT(+1);
	OUT("sizeof(%s),\n", c_name(arg).full_name);
	OUT("offsetof(%s, _asn_ctx),\n", c_name(arg).full_name);
    emit_tag2member_reference(arg, expr, tag2el_count);
	if(roms_count + aoms_count) {
		OUT("asn_MAP_%s_oms_%d,\t/* Optional members */\n",
			MKID(expr), expr->_type_unique_index);
		OUT("%d, %d,\t/* Root/Additions */\n", roms_count, aoms_count);
	} else {
		OUT("0, 0, 0,\t/* Optional elements (not needed) */\n");
	}
	OUT("%d,\t/* First extension addition */\n", first_extension);
	OUT("%d\t/* Extension addition group body */\n",
		(expr->marker.flags & EM_EXTENSION_GROUP)
		&& expr->parent_expr
		&& expr->parent_expr->expr_type == ASN_CONSTR_SEQUENCE);
	INDENT(-1);
	OUT("};\n");

	/*
	 * Emit asn_DEF_xxx table.
	 */
	emit_type_DEF(arg, expr, tv_mode, tags_count, all_tags_count, elements,
			ETD_HAS_SPECIFICS);

	REDIR(saved_target);

	if(tag2el) free(tag2el);

	return 0;
} /* _SEQUENCE_def() */

int
asn1c_lang_C_type_SET(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	long mcount;
	const char *id;
	int comp_mode = 0;	/* {root,ext=1,root,root,...} */
	int saved_target = arg->target->target;
	int ext_num = 1;
    asn1c_ioc_table_and_objset_t ioc_tao;

	if(assign_set_extension_group_names(expr)) return -1;

	DEPENDENCIES;

    /* SET members need the same IOC table and selected wrappers as SEQUENCE. */
    ioc_tao = asn1c_get_ioc_table(arg);
    if(ioc_tao.ioct) {
        if(emit_ioc_table(arg, expr, ioc_tao)) return -1;
    } else if(ioc_tao.fatal_error) {
        return -1;
    }

	REDIR(OT_DEPS);

	OUT("\n");
	OUT("/*\n");
	OUT(" * Method of determining the components presence\n");
	OUT(" */\n");
	mcount = 0;
	OUT("typedef %s {\n", c_name(arg).presence_enum);
	TQ_FOR(v, &(expr->members), next) {
		if(v->expr_type == A1TC_EXTENSIBLE) continue;
		INDENTED(
			OUT("%s,", c_presence_name(arg, v));
			OUT("\t/* Member %s is present */\n", MKID(v));
		);
		mcount++;
	}
	OUT("} %s;\n", c_name(arg).presence_name);

	REDIR(saved_target);

	if(arg->embed) {
		if (expr->_anonymous_type && arg->embed == 1) {
			REDIR(OT_FWD_DEFS);
			OUT("typedef ");
		}
		OUT("%s {\n", c_name(arg).full_name);
	} else {
		REDIR(OT_TYPE_DECLS);
		OUT("typedef %s {\n", c_name(arg).full_name);
	}

	TQ_FOR(v, &(expr->members), next) {
		char ext_name[20];

		if(v->expr_type == A1TC_EXTENSIBLE)
			if(comp_mode < 3) comp_mode++;
		if(comp_mode == 1)
			v->marker.flags |= EM_OMITABLE | EM_INDIRECT;
		try_inline_default(arg, v, 1);

		if((v->marker.flags & EM_EXTENSION_GROUP) &&
		   (v->marker.flags & EM_OPTIONAL) &&
		   (v->Identifier == NULL)) {
			sprintf(ext_name, "ext%d", ext_num++);
			v->Identifier = strdup(ext_name);
		}
        if(is_open_type(arg, v, ioc_tao.ioct ? &ioc_tao : 0)) {
            arg_t member_arg = *arg;
            const char *column = v->reference->components[1].name;
            member_arg.embed++;
            member_arg.expr = v;
            INDENT(+1);
            if(asn1c_lang_C_OpenType(&member_arg, &ioc_tao, column)) return -1;
            OUT(" %s%s;\n", MKID_safe(v),
                v->marker.flags & EM_OPTIONAL ? "\t/* OPTIONAL */" : "");
            INDENT(-1);
        } else {
            EMBED_WITH_IOCT(v, ioc_tao);
        }
	}

	INDENTED(
		id = MKID(expr);
		OUT("\n");
		OUT("/* Presence bitmask: ASN_SET_ISPRESENT(p%s, %s_PR_x) */\n",
			id, id);
		OUT("unsigned int _presence_map\n");
		OUT("\t[((%ld+(8*sizeof(unsigned int))-1)/(8*sizeof(unsigned int)))];\n", mcount);
	);

	PCTX_DEF;

	if (arg->embed && expr->_anonymous_type && arg->embed == 1) {
		OUT("} %s%s;\n", (expr->marker.flags & EM_INDIRECT)?"*":"",
			c_name(arg).compound_name);

		REDIR(saved_target);

		OUT("%s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
			c_name(arg).compound_name);
	} else {
		OUT("} %s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
			arg->embed ? c_name(arg).as_member : c_name(arg).short_name);
		if(!expr->_anonymous_type) OUT(";\n");
	}

	return asn1c_lang_C_type_SET_def(arg, ioc_tao.ioct ? &ioc_tao : 0);
}

/*
 * Purpose: emit SET specifics and the versioned extension-group adapter map.
 * Source: Existing SET descriptor emission and generated v2/v3 metadata.
 * Version/date: 1.0, 2026-10-30. Inputs: arg/expr identify the SET; counts
 * and has_cxer describe its maps, roots, and extension groups.
 * Returns: nothing. Errors: output failures are handled by the emitter.
 * Author: asn1c maintainers. History: split from SET descriptor generation.
 * Example: group-bearing descriptors advertise v3 and their adapter table.
 */
static void
emit_set_specifics(arg_t *arg, asn1p_expr_t *expr, int tag2el_count,
                   int tag2el_cxer_count, int has_cxer, int first_extension,
                   int root_count, int extension_count, int extension_group_count) {
    const char *p;
	if(!(expr->_type_referenced)) OUT("static \n");
	OUT("asn_SET_specifics_t asn_SPC_%s_specs_%d = {\n",
		MKID(expr), expr->_type_unique_index);
	INDENTED(
		OUT("sizeof(%s),\n", c_name(arg).full_name);
		OUT("offsetof(%s, _asn_ctx),\n", c_name(arg).full_name);
		OUT("offsetof(%s, _presence_map),\n", c_name(arg).full_name);
		emit_tag2member_reference(arg, expr, tag2el_count);
		p = MKID(expr);
		if(has_cxer)
			OUT("asn_MAP_%s_tag2el_cxer_%d,\n",
				p, expr->_type_unique_index);
		else
			OUT("asn_MAP_%s_tag2el_%d,\t/* Same as above */\n",
				p, expr->_type_unique_index);
		OUT("%d,\t/* Count of tags in the CXER map */\n",
			tag2el_cxer_count);
		OUT("%d,\t/* Whether extensible */\n",
			first_extension < 0 ? 0 : (extension_group_count ? 3 : 2));
		OUT("(const unsigned int *)asn_MAP_%s_mmap_%d,\t/* Mandatory elements map */\n",
			p, expr->_type_unique_index);
		if(extension_group_count) {
			OUT("sizeof(asn_SET_specifics_t),\t/* Metadata size */\n");
			OUT("ASN_SET_SPECIFICS_VERSION_3,\t/* Metadata version */\n");
		} else {
			OUT("offsetof(asn_SET_specifics_t, extension_groups),\t/* Metadata size */\n");
			OUT("ASN_SET_SPECIFICS_VERSION,\t/* Metadata version */\n");
		}
		if(root_count) {
			OUT("asn_MAP_%s_root_%d,\t/* Root members in declaration order */\n",
				p, expr->_type_unique_index);
		} else {
			OUT("0,\t/* No root members */\n");
		}
		OUT("%d,\t/* Root member count */\n", root_count);
		if(extension_count) {
			OUT("asn_MAP_%s_extension_%d,\t/* Additions in declaration order */\n",
				p, expr->_type_unique_index);
		} else {
			OUT("0,\t/* No extension additions */\n");
		}
		OUT("%d,\t/* Extension addition count */\n", extension_count);
		if(extension_group_count) {
			OUT("asn_MAP_%s_group_adapters_%d,\t/* Group SEQUENCE layouts */\n",
				p, expr->_type_unique_index);
			OUT("%d\t/* Extension group count */\n",
				extension_group_count);
		} else {
			OUT("0,\t/* No extension group adapters */\n");
			OUT("0\t/* Extension group count */\n");
		}
	);
	OUT("};\n");

}

/*
 * Purpose: emit declaration-order SET root, addition, and group maps.
 * Source: SET component lists and compiler extension-marker handling.
 * Version/date: 1.0, 2026-10-30. Inputs: arg/expr identify the SET;
 * root_count, extension_count and group_count receive generated counts.
 * Returns: zero on success, -1 when adapter generation fails.
 * Errors: compiler output and group adapter errors are propagated.
 * Author: asn1c maintainers. History: split from SET descriptor generation.
 * Example: trailing root components are counted in the root partition.
 */
static int
emit_set_partition(arg_t *arg, asn1p_expr_t *expr, int *root_count,
                   int *extension_count, int *group_count) {
    asn1p_expr_t *member;
    int section = 0;
    *root_count = *extension_count = *group_count = 0;
    TQ_FOR(member, &(expr->members), next) {
        if(member->expr_type == A1TC_EXTENSIBLE) {
            if(section < 2) section++;
        } else if(section == 1) {
            (*extension_count)++;
            if(member->marker.flags & EM_EXTENSION_GROUP) (*group_count)++;
        } else {
            (*root_count)++;
        }
    }
    if(*root_count) emit_set_member_map(arg, expr, 1, *root_count);
    if(*extension_count) emit_set_member_map(arg, expr, 0, *extension_count);
    if(*group_count) {
        GEN_INCLUDE_STD("constr_SEQUENCE");
        if(emit_set_extension_group_adapters(arg, expr, *group_count)) return -1;
    }
    return 0;
}

static int
asn1c_lang_C_type_SET_def(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int elements;
	tag2el_t *tag2el = NULL;
	int tag2el_count = 0;
	tag2el_t *tag2el_cxer = NULL;
	int tag2el_cxer_count = 0;
	int tags_count;
	int all_tags_count;
	int first_extension;
	int root_count;
	int extension_count;
	int extension_group_count;
	enum tvm_compat tv_mode;
	int saved_target = arg->target->target;
	first_extension = compute_extensions_start(expr);

	/*
	 * Fetch every inner tag from the tag to elements map.
	 */
	if(_fill_tag2el_map(arg, &tag2el, &tag2el_count, -1, FTE_ALLTAGS)) {
		if(tag2el) free(tag2el);
		return -1;
	}
	if(_fill_tag2el_map(arg, &tag2el_cxer, &tag2el_cxer_count, -1, FTE_CANONICAL_XER)) {
		if(tag2el) free(tag2el);
		if(tag2el_cxer) free(tag2el_cxer);
		return -1;
	}
	if(tag2el_cxer_count == tag2el_count
	&& _tag2el_maps_emitted_equal(tag2el, tag2el_cxer, tag2el_count)) {
		free(tag2el_cxer);
		tag2el_cxer = 0;
	}

	GEN_INCLUDE_STD("constr_SET");
	if(!arg->embed)
		GEN_DECLARE("SET", expr);	/* asn_DEF_xxx */

	REDIR(OT_STAT_DEFS);

	/*
	 * Print out the table according to which parsing is performed.
	 */
	if(expr_elements_count(arg, expr)) {
		int comp_mode = 0;	/* {root,ext=1,root,root,...} */

		if(!(expr->_type_referenced)) OUT("static ");
		OUT("asn_TYPE_member_t asn_MBR_%s_%d[] = {\n",
			c_name(arg).compound_name, expr->_type_unique_index);

		elements = 0;
		INDENTED(TQ_FOR(v, &(expr->members), next) {
			if(v->expr_type == A1TC_EXTENSIBLE) {
				if(comp_mode < 3) comp_mode++;
			} else {
                if(emit_member_table(arg, v, opt_ioc) < 0) return -1;
				elements++;
			}
		});
		OUT("};\n");
	} else {
		elements = 0;
	}

	/*
	 * Print out asn_DEF_<type>_[all_]tags[] vectors.
	 */
	tv_mode = emit_tags_vectors(arg, expr, &tags_count, &all_tags_count);

	/*
	 * Tags to elements map.
	 */
	emit_tag2member_map(arg, tag2el, tag2el_count, 0);
	if(tag2el_cxer)
	emit_tag2member_map(arg, tag2el_cxer, tag2el_cxer_count, "_cxer");

	/* Emit the mandatory-member bit map in outer SET component order. */
	emit_set_mandatory_map(arg, expr, elements);
	if(emit_set_partition(arg, expr, &root_count, &extension_count,
	                      &extension_group_count)) {
		free(tag2el);
		free(tag2el_cxer);
		REDIR(saved_target);
		return -1;
	}

	emit_set_specifics(arg, expr, tag2el_count, tag2el_cxer_count,
	                   tag2el_cxer != NULL, first_extension, root_count,
	                   extension_count, extension_group_count);

	/*
	 * Emit asn_DEF_xxx table.
	 */
	emit_type_DEF(arg, expr, tv_mode, tags_count, all_tags_count, elements,
			ETD_HAS_SPECIFICS);

	REDIR(saved_target);

	if (tag2el) free(tag2el);
	if (tag2el_cxer) free(tag2el_cxer);

	return 0;
} /* _SET_def() */

/*
 * Purpose: compare the fields emitted for two SET tag-to-member maps.
 * Source: Existing SET tag-map generation, corrected for map field semantics.
 * Version: 2026-10-22.
 * Parameters: left and right are candidate maps; count is their shared length.
 * Returns: nonzero when all emitted tag, index, and offset fields match.
 * Errors: none; zero-length or missing maps are treated as unequal.
 * Author: asn1c maintainers.
 * History: Replaces a byte-count and padding-sensitive memcmp.
 * Example: maps with matching emitted entries can share one generated array.
 */
static int
_tag2el_maps_emitted_equal(const tag2el_t *left, const tag2el_t *right,
		int count) {
	int i;

	if(count <= 0 || !left || !right) return 0;
	for(i = 0; i < count; i++) {
		if(left[i].el_tag.tag_class != right[i].el_tag.tag_class
		|| left[i].el_tag.tag_value != right[i].el_tag.tag_value
		|| left[i].el_no != right[i].el_no
		|| left[i].toff_first != right[i].toff_first
		|| left[i].toff_last != right[i].toff_last)
			return 0;
	}
	return 1;
}

/*
 * Purpose: emit the SET mandatory-member presence map in component order.
 * Source: Existing SET specifics generation.
 * Version: 2026-10-22.
 * Parameters: arg selects the output target; expr is the SET; elements is the
 *             number of non-marker members represented by the map.
 * Returns: none.
 * Errors: output errors are handled by the compiler output layer.
 * Author: asn1c maintainers.
 * History: Extracted to reduce complexity in SET descriptor generation.
 * Example: an optional second field emits a cleared second mandatory bit.
 */
static void
emit_set_mandatory_map(arg_t *arg, asn1p_expr_t *expr, int elements) {
	asn1p_expr_t *member;

	OUT("static const uint8_t asn_MAP_%s_mmap_%d",
		MKID(expr), expr->_type_unique_index);
	OUT("[(%d + (8 * sizeof(unsigned int)) - 1) / 8]", elements);
	OUT(" = {\n");
	INDENTED(
	if(elements) {
		int element = 0;
		TQ_FOR(member, &(expr->members), next) {
			if(member->expr_type == A1TC_EXTENSIBLE) continue;
			if(element) {
				if((element % 8) == 0)
					OUT(",\n");
				else
					OUT(" | ");
			}
			OUT("(%d << %d)",
				(member->marker.flags & EM_OMITABLE) != EM_OMITABLE,
				7 - (element % 8));
			element++;
		}
	} else {
		OUT("0");
	}
	);
	OUT("\n");
	OUT("};\n");
}

/*
 * Purpose: emit a SET root-member or extension-addition index map.
 * Source: ASN.1 component order and extension-marker semantics.
 * Version/date: 2026-10-30.
 * Parameters: arg selects output; expr is the SET; root selects the root map.
 *             count is the number of descriptor indexes to emit.
 * Returns: none.
 * Errors: output errors are handled by the compiler output layer.
 * Author: asn1c maintainers.
 * History: Added for versioned SET PER metadata.
 * Example: emits roots surrounding a one-member extension region.
 */
static void
emit_set_member_map(arg_t *arg, asn1p_expr_t *expr, int root, int count) {
	asn1p_expr_t *member;
	int section = 0;
	int member_index = 0;
	int emitted = 0;
	const char *map_name = root ? "root" : "extension";

	OUT("static const unsigned asn_MAP_%s_%s_%d[%d] = {",
		MKID(expr), map_name, expr->_type_unique_index, count);
	TQ_FOR(member, &(expr->members), next) {
		if(member->expr_type == A1TC_EXTENSIBLE) {
			/* Keep the first addition region separate from trailing roots. */
			if(section < 2) section++;
			continue;
		}
		if((section != 1) == root) {
			if(emitted) OUT(", ");
			OUT("%d", member_index);
			emitted++;
		}
		member_index++;
	}
	OUT("};\n");
}

/*
 * Purpose: emit SEQUENCE wire-layout metadata for synthetic SET groups.
 * Original source: SET extension-group component lists and SEQUENCE specifics.
 * Version/date: 2026-10-30.
 * Parameters: arg selects the output context; expr is the parent SET;
 *             group_count is the number of marked extension-group members.
 * Returns: zero after emitting metadata, or -1 if the count disagrees.
 * Errors: an inconsistent group count is reported to the compiler log.
 * Responsible party: asn1c maintainers.
 * History: Adds a v3 adapter while preserving the group's original SET type.
 * Example: a SET group with two optional fields gets a SEQUENCE preamble map.
 */
static int
emit_set_extension_group_adapters(arg_t *arg, asn1p_expr_t *expr,
		int group_count) {
	asn1p_expr_t *member;
	int section = 0;
	int outer_index = 0;
	int group_index = 0;
	const char *parent_id_buffer = MKID(expr);
	char *parent_id = NULL;
	int unique_index = expr->_type_unique_index;

	/* Keep the parent name stable across c_expr_name()'s shared buffers. */
	if(parent_id_buffer) parent_id = strdup(parent_id_buffer);
	if(!parent_id) {
		FATAL("Cannot copy SET extension-group adapter name");
		return -1;
	}

	/* Emit the group-specific SEQUENCE layout without altering the SET type. */
	TQ_FOR(member, &(expr->members), next) {
		asn1p_expr_t *child;
		struct c_names group_names;
		int optional_count = 0;
		int child_index = 0;
		int emitted = 0;

		if(member->expr_type == A1TC_EXTENSIBLE) {
			if(section < 2) section++;
			continue;
		}
		if(section != 1 || !(member->marker.flags & EM_EXTENSION_GROUP)) {
			outer_index++;
			continue;
		}

		TQ_FOR(child, &(member->members), next) {
			if(child->expr_type == A1TC_EXTENSIBLE) continue;
			if(child->marker.flags & EM_OMITABLE) optional_count++;
		}
		group_names = c_expr_name(arg, member);
		if(optional_count) {
			OUT("static const int asn_MAP_%s_group_oms_%d_%d[%d] = {",
				parent_id, unique_index, group_index, optional_count);
			TQ_FOR(child, &(member->members), next) {
				if(child->expr_type == A1TC_EXTENSIBLE) continue;
				if(child->marker.flags & EM_OMITABLE) {
					if(emitted++) OUT(", ");
					OUT("%d", child_index);
				}
				child_index++;
			}
			OUT("};\n");
		}
		OUT("static asn_SEQUENCE_specifics_t ");
		OUT("asn_SPC_%s_group_sequence_%d_%d = {\n",
			parent_id, unique_index, group_index);
		INDENT(+1);
		OUT("sizeof(%s),\t/* Group storage size */\n", group_names.full_name);
		OUT("offsetof(%s, _asn_ctx),\t/* Group context offset */\n",
			group_names.full_name);
		OUT("0, 0,\t/* Tag map is not used by OER */\n");
		if(optional_count) {
			OUT("asn_MAP_%s_group_oms_%d_%d,\t/* Optional members */\n",
				parent_id, unique_index, group_index);
		} else {
			OUT("0,\t/* No optional members */\n");
		}
		OUT("%d, 0,\t/* Root and additions optional counts */\n",
			optional_count);
		OUT("-1, 0\t/* No nested extensions or group body */\n");
		INDENT(-1);
		OUT("};\n");
		outer_index++;
		group_index++;
	}

	if(group_index != group_count) {
		FATAL("SET extension-group adapter count changed during code generation");
		free(parent_id);
		return -1;
	}

	/* Keep adapters in declaration order for runtime index lookup. */
	OUT("static const asn_SET_extension_group_t ");
	OUT("asn_MAP_%s_group_adapters_%d[%d] = {\n",
		parent_id, unique_index, group_count);
	INDENTED(
		section = 0;
		outer_index = 0;
		group_index = 0;
		TQ_FOR(member, &(expr->members), next) {
			if(member->expr_type == A1TC_EXTENSIBLE) {
				if(section < 2) section++;
				continue;
			}
			if(section == 1 && (member->marker.flags & EM_EXTENSION_GROUP)) {
				OUT("{ %d, &asn_SPC_%s_group_sequence_%d_%d },\n",
					outer_index, parent_id, unique_index, group_index++);
			}
			outer_index++;
		}
	);
	OUT("};\n");

	free(parent_id);
	return 0;
}

/*
 * Purpose: assign stable C identifiers to anonymous synthetic SET groups.
 * Source: Existing anonymous SET member naming, extended for group wrappers.
 * Version: 2026-10-22.
 * Parameters: expr is the SET whose member names are prepared for codegen.
 * Returns: zero on success, or -1 if a generated name cannot be allocated.
 * Errors: none; the caller aborts code generation on allocation failure.
 * Author: asn1c maintainers.
 * History: Runs before the SET presence enum is emitted to prevent name clashes.
 * Example: two anonymous groups receive `ext1` and `ext2` member names.
 */
static int
assign_set_extension_group_names(asn1p_expr_t *expr) {
	asn1p_expr_t *member;
	int extension_number = 1;

	TQ_FOR(member, &(expr->members), next) {
		char extension_name[20];
		char *name;
		int length;

		if(!(member->marker.flags & EM_EXTENSION_GROUP)) continue;
		if(member->Identifier && strcmp(member->Identifier, "Member")) continue;
		length = snprintf(extension_name, sizeof(extension_name), "ext%d",
			extension_number++);
		if(length < 0 || (size_t)length >= sizeof(extension_name)) return -1;
		name = strdup(extension_name);
		if(!name) return -1;
		free(member->Identifier);
		member->Identifier = name;
	}
	return 0;
}

/* Compute IoS for a member that is an OPEN TYPE (&Type ...) */
static int
compute_member_ioc(arg_t *arg, asn1p_expr_t *m,
                   asn1c_ioc_table_and_objset_t *out_ioc) {
    memset(out_ioc, 0, sizeof(*out_ioc));
    const asn1p_constraint_t *crc =
        asn1p_get_component_relation_constraint(m->constraints);
    asn1p_ref_t *objset_ref =
        asn1c_get_information_object_set_reference_from_constraint(arg, crc);
    if(!objset_ref) return 0; /* no IoS on this member */

    asn1p_expr_t *objset = WITH_MODULE_NAMESPACE(
        m->module, expr_ns,
        asn1f_lookup_symbol_ex(arg->asn, expr_ns, m, objset_ref));
    if(!objset) {
        FATAL("Cannot resolve object set %s", asn1p_ref_string(objset_ref));
        return -1;
    }

    /* Instead of:
     *   *out_ioc = asn1c_get_ioc_table_from_objset(arg, objset_ref, objset);
     */
    out_ioc->ioct = objset->ioc_table;   /* may be NULL (empty set), that's OK */
    out_ioc->objset = objset;
    out_ioc->fatal_error = 0;
    
    return 0;
}

/*
 * Generate a complete typedef for a constructed type member.
 * This is used when we need to pre-generate typedefs for deeply nested
 * SEQUENCE OF members to avoid forward reference issues.
 */
static int
generate_typedef_for_constructed_member(arg_t *arg, asn1p_expr_t *expr, int target_embed) {
	/* Save current state */
	enum asn1p_expr_marker_e saved_flags = expr->marker.flags;
	int saved_anon = expr->_anonymous_type;
	char *saved_id = expr->Identifier;
	int saved_target = arg->target->target;
	int saved_embed = arg->embed;
	
	/* Set up the member for typedef generation */
	expr->marker.flags &= ~EM_INDIRECT;
	if(expr->Identifier == 0) {
		/* Use the direct parent SEQUENCE OF name for uniqueness. */
		const char *pid = (expr->parent_expr && expr->parent_expr->Identifier)
			? expr->parent_expr->Identifier
			: (arg->expr && arg->expr->Identifier ? arg->expr->Identifier : "seq");
		int idlen = snprintf(NULL, 0, "%s_Member", pid) + 1;
		expr->Identifier = malloc(idlen);
		assert(expr->Identifier);
		snprintf(expr->Identifier, idlen, "%s_Member", pid);
		expr->_anonymous_type = 2;	/* 2 = synthesized identifier */
	} else {
		expr->_anonymous_type = 1;	/* 1 = user-provided name in anonymous context */
	}
	
	/* Create a temporary arg with the target embed level */
	arg_t tmp = *arg;
	tmp.embed = target_embed;
	tmp.expr = expr;
	
	/* Generate typedef in FWD-DEFS section */
	REDIR(OT_FWD_DEFS);
	OUT("typedef %s {\n", c_name(&tmp).full_name);
	
	/* Generate members */
	asn1p_expr_t *memb;
	TQ_FOR(memb, &(expr->members), next) {

	/*
	 * Detect recursive/circular references in members before generating
	 * the struct body. Without this, expr_break_recursion runs later
	 * (during DEPENDENCIES in the default callback), causing EM_INDIRECT
	 * to be set after the struct has already been emitted with value form.
	 * This produces mismatched struct definitions (value form) and member
	 * tables (ATF_POINTER), and missing include.
	 */

	 	expr_break_recursion(&tmp, memb);
		EMBED(memb);
	}
	
	PCTX_DEF;
	OUT("} %s;\n", c_name(&tmp).compound_name);
	
	/* Restore state */
	REDIR(saved_target);
	arg->embed = saved_embed;
	expr->marker.flags = saved_flags;
	expr->_anonymous_type = saved_anon;
	if (saved_id == 0 && expr->Identifier != saved_id) {
		/* We allocated the identifier, so free it */
		free(expr->Identifier);
		expr->Identifier = saved_id;
	}
	
	return 0;
}

/*
 * Recursively scan for deeply nested SEQUENCE OF/SET OF members and
 * pre-generate their typedefs to avoid forward reference issues.
 * 
 * This handles the case where:
 * - We're at embed level N processing a SEQUENCE OF
 * - Its member is a constructed type (SEQUENCE/SET/CHOICE) at level N+1
 * - That constructed type contains SEQUENCE OF/SET OF members at level N+2
 * - Those SEQUENCE OF members have constructed type members at level N+3
 * 
 * At embed level >= 3, the normal code generation doesn't create complete
 * typedefs, which breaks A_SEQUENCE_OF() macro usage.
 */
static void
pregenerate_nested_typedefs(arg_t *arg, asn1p_expr_t *parent_expr, int current_embed) {
	/* Only scan when we're at embed >= 2, as problems occur at embed >= 3 */
	if(current_embed < 2) return;
	if(!(parent_expr->expr_type & ASN_CONSTR_MASK)) return;
	
	asn1p_expr_t *member;
	TQ_FOR(member, &(parent_expr->members), next) {
		/* Look for SEQUENCE OF or SET OF members */
		if(member->expr_type != ASN_CONSTR_SEQUENCE_OF &&
		   member->expr_type != ASN_CONSTR_SET_OF) {
			continue;
		}
		
		/* Get the member type of this SEQUENCE OF/SET OF */
		asn1p_expr_t *seq_member = TQ_FIRST(&member->members);
		if(!seq_member) continue;
		
		/* If it's a constructed type, it will be at embed level current_embed + 2 */
		if(seq_member->expr_type & ASN_CONSTR_MASK) {
			int target_embed = current_embed + 2;
			int ret;
			
			/* Generate typedef for this deeply nested member */
			ret = generate_typedef_for_constructed_member(arg, seq_member, target_embed);
			if(ret != 0) {
				/* Stop further processing on error */
				return;
			}
			
			/* Recursively check if this member has even deeper nesting */
			pregenerate_nested_typedefs(arg, seq_member, target_embed);
		}
	}
}

int
asn1c_lang_C_type_SEx_OF(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *memb = TQ_FIRST(&expr->members);
	int saved_target = arg->target->target;

	if(memb && asn1c_reject_object_class_type(arg, memb)) return -1;

	asn1c_ioc_table_and_objset_t memb_ioc = {0,0,0};
	(void)compute_member_ioc(arg, memb, &memb_ioc);  /* best effort */

	DEPENDENCIES;

	if(arg->embed) {
		if (expr->_anonymous_type && arg->embed >= 1) {
			REDIR(OT_FWD_DEFS);
			OUT("typedef ");
		}
		OUT("%s {\n", c_name(arg).full_name);
	} else {
		OUT("typedef %s {\n", c_name(arg).full_name);
	}

	INDENT(+1);
	OUT("A_%s_OF(", (arg->expr->expr_type == ASN_CONSTR_SET_OF) ? "SET" : "SEQUENCE");

	/* README README: A_SET/SEQUENCE_OF macro implementation is already indirect. */
	memb->marker.flags |= EM_INDIRECT;

	int _ofw = 0, _ofu = 0;
	if(
	   /* Constructed/enum-with-map OR Open Type with IoS */
	   (memb->expr_type & ASN_CONSTR_MASK)
	   || (memb->expr_type == ASN_BASIC_ENUMERATED && expr_elements_count(arg, memb))
	   /* An anonymous INTEGER element with fixed-width native storage needs
	    * its own descriptor (carrying field_width specifics). */
	   || (memb->expr_type == ASN_BASIC_INTEGER
	       && asn1c_int_native_specifics(arg, memb, &_ofw, &_ofu))
	   || type_needs_custom_xer_encoder(arg, memb)
	   || type_needs_custom_jer_encoder(arg, memb)
	   || ((memb->expr_type == ASN_BASIC_INTEGER || memb->expr_type == A1TC_REFERENCE)
	       && !strcmp(asn1c_type_name(arg, memb, TNF_CTYPE), "unsigned long"))
	   || (memb_ioc.ioct && is_open_type(arg, memb, &memb_ioc))
	   ) {
		arg_t tmp;
		enum asn1p_expr_marker_e flags = memb->marker.flags;

		arg->embed++;
		tmp = *arg;
		tmp.expr = memb;
		memb->marker.flags &= ~EM_INDIRECT;
		if(memb->Identifier == 0) {
			/* Use parent type name to avoid clashes when multiple
			 * SEQUENCE OF types appear in the same module. */
			const char *pid = arg->expr->Identifier
				? arg->expr->Identifier : "seq";
			int idlen = snprintf(NULL, 0, "%s_Member", pid) + 1;
			memb->Identifier = malloc(idlen);
			assert(memb->Identifier);
			snprintf(memb->Identifier, idlen, "%s_Member", pid);
			memb->_anonymous_type = 2;	/* 2 = synthesized identifier */
		} else {
			memb->_anonymous_type = 1;	/* 1 = user-provided name */
		}

		if(memb_ioc.ioct && is_open_type(&tmp, memb, &memb_ioc)) {
			/* Materialize CHOICE-of-alternatives for the OPEN TYPE */
			const char *column_name = memb->reference->components[1].name; /* e.g. "Type" */
			INDENT(+1);
			if(asn1c_lang_C_OpenType(&tmp, &memb_ioc, column_name)) return -1;
			INDENT(-1);
		} else {
			/* Pre-generate typedefs for deeply nested SEQUENCE OF/SET OF members
			 * to avoid forward reference issues at higher embed levels.
			 * At embed level 2, the member will go to FWD-DEFS naturally if the
			 * SEQUENCE OF itself is in FWD-DEFS. For deeper nesting (embed >= 3),
			 * we need explicit typedef generation.
			 * Only do this if we're not already in FWD-DEFS (to avoid recursive
			 * pre-generation). */
			if (arg->embed >= 2 && (memb->expr_type & ASN_CONSTR_MASK) &&
			    arg->target->target != OT_FWD_DEFS) {
				/* Pre-generate typedefs for any deeply nested SEQUENCE OF/SET OF
				 * members within this constructed type. This scans the member's
				 * children for nested SEQUENCE OF and generates their typedefs. */
				pregenerate_nested_typedefs(arg, memb, tmp.embed);
				
				/* At embed >= 3, also pre-generate this member's own typedef.
				 * This is separate from the above: pregenerate_nested_typedefs
				 * handles NESTED members (children), while this handles the
				 * current member itself. Both are needed because the normal code
				 * path doesn't create complete typedefs at embed > 2. */
				if (arg->embed >= 3) {
					int ret = generate_typedef_for_constructed_member(arg, memb, tmp.embed);
					if(ret != 0) return ret;
				}
			}
			
			tmp.default_cb(&tmp, NULL);
		}

		memb->marker.flags = flags;
		arg->embed--;
		assert(arg->target->target == OT_TYPE_DECLS
		       || arg->target->target == OT_FWD_DEFS);
	} else {
		OUT("%s", asn1c_type_name(arg, memb,
		          (memb->marker.flags & EM_UNRECURSE) ? TNF_RSAFE : TNF_CTYPE));
	}

	OUT(") list;\n");
	INDENT(-1);

	PCTX_DEF;

	if (arg->embed && expr->_anonymous_type && arg->embed >= 1) {
		OUT("} %s%s;\n", (expr->marker.flags & EM_INDIRECT)?"*":"", c_name(arg).compound_name);
		REDIR(saved_target);
		OUT("%s%s", (expr->marker.flags & EM_INDIRECT)?"*":"", c_name(arg).compound_name);
	} else {
		OUT("} %s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
		    arg->embed ? c_name(arg).as_member : c_name(arg).short_name);
		if(!expr->_anonymous_type) OUT(";\n");
	}
    
	/*
	 * Now emit the DEF for SET OF/SEQUENCE OF
	 */
	return asn1c_lang_C_type_SEx_OF_def(arg,
	        (arg->expr->expr_type == ASN_CONSTR_SEQUENCE_OF));
}

static int
asn1c_lang_C_type_SEx_OF_def(arg_t *arg, int seq_of) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int tags_count;
	int all_tags_count;
	enum tvm_compat tv_mode;
	int saved_target = arg->target->target;

	/*
	 * Print out the table according to which parsing is performed.
	 */
	if(seq_of) {
		GEN_INCLUDE_STD("constr_SEQUENCE_OF");
	} else {
		GEN_INCLUDE_STD("constr_SET_OF");
	}
	if(!arg->embed)
		GEN_DECLARE("SET_OF", expr);	/* asn_DEF_xxx */

	REDIR(OT_STAT_DEFS);

	/*
	 * Print out the table according to which parsing is performed.
	 */
	if(!(expr->_type_referenced)) OUT("static ");
	OUT("asn_TYPE_member_t asn_MBR_%s_%d[] = {\n",
	    c_name(arg).compound_name, expr->_type_unique_index);
	INDENT(+1);
	v = TQ_FIRST(&(expr->members));
	if(!v->_anonymous_type) {
		/* _anonymous_type not yet set by the outer SEQUENCE_OF handler
		 * (which runs for constructed/enum inline members). Set it here. */
		int id_was_null = !v->Identifier;
		if(!v->Identifier) {
			/* Use parent type name to avoid clashes when multiple
			 * SEQUENCE OF types appear in the same module. */
			const char *pid = expr->Identifier ? expr->Identifier : "seq";
			int idlen = snprintf(NULL, 0, "%s_Member", pid) + 1;
			v->Identifier = malloc(idlen);
			assert(v->Identifier);
			snprintf(v->Identifier, idlen, "%s_Member", pid);
		}
		/* 2 = synthesized identifier (no name in ASN.1 source)
		 * 1 = user-provided name in anonymous SEQUENCE/SET OF context */
		v->_anonymous_type = id_was_null ? 2 : 1;
	}
	arg->embed++;

	/* NEW: compute IoS for the element */
	asn1c_ioc_table_and_objset_t el_ioc = {0,0,0};
	(void)compute_member_ioc(arg, v, &el_ioc);
		
	if(emit_member_table(arg, v, el_ioc.ioct ? &el_ioc : NULL) < 0) {
		return -1;
	}
	
	arg->embed--;
	free(v->Identifier);
	v->Identifier = (char *)NULL;

	INDENT(-1);
	OUT("};\n");

	/*
	 * Print out asn_DEF_<type>_[all_]tags[] vectors.
	 */
	tv_mode = emit_tags_vectors(arg, expr, &tags_count, &all_tags_count);

	if(!(expr->_type_referenced)) OUT("static ");
	OUT("asn_SET_OF_specifics_t asn_SPC_%s_specs_%d = {\n",
	    MKID(expr), expr->_type_unique_index);
	INDENTED(
	         OUT("sizeof(%s),\n", c_name(arg).full_name);
	         OUT("offsetof(%s, _asn_ctx),\n", c_name(arg).full_name);
	         {
		         int as_xvl = expr_as_xmlvaluelist(arg, v);
		         OUT("%d,\t/* XER encoding is %s */\n",
		             as_xvl,
		             as_xvl ? "XMLValueList" : "XMLDelimitedItemList");
	         }
	         );
	OUT("};\n");

	/*
	 * Emit asn_DEF_xxx table.
	 */
	emit_type_DEF(arg, expr, tv_mode, tags_count, all_tags_count, 1,
	              ETD_HAS_SPECIFICS);

	REDIR(saved_target);

	return 0;
} /* _SEx_OF_def() */

/*
 * Purpose: Emit a CHOICE declaration and its runtime descriptor.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the validated CHOICE generation context.
 * Returns: 0 on success or -1 on descriptor generation failure.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Generate the alternatives in an IOC open-type wrapper.
 */
int
asn1c_lang_C_type_CHOICE(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int saved_target = arg->target->target;

	DEPENDENCIES;

	REDIR(OT_DEPS);

	OUT("typedef %s {\n", c_name(arg).presence_enum);
	INDENTED(
		int skipComma = 1;
		OUT("%s", c_presence_name(arg, 0));
		OUT("%s\t/* No components present */\n", !TQ_FIRST(&(expr->members)) ? "" : ",");
		TQ_FOR(v, &(expr->members), next) {
			if(skipComma) skipComma = 0;
			else if (v->expr_type == A1TC_EXTENSIBLE && !TQ_NEXT(v, next)) OUT("\n");
			else OUT(",\n");
			if(v->expr_type == A1TC_EXTENSIBLE) {
				OUT("/* Extensions may appear below */\n");
				skipComma = 1;
				continue;
			}

			OUT("%s", c_presence_name(arg, v));
		}
		OUT("\n");
	);
	OUT("} %s;\n", c_name(arg).presence_name);

	REDIR(saved_target);

	if(arg->embed) {
		if (expr->_anonymous_type) {
			REDIR(OT_FWD_DEFS);
			OUT("typedef ");
		}
		OUT("%s {\n", c_name(arg).full_name);
	} else {
		REDIR(OT_TYPE_DECLS);
		OUT("typedef %s {\n", c_name(arg).full_name);
	}

	INDENTED(
		OUT("%s present;\n", c_name(arg).presence_name);
		OUT("union ");
		if(UNNAMED_UNIONS == 0) {
			out_name_chain(arg, ONC_force_compound_name);
			OUT("_u ");
		}
		OUT("{\n");
		TQ_FOR(v, &(expr->members), next) {
			if(v->marker.flags & EM_OPEN_TYPE_UNKNOWN) {
				OUT("\t/* Unknown APER open-type contents, excluding the length determinant. */\n");
			}
			EMBED(v);
		}
		if(UNNAMED_UNIONS)	OUT("};\n");
		else			OUT("} choice;\n");
	);

	PCTX_DEF;

	if (arg->embed && expr->_anonymous_type) {
		OUT("} %s%s;\n", (expr->marker.flags & EM_INDIRECT)?"*":"",
			c_name(arg).compound_name);

		REDIR(saved_target);

		/* Don't output the type name if we're in STAT_DEFS context (member table) */
		if(saved_target != OT_STAT_DEFS) {
			OUT("%s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
				c_name(arg).compound_name);
		}
	} else {
		OUT("} %s%s", (expr->marker.flags & EM_INDIRECT)?"*":"",
			arg->embed ? c_name(arg).as_member : c_name(arg).short_name);
	}
	if(!expr->_anonymous_type) OUT(";\n");

	return asn1c_lang_C_type_CHOICE_def(arg);
}

/*
 * Purpose: Find an IOC field column in a resolved object-set table.
 * Original source: asn1c C backend IOC support.
 * Version/date: 2026-12-17.
 * Parameters: arg is the generation context; opt_ioc is the resolved table;
 * column_name identifies the requested field.
 * Returns: Column index, zero for an empty set, or -1 for invalid input.
 * Exceptions: None; invalid or incomplete tables return -1.
 * Responsible party: asn1c maintainers.
 * History: Reject malformed table rows before dereferencing them for #587.
 * Share the column lookup with the generated C type selector for #640.
 * Example: Resolve the &Value column of PROTOCOL-IES.
 */
static ssize_t
find_column_index(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc, const char *column_name) {
    (void)arg;

    if(!opt_ioc || !opt_ioc->ioct || !column_name) {
        return -1;
    }

    if(opt_ioc->ioct->rows == 0) {
        return 0;   /* No big deal. Just no data */
    } else {
        if(!opt_ioc->ioct->row || !opt_ioc->ioct->row[0]
        || (opt_ioc->ioct->row[0]->columns && !opt_ioc->ioct->row[0]->column)) {
            return -1;
        }
        for(size_t clmn = 0; clmn < opt_ioc->ioct->row[0]->columns; clmn++) {
            if(!opt_ioc->ioct->row[0]->column[clmn].field
            || !opt_ioc->ioct->row[0]->column[clmn].field->Identifier) {
                return -1;
            }
            if(strcmp(opt_ioc->ioct->row[0]->column[clmn].field->Identifier,
                      column_name) == 0) {
                return clmn;
            }
        }
        return -1;
    }

}

static int __attribute__((unused))
emit_xer_open_type_finder(arg_t *arg, 
                          asn1p_expr_t *expr __attribute__((unused)), 
                          asn1c_ioc_table_and_objset_t *opt_ioc __attribute__((unused)),
                          const char *column_name __attribute__((unused))) {
    /* Similar to EndApplicationMessage_msg__op_finder in EndApplicationMessage.c
     * but generated properly from the IOC table
     */
    
    OUT("static asn_TYPE_descriptor_t *\n");
    OUT("%s_xer_op_finder(const void *sptr) {\n", c_name(arg).compound_name);
    /* ... emit logic to use type selector and return proper descriptor */
    OUT("}\n");
    
    return 0;
}

/*
 * Purpose: Append owned opaque storage without changing known IOC indices.
 * Original source: asn1c compiler, issue #586 implementation.
 * Version: 2026-10-22.
 * Parameters: arg supplies generation flags; choice receives the alternative;
 *             ioc describes whether the governing object set is extensible.
 * Returns: 0 on success or when storage is unnecessary, -1 on allocation failure.
 * Errors: Reports allocation failure; does not throw.
 * Responsible party: asn1c maintainers.
 * History: Added an APER-only, explicitly flagged ANY alternative for unknown IDs.
 * Example: An extensible IE value gains choice.asn1cUnknown containing APER octets.
 */
static int
append_opaque_open_type(arg_t *arg, asn1p_expr_t *choice,
                        const asn1c_ioc_table_and_objset_t *ioc) {
    asn1p_expr_t *member;
    char name[64];
    unsigned suffix = 0; /* state variable: next candidate for a collision-free name. */

    if(!(arg->flags & A1C_GEN_APER) || !ioc->ioct->extensible) return 0;

    /* Avoid collisions with real alternatives while preserving their indices. */
    strcpy(name, "asn1cUnknown");
    while(asn1p_lookup_child_count_by_name(choice, name)) {
        if(suffix == UINT_MAX) return -1;
        snprintf(name, sizeof(name), "asn1cUnknown%u", ++suffix);
    }

    /* ANY supplies the ordinary CHOICE copy, compare, and free ownership rules. */
    member = asn1p_expr_new_at(choice->_lineno, choice->_column,
                                choice->module);
    if(!member) return -1;
    member->Identifier = strdup(name);
    if(!member->Identifier) {
        asn1p_expr_free(member);
        return -1;
    }
    member->meta_type = AMT_TYPE;
    member->expr_type = ASN_TYPE_ANY;
    member->marker.flags = EM_OPEN_TYPE_UNKNOWN;
    asn1p_expr_add(choice, member);
    return 0;
}

/*
 * Purpose: Generate a typed CHOICE wrapper for an information-object open type.
 * Original source: asn1c C backend.
 * Version: 2026-10-23.
 * Parameters: arg is the generation context; opt_ioc is the object-set table;
 *             column_name selects the class type field.
 * Returns: 0 on success, -1 on an invalid column or failed generation.
 * Errors: Emits a diagnostic for invalid table fields; does not throw.
 * Responsible party: asn1c maintainers.
 * History: Issue #586 added opaque APER storage; #587 uses stable suffixes.
 * Example: Generate Field.value from IE.&Value({Known}{@id}).
 */
static int
asn1c_lang_C_OpenType(arg_t *arg, asn1c_ioc_table_and_objset_t *opt_ioc,
                      const char *column_name) {
    arg_t tmp_arg;

    if(!arg || !arg->expr || !opt_ioc || !opt_ioc->ioct || !column_name) {
        errno = EINVAL;
        return -1;
    }
    tmp_arg = *arg;

    ssize_t column_index = find_column_index(arg, opt_ioc, column_name);
    if(column_index < 0) {
        FATAL("Open type generation attempted for %s, incomplete", column_name);
        return -1;
    }

    asn1p_expr_t *open_type_choice =
        asn1p_expr_new_at(arg->expr->_lineno, arg->expr->_column,
                          arg->expr->module);
    if(!open_type_choice) return -1;

    open_type_choice->Identifier = strdup(arg->expr->Identifier);
    if(!open_type_choice->Identifier) {
        asn1p_expr_free(open_type_choice);
        return -1;
    }
    open_type_choice->meta_type = AMT_TYPE;
    open_type_choice->expr_type = ASN_CONSTR_OPEN_TYPE;
    if(!opt_ioc || !opt_ioc->objset) {
        FATAL("Cannot find an object set for open type %s", arg->expr->Identifier);
        asn1p_expr_free(open_type_choice);
        return -1;
    }
    /*
     * A late parameterized member may still have suffix zero. Use its stable
     * object-set suffix for the synthetic choice without mutating shared AST
     * nodes that may already have been emitted to a header.
     */
    int unique_index = arg->expr->_type_unique_index;
    if(unique_index == 0) unique_index = opt_ioc->objset->_type_unique_index;
    if(unique_index == 0) {
        FATAL("Cannot assign a unique suffix to open type %s",
              arg->expr->Identifier);
        asn1p_expr_free(open_type_choice);
        return -1;
    }
    if(!arg->expr->parent_expr) {
        FATAL("Open type %s has no containing type", arg->expr->Identifier);
        asn1p_expr_free(open_type_choice);
        return -1;
    }
    open_type_choice->_type_unique_index = unique_index;
    open_type_choice->parent_expr = arg->expr->parent_expr;
    open_type_choice->_anonymous_type = 1;

    for(size_t row = 0; row < opt_ioc->ioct->rows; row++) {
        if(!opt_ioc->ioct->row || !opt_ioc->ioct->row[row]
        || !opt_ioc->ioct->row[row]->column
        || (size_t)column_index >= opt_ioc->ioct->row[row]->columns) {
            FATAL("Invalid object-set row for open type %s", arg->expr->Identifier);
            asn1p_expr_free(open_type_choice);
            return -1;
        }
        struct asn1p_ioc_cell_s *cell =
            &opt_ioc->ioct->row[row]->column[column_index];

        if(!cell->value) continue;

        asn1p_expr_t *m = asn1p_expr_clone(cell->value, 0);
        if(!m) {
            asn1p_expr_free(open_type_choice);
            return -1;
        }

        int n = asn1p_lookup_child_count_by_name(open_type_choice, cell->value->Identifier);
        if (n) {
            m->spec_index = n;
            m->_lineno = -1;
            m->_column = 0;
        }

        /* Mark IOC OPEN_TYPE members as indirect (pointers) when -findirect-choice
         * flag is used AND the member is a constructed type.
         * 
         * This is critical for complex specifications like F1AP where IOC types
         * can have circular include chains (e.g., ProtocolIE-Field contains
         * Associated-SCell-Item which includes types that eventually include
         * back to ProtocolIE-Field).
         * 
         * The -findirect-choice flag enables this behavior, making IOC OPEN_TYPE
         * consistent with how regular CHOICE types handle constructed members.
         * 
         * For constructed types (SEQUENCE, CHOICE, SET), making them pointers allows:
         * 1. Forward declarations of incomplete types (struct X*)
         * 2. Breaking circular dependencies - types can be used before fully defined
         * 3. Includes can remain in normal INCLUDES section (no POST_INCLUDE needed)
         * 
         * Simple types (INTEGER, BOOLEAN, etc.) and basic TYPEREFS remain as direct
         * values since they don't have circular dependency issues.
         * 
         * Without -findirect-choice, all types remain direct for backward compatibility
         * with existing tests and specifications that don't have circular dependencies.
         * 
         * The runtime behavior for constructed types is unchanged since CHOICE members
         * are accessed through the union regardless of whether they're pointers or
         * direct values. */
        int make_pointer = 0;
        
        if(arg->flags & A1C_INDIRECT_CHOICE) {
            if(m->expr_type & ASN_CONSTR_MASK) {
                /* This is a constructed type (SEQUENCE, CHOICE, SET, etc.) */
                make_pointer = 1;
            } else if(m->meta_type == AMT_TYPEREF) {
                /* This is a type reference - make it a pointer unless it's a basic type */
                if(!(m->expr_type & ASN_BASIC_MASK)) {
                    /* Not a basic type, so it might be a constructed type reference */
                    make_pointer = 1;
                }
            }
        }
        
        if(make_pointer) {
            m->marker.flags |= EM_INDIRECT;
        }

        asn1p_expr_add(open_type_choice, m);
    }

    if(append_opaque_open_type(arg, open_type_choice, opt_ioc)) {
        asn1p_expr_free(open_type_choice);
        return -1;
    }
    tmp_arg.expr = open_type_choice;
    GEN_INCLUDE_STD("OPEN_TYPE");
    int result = asn1c_lang_C_type_CHOICE(&tmp_arg);
    /* The synthetic typedef stays a structure; optional parent fields are pointers. */
    if(result == 0 && arg->embed && arg->target->target != OT_STAT_DEFS
       && (arg->expr->marker.flags & EM_INDIRECT)) {
        OUT(" *");
    }
    asn1p_expr_free(tmp_arg.expr);
    return result;
}

static int
asn1c_lang_C_type_CHOICE_def(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *v;
	int elements;	/* Number of elements */
	tag2el_t *tag2el = NULL;
	int tag2el_count = 0;
	int tags_count;
	int all_tags_count;
	enum tvm_compat tv_mode;
	int *cmap = 0;
	int saved_target = arg->target->target;

	/*
	 * Fetch every inner tag from the tag to elements map.
	 */
	if(_fill_tag2el_map(arg, &tag2el, &tag2el_count, -1, FTE_ALLTAGS)) {
		if(tag2el) free(tag2el);
		return -1;
	}

	GEN_INCLUDE_STD("constr_CHOICE");
	if(!arg->embed)
		GEN_DECLARE("CHOICE", expr);	/* asn_DEF_xxx */

	REDIR(OT_STAT_DEFS);

	/*
	 * Print out the table according to which parsing is performed.
	 */
	if(expr_elements_count(arg, expr)) {

		if(!(expr->_type_referenced)) OUT("static ");
		OUT("asn_TYPE_member_t asn_MBR_%s_%d[] = {\n",
			c_name(arg).compound_name, expr->_type_unique_index);

		elements = 0;
		INDENTED(TQ_FOR(v, &(expr->members), next) {
			if(v->expr_type == A1TC_EXTENSIBLE)
				continue;
			emit_member_table(arg, v, NULL);
			elements++;
		});
		OUT("};\n");
	} else {
		elements = 0;
	}

    /* Create a canonical elements map */
    if(elements && (arg->flags & (A1C_GEN_UPER | A1C_GEN_APER))) {
        cmap = compute_canonical_members_order(arg, elements);
        if(cmap) {
            OUT("static const unsigned asn_MAP_%s_from_canonical_%d[] = {",
                MKID(expr), expr->_type_unique_index);
            for(int i = 0; i < elements; i++) {
                if(i) OUT(",");
                OUT(" %d", cmap[i]);
            }
            OUT(" };\n");
            OUT("static const unsigned asn_MAP_%s_to_canonical_%d[] = {",
                MKID(expr), expr->_type_unique_index);
            for(int i = 0; i < elements; i++) {
                if(i) OUT(",");
                int j;
                for(j = 0; j < elements; j++) {
                    if(cmap[j] == i) {
                        OUT(" %d", j);
                        break;
                    }
                }
                assert(j < elements);
            }
            OUT(" };\n");
            free(cmap);
        }
    }

	if(arg->embed) {
		/*
		 * Our parent structure has already taken this into account.
		 */
		tv_mode = _TVM_SAME;
		tags_count = all_tags_count = 0;
	} else {
		tv_mode = emit_tags_vectors(arg, expr,
			&tags_count, &all_tags_count);
	}

	/*
	 * Tags to elements map.
	 */
	emit_tag2member_map(arg, tag2el, tag2el_count, 0);

    if(!(expr->_type_referenced)) OUT("static ");
    OUT("asn_CHOICE_specifics_t asn_SPC_%s_specs_%d = {\n", MKID(expr),
        expr->_type_unique_index);
    INDENTED(
        OUT("sizeof(%s),\n", c_name(arg).full_name);
        OUT("offsetof(%s, _asn_ctx),\n", c_name(arg).full_name);
        OUT("offsetof(%s, present),\n", c_name(arg).full_name);
        OUT("sizeof(((%s *)0)->present),\n", c_name(arg).full_name);
        emit_tag2member_reference(arg, expr, tag2el_count);
        if(cmap) {
            if(C99_MODE) OUT(".to_canonical_order = ");
            OUT("asn_MAP_%s_to_canonical_%d,\n", MKID(expr),
                expr->_type_unique_index);
            if(C99_MODE) OUT(".from_canonical_order = ");
            OUT("asn_MAP_%s_from_canonical_%d,\n", MKID(expr),
                expr->_type_unique_index);
        } else { OUT("0, 0,\n"); }
        if(C99_MODE) OUT(".first_extension = ");
        OUT("%d\t/* Extensions start */\n", compute_extensions_start(expr));
    );
    OUT("};\n");

	/*
	 * Emit asn_DEF_xxx table.
	 */
	emit_type_DEF(arg, expr, tv_mode, tags_count, all_tags_count, elements,
			ETD_HAS_SPECIFICS);

	REDIR(saved_target);

	if (tag2el) free(tag2el);

	return 0;
} /* _CHOICE_def() */

int
asn1c_lang_C_type_REFERENCE_Value(arg_t *arg) {
	arg_t tmp = *arg;
	asn1p_expr_t *expr, *ref_type;
	int saved_target;

	expr = arg->expr;
	ref_type = WITH_MODULE_NAMESPACE(
			tmp.expr->module, expr_ns,
			asn1f_lookup_symbol_ex(tmp.asn, expr_ns, tmp.expr,
			arg->expr->reference));
	if(!ref_type)
		return 0;

	if(!ref_type->data)
		asn1c_attach_streams(ref_type);

	arg->target = ref_type->data;
	saved_target = arg->target->target;
	REDIR(OT_FUNC_DECLS);

	if((ref_type->expr_type == ASN_BASIC_INTEGER) ||
		(ref_type->expr_type == ASN_BASIC_ENUMERATED)) {
		OUT("#define %s_", MKID(ref_type));
		OUT("%s\t", c_name(arg).base_name);
		OUT("((%s)", asn1c_type_name(arg, expr, TNF_CTYPE));
		OUT("%s)\n", asn1p_itoa(expr->value->value.v_integer));
	}

	REDIR(saved_target);
	arg->target = tmp.target;
	return 0;
}

/*
 * Return 1 when expr's terminal declared type is an Information Object Class
 * definition. Used to reject a class reference where a Type is required.
 */
static int
asn1c_expr_is_object_class_target(arg_t *arg, asn1p_expr_t *expr) {
	asn1p_expr_t *terminal;

	if(!expr || expr->expr_type != A1TC_REFERENCE || !expr->reference)
		return 0;
	if(!expr->module) return 0;
	terminal = WITH_MODULE_NAMESPACE(
		expr->module, expr_ns,
		asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
	if(!terminal) return 0;
	return terminal->meta_type == AMT_OBJECTCLASS
	       && terminal->expr_type == A1TC_CLASSDEF;
}

static int
asn1c_reject_object_class_type(arg_t *arg, asn1p_expr_t *expr) {
	const char *name;

	if(!asn1c_expr_is_object_class_target(arg, expr)) return 0;
	name = expr->reference ? asn1p_ref_string(expr->reference)
	                       : (expr->Identifier ? expr->Identifier : "<unnamed>");
	FATAL("Defined object class reference %s cannot be used as a type at line %d",
	      name, expr->_lineno);
	return -1;
}

int
asn1c_lang_C_type_REFERENCE(arg_t *arg) {
	asn1p_ref_t *ref;
	int is_class_reference;

	ref = arg->expr->reference;
	if(ref->components[ref->comp_count-1].name[0] == '&') {
		asn1p_expr_t *extract;
		arg_t tmp;
		int ret;

        extract = WITH_MODULE_NAMESPACE(
            arg->expr->module, expr_ns,
            asn1f_class_access_ex(arg->asn, arg->expr->module, expr_ns,
                                  arg->expr, arg->expr->rhs_pspecs, ref));
        if(extract == NULL)
			return -1;

		extract = asn1p_expr_clone(extract, 0);
		if(extract) {
			free(extract->Identifier);
			extract->Identifier = strdup(arg->expr->Identifier);
			if(extract->Identifier == NULL) {
				asn1p_expr_free(extract);
				return -1;
			}
		} else {
			return -1;
		}

        /* The field occurrence determines whether this member is indirect. */
        extract->marker.flags |= arg->expr->marker.flags & EM_INDIRECT;
		tmp = *arg;
		tmp.asn = arg->asn;
		tmp.expr = extract;

		ret = arg->default_cb(&tmp, NULL);

		asn1p_expr_free(extract);

		return ret;
	}

	/*
	 * A module-level defined object class reference names a class for
	 * Reference.&field access and has no runtime type descriptor of its own.
	 */
	is_class_reference =
		asn1c_expression_is_defined_object_class_reference(arg, arg->expr);
	if(is_class_reference < 0) return -1;
	if(is_class_reference > 0) return 0;
	if(asn1c_reject_object_class_type(arg, arg->expr)) return -1;

	return asn1c_lang_C_type_SIMPLE_TYPE(arg);
}

/*
 * Purpose: Generate a simple C type or an alias for an ASN.1 expression.
 * Source: asn1c C backend, extended for parameterized aliases in 2026.
 * Version: 2026-10-23.
 * Input arg: Compiler context, including the expression and output streams.
 * Return: Zero on success, or a negative value on generation failure.
 * Exceptions: None; allocation or lookup failures are reported by return.
 * Responsible party: asn1c maintainers.
 * History: Emit struct-safe aliases before courtesy includes for issue #588.
 * Example: Invoked by the C backend for a parameterized type reference.
 */
int
asn1c_lang_C_type_SIMPLE_TYPE(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	int fits_unsigned_integer;
	int tags_count;
	int all_tags_count;
	enum tvm_compat tv_mode;
	enum etd_spec etd_spec;
	const char *p;
	int saved_target = arg->target->target;

	if(asn1c_check_contained_type(arg, expr)) return -1;
	if(arg->embed) {
		enum tnfmt tnfmt = TNF_CTYPE;

		/*
		 * If this is an optional compound type,
		 * refer it using "struct X" convention,
		 * as it may recursively include the current structure.
		 */
		if(expr->marker.flags & (EM_INDIRECT | EM_UNRECURSE)) {
			if(terminal_structable(arg, expr)) {
				tnfmt = TNF_RSAFE;
				if(saved_target != OT_FWD_DECLS) {
					REDIR(OT_FWD_DECLS);
					OUT("%s;\n",
						asn1c_type_name(arg, arg->expr, tnfmt));
				}
				REDIR(saved_target);
			}
		}

		OUT("%s", asn1c_type_name(arg, arg->expr, tnfmt));

		if(!expr->_anonymous_type) {
			OUT("%s", (expr->marker.flags&EM_INDIRECT)?"\t*":"\t ");
			OUT("%s;", MKID_safe(expr));
			if((expr->marker.flags & (EM_DEFAULT & ~EM_INDIRECT))
					== (EM_DEFAULT & ~EM_INDIRECT))
				OUT("\t/* DEFAULT %s */",
					asn1f_printable_value(
						expr->marker.default_value));
			else if((expr->marker.flags & EM_OPTIONAL)
					== EM_OPTIONAL)
				OUT("\t/* OPTIONAL */");
			OUT("\n");
		}

	} else {
		GEN_POS_INCLUDE_BASE(OT_INCLUDES, expr);

		/*
		 * When the expression is a parameterized type reference (has rhs_pspecs),
		 * the typedef source type may resolve to a different type than the base.
		 * We need to ensure an include is generated for the actual type used.
		 * Check if the type with rhs_pspecs resolves differently than without.
		 *
		 * For parameterized type specializations where the source type is from
		 * a different parameterized type, there can be circular include
		 * dependencies. To handle this, we:
		 * 1. Add a forward declaration for the struct type
		 * 2. Use struct form in the typedef (TNF_RSAFE)
		 * 3. Add the include in POST_INCLUDE section (after header guard)
		 */
		int use_rsafe_typedef = 0;
		asn1p_expr_t *terminal = NULL;
		
		/* First, check if the source type is a specialization from another file */
		if(expr->expr_type == A1TC_REFERENCE) {
			terminal = WITH_MODULE_NAMESPACE(
				expr->module, expr_ns,
				(expr->meta_type == AMT_TYPEREF) ?
					asn1f_lookup_symbol_ex(arg->asn, expr_ns, expr, expr->reference) :
					asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
			
			/*
			 * If the terminal type is a specialization (spec_index >= 0) and
			 * it's from a different parameterized type than what we're compiling,
			 * use struct form to avoid circular include issues.
			 */
			if(terminal && terminal->spec_index >= 0) {
				/* Check if this specialization is from a different parent than our own */
				asn1p_expr_t *our_parent = asn1c_find_parent_parameterized_type(arg->asn, arg->expr);
				asn1p_expr_t *source_parent = asn1c_find_parent_parameterized_type(arg->asn, terminal);
				
				if(our_parent && source_parent && our_parent != source_parent) {
					use_rsafe_typedef = 1;
				}
			}
		}
		
		if(expr->rhs_pspecs) {
			char *base_include;
			const char *resolved_include;
			asn1p_expr_t *saved_rhs;
			
			int saved_quiet;

			/* Get include name without rhs_pspecs (same as GEN_POS_INCLUDE_BASE) */
			saved_rhs = expr->rhs_pspecs;
			expr->rhs_pspecs = NULL;
			saved_quiet = asn1f_quiet_lookups(1);
			base_include = strdup(asn1c_type_name(arg, expr, TNF_INCLUDE));
			asn1f_quiet_lookups(saved_quiet);
			expr->rhs_pspecs = saved_rhs;
			
			/* Get include name with rhs_pspecs */
			resolved_include = asn1c_type_name(arg, expr, TNF_INCLUDE);
			
			/* If they differ, add the resolved include */
			if(base_include && resolved_include && strcmp(base_include, resolved_include) != 0) {
				int tmp_target = arg->target->target;
				
				if(use_rsafe_typedef) {
					/* For cross-file specializations, use POST_INCLUDE */
					REDIR(OT_FWD_DECLS);
					OUT("%s;\n", asn1c_type_name(arg, arg->expr, TNF_RSAFE));
					REDIR(OT_POST_INCLUDE);
				} else {
					REDIR(OT_INCLUDES);
				}
				OUT_NOINDENT("#include %s\n", resolved_include);
				REDIR(tmp_target);
			}
			free(base_include);
		}

		/*
		 * A struct-safe alias needs no definition of its source type. Emit it
		 * before courtesy includes so an include cycle can use the alias while
		 * this header's guard is active.
		 */
		REDIR(use_rsafe_typedef ? OT_FWD_DECLS : OT_TYPE_DECLS);

		OUT("typedef %s\t",
			asn1c_type_name(arg, arg->expr, use_rsafe_typedef ? TNF_RSAFE : TNF_CTYPE));
		OUT("%s%s_t%s",
			(expr->marker.flags & EM_INDIRECT)?"*":" ",
			MKID(expr),
			expr->_anonymous_type ? "":";\n");
	}

	{
		int _w = 0, _u = 0;
		/*
		 * Only an inline (non-reference) INTEGER definition carries its own
		 * specifics here; a reference defers to the referenced type's
		 * descriptor, which already holds the specifics.
		 */
		fits_unsigned_integer =
			(expr->expr_type == ASN_BASIC_INTEGER)
			&& asn1c_int_native_specifics(arg, expr, &_w, &_u);
	}

	if((expr->expr_type == ASN_BASIC_ENUMERATED)
	|| (expr->expr_type == ASN_BASIC_INTEGER
		&& expr_elements_count(arg, expr)
		&& expr->encoding_control.encoding_type == EC_XER_TEXT)
	|| fits_unsigned_integer
	|| asn1c_REAL_fits(arg, expr) == RL_FITS_FLOAT32
	|| (expr->expr_type == ASN_BASIC_BIT_STRING
		&& expr_elements_count(arg, expr))
	)
		etd_spec = ETD_HAS_SPECIFICS;
	else
		etd_spec = ETD_NO_SPECIFICS;

	/*
	 * If this type just blindly refers the other type, alias it.
	 * 	Type1 ::= Type2
	 */
	if(arg->embed && etd_spec == ETD_NO_SPECIFICS
	&& !type_needs_custom_xer_encoder(arg, expr)
	&& !type_needs_custom_jer_encoder(arg, expr)) {
		REDIR(saved_target);
		return 0;
	}

	REDIR(OT_CODE);

	/*
	 * Constraint checking.
	 */
	if(!(arg->flags & A1C_NO_CONSTRAINTS) && expr->combined_constraints) {
		p = MKID(expr);
		if(HIDE_INNER_DEFS) OUT("static ");
		OUT("int\n");
		OUT("%s", p);
		if(HIDE_INNER_DEFS) OUT("_%d", expr->_type_unique_index);
		OUT("_constraint(const asn_TYPE_descriptor_t *td, const void *sptr,\n");
		INDENT(+1);
		OUT("\t\tasn_app_constraint_failed_f *ctfailcb, void *app_key) {");
		OUT("\n");
		DEBUG("expr constraint checking code for %s", p);
		int constraint_result = asn1c_emit_constraint_checking_code(arg);
		if(constraint_result < 0) return -1;
		if(constraint_result == 1) {
			/* Constraint emission reuses MKID's shared naming buffer while
			 * resolving base and contained types. Recompute our own name so
			 * the generated guard compares against this function, not a base
			 * type's callback (which would allow infinite self-recursion). */
			p = MKID(expr);
			OUT("/* prevent infinite recursion */\n");
			OUT("if(td->encoding_constraints.general_constraints\n");
			OUT("   && td->encoding_constraints.general_constraints != ");
			if(HIDE_INNER_DEFS)
				OUT("%s_%d_constraint) {\n", p, expr->_type_unique_index);
			else
				OUT("%s_constraint) {\n", p);
			INDENT(+1);
			OUT("return td->encoding_constraints.general_constraints"
				"(td, sptr, ctfailcb, app_key);\n");
			INDENT(-1);
			OUT("} else {\n");
			INDENT(+1);
			OUT("return 0;\n");
			INDENT(-1);
			OUT("}\n");
		}
		INDENT(-1);
		OUT("}\n");
		OUT("\n");
	}

	REDIR(OT_STAT_DEFS);

    /*
     * By default, NativeReal is double. We only override this if
     * (OER) constraints suggested that we may use float.
     */
	if(asn1c_REAL_fits(arg, expr) == RL_FITS_FLOAT32) {
		if(!(expr->_type_referenced)) OUT("static ");
		OUT("const asn_NativeReal_specifics_t asn_SPC_%s_specs_%d = {\n",
			MKID(expr), expr->_type_unique_index);
		INDENT(+1);
		OUT("4\t/* Use 'float' type. */\n");
		INDENT(-1);
		OUT("};\n");
	}

	/*
	 * Print out asn_DEF_<type>_[all_]tags[] vectors.
	 */
	tv_mode = emit_tags_vectors(arg, expr, &tags_count, &all_tags_count);
	DEBUG("emit tag vectors for %s %d, %d, %d", expr->Identifier,
		tv_mode, tags_count, all_tags_count);

	/*
	 * Semantic check: XER encoding instructions (BASE64, UTF8, HEXADECIMAL)
	 * may only be applied to OCTET STRING.  A [BASE64] prefix on an INTEGER
	 * or any other type is a hard compile error per X.693 applicability rules.
	 */
	if(expr->encoding_control.encoding_type != EC_NONE) {
		asn1p_expr_type_e etype = expr_get_type(arg, expr);
		int ok = 0;
		switch(expr->encoding_control.encoding_type) {
		case EC_XER_HEXADECIMAL:
		case EC_XER_BASE64:
		case EC_XER_UTF8:
		case EC_JER_BASE64:
			ok = (etype == ASN_BASIC_OCTET_STRING || etype == A1TC_REFERENCE);
			break;
		case EC_XER_DECIMAL:
			ok = (etype == ASN_BASIC_REAL || etype == A1TC_REFERENCE);
			break;
		case EC_XER_TEXT:
			ok = (etype == ASN_BASIC_BOOLEAN
			      || etype == ASN_BASIC_ENUMERATED
			      || etype == ASN_BASIC_INTEGER
			      || etype == ASN_BASIC_BIT_STRING
			      || etype == A1TC_REFERENCE);
			break;
		case EC_JER_TEXT:
		case EC_JER_NAME:
		case EC_XER_GLOBAL_DEFAULTS_MODIFIED_ENCODINGS:
		case EC_NONE:
		default:
			ok = 1;
			break;
		}
		if(!ok) {
			fprintf(stderr,
				"ERROR: encoding instruction '%s' at %s:%d "
				"is not applicable to %s\n",
				encoding_type_description(expr->encoding_control.encoding_type),
				expr->module ? expr->module->source_file_name : "?",
				expr->_lineno,
				ASN_EXPR_TYPE2STR(expr->expr_type));
			return -1;
		}
	}

	/*
	 * Emit custom XER/JER encoder/decoder if type has encoding controls.
	 */
	if(type_needs_custom_xer_encoder(arg, expr)) {
		emit_custom_xer_encoder(arg, expr);
		emit_custom_xer_decoder(arg, expr);
	}
	if(type_needs_custom_jer_encoder(arg, expr)) {
		emit_custom_jer_encoder(arg, expr);
		emit_custom_jer_decoder(arg, expr);
	}
	if(type_needs_custom_xer_encoder(arg, expr)
	|| type_needs_custom_jer_encoder(arg, expr)) {
		emit_custom_operation_structure(arg, expr);
	}

	if(emit_type_DEF(arg, expr, tv_mode, tags_count, all_tags_count,
		0, etd_spec) < 0) return -1;

	REDIR(OT_CODE);

	/*
	 * Emit suicidal functions.
	 */

	/*
	 * This function replaces certain fields from the definition
	 * of a type with the corresponding fields from the basic type
	 * (from which the current type is inherited).
	 */
	OUT("/*\n");
	OUT(" * This type is implemented using %s,\n", c_name(arg).type.base_name);
	OUT(" * so here we adjust the DEF accordingly.\n");
	OUT(" */\n");

	REDIR(OT_FUNC_DECLS);

	p = MKID(expr);
	if(HIDE_INNER_DEFS) {
		OUT("/* extern asn_TYPE_descriptor_t asn_DEF_%s_%d;"
			"\t// (Use -fall-defs-global to expose) */\n",
			p, expr->_type_unique_index);
	} else {
		OUT("extern asn_TYPE_descriptor_t asn_DEF_%s;\n", p);
        if(etd_spec == ETD_HAS_SPECIFICS && expr->_type_referenced) {
            if((expr->expr_type == ASN_BASIC_ENUMERATED)
               || (expr->expr_type == ASN_BASIC_INTEGER)) {
                OUT("extern const asn_INTEGER_specifics_t "
                    "asn_SPC_%s_specs_%d;\n",
                    MKID(expr), expr->_type_unique_index);
            } else if(expr->expr_type == ASN_BASIC_BIT_STRING) {
                OUT("extern const asn_OCTET_STRING_specifics_t "
                    "asn_SPC_%s_specs_%d;\n",
                    MKID(expr), expr->_type_unique_index);
            } else {
                asn1p_expr_t *terminal = WITH_MODULE_NAMESPACE(
                    expr->module, expr_ns,
                    asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
                OUT("extern const asn_%s_specifics_t ",
                    asn1c_type_name(arg, terminal, TNF_SAFE));
                OUT("asn_SPC_%s_specs_%d;\n", MKID(expr),
                    expr->_type_unique_index);
            }
        }
		OUT("asn_struct_free_f %s_free;\n", p);
        if(arg->flags & A1C_GEN_PRINT) {
            OUT("asn_struct_print_f %s_print;\n", p);
        }
		OUT("asn_constr_check_f %s_constraint;\n", p);
        if(arg->flags & A1C_GEN_BER) {
            OUT("ber_type_decoder_f %s_decode_ber;\n", p);
            OUT("der_type_encoder_f %s_encode_der;\n", p);
        }
        if(arg->flags & A1C_GEN_XER
           && !type_needs_custom_xer_encoder(arg, expr)) {
            OUT("xer_type_decoder_f %s_decode_xer;\n", p);
            OUT("xer_type_encoder_f %s_encode_xer;\n", p);
        }
        if(arg->flags & A1C_GEN_JER
           && !type_needs_custom_jer_encoder(arg, expr)) {
            OUT("jer_type_encoder_f %s_encode_jer;\n", p);
        }
        if(arg->flags & A1C_GEN_CBOR) {
            OUT("cbor_type_decoder_f %s_decode_cbor;\n", p);
            OUT("cbor_type_encoder_f %s_encode_cbor;\n", p);
        }
		if(arg->flags & A1C_GEN_OER) {
			OUT("oer_type_decoder_f %s_decode_oer;\n", p);
			OUT("oer_type_encoder_f %s_encode_oer;\n", p);
		}
		if(arg->flags & A1C_GEN_UPER) {
			OUT("per_type_decoder_f %s_decode_uper;\n", p);
			OUT("per_type_encoder_f %s_encode_uper;\n", p);
		}
		if(arg->flags & A1C_GEN_APER) {
			OUT("per_type_decoder_f %s_decode_aper;\n", p);
			OUT("per_type_encoder_f %s_encode_aper;\n", p);
		}
	}

	REDIR(saved_target);

	return 0;
}

int
asn1c_lang_C_type_EXTENSIBLE(arg_t *arg) {

	OUT("/*\n");
	OUT(" * This type is extensible,\n");
	OUT(" * possible extensions are below.\n");
	OUT(" */\n");

	return 0;
}

static int
compute_extensions_start(asn1p_expr_t *expr) {
	asn1p_expr_t *v;
	int eidx = 0;
	TQ_FOR(v, &(expr->members), next) {
		if(v->expr_type == A1TC_EXTENSIBLE)
			return eidx;
		eidx++;
	}
	return -1;
}

/*
 * Purpose: emit a tag constant for the C runtime's packed BER tag.
 * Source: asn1c's C tag emitter and ber_tlv_tag_t in the runtime.
 * Version: 2026-11-26. Responsible party: asn1c maintainers.
 * Parameters: arg holds the output and diagnostic context; tag gives the class and number.
 *             member_tag reserves the all-ones value in member descriptors.
 * Returns: zero on success, or -1 with a fatal diagnostic if the number cannot fit.
 * Errors: no exceptions. Invalid tag numbers abort C output publication.
 * History: use unsigned arithmetic for tag numbers that risk a signed left shift.
 * Example: context tag 1073741823 uses the expression (1073741823u << 2).
 */
static int
_print_tag(arg_t *arg, const struct asn1p_type_tag_s *tag, int member_tag) {
	unsigned int reserved = member_tag && tag->tag_class == TC_PRIVATE;
	const char *number = asn1p_itoa(tag->tag_value);

	/* The C runtime stores the tag number above two class bits in unsigned int. */
	if(tag->tag_value < 0 || tag->tag_value > (asn1c_integer_t)((UINT_MAX >> 2) - reserved)) {
		FATAL("Tag number %s at line %d is outside the C tag number range",
			number, arg->expr->_lineno);
		return -1;
	}

	/* Let the target enforce its own limit when its unsigned int is narrower. */
	if(tag->tag_value > (asn1c_integer_t)((UINT16_MAX >> 2) - reserved)) {
		OUT_NOINDENT("\n");
		OUT_NOINDENT("#if ((UINT_MAX >> 2) - %uu) < %su\n", reserved, number);
		OUT_NOINDENT("#error ASN.1 tag number exceeds the C target tag number range\n");
		OUT_NOINDENT("#endif\n");
	}

	OUT("(");
	switch(tag->tag_class) {
	case TC_UNIVERSAL:		OUT("ASN_TAG_CLASS_UNIVERSAL"); break;
	case TC_APPLICATION:		OUT("ASN_TAG_CLASS_APPLICATION"); break;
	case TC_CONTEXT_SPECIFIC:	OUT("ASN_TAG_CLASS_CONTEXT"); break;
	case TC_PRIVATE:		OUT("ASN_TAG_CLASS_PRIVATE"); break;
	case TC_NOCLASS:
		break;
	}
	/* Preserve the spelling of small tags, including for targets with 16-bit int. */
	OUT(" | (%s%s << 2))", number,
		tag->tag_value > (INT16_MAX >> 2) ? "u" : "");

	return 0;
}


static int
_tag2el_cmp(const void *ap, const void *bp) {
	const tag2el_t *a = ap;
	const tag2el_t *b = bp;
	const struct asn1p_type_tag_s *ta = &a->el_tag;
	const struct asn1p_type_tag_s *tb = &b->el_tag;

	if(ta->tag_class == tb->tag_class) {
		if(ta->tag_value == tb->tag_value) {
			/*
			 * Sort by their respective positions.
			 */
			if(a->el_no < b->el_no)
				return -1;
			else if(a->el_no > b->el_no)
				return 1;
			return 0;
		} else if(ta->tag_value < tb->tag_value)
			return -1;
		else
			return 1;
	} else if(ta->tag_class < tb->tag_class) {
		return -1;
	} else {
		return 1;
	}
}

/*
 * For constructed types, number of external tags may be greater than
 * number of elements in the type because of CHOICE type.
 * T ::= SET {		-- Three possible tags:
 *     a INTEGER,	-- One tag is here...
 *     b Choice1	-- ... and two more tags are there.
 * }
 * Choice1 ::= CHOICE {
 *     s1 IA5String,
 *     s2 ObjectDescriptor
 * }
 */
static int
_fill_tag2el_map(arg_t *arg, tag2el_t **tag2el, int *count, int el_no, fte_e flags) {
	asn1p_expr_t *expr = arg->expr;
	arg_t tmparg = *arg;
	asn1p_expr_t *v;
	int element = 0;
	int original_count = *count;
	int sort_until = -1;

	TQ_FOR(v, &(expr->members), next) {
		if(v->expr_type == A1TC_EXTENSIBLE) {
			/*
			 * CXER mandates sorting
			 * only for the root part.
			 */
			if(flags == FTE_CANONICAL_XER
			&& sort_until == -1)
				sort_until = *count;
			continue;
		}

		tmparg.expr = v;

		if(_add_tag2el_member(&tmparg, tag2el, count,
				(el_no==-1)?element:el_no, flags)) {
			return -1;
		}

		element++;
	}


	if(flags == FTE_CANONICAL_XER) {
		if(sort_until == -1) sort_until = *count;
		qsort((*tag2el) + original_count,
			sort_until - original_count,
				sizeof(**tag2el), _tag2el_cmp);
		if(arg->expr->expr_type == ASN_CONSTR_CHOICE
		&& (sort_until - original_count) >= 1) {
			/* Only take in account the root component */
			*count = original_count + 1;
		}
	} else {
		/*
		 * Sort the map according to canonical order of their
		 * tags and element numbers.
		 */
		qsort(*tag2el, *count, sizeof(**tag2el), _tag2el_cmp);
	}

	/*
	 * Initialize .toff_{first|last} members.
	 */
	if(*count) {
		struct asn1p_type_tag_s *cur_tag = 0;
		tag2el_t *cur = *tag2el;
		tag2el_t *end = cur + *count;
		int occur, i;
		for(occur = 0; cur < end; cur++) {
			if(cur_tag == 0
			|| cur_tag->tag_value != cur->el_tag.tag_value
			|| cur_tag->tag_class != cur->el_tag.tag_class) {
				cur_tag = &cur->el_tag;
				occur = 0;
			} else {
				occur++;
			}
			cur->toff_first = -occur;
			for(i = 0; i >= -occur; i--)
				cur[i].toff_last = -i;
		}
	}

	return 0;
}

static int
_add_tag2el_member(arg_t *arg, tag2el_t **tag2el, int *count, int el_no, fte_e flags) {
	struct asn1p_type_tag_s tag;
	int ret;

	assert(el_no >= 0);
	if(flags != FTE_CANONICAL_XER
	&& (arg->expr->marker.flags & EM_EXTENSION_GROUP)
	&& arg->expr->parent_expr
	&& (arg->expr->parent_expr->expr_type == ASN_CONSTR_SEQUENCE
		|| arg->expr->parent_expr->expr_type == ASN_CONSTR_SET)) {
		asn1p_expr_t *member;
		arg_t tmp = *arg;
		TQ_FOR(member, &(arg->expr->members), next) {
			if(member->expr_type == A1TC_EXTENSIBLE) continue;
			tmp.expr = member;
			if(_add_tag2el_member(&tmp, tag2el, count, el_no, flags))
				return -1;
		}
		return 0;
	}

    ret = WITH_MODULE_NAMESPACE(
        arg->expr->module, expr_ns,
        asn1f_fetch_outmost_tag_ex(arg->asn, expr_ns, arg->expr->module, arg->expr,
                                &tag, AFT_IMAGINARY_ANY, arg->logger_cb,
                                (arg->flags & A1C_DEBUG) != 0));
    if(ret == ASN1F_TAG_EXTERNAL) {
        /* A tag map must know the wire tag before it can dispatch to a member. */
        FATAL("External type used by component %s at line %d has no known outer tag; "
              "tag the component or supply the ASN.1 type definition",
              arg->expr->Identifier ? arg->expr->Identifier : "(unnamed)",
              arg->expr->_lineno);
        return -1;
    }
    if(ret == 0) {
		tag2el_t *te;
		int new_count = (*count) + 1;
		void *p;

		if(tag.tag_value == -1) {
			/*
			 * This is an untagged ANY type,
			 * proceed without adding a tag
			 */
			return 0;
		}

		p = realloc(*tag2el, new_count * sizeof(tag2el_t));
		if(p)	*tag2el = p;
		else	return -1;

		if(0) DEBUG("Found tag for %s: %ld",
			arg->expr->Identifier,
			(long)tag.tag_value);

		te = &((*tag2el)[*count]);
		te->el_tag = tag;
		te->el_no = el_no;
		te->from_expr = arg->expr;
		*count = new_count;
		return 0;
	}

	DEBUG("Searching tag in complex expression %s:%x at line %d",
		arg->expr->Identifier,
		arg->expr->expr_type,
		arg->expr->_lineno);

	/*
	 * Iterate over members of CHOICE type.
	 */
	if(arg->expr->expr_type == ASN_CONSTR_CHOICE) {
		return _fill_tag2el_map(arg, tag2el, count, el_no, flags);
	}

	if(arg->expr->expr_type == A1TC_REFERENCE) {
		arg_t tmp = *arg;
		asn1p_expr_t *expr;
        expr = WITH_MODULE_NAMESPACE(
            tmp.expr->module, expr_ns,
            asn1f_lookup_symbol_ex(tmp.asn, expr_ns, tmp.expr,
                                   arg->expr->reference));
        if(expr) {
			tmp.expr = expr;
			return _add_tag2el_member(&tmp, tag2el, count, el_no, flags);
		} else {
			FATAL("Cannot dereference %s at line %d",
				arg->expr->Identifier,
				arg->expr->_lineno);
			return -1;
		}
	}

	DEBUG("No tag for %s at line %d",
		arg->expr->Identifier,
		arg->expr->_lineno);

	return -1;
}

static int
emit_tag2member_map(arg_t *arg, tag2el_t *tag2el, int tag2el_count, const char *opt_modifier) {
	asn1p_expr_t *expr = arg->expr;
	int i;

	if(!tag2el_count) return 0;	/* No top level tags */

	OUT("static const asn_TYPE_tag2member_t asn_MAP_%s_tag2el%s_%d[] = {\n",
		MKID(expr), opt_modifier?opt_modifier:"",
		expr->_type_unique_index);
	for(i = 0; i < tag2el_count; i++) {
		OUT("    { ");
		_print_tag(arg, &tag2el[i].el_tag, 0);
		OUT(", ");
		OUT("%d, ", tag2el[i].el_no);
		OUT("%d, ", tag2el[i].toff_first);
		OUT("%d ", tag2el[i].toff_last);
		OUT("}%s /* %s",
			(i + 1 < tag2el_count) ? "," : "",
			tag2el[i].from_expr->Identifier);
        if(arg->flags & A1C_LINE_REFS)
            OUT("at %d", tag2el[i].from_expr->_lineno);
        OUT(" */\n");
	}
	OUT("};\n");

	return 0;
}

static enum tvm_compat
emit_tags_vectors(arg_t *arg, asn1p_expr_t *expr, int *tags_count_r, int *all_tags_count_r) {
	struct asn1p_type_tag_s *tags = 0;	/* Effective tags */
	struct asn1p_type_tag_s *all_tags = 0;	/* The full array */
	int tags_count = 0;
	int all_tags_count = 0;
	enum tvm_compat tv_mode = _TVM_SAME;
	int i;

	/* Cleanup before proceeding. */
	*tags_count_r = 0;
	*all_tags_count_r = 0;

	/* Fetch a chain of tags */
    tags_count = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_fetch_tags_ex(arg->asn, expr_ns, expr->module, expr, &tags, 0,
                            arg->logger_cb,
                            (arg->flags & A1C_DEBUG) != 0));
    if(tags_count < 0) {
		DEBUG("fail to fetch tags for %s", expr->Identifier);
		return _TVM_UNAVAILABLE;
	}

	/* Fetch a chain of tags */
    all_tags_count = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_fetch_tags_ex(arg->asn, expr_ns, expr->module, expr, &all_tags,
                            AFT_FULL_COLLECT, arg->logger_cb,
                            (arg->flags & A1C_DEBUG) != 0));
    if(all_tags_count < 0) {
		free(tags);
		DEBUG("fail to fetch tags chain for %s", expr->Identifier);
		return _TVM_UNAVAILABLE;
	}

	assert(tags_count <= all_tags_count);
	assert((tags_count?0:1) == (all_tags_count?0:1));

	if(tags_count <= all_tags_count) {
		for(i = 0; i < tags_count; i++) {
			if(tags[i].tag_value != all_tags[i].tag_value
			|| tags[i].tag_class != all_tags[i].tag_class) {
				tv_mode = _TVM_DIFFERENT;
				break;
			}
		}
		if(i == tags_count && tags_count < all_tags_count)
			tv_mode = _TVM_SUBSET;
	} else {
		tv_mode = _TVM_DIFFERENT;
	}

#define	EMIT_TAGS_TABLE(name, tags, tags_count)	do {			\
		OUT("static const ber_tlv_tag_t asn_DEF_%s%s_tags_%d[] = {\n",\
			MKID(expr), name,			\
			expr->_type_unique_index);			\
		INDENT(+1);						\
		/* Print the array of collected tags */			\
		for(i = 0; i < tags_count; i++) {			\
			if(i) OUT(",\n");				\
			_print_tag(arg, &tags[i], 0);			\
		}							\
		OUT("\n");						\
		INDENT(-1);						\
		OUT("};\n");						\
	} while(0)

	if(tags_count) {
		if(tv_mode == _TVM_SUBSET)
			EMIT_TAGS_TABLE("", all_tags, all_tags_count);
		else
			EMIT_TAGS_TABLE("", tags, tags_count);
	}

	if(all_tags_count) {
		if(tv_mode == _TVM_DIFFERENT)
			EMIT_TAGS_TABLE("_all", all_tags, all_tags_count);
	}

	free(tags);
	free(all_tags);

	*tags_count_r = tags_count;
	*all_tags_count_r = all_tags_count;

	return tv_mode;
}

static int
expr_elements_count(arg_t *arg, asn1p_expr_t *expr) {
	asn1p_expr_t *topmost_parent;
	asn1p_expr_t *v;
	int elements = 0;

    topmost_parent = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
    if(!topmost_parent) return 0;

	if(!(topmost_parent->expr_type & ASN_CONSTR_MASK)
	&& !(topmost_parent->expr_type == ASN_BASIC_INTEGER)
	&& !(topmost_parent->expr_type == ASN_BASIC_ENUMERATED)
	&& !(topmost_parent->expr_type == ASN_BASIC_BIT_STRING))
		return 0;

	TQ_FOR(v, &(topmost_parent->members), next) {
		if(v->expr_type != A1TC_EXTENSIBLE)
			elements++;
	}

	return elements;
}

static asn1p_expr_type_e
expr_get_type(arg_t *arg, asn1p_expr_t *expr) {
	asn1p_expr_t *terminal;
	terminal = asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
	if(terminal) return terminal->expr_type;
	return A1TC_INVALID;
}

/*
 * Check if type has custom encoding control that requires special XER encoder
 */
static int
type_needs_custom_xer_encoder(arg_t *arg, asn1p_expr_t *expr) {
    if(!expr) return 0;
    
    asn1p_expr_type_e etype = expr_get_type(arg, expr);
    
    /* Check if encoding control is set */
    switch(expr->encoding_control.encoding_type) {
    case EC_XER_BASE64:
    case EC_XER_UTF8:
        if(etype != ASN_BASIC_OCTET_STRING) return 0;
        /* These need custom encoders (hex is the default). */
        return 1;
    case EC_XER_HEXADECIMAL:
        if(etype != ASN_BASIC_OCTET_STRING) return 0;
        /*
         * Hex is the default, but we still generate a thin custom encoder
         * that masks XER_F_BASE64 out of the flags.  Without this, a caller
         * passing XER_F_BASE64 at runtime would silently override a schema-
         * level ENCODING-CONTROL XER ::= hexadecimal instruction.
         * Schema intent beats runtime convenience flags.
         */
        return 1;
    case EC_XER_TEXT:
        return etype == ASN_BASIC_BOOLEAN
            || etype == ASN_BASIC_ENUMERATED
            || etype == ASN_BASIC_INTEGER
            || etype == ASN_BASIC_BIT_STRING;
    case EC_XER_DECIMAL:
        return etype == ASN_BASIC_REAL;
    case EC_NONE:
    default:
        return 0;
    }
}

static int
type_needs_custom_jer_encoder(arg_t *arg, asn1p_expr_t *expr) {
    asn1p_expr_type_e etype;
    if(!expr) return 0;
    etype = expr_get_type(arg, expr);
    switch(expr->encoding_control.encoding_type) {
    case EC_JER_BASE64:
        return etype == ASN_BASIC_OCTET_STRING;
    default:
        return 0;
    }
}

/*
 * Get description string for encoding type (for comments)
 */
static const char *
encoding_type_description(enum asn1p_encoding_control_type_e type) {
    switch(type) {
    case EC_XER_HEXADECIMAL: return "hexadecimal";
    case EC_XER_UTF8: return "utf8";
    case EC_XER_BASE64: return "base64";
    case EC_XER_TEXT: return "text";
    case EC_XER_DECIMAL: return "decimal";
    case EC_XER_GLOBAL_DEFAULTS_MODIFIED_ENCODINGS:
        return "global-defaults modified-encodings";
    case EC_JER_BASE64: return "jer-base64";
    case EC_JER_TEXT: return "jer-text";
    case EC_JER_NAME: return "jer-name";
    case EC_NONE:
    default: return "none";
    }
}

/*
 * Purpose: emit a XER TEXT encoder for BIT STRING named bits.
 * Original source: BIT STRING branch of emit_custom_xer_encoder.
 * Version/date: 1.0, 2026-10-24.
 * Parameters: arg is the generator state; expr is the ASN.1 type; type_name is
 * its generated C name.
 * Returns: 1 after writing the custom encoder to the generated source.
 * Errors: none; source output failures are handled by the generator framework.
 * Responsible party: asn1c maintainers.
 * History: extracted to isolate conditional callback-state emission.
 * Use example: emit_text_bit_string_xer_encoder(arg, expr, MKID(expr)).
 */
static int
emit_text_bit_string_xer_encoder(arg_t *arg, asn1p_expr_t *expr,
                                 const char *type_name) {
    asn1p_expr_t *v;
    int has_named_bits = 0;

    /* Emit callback-only state only when a named bit can call the callback. */
    TQ_FOR(v, &(expr->members), next) {
        if(v->expr_type == A1TC_UNIVERVAL) {
            has_named_bits = 1;
            break;
        }
    }

    OUT("\n");
    OUT("/* Custom XER encoder per ENCODING-CONTROL directive */\n");
    OUT("static asn_enc_rval_t\n");
    OUT("%s_encode_xer(const asn_TYPE_descriptor_t *td, const void *sptr,\n", type_name);
    INDENT(+1);
    OUT("int ilevel, enum xer_encoder_flags_e flags,\n");
    OUT("asn_app_consume_bytes_f *cb, void *app_key) {\n");
    INDENT(-1);
    INDENT(+1);
    OUT("const BIT_STRING_t *st = (const BIT_STRING_t *)sptr;\n");
    OUT("asn_enc_rval_t er = {0, 0, 0};\n");
    if(has_named_bits) OUT("int first = 1;\n");
    OUT("(void)td;\n");
    OUT("(void)ilevel;\n");
    OUT("(void)flags;\n");
    if(!has_named_bits) {
        OUT("(void)cb;\n");
        OUT("(void)app_key;\n");
    }
    OUT("if(!st || !st->buf) ASN__ENCODE_FAILED;\n");
    TQ_FOR(v, &(expr->members), next) {
        const char *wire_name;
        if(v->expr_type != A1TC_UNIVERVAL) continue;
        wire_name = v->encoding_control.replacement
            ? v->encoding_control.replacement : v->Identifier;
        OUT("if(st->size > %ld && (st->buf[%ld] & 0x%02x)) {\n",
            (long)(v->value->value.v_integer / 8),
            (long)(v->value->value.v_integer / 8),
            0x80 >> (v->value->value.v_integer % 8));
        INDENT(+1);
        OUT("if(!first) ASN__CALLBACK(\" \", 1);\n");
        OUT("ASN__CALLBACK(\"%s\", %ld);\n",
            wire_name, (long)strlen(wire_name));
        OUT("er.encoded += %ld + (first ? 0 : 1);\n",
            (long)strlen(wire_name));
        OUT("first = 0;\n");
        INDENT(-1);
        OUT("}\n");
    }
    OUT("ASN__ENCODED_OK(er);\n");
    if(has_named_bits) {
        OUT("cb_failed:\n");
        INDENT(+1);
        OUT("ASN__ENCODE_FAILED;\n");
        INDENT(-1);
    }
    INDENT(-1);
    OUT("}\n");
    OUT("\n");
    return 1;
}

/*
 * Generate custom XER encoder for types with ENCODING-CONTROL directives
 */
static int
emit_custom_xer_encoder(arg_t *arg, asn1p_expr_t *expr) {
    if(!type_needs_custom_xer_encoder(arg, expr)) {
        return 0;  /* No custom encoder needed */
    }
    
    const char *type_name = MKID(expr);
    const char *base_type = c_name(arg).type.base_name;
    enum asn1p_encoding_control_type_e enc_type = expr->encoding_control.encoding_type;
    asn1p_expr_type_e etype = expr_get_type(arg, expr);

    if(enc_type == EC_XER_TEXT && etype == ASN_BASIC_BIT_STRING) {
        return emit_text_bit_string_xer_encoder(arg, expr, type_name);
    }
    
    OUT("\n");
    OUT("/* Custom XER encoder per ENCODING-CONTROL directive */\n");
    OUT("static asn_enc_rval_t\n");
    OUT("%s_encode_xer(const asn_TYPE_descriptor_t *td, const void *sptr,\n", type_name);
    INDENT(+1);
    OUT("int ilevel, enum xer_encoder_flags_e flags,\n");
    OUT("asn_app_consume_bytes_f *cb, void *app_key) {\n");
    INDENT(-1);
    
    INDENT(+1);

    switch(enc_type) {
    case EC_XER_HEXADECIMAL:
        /*
         * Hex is the default, but the schema instruction must not be
         * overridden by a runtime XER_F_BASE64 flag.  Mask the flag so
         * OCTET_STRING_encode_xer always produces hex for this type.
         */
        OUT("/* Hexadecimal encoding per ENCODING-CONTROL; XER_F_BASE64 masked */\n");
        OUT("return OCTET_STRING_encode_xer(td, sptr, ilevel,\n");
        INDENT(+1);
        OUT("(enum xer_encoder_flags_e)(flags & ~XER_F_BASE64),\n");
        OUT("cb, app_key);\n");
        INDENT(-1);
        break;

    case EC_XER_BASE64:
        /*
         * Base64 encoding pinned by ENCODING-CONTROL.  Unlike XER_F_BASE64
         * (the runtime flag), this instruction is not overridden by
         * XER_F_CANONICAL — the schema defines the encoding of this type.
         */
        OUT("/* Base64 encoding per ENCODING-CONTROL XER ... ::= base64 */\n");
        OUT("return OCTET_STRING_encode_xer_base64(td, sptr, ilevel, flags, cb, app_key);\n");
        break;

    case EC_XER_UTF8:
        OUT("/* UTF-8 text encoding per ENCODING-CONTROL */\n");
        OUT("return OCTET_STRING_encode_xer_utf8(td, sptr, ilevel, flags, cb, app_key);\n");
        break;

    case EC_XER_TEXT:
        OUT("/* Text encoding per ENCODING-CONTROL */\n");
        if(etype == ASN_BASIC_BOOLEAN) {
            OUT("return BOOLEAN_encode_xer_text(td, sptr, ilevel, flags, cb, app_key);\n");
        } else if(etype == ASN_BASIC_ENUMERATED && asn1c_type_fits_long(arg, expr)) {
            OUT("return NativeEnumerated_encode_xer_text(td, sptr, ilevel, flags, cb, app_key);\n");
        } else if(strcmp(base_type, "NativeInteger") == 0) {
            OUT("return NativeInteger_encode_xer_text(td, sptr, ilevel, flags, cb, app_key);\n");
        } else {
            OUT("return INTEGER_encode_xer_text(td, sptr, ilevel, flags, cb, app_key);\n");
        }
        break;

    case EC_XER_DECIMAL:
        OUT("/* Decimal REAL encoding per ENCODING-CONTROL */\n");
        OUT("return %s_encode_xer_decimal(td, sptr, ilevel, flags, cb, app_key);\n",
            base_type);
        break;

    default:
        OUT("/* Fallback to default hex encoding */\n");
        OUT("return OCTET_STRING_encode_xer(td, sptr, ilevel, flags, cb, app_key);\n");
        break;
    }

    INDENT(-1);
    OUT("}\n");
    OUT("\n");
    
    return 1;  /* Custom encoder emitted */
}

/*
 * Generate custom XER decoder for types with ENCODING-CONTROL directives
 */
static int
emit_custom_xer_decoder(arg_t *arg, asn1p_expr_t *expr) {
    if(!type_needs_custom_xer_encoder(arg, expr)) {
        return 0;
    }
    
    const char *type_name = MKID(expr);
    const char *base_type = c_name(arg).type.base_name;
    enum asn1p_encoding_control_type_e enc_type = expr->encoding_control.encoding_type;
    asn1p_expr_type_e etype = expr_get_type(arg, expr);

    if(enc_type == EC_XER_TEXT && etype == ASN_BASIC_BIT_STRING) {
        asn1p_expr_t *v;
        int has_named_bits = 0;

        /* Identify named bits before emitting state that only their parser uses. */
        TQ_FOR(v, &(expr->members), next) {
            if(v->expr_type == A1TC_UNIVERVAL) {
                has_named_bits = 1;
                break;
            }
        }

        GEN_INCLUDE_STD("asn_codecs_prim");
        OUT("\n");
        OUT("/* Custom XER decoder per ENCODING-CONTROL directive */\n");
        OUT("static enum xer_pbd_rval\n");
        OUT("%s_xer_text_body_decode(const asn_TYPE_descriptor_t *td,\n", type_name);
        INDENT(+1);
        OUT("void *sptr, const void *chunk_buf, size_t chunk_size) {\n");
        INDENT(-1);
        INDENT(+1);
        OUT("BIT_STRING_t *st = (BIT_STRING_t *)sptr;\n");
        OUT("const char *p = (const char *)chunk_buf;\n");
        OUT("const char *end = p + chunk_size;\n");
        OUT("size_t max_bit = 0;\n");
        if(has_named_bits) OUT("int any = 0;\n");
        OUT("(void)td;\n");
        TQ_FOR(v, &(expr->members), next) {
            if(v->expr_type != A1TC_UNIVERVAL) continue;
            OUT("if(max_bit < %ld) max_bit = %ld;\n",
                (long)v->value->value.v_integer,
                (long)v->value->value.v_integer);
        }
        OUT("if(OCTET_STRING_fromBuf((OCTET_STRING_t *)st, 0,\n");
        INDENT(+1);
        OUT("(int)((max_bit / 8) + 1))) return XPBD_SYSTEM_FAILURE;\n");
        INDENT(-1);
        OUT("memset(st->buf, 0, st->size);\n");
        OUT("st->bits_unused = (int)((8 - ((max_bit + 1) %% 8)) %% 8);\n");
        if(has_named_bits) {
            OUT("while(p < end) {\n");
            INDENT(+1);
            OUT("const char *start;\n");
            OUT("int matched = 0;\n");
            OUT("while(p < end && (*p == 9 || *p == 10 || *p == 13 || *p == 32)) p++;\n");
            OUT("if(p == end) break;\n");
            OUT("start = p;\n");
            OUT("while(p < end && *p != 9 && *p != 10 && *p != 13 && *p != 32) p++;\n");
            TQ_FOR(v, &(expr->members), next) {
                const char *wire_name;
                long bit;
                if(v->expr_type != A1TC_UNIVERVAL) continue;
                wire_name = v->encoding_control.replacement
                    ? v->encoding_control.replacement : v->Identifier;
                bit = (long)v->value->value.v_integer;
                OUT("if(!matched && (size_t)(p - start) == %ld\n",
                    (long)strlen(wire_name));
                INDENT(+1);
                OUT("&& memcmp(start, \"%s\", %ld) == 0) {\n",
                    wire_name, (long)strlen(wire_name));
                OUT("st->buf[%ld] |= 0x%02x;\n",
                    bit / 8, 0x80 >> (bit % 8));
                OUT("matched = 1;\n");
                INDENT(-1);
                OUT("}\n");
            }
            OUT("if(!matched) return XPBD_BROKEN_ENCODING;\n");
            OUT("any = 1;\n");
            INDENT(-1);
            OUT("}\n");
            OUT("return any ? XPBD_BODY_CONSUMED : XPBD_NOT_BODY_IGNORE;\n");
        } else {
            OUT("while(p < end && (*p == 9 || *p == 10 || *p == 13 || *p == 32)) p++;\n");
            OUT("if(p < end) return XPBD_BROKEN_ENCODING;\n");
            OUT("return XPBD_NOT_BODY_IGNORE;\n");
        }
        INDENT(-1);
        OUT("}\n");
        OUT("\n");
        OUT("static asn_dec_rval_t\n");
        OUT("%s_decode_xer(const asn_codec_ctx_t *opt_codec_ctx,\n", type_name);
        INDENT(+1);
        OUT("const asn_TYPE_descriptor_t *td, void **sptr,\n");
        OUT("const char *opt_mname, const void *buf_ptr, size_t size) {\n");
        INDENT(-1);
        INDENT(+1);
        OUT("return xer_decode_primitive(opt_codec_ctx, td,\n");
        INDENT(+1);
        OUT("sptr, sizeof(BIT_STRING_t), opt_mname,\n");
        OUT("buf_ptr, size, %s_xer_text_body_decode);\n", type_name);
        INDENT(-1);
        INDENT(-1);
        OUT("}\n");
        OUT("\n");
        return 1;
    }
    
    OUT("\n");
    OUT("/* Custom XER decoder per ENCODING-CONTROL directive */\n");
    OUT("static asn_dec_rval_t\n");
    OUT("%s_decode_xer(const asn_codec_ctx_t *opt_codec_ctx,\n", type_name);
    INDENT(+1);
    OUT("const asn_TYPE_descriptor_t *td, void **sptr,\n");
    OUT("const char *opt_mname, const void *buf_ptr, size_t size) {\n");
    INDENT(-1);
    
    INDENT(+1);
    
    switch(enc_type) {
    case EC_XER_HEXADECIMAL:
        /*
         * Pin to hex decoder so that a value like "ABCD" (ambiguous — valid
         * hex AND valid Base64) is always decoded as hex for this type.
         */
        OUT("/* Hexadecimal decoding per ENCODING-CONTROL */\n");
        OUT("return OCTET_STRING_decode_xer_hex(opt_codec_ctx, td, sptr,\n");
        INDENT(+1);
        OUT("opt_mname, buf_ptr, size);\n");
        INDENT(-1);
        break;

    case EC_XER_BASE64:
        /*
         * Pin the decoder to Base64: a value like "ABCD" is also valid hex,
         * so the auto-detector would misclassify it.  Schema knowledge beats
         * content heuristics here.
         */
        OUT("/* Base64 decoder pinned per ENCODING-CONTROL */\n");
        OUT("return OCTET_STRING_decode_xer_base64(opt_codec_ctx, td, sptr,\n");
        INDENT(+1);
        OUT("opt_mname, buf_ptr, size);\n");
        INDENT(-1);
        break;

    case EC_XER_UTF8:
        OUT("/* UTF-8 text decoding per ENCODING-CONTROL */\n");
        OUT("return OCTET_STRING_decode_xer_utf8(opt_codec_ctx, td, sptr,\n");
        INDENT(+1);
        OUT("opt_mname, buf_ptr, size);\n");
        INDENT(-1);
        break;

    case EC_XER_TEXT:
        OUT("/* Text decoding per ENCODING-CONTROL */\n");
        if(etype == ASN_BASIC_BOOLEAN) {
            OUT("return BOOLEAN_decode_xer(opt_codec_ctx, td, sptr,\n");
        } else if(etype == ASN_BASIC_ENUMERATED && asn1c_type_fits_long(arg, expr)) {
            OUT("return NativeEnumerated_decode_xer_text(opt_codec_ctx, td, sptr,\n");
        } else if(strcmp(base_type, "NativeInteger") == 0) {
            OUT("return NativeInteger_decode_xer_text(opt_codec_ctx, td, sptr,\n");
        } else {
            OUT("return INTEGER_decode_xer_text(opt_codec_ctx, td, sptr,\n");
        }
        INDENT(+1);
        OUT("opt_mname, buf_ptr, size);\n");
        INDENT(-1);
        break;

    case EC_XER_DECIMAL:
        OUT("/* Decimal REAL decoding per ENCODING-CONTROL */\n");
        OUT("return %s_decode_xer_decimal(opt_codec_ctx, td, sptr, opt_mname, buf_ptr, size);\n",
            base_type);
        break;

    default:
        OUT("/* Default: auto-detecting hex/Base64 decoder */\n");
        OUT("return OCTET_STRING_decode_xer_auto(opt_codec_ctx, td, sptr,\n");
        INDENT(+1);
        OUT("opt_mname, buf_ptr, size);\n");
        INDENT(-1);
        break;
    }
    
    INDENT(-1);
    OUT("}\n");
    OUT("\n");
    
    return 1;
}

static int
emit_custom_jer_encoder(arg_t *arg, asn1p_expr_t *expr) {
    const char *type_name;

    if(!type_needs_custom_jer_encoder(arg, expr))
        return 0;

    type_name = MKID(expr);
    OUT("\n");
    OUT("/* Custom JER encoder per ENCODING-CONTROL directive */\n");
    OUT("static asn_enc_rval_t\n");
    OUT("%s_encode_jer(const asn_TYPE_descriptor_t *td,\n", type_name);
    INDENT(+1);
    OUT("const asn_jer_constraints_t *constraints, const void *sptr,\n");
    OUT("int ilevel, enum jer_encoder_flags_e flags,\n");
    OUT("asn_app_consume_bytes_f *cb, void *app_key) {\n");
    INDENT(-1);
    INDENT(+1);
    OUT("(void)constraints;\n");
    OUT("return OCTET_STRING_encode_jer_base64(td, 0, sptr, ilevel, flags, cb, app_key);\n");
    INDENT(-1);
    OUT("}\n");
    OUT("\n");
    return 1;
}

static int
emit_custom_jer_decoder(arg_t *arg, asn1p_expr_t *expr) {
    const char *type_name;

    if(!type_needs_custom_jer_encoder(arg, expr))
        return 0;

    type_name = MKID(expr);
    OUT("/* Custom JER decoder per ENCODING-CONTROL directive */\n");
    OUT("static asn_dec_rval_t\n");
    OUT("%s_decode_jer(const asn_codec_ctx_t *opt_codec_ctx,\n", type_name);
    INDENT(+1);
    OUT("const asn_TYPE_descriptor_t *td,\n");
    OUT("const asn_jer_constraints_t *constraints, void **sptr,\n");
    OUT("const void *buf_ptr, size_t size) {\n");
    INDENT(-1);
    INDENT(+1);
    OUT("(void)constraints;\n");
    OUT("return OCTET_STRING_decode_jer_base64(opt_codec_ctx, td, 0, sptr, buf_ptr, size);\n");
    INDENT(-1);
    OUT("}\n");
    OUT("\n");
    return 1;
}

/*
 * Generate custom operation structure for types with ENCODING-CONTROL directives
 */
static int
emit_custom_operation_structure(arg_t *arg, asn1p_expr_t *expr) {
    int custom_xer = type_needs_custom_xer_encoder(arg, expr);
    int custom_jer = type_needs_custom_jer_encoder(arg, expr);
    if(!custom_xer && !custom_jer) {
        return 0;
    }
    
    const char *type_name = MKID(expr);
    const char *base_type = c_name(arg).type.base_name;
    
    OUT("/*\n");
    OUT(" * Custom operation structure per ENCODING-CONTROL directive:\n");
    OUT(" * Format: %s\n", encoding_type_description(expr->encoding_control.encoding_type));
    if(expr->encoding_control.encoding_reference) {
        OUT(" * Reference: %s\n", expr->encoding_control.encoding_reference);
    }
    OUT(" */\n");
    
    if(HIDE_INNER_DEFS) OUT("static ");
    OUT("asn_TYPE_operation_t asn_OP_%s", type_name);
    if(HIDE_INNER_DEFS) OUT("_%d", expr->_type_unique_index);
    OUT(" = {\n");
    INDENT(+1);
    
    /* Use OCTET_STRING base operations except for XER */
    OUT(".kind = ASN_KIND_PRIMITIVE,\n");
    OUT("%s_free,\n", base_type);
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_PRINT_SUPPORT)\n");
    if(arg->flags & A1C_GEN_PRINT) {
        OUT("%s_print,\n", base_type);
    } else {
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_PRINT_SUPPORT) */\n");
    
    OUT("%s_compare,\n", base_type);
    OUT("%s_copy,\n", base_type);
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_BER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_BER) {
        OUT("%s_decode_ber,\n", base_type);
        OUT("%s_encode_der,\n", base_type);
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_BER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_XER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_XER) {
        if(custom_xer) {
            OUT("%s_decode_xer,  /* Custom per ENCODING-CONTROL */\n", type_name);
            OUT("%s_encode_xer,  /* Custom per ENCODING-CONTROL */\n", type_name);
        } else {
            if(strcmp(base_type, "OCTET_STRING") == 0) {
                OUT("%s_decode_xer_hex,\n", base_type);
            } else {
                OUT("%s_decode_xer,\n", base_type);
            }
            OUT("%s_encode_xer,\n", base_type);
        }
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_XER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_JER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_JER) {
        if(custom_jer) {
            OUT("%s_decode_jer,  /* Custom per ENCODING-CONTROL */\n", type_name);
            OUT("%s_encode_jer,  /* Custom per ENCODING-CONTROL */\n", type_name);
        } else {
            if(strcmp(base_type, "OCTET_STRING") == 0) {
                OUT("%s_decode_jer_hex,\n", base_type);
            } else {
                OUT("%s_decode_jer,\n", base_type);
            }
            OUT("%s_encode_jer,\n", base_type);
        }
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_OER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_OER) {
        OUT("%s_decode_oer,\n", base_type);
        OUT("%s_encode_oer,\n", base_type);
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_UPER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_UPER) {
        OUT("%s_decode_uper,\n", base_type);
        OUT("%s_encode_uper,\n", base_type);
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_APER_SUPPORT)\n");
    if(arg->flags & A1C_GEN_APER) {
        OUT("%s_decode_aper,\n", base_type);
        OUT("%s_encode_aper,\n", base_type);
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_APER_SUPPORT) */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_RFILL_SUPPORT)\n");
    OUT("%s_random_fill,\n", base_type);
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_RFILL_SUPPORT) */\n");
    
    OUT("0,\t/* No outmost tag fetcher */\n");
    
    OUT_NOINDENT("#if !defined(ASN_DISABLE_CBOR_SUPPORT)\n");
    if(arg->flags & A1C_GEN_CBOR) {
        OUT("%s_decode_cbor,\n", base_type);
        OUT("%s_encode_cbor,\n", base_type);
    } else {
        OUT("0,\n");
        OUT("0,\n");
    }
    OUT_NOINDENT("#else\n");
    OUT("0,\n");
    OUT("0,\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_CBOR_SUPPORT) */\n");
    
    INDENT(-1);
    OUT("};\n");
    OUT("\n");
    
    return 1;
}

static asn1c_integer_t
PER_FROM_alphabet_characters(asn1cnst_range_t *range) {
	asn1c_integer_t numchars = 0;
	if(range->el_count) {
		int i;
		for(i = 0; i < range->el_count; i++)
			numchars
			+= PER_FROM_alphabet_characters(range->elements[i]);
	} else {
		assert(range->left.type == ARE_VALUE);
		assert(range->right.type == ARE_VALUE);
		numchars = 1 + (range->right.value - range->left.value);
	}
	return numchars;
}

static void
emit_single_member_OER_constraint_comment(arg_t *arg, asn1cnst_range_t *range, char *type) {

	/*
	 * Print some courtesy debug information.
	 */
    if(range
       && (range->left.type == ARE_VALUE || range->right.type == ARE_VALUE)) {
        OUT("\t/* ");
		if(type) OUT("(%s", type);
		OUT("(");
		if(range->left.type == ARE_VALUE)
			OUT("%s", asn1p_itoa(range->left.value));
		else
			OUT("MIN");
		OUT("..");
		if(range->right.type == ARE_VALUE)
			OUT("%s", asn1p_itoa(range->right.value));
		else
			OUT("MAX");
		if(range->extensible) OUT(",...");
		if(type) OUT(")");
		OUT(") */");
	}
}

static int
emit_single_member_OER_constraint_value(arg_t *arg, asn1cnst_range_t *range) {
    if(!range) {
        /* oer_support.h: asn_oer_constraint_s */
        OUT("{ 0, 0 }");
        return 0;
    }

	if(range->incompatible || range->not_OER_visible) {
		OUT("{ 0, 0 }");
    } else if(expr_get_type(arg, arg->expr) == ASN_BASIC_REAL) {
        if(range->narrowing == NARROW_FLOAT32) {
            OUT("{ sizeof(float), 0 }");
        } else if(range->narrowing == NARROW_DOUBLE64) {
            OUT("{ sizeof(double), 0 }");
        } else {
            OUT("{ 0, 0 }");
        }
    } else if(range->left.type == ARE_VALUE && range->left.value >= 0
              && range->right.type == ARE_MAX) {
        OUT("{ 0, 1 }");
	} else if(range->left.type == ARE_VALUE &&
            range->right.type == ARE_VALUE) {
        asn1c_integer_t lb = range->left.value;
        asn1c_integer_t ub = range->right.value;
        unsigned width = 0;
        unsigned positive = 0;


        if(lb >= 0) {
            /* X.969 08/2015 10.2(a) */
            if(ub <= 255) {
                width = 1;
            } else if(ub <= 65535) {
                width = 2;
            } else if((unsigned long long)ub <= 4294967295UL) {
                width = 4;
            } else if((unsigned long long)ub <= 18446744073709551615ULL) {
                width = 8;
            }
            positive = 1;
        } else {
            positive = 0;
            /* X.969 08/2015 10.2(b) - no lower bound or negative lower bound */
            if(lb >= -128 && ub <= 127) {
                width = 1;
            } else if(lb >= -32768 && ub <= 32767) {
                width = 2;
            } else if(lb >= -2147483648L && ub <= 2147483647L) {
                width = 4;
            } else if(lb >= (-9223372036854775807LL-1)
                      && ub <= 9223372036854775807LL) {
                width = 8;
            }
        }
        OUT("{ %u, %u }", width, positive);
    } else {
        OUT("{ 0, 0 }");
    }

    return 0;
}

static int
emit_single_member_OER_constraint_size(arg_t *arg, asn1cnst_range_t *range) {
    if(!range) {
        /* oer_support.h: asn_oer_constraint_s */
		OUT("-1");
		return 0;
    }

    if(range->incompatible || range->not_OER_visible) {
        OUT("-1");
    } else {
        if(range->left.type == ARE_VALUE && range->right.type == ARE_VALUE
           && range->left.value == range->right.value
           && range->left.value >= 0) {
            OUT("%s", asn1p_itoa(range->left.value));
        } else {
            OUT("-1");
        }
    }

	return 0;
}

static int
asn1c_per_range_needs_generic_size_fallback(asn1cnst_range_t *range) {
    if(!range) return 1;
    if(range->incompatible || range->not_PER_visible) return 1;

    /*
     * emit_single_member_PER_constraint() emits APC_CONSTRAINED only when
     * both bounds are concrete ARE_VALUE entries.  When the left bound is
     * ARE_VALUE but the right bound is not, it emits APC_SEMI_CONSTRAINED.
     * Any other combination yields APC_UNCONSTRAINED, so try the generic
     * SIZE range as a fallback.
     */
    if(range->left.type != ARE_VALUE)
        return 1;

    return 0;
}

static int
asn1c_per_bound_fits_legacy_literal(asn1c_integer_t value) {
#ifdef HAVE_128_BIT_INT
    if(value < 0) {
        const asn1c_integer_t min = -(asn1c_integer_t)INTMAX_MAX - 1;
        return value >= min;
    } else {
        return value <= (asn1c_integer_t)UINTMAX_MAX;
    }
#else
    return 1;
#endif
}

static int
constraint_is_component_relation_only(const asn1p_constraint_t *constraint) {
	unsigned int i;

	if(!constraint) return 0;
	if(constraint->type == ACT_CA_CRC) return 1;
	if(constraint->type != ACT_CA_SET || constraint->el_count == 0) return 0;

	for(i = 0; i < constraint->el_count; i++) {
		if(!constraint_is_component_relation_only(constraint->elements[i]))
			return 0;
	}

	return 1;
}

/*
 * Purpose: Calculate PER range_bits and effective_bits for a concrete range.
 * Original source: mr-j0nes, PR #612; extracted from the PER constraint emitter.
 * Version/date: 1.0, 2026-11-17.
 * Inputs: range must be non-NULL with ARE_VALUE endpoints; alphabetsize is
 *         nonzero for a permitted-alphabet constraint; rbits receives
 *         range_bits and ebits receives effective_bits; both must be non-NULL.
 * Returns: No value; writes the calculated PER widths to the output pointers.
 * Exceptions: None; callers ensure the documented range and pointer inputs.
 * Responsible party: asn1c maintainers.
 * History: Isolates X.691 width rules while retaining the original arithmetic.
 * Example: A 0..65535 value range yields range_bits=16 and effective_bits=16.
 */
static void
calculate_single_member_PER_widths(asn1cnst_range_t *range, int alphabetsize,
                                   size_t *rbits, ssize_t *ebits) {
	if(alphabetsize) {
		/* X.691: 27.5.2 */
		asn1c_integer_t n = PER_FROM_alphabet_characters(range);
		*rbits = (n > 0)
			? asn1p_unsigned_bit_length((asn1c_uinteger_t)(n - 1))
			: 0;
	} else if(range->empty_constraint) {
		*rbits = 0;
	} else {
		/* The unsigned span handles the full signed range without overflow. */
		*rbits = asn1p_range_bit_length(range->left.value,
		                               range->right.value);
	}

	if(alphabetsize) {
		*ebits = (ssize_t)*rbits;
	} else if(*rbits > 16 || range->right.value >= 65536) {
		/* X.691, #10.9.4.1 */
		*ebits = -1;
	} else {
		*ebits = (ssize_t)*rbits;
	}
}

/*
 * Purpose: Emit the source range as a courtesy PER constraint comment.
 * Original source: Existing asn1c PER constraint emitter; extracted in 2026.
 * Version/date: 1.0, 2026-11-17.
 * Inputs: arg is the active output context; range is the constraint; type is
 *         an optional constraint label, or NULL when no label is needed.
 * Returns: No value; appends the same comment bytes previously emitted inline.
 * Exceptions: None; arg must be valid and range must be non-NULL.
 * Responsible party: asn1c maintainers.
 * History: Extracts the pcmt output block without changing formatting.
 * Example: A labeled SIZE range emits a comment such as (SIZE(1..5)).
 */
static void
emit_single_member_PER_range_comment(arg_t *arg, asn1cnst_range_t *range,
                                     const char *type) {
	if(range->left.type == ARE_VALUE || range->right.type == ARE_VALUE) {
		OUT("\t/* ");
		if(type) OUT("(%s", type);
		OUT("(");
		if(range->left.type == ARE_VALUE)
			OUT("%s", asn1p_itoa(range->left.value));
		else
			OUT("MIN");
		OUT("..");
		if(range->right.type == ARE_VALUE)
			OUT("%s", asn1p_itoa(range->right.value));
		else
			OUT("MAX");
		if(range->extensible) OUT(",...");
		if(type) OUT(")");
		OUT(") */");
	}
}

/*
 * Purpose: Emit one PER constraint record for an ASN.1 range.
 * Original source: Existing asn1c C backend; PER width logic by mr-j0nes, PR #612.
 * Version/date: 2.0, 2026-11-17.
 * Inputs: arg is the valid output context; range is the PER constraint or
 *         NULL; alphabetsize selects permitted-alphabet handling; type is an
 *         optional label.
 * Returns: Zero after emission; current unsupported ranges use unconstrained
 *          output while preserving any range comment.
 * Exceptions: None; output errors follow the compiler's normal output path.
 * Responsible party: asn1c maintainers.
 * History: Width and courtesy-comment logic are delegated to static helpers.
 * Example: Emits APC_CONSTRAINED for a concrete INTEGER value range.
 */
static int
emit_single_member_PER_constraint(arg_t *arg, asn1cnst_range_t *range, int alphabetsize, const char *type) {
    if(!range || range->incompatible || range->not_PER_visible) {
        OUT("{ APC_UNCONSTRAINED,\t-1, -1,  0,  0 }");
		return 0;
    }

    if(expr_get_type(arg, arg->expr) == ASN_BASIC_REAL) {
        /* Unsupported */
        OUT("{ APC_UNCONSTRAINED,\t-1, -1,  0,  0 }");
        return 0;
    }

    if((range->left.type == ARE_VALUE
        && !asn1c_per_bound_fits_legacy_literal(range->left.value))
       || (range->right.type == ARE_VALUE
           && !asn1c_per_bound_fits_legacy_literal(range->right.value))) {
        OUT("{ APC_UNCONSTRAINED,\t-1, -1,  0,  0 }");
        goto pcmt;
    }

    if(range->left.type == ARE_VALUE) {
		if(range->right.type == ARE_VALUE) {
			size_t rbits;	/* Value range bits */
			ssize_t ebits;	/* Value effective range bits */
			calculate_single_member_PER_widths(range, alphabetsize,
			                                   &rbits, &ebits);

			OUT("{ APC_CONSTRAINED%s,%s% d, % d, ",
				range->extensible
					? " | APC_EXTENSIBLE" : "",
				range->extensible ? " " : "\t", (int)rbits, (int)ebits);

			if(alphabetsize) {
				asn1c_integer_t lv = range->left.value;
				asn1c_integer_t rv = range->right.value;
				int gcmt = 0;
				if(lv > 0x7fffffff) { lv = 0x7fffffff; gcmt++; }
				if(rv > 0x7fffffff) { rv = 0x7fffffff; gcmt++; }
				if(gcmt) {
					OINTS(lv); OUT(", "); OINTS(rv); OUT(" }");
					goto pcmt;
				}
			}
		} else {
			if(range->extensible) {
				OUT("{ APC_SEMI_CONSTRAINED | APC_EXTENSIBLE, "
					"-1, -1, ");
			} else {
				OUT("{ APC_SEMI_CONSTRAINED,\t-1, -1, ");
			}
		}
		OINTS(range->left.value); OUT(", ");
		OINTS(range->right.value); OUT(" }");
	} else {
		OUT("{ APC_UNCONSTRAINED,\t-1, -1,  0,  0 }");
	}

  pcmt:
	emit_single_member_PER_range_comment(arg, range, type);

	return 0;
}

static int
emit_single_member_JER_constraint_size(arg_t *arg, asn1cnst_range_t *range) {
    if(!range) {
        /* jer_support.h: asn_jer_constraint_s */
		OUT("-1");
		return 0;
    }

    if(range->incompatible || range->not_JER_visible) {
        OUT("-1");
    } else {
        if(range->left.type == ARE_VALUE && range->right.type == ARE_VALUE
           && range->left.value == range->right.value
           && range->left.value >= 0) {
            OUT("%s", asn1p_itoa(range->left.value));
        } else {
            OUT("-1");
        }
    }

	return 0;
}

/*
 * Purpose: Decide whether a member OER constraints table is generated.
 * Original source: asn1c C backend member-table emitter.
 * Version/date: 2026-10-23.
 * Parameters: expr is the member; etype is its resolved ASN.1 type.
 * Returns: Nonzero when the OER constraint emitter generates a table.
 * Exceptions: None; the caller supplies a valid expression and resolved type.
 * Responsible party: asn1c maintainers.
 * History: Shared the eligibility rule between table and pointer emission.
 * Example: A constrained CHOICE has an OER constraints table.
 */
static int
member_has_oer_constraints(asn1p_expr_t *expr, asn1p_expr_type_e etype) {
	/* Match the types for which emit_member_OER_constraints emits a table. */
	return expr->combined_constraints || etype == ASN_BASIC_ENUMERATED
		|| etype == ASN_CONSTR_CHOICE;
}

/*
 * Purpose: Determine whether a member PER constraints table is generated.
 * Original source: asn1c C backend member-table emitter.
 * Version/date: 2026-10-23.
 * Parameters: expr is the member; etype is its resolved ASN.1 type.
 * Returns: Nonzero when emit_member_PER_constraints emits a table.
 * Exceptions: None; the caller supplies a valid expression and resolved type.
 * Responsible party: asn1c maintainers.
 * History: Centralized the table predicate for definitions and references.
 * Example: A constrained INTEGER reference needs a table only when combined.
 */
static int
member_has_per_constraints(asn1p_expr_t *expr, asn1p_expr_type_e etype) {
	return member_has_oer_constraints(expr, etype)
		|| (etype & ASN_STRING_KM_MASK)
		|| etype == ASN_BASIC_UTCTime
		|| etype == ASN_BASIC_GeneralizedTime;
}

/*
 * Purpose: Emit the canonical NumericString PER character maps for a type
 *          whose effective alphabet is the unconstrained built-in alphabet.
 * Original source: ITU-T X.691 (02/2021), clauses 30.5.2 and 30.5.4.
 * Version/date: 2026-11-01.
 * Parameters: arg is the output context; expr names the type; suffix_index
 *             makes the generated functions unique in their translation unit.
 * Returns: Nothing; output errors follow the existing generator path.
 * Exceptions: None; invalid characters and codes yield -1 at runtime.
 * Responsible party: asn1c maintainers.
 * History: Added for issue #595 so aliases retain NumericString's map.
 * Example: Space maps to zero, while digit '0' maps to one.
 */
static void
emit_builtin_numeric_per_map(arg_t *arg, asn1p_expr_t *expr,
                             int suffix_index) {
	OUT("/** Purpose: Map one NumericString character to its PER code.\n");
	OUT(" * Original source: ITU-T X.691 (02/2021), clause 30.5.4.\n");
	OUT(" * Version/date: 2026-11-01. Parameter: value is a character code.\n");
	OUT(" * Returns: code, or -1 for invalid input. Exceptions: none.\n");
	OUT(" * Author: asn1c maintainers. History: issue #595 alias map.\n");
	OUT(" * Example: '0' maps to 1, while space maps to 0.\n");
	OUT(" */\n");
	OUT("static int asn_PER_NUM_%s_%d_v2c(unsigned int value) {\n",
	    MKID(expr), suffix_index);
	OUT("\tif(value == 0x20) return 0;\n");
	OUT("\tif(value >= 0x30 && value <= 0x39) return (int)value - 0x2f;\n");
	OUT("\treturn -1;\n");
	OUT("}\n");
	OUT("/** Purpose: Map one NumericString PER code to its character.\n");
	OUT(" * Original source: ITU-T X.691 (02/2021), clause 30.5.4.\n");
	OUT(" * Version/date: 2026-11-01. Parameter: code is a four-bit symbol.\n");
	OUT(" * Returns: character, or -1 for invalid input. Exceptions: none.\n");
	OUT(" * Author: asn1c maintainers. History: issue #595 alias map.\n");
	OUT(" * Example: code 1 maps to '0', while code 0 maps to space.\n");
	OUT(" */\n");
	OUT("static int asn_PER_NUM_%s_%d_c2v(unsigned int code) {\n",
	    MKID(expr), suffix_index);
	OUT("\tif(code == 0) return 0x20;\n");
	OUT("\tif(code <= 10) return (int)code + 0x2f;\n");
	OUT("\treturn -1;\n");
	OUT("}\n");
}

/*
 * Purpose: Generate member-specific OER constraint metadata.
 * Original source: asn1c C backend member-table emitter.
 * Version/date: 2026-10-23.
 * Parameters: arg is the generation context; expr is the member; pfx is its name prefix.
 * Returns: Zero on success; -1 if range generation fails.
 * Exceptions: None; errors use the existing generation return path.
 * Responsible party: asn1c maintainers.
 * History: Uses the shared OER table eligibility predicate.
 * Example: Generate an OER size constraint for a constrained OCTET STRING member.
 */
static int
emit_member_OER_constraints(arg_t *arg, asn1p_expr_t *expr, const char *pfx,
                            int suffix_index) {
    int save_target = arg->target->target;
    asn1cnst_range_t *range;
	asn1p_expr_type_e etype;

    etype = expr_get_type(arg, expr);

	if((arg->flags & A1C_GEN_OER)
	   && member_has_oer_constraints(expr, etype)) {
        /* Fall through */
    } else {
        return 0;
    }

    /* Generate extern declaration for potentially shared constraint functions */
    const char *ident = MKID(expr);
    int needs_extern_decl = expr->_type_referenced;
    
    /* Also generate extern declaration for generic type-based constraint names that could collide across files */
    if (!needs_extern_decl && ident && pfx && 
        strcmp(pfx, "memb") == 0 && /* Only for member constraints */
        (strstr(ident, "OCTET_STRING_SIZE_") || strstr(ident, "BIT_STRING_SIZE_"))) {
        needs_extern_decl = 1;
    }
    
    if(needs_extern_decl) {
        REDIR(OT_FUNC_DECLS);
        OUT("extern asn_oer_constraints_t "
            "asn_OER_%s_%s_constr_%d;\n",
			pfx, MKID(expr), suffix_index);
    }

    REDIR(OT_CTDEFS);

    OUT("#if !defined(ASN_DISABLE_OER_SUPPORT)\n");
    if(!(expr->_type_referenced)) {
        /* 
         * Make constraint functions non-static if they use type-based names
         * that could be shared across multiple generated files to avoid
         * undefined reference errors in complex specs with circular dependencies.
         */
        int make_non_static = 0;
        
        /* Check if this is a generic type-based constraint name that could collide (only for member constraints) */
        if (ident && pfx && strcmp(pfx, "memb") == 0 && 
            (strstr(ident, "OCTET_STRING_SIZE_") || strstr(ident, "BIT_STRING_SIZE_"))) {
            make_non_static = 1;
        }
        
        if (!make_non_static) {
            OUT("static ");
        }
    }
    OUT("asn_oer_constraints_t "
        "asn_OER_%s_%s_constr_%d CC_NOTUSED = {\n",
		pfx, MKID(expr), suffix_index);

    INDENT(+1);

    /* .value{.width,.positive} */
    range = asn1constraint_compute_OER_range(expr->Identifier, etype,
                                             expr->combined_constraints,
                                             ACT_EL_RANGE, 0, 0, 0);
    if(emit_single_member_OER_constraint_value(arg, range)) {
        return -1;
    }
    emit_single_member_OER_constraint_comment(arg, range, 0);
    asn1constraint_range_free(range);

	OUT(",\n");

    /* .size */
    range = asn1constraint_compute_OER_range(expr->Identifier, etype,
                                             expr->combined_constraints,
                                             ACT_CT_SIZE, 0, 0, 0);
    if(emit_single_member_OER_constraint_size(arg, range)) {
        return -1;
    }
    emit_single_member_OER_constraint_comment(arg, range, "SIZE");
    asn1constraint_range_free(range);

    INDENT(-1);

    OUT("};\n");
    OUT("#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */\n");

    REDIR(save_target);

    return 0;
}

/*
 * Purpose: Emit the effective PER size constraint for one generated member.
 * Original source: asn1c C backend PER constraint emitter.
 * Version/date: 2026-12-09.
 * Parameters: arg is the output context; expr is the member; etype is its
 *             resolved ASN.1 type.
 * Returns: Zero on success, or -1 if constraint emission fails.
 * Exceptions: None; failures use the compiler's return path.
 * Responsible party: asn1c maintainers.
 * History: Extracted for #595; the generic SIZE fallback became opt-in for #636.
 * Example: UTF8String (SIZE(1..24)) gets an unconstrained PER length by default.
 */
static int
emit_member_PER_size_constraints(arg_t *arg, asn1p_expr_t *expr,
                                 asn1p_expr_type_e etype) {
	asn1cnst_range_t *range;

	range = asn1constraint_compute_PER_range(expr->Identifier, etype,
			expr->combined_constraints, ACT_CT_SIZE, 0, 0,
			CPR_ignore_extension_additions);

	if(constraint_is_component_relation_only(expr->constraints)) {
		asn1p_expr_t *terminal =
			asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
		if(terminal && terminal != expr && terminal->combined_constraints) {
			asn1cnst_range_t *type_range =
				asn1constraint_compute_PER_range(
					terminal->Identifier, expr_get_type(arg, terminal),
					terminal->combined_constraints, ACT_CT_SIZE,
					0, 0, CPR_ignore_extension_additions);
			if(range && type_range) {
				range->extensible |= type_range->extensible;
			}
			if(type_range) asn1constraint_range_free(type_range);
		}
	}

	/*
	 * X.691 (2021) 10.3.7 and 30.6 keep SIZE out of the PER wire layout
	 * for restricted strings without a known multiplier. The fixer already
	 * marks these ranges invisible. The explicit legacy option restores
	 * the v1.5.3 fallback for peers that use its wire layout.
	 */
	if((arg->flags & A1C_LEGACY_PER_STRING_SIZE)
	&& (etype & ASN_STRING_MASK)
	&& expr->combined_constraints
	&& asn1c_per_range_needs_generic_size_fallback(range)) {
		asn1cnst_range_t *generic_range =
			asn1constraint_compute_constraint_range(
				expr->Identifier, etype, expr->combined_constraints,
				ACT_CT_SIZE, 0, 0, 0);

		if(generic_range
		&& !generic_range->incompatible
		&& !generic_range->empty_constraint
		&& !(generic_range->left.type == ARE_MIN
			&& generic_range->right.type == ARE_MAX)) {
			/*
			 * Reproduce the legacy layout even when the abstract SIZE
			 * range is marked invisible to standard PER.
			 */
			generic_range->not_PER_visible = 0;

			if(range) asn1constraint_range_free(range);
			range = generic_range;
		} else {
			if(generic_range) asn1constraint_range_free(generic_range);
		}
	}

	if((etype == ASN_BASIC_UTCTime
	    || etype == ASN_BASIC_GeneralizedTime)
	   && !expr->combined_constraints) {
		/* Match the built-in time descriptors' unrestricted size rule. */
		OUT("{ APC_SEMI_CONSTRAINED, -1, -1, 0, 0 }");
	} else if(emit_single_member_PER_constraint(arg, range, 0, "SIZE")) {
		asn1constraint_range_free(range);
		return -1;
	}
	asn1constraint_range_free(range);
	OUT(",\n");
	return 0;
}

/*
 * Purpose: Emit PER character conversion callbacks for a generated member.
 * Original source: asn1c C backend PER constraint emitter.
 * Version/date: 2026-11-01.
 * Parameters: arg is the output context; expr is the member; etype is its
 *             resolved type; suffix_index selects unique callback names;
 *             builtin_numeric_map selects the canonical NumericString map.
 * Returns: Nothing; output errors use the existing generator path.
 * Exceptions: None.
 * Responsible party: asn1c maintainers.
 * History: Extracted during issue #595 to bound callable-unit size.
 * Example: A plain NumericString alias receives both map callbacks.
 */
static void
emit_member_PER_map_callbacks(arg_t *arg, asn1p_expr_t *expr,
                              asn1p_expr_type_e etype, int suffix_index,
                              int builtin_numeric_map) {
	if((etype & ASN_STRING_KM_MASK) && (expr->_mark & TM_PERFROMCT)) {
		int old_target = arg->target->target;
		REDIR(OT_CODE);

		OUT("static int asn_PER_MAP_%s_%d_v2c(unsigned int value) {\n",
			MKID(expr), suffix_index);
		OUT("\tif(value >= sizeof(permitted_alphabet_table_%d)/"
			"sizeof(permitted_alphabet_table_%d[0]))\n",
			suffix_index,
			suffix_index);
		OUT("\t\treturn -1;\n");
		OUT("\treturn permitted_alphabet_table_%d[value] - 1;\n",
			suffix_index);
		OUT("}\n");

		OUT("static int asn_PER_MAP_%s_%d_c2v(unsigned int code) {\n",
			MKID(expr), suffix_index);
		OUT("\tif(code >= sizeof(permitted_alphabet_code2value_%d)/"
			"sizeof(permitted_alphabet_code2value_%d[0]))\n",
			suffix_index,
			suffix_index);
		OUT("\t\treturn -1;\n");
		OUT("\treturn permitted_alphabet_code2value_%d[code];\n",
			suffix_index);
		OUT("}\n");

		REDIR(old_target);

		OUT("asn_PER_MAP_%s_%d_v2c,\t/* Value to PER code map */\n",
			MKID(expr), suffix_index);
		OUT("asn_PER_MAP_%s_%d_c2v\t/* PER code to value map */\n",
			MKID(expr), suffix_index);
	} else if(builtin_numeric_map) {
		OUT("asn_PER_NUM_%s_%d_v2c,\t/* NumericString value map */\n",
		    MKID(expr), suffix_index);
		OUT("asn_PER_NUM_%s_%d_c2v\t/* NumericString code map */\n",
		    MKID(expr), suffix_index);
	} else if(etype & ASN_STRING_KM_MASK) {
		DEBUG("No PER value map necessary for %s", MKID(expr));
		OUT("0, 0\t/* No PER character map necessary */\n");
	} else {
		OUT("0, 0\t/* No PER value map */\n");
	}
}

/*
 * Purpose: Emit the effective PER value or alphabet constraint.
 * Original source: asn1c C backend PER constraint emitter.
 * Version/date: 2026-11-01.
 * Parameters: arg is the output context; expr is the member; etype is its
 *             resolved ASN.1 type.
 * Returns: Zero on success, or -1 if constraint emission fails.
 * Exceptions: None; failures use the compiler's return path.
 * Responsible party: asn1c maintainers.
 * History: Extracted during issue #595 to bound complexity and unit size.
 * Example: A UTCTime alias uses VisibleString's seven-bit alphabet.
 */
static int
emit_member_PER_value_constraints(arg_t *arg, asn1p_expr_t *expr,
                                  asn1p_expr_type_e etype) {
	asn1cnst_range_t *range;

	/*
	 * ENUMERATED and CHOICE are special.
	 */
	if(etype == ASN_BASIC_ENUMERATED
	|| etype == ASN_CONSTR_CHOICE) {
		asn1cnst_range_t tmprng;
		asn1p_expr_t *v;
		int extensible = 0;
		int eidx = -1;

		expr = asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
		assert(expr);

		TQ_FOR(v, &(expr->members), next) {
			if(v->expr_type == A1TC_EXTENSIBLE) {
				extensible++;
				break;
			}
			eidx++;
		}

		memset(&tmprng, 0, sizeof (tmprng));
		tmprng.extensible = extensible;
		if(eidx < 0) tmprng.empty_constraint = 1;
		tmprng.left.type = ARE_VALUE;
		tmprng.left.value = 0;
		tmprng.right.type = ARE_VALUE;
		tmprng.right.value = eidx < 0 ? 0 : eidx;
		if(emit_single_member_PER_constraint(arg, &tmprng, 0, 0))
			return -1;
	} else if(etype == ASN_BASIC_UTCTime
	          || etype == ASN_BASIC_GeneralizedTime) {
		/* X.691 10.6.5 uses the VisibleString alphabet for time values. */
		OUT("{ APC_CONSTRAINED, 7, 7, 32, 126 }"
		    " /* VisibleString alphabet */");
	} else if(etype & ASN_STRING_KM_MASK) {
		range = asn1constraint_compute_PER_range(expr->Identifier, etype,
				expr->combined_constraints, ACT_CT_FROM,
				0, 0, CPR_ignore_extension_additions);
		DEBUG("Emitting FROM constraint for %s", expr->Identifier);

		if((range->left.type == ARE_MIN && range->right.type == ARE_MAX)
		|| range->not_PER_visible) {
			switch(etype) {
			case ASN_STRING_BMPString:
				range->left.type = ARE_VALUE;
				range->left.value = 0;
				range->right.type = ARE_VALUE;
				range->right.value = 65535;
				range->not_PER_visible = 0;
				range->extensible = 0;
				break;
			case ASN_STRING_UniversalString:
				OUT("{ APC_CONSTRAINED,\t32, 32,"
					" 0, 2147483647 }"
					" /* special case 1 */\n");
				goto avoid;
			default:
				break;
			}
		}
		if(emit_single_member_PER_constraint(arg, range, 1, 0))
			return -1;
		avoid:
		asn1constraint_range_free(range);
	} else {
		range = asn1constraint_compute_PER_range(expr->Identifier, etype,
				expr->combined_constraints, ACT_EL_RANGE,
				0, 0, CPR_ignore_extension_additions);
		/*
		 * Component-relation constraints may flatten away the extension
		 * marker from the governed type.  The base type's extensibility is
		 * still PER-visible and must be retained in the member constraint.
		 */
		if(constraint_is_component_relation_only(expr->constraints)) {
			asn1p_expr_t *terminal =
				asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
			if(terminal && terminal != expr
			&& terminal->combined_constraints) {
				asn1cnst_range_t *type_range =
					asn1constraint_compute_PER_range(
						terminal->Identifier, expr_get_type(arg, terminal),
						terminal->combined_constraints, ACT_EL_RANGE,
						0, 0, CPR_ignore_extension_additions);
				if(range && type_range) {
					range->extensible |= type_range->extensible;
				}
				if(type_range) asn1constraint_range_free(type_range);
			}
		}
		if(emit_single_member_PER_constraint(arg, range, 0, 0))
			return -1;
		asn1constraint_range_free(range);
	}
	OUT(",\n");
	return 0;
}

/*
 * Purpose: Generate member-specific PER constraint metadata.
 * Original source: asn1c C backend member-table emitter.
 * Version/date: 2026-10-23.
 * Parameters: arg is the generation context; expr is the member; pfx is its name prefix.
 * Returns: Zero on success; -1 if range generation fails.
 * Exceptions: None; errors use the existing generation return path.
 * Responsible party: asn1c maintainers.
 * History: Uses the shared PER table eligibility predicate.
 * Example: Generate a PER alphabet constraint for an IA5String member.
 */
static int
emit_member_PER_constraints(arg_t *arg, asn1p_expr_t *expr, const char *pfx,
                            int suffix_index) {
	int save_target = arg->target->target;
	asn1p_expr_type_e etype;
	int builtin_numeric_map;

	etype = expr_get_type(arg, expr);
	builtin_numeric_map = etype == ASN_STRING_NumericString
		&& pfx && strcmp(pfx, "type") == 0
		&& !(expr->_mark & TM_PERFROMCT);

	if((arg->flags & (A1C_GEN_UPER | A1C_GEN_APER))
	&& member_has_per_constraints(expr, etype)) {
		/* Fall through */
	} else {
		return 0;
	}

	/* Generate extern declaration for potentially shared constraint functions */
	const char *ident = MKID(expr);
	int needs_extern_decl = expr->_type_referenced;

	/* Also generate extern declaration for generic type-based constraint names that could collide across files */
	if (!needs_extern_decl && ident && pfx &&
	    strcmp(pfx, "memb") == 0 && /* Only for member constraints */
	    (strstr(ident, "OCTET_STRING_SIZE_") || strstr(ident, "BIT_STRING_SIZE_"))) {
		needs_extern_decl = 1;
	}

	if(needs_extern_decl) {
		REDIR(OT_FUNC_DECLS);

		OUT("extern asn_per_constraints_t "
			"asn_PER_%s_%s_constr_%d;\n",
			pfx, MKID(expr), suffix_index);
	}

	REDIR(OT_CTDEFS);

    OUT_NOINDENT("#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)\n");
	if(builtin_numeric_map) {
		/* Plain aliases have no generated FROM map to rank NumericString. */
		emit_builtin_numeric_per_map(arg, expr, suffix_index);
	}
	if(!(expr->_type_referenced)) {
		/*
		 * Make constraint functions non-static if they use type-based names
		 * that could be shared across multiple generated files to avoid
		 * undefined reference errors in complex specs with circular dependencies.
		 */
		const char *ident = MKID(expr);
		int make_non_static = 0;

		/* Check generic type-based names for collisions in member constraints. */
		if (ident && pfx && strcmp(pfx, "memb") == 0 &&
		    (strstr(ident, "OCTET_STRING_SIZE_") || strstr(ident, "BIT_STRING_SIZE_"))) {
			make_non_static = 1;
		}

		if (!make_non_static) {
			OUT("static ");
		}
	}
	OUT("asn_per_constraints_t "
		"asn_PER_%s_%s_constr_%d CC_NOTUSED = {\n",
		pfx, MKID(expr), suffix_index);

	INDENT(+1);

	if(emit_member_PER_value_constraints(arg, expr, etype)) return -1;

	if(emit_member_PER_size_constraints(arg, expr, etype)) return -1;

	emit_member_PER_map_callbacks(arg, expr, etype, suffix_index, builtin_numeric_map);

	INDENT(-1);

	OUT("};\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */\n");

	REDIR(save_target);

	return 0;
}

static int
emit_member_JER_constraints(arg_t *arg, asn1p_expr_t *expr, const char *pfx,
                            int suffix_index) {
    int save_target = arg->target->target;
    asn1cnst_range_t *range;
	asn1p_expr_type_e etype;

    etype = expr_get_type(arg, expr);

    if((arg->flags & A1C_GEN_JER)
       && (etype == ASN_BASIC_BIT_STRING
           || expr->encoding_control.encoding_type == EC_JER_NAME)) {
        /* Fall through */
    } else {
        return 0;
    }

    /* Generate extern declaration for potentially shared constraint functions */
    const char *ident = MKID(expr);
    int needs_extern_decl = expr->_type_referenced;
    
    /* Also generate extern declaration for generic type-based constraint names that could collide across files */
    if (!needs_extern_decl && ident && pfx && 
        strcmp(pfx, "memb") == 0 && /* Only for member constraints */
        strstr(ident, "BIT_STRING_SIZE_")) {
        needs_extern_decl = 1;
    }
    
    if(needs_extern_decl) {
        REDIR(OT_FUNC_DECLS);
        OUT("extern asn_jer_constraints_t "
            "asn_JER_%s_%s_constr_%d;\n",
			pfx, MKID(expr), suffix_index);
    }

    REDIR(OT_CTDEFS);

    OUT("#if !defined(ASN_DISABLE_JER_SUPPORT)\n");
    if(!(expr->_type_referenced)) {
        /* 
         * Make constraint functions non-static if they use type-based names
         * that could be shared across multiple generated files to avoid
         * undefined reference errors in complex specs with circular dependencies.
         */
        int make_non_static = 0;
        
        /* Check if this is a generic type-based constraint name that could collide (only for member constraints) */
        if (ident && pfx && strcmp(pfx, "memb") == 0 && 
            strstr(ident, "BIT_STRING_SIZE_")) {
            make_non_static = 1;
        }
        
        if (!make_non_static) {
            OUT("static ");
        }
    }
    OUT("asn_jer_constraints_t "
        "asn_JER_%s_%s_constr_%d CC_NOTUSED = {\n",
		pfx, MKID(expr), suffix_index);

    INDENT(+1);

    /* .size */
    range = asn1constraint_compute_JER_range(expr->Identifier, etype,
                                             expr->combined_constraints,
                                             ACT_CT_SIZE, 0, 0, 0);
    if(emit_single_member_JER_constraint_size(arg, range)) {
        return -1;
    }
    asn1constraint_range_free(range);
    OUT(",\n");
    if(expr->encoding_control.encoding_type == EC_JER_NAME
       && expr->encoding_control.replacement) {
        OUT("\"%s\",\n", expr->encoding_control.replacement);
    } else {
        OUT("0,\n");
    }
    OUT("0");

    INDENT(-1);

    OUT("};\n");
    OUT("#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */\n");

    REDIR(save_target);

    return 0;
}

static int
safe_string(const uint8_t *buf, int size) {
	const uint8_t *end = buf + size;
	for(; buf < end; buf++) {
		int ch = *buf;
		if((ch < 0x20 || ch > 0x7e) || ch == '"')
			return 0;
	}
	return 1;
}

static void
emit_default_string_value(arg_t *arg, asn1p_value_t *v) {

	OUT("static const uint8_t defv[] = ");
	assert(v->type == ATV_STRING);

	if(safe_string(v->value.string.buf, v->value.string.size)) {
		OUT("\"%s\";\n", v->value.string.buf);
	} else {
		uint8_t *b = v->value.string.buf;
		uint8_t *e = v->value.string.size + b;
		OUT("{ ");
		for(;b < e; b++)
			OUT("0x%02X, ", *b);
		OUT("0 };\n");
	}
}

static void
emit_default_bitstring_value(arg_t *arg, asn1p_value_t *v) {

	OUT("static const uint8_t defv[] = { ");
	assert(v->type == ATV_BITVECTOR);

	uint8_t *b = v->value.binary_vector.bits;
	for (int i = 0; i < (v->value.binary_vector.size_in_bits + 7)/8; i++, b++) {
		OUT("0x%02X", *b);
		if(i < (v->value.binary_vector.size_in_bits + 7)/8 - 1)
			OUT(", ");
	}
	OUT(" };\n");
}

/*
 * Purpose: format a REAL DEFAULT as a locale-independent C floating literal.
 * Original source: ASN.1 REAL values parsed into asn1p_value_t::v_double.
 * Version/date: 1.0, 2026-10-31.
 * Inputs: value is the parsed REAL; output and output_size select the buffer.
 * Returns: Zero on success; -1 for a formatting or buffer failure.
 * Errors: Non-finite values use C99 math macros; invalid buffers fail.
 * Responsible party: asn1c maintainers. History: added for REAL DEFAULTs.
 * Example: 0.5 is emitted as the valid C token "0.5" under any locale.
 */
static int
format_real_default(double value, char *output, size_t output_size) {
	char formatted[128];
	const struct lconv *locale;
	const char *decimal_point;
	size_t decimal_size;
	size_t source_pos = 0;
	size_t output_pos = 0;
	int formatted_size;

	if(!output || output_size == 0) return -1;
	if(isnan(value)) {
		formatted_size = snprintf(output, output_size, "NAN");
		return formatted_size >= 0 && (size_t)formatted_size < output_size ? 0 : -1;
	}
	if(isinf(value)) {
		const char *literal = signbit(value) ? "-INFINITY" : "INFINITY";
		formatted_size = snprintf(output, output_size, "%s", literal);
		return formatted_size >= 0 && (size_t)formatted_size < output_size ? 0 : -1;
	}

	formatted_size = snprintf(formatted, sizeof(formatted), "%.17g", value);
	if(formatted_size < 0 || (size_t)formatted_size >= sizeof(formatted)) return -1;
	locale = localeconv();
	decimal_point = locale ? locale->decimal_point : 0;
	if(!decimal_point || !decimal_point[0]) decimal_point = ".";
	decimal_size = strlen(decimal_point);
	while(source_pos < (size_t)formatted_size) {
		if(strncmp(formatted + source_pos, decimal_point, decimal_size) == 0) {
			if(output_pos + 1 >= output_size) return -1;
			output[output_pos++] = '.';
			source_pos += decimal_size;
		} else {
			if(output_pos + 1 >= output_size) return -1;
			output[output_pos++] = formatted[source_pos++];
		}
	}
	output[output_pos] = '\0';
	if(!strchr(output, '.') && !strchr(output, 'e') && !strchr(output, 'E')) {
		if(output_pos + 3 > output_size) return -1;
		output[output_pos++] = '.';
		output[output_pos++] = '0';
		output[output_pos] = '\0';
	}
	return 0;
}

/*
 * Purpose: emit compare and set callbacks for a primitive REAL DEFAULT.
 * Original source: the generated C DEFAULT callback contract.
 * Version/date: 1.0, 2026-10-31.
 * Inputs: arg and expr identify the member; out selects descriptor references.
 * Returns: One when callbacks are emitted, zero for an unsupported value.
 * Errors: Generated allocation/conversion failures return -1 at runtime.
 * Responsible party: asn1c maintainers. History: adds REAL callback support.
 * Example: REAL DEFAULT 0.5 gains callbacks for native and wide storage.
 */
static int
try_inline_real_default(arg_t *arg, asn1p_expr_t *expr, int out) {
	char literal[128];
	const char *ctype;
	int native_real;
	int save_target = arg->target->target;
	int type_index = expr->_type_unique_index;

	if(!expr->marker.default_value
	|| expr->marker.default_value->type != ATV_REAL
	|| format_real_default(expr->marker.default_value->value.v_double,
	                       literal, sizeof(literal))) return 0;
	ctype = asn1c_type_name(arg, expr, TNF_CTYPE);
	native_real = !(arg->flags & A1C_USE_WIDE_TYPES)
	              || asn1c_REAL_fits(arg, expr) != RL_NOTFIT;
	if(!out) {
		if(C99_MODE) OUT(".default_value_cmp = ");
		OUT("&asn_DFL_%d_cmp,\t/* Compare DEFAULT REAL */\n", type_index);
		if(C99_MODE) OUT(".default_value_set = ");
		OUT("&asn_DFL_%d_set,\t/* Set DEFAULT REAL */\n", type_index);
		return 1;
	}

	REDIR(OT_STAT_DEFS);
	OUT("#include <math.h>\n");
	OUT("static int asn_DFL_%d_cmp(const void *sptr) {\n", type_index);
	INDENT(+1);
	OUT("if(!sptr) return -1;\n");
	if(native_real) {
		OUT("const %s *st = (const %s *)sptr;\n", ctype, ctype);
		OUT("double value = (double)*st;\n");
	} else {
		OUT("double value;\n");
		OUT("if(asn_REAL2double((const REAL_t *)sptr, &value)) return -1;\n");
	}
	if(native_real) {
		OUT("if(isnan(value)) return isnan((double)(%s)(%s)) ? 0 : 1;\n",
		    ctype, literal);
		OUT("return (value != (double)(%s)(%s));\n", ctype, literal);
	} else {
		OUT("if(isnan(value)) return isnan((double)(%s)) ? 0 : 1;\n",
		    literal);
		OUT("return (value != (double)(%s));\n", literal);
	}
	INDENT(-1);
	OUT("}\n");

	OUT("static int asn_DFL_%d_set(void **sptr) {\n", type_index);
	INDENT(+1);
	OUT("%s *st = *sptr;\n", ctype);
	if(!native_real) OUT("int allocated = 0;\n");
	OUT("if(!st) {\n");
	INDENT(+1);
	OUT("st = (*sptr = CALLOC(1, sizeof(*st)));\n");
	OUT("if(!st) return -1;\n");
	if(!native_real) OUT("allocated = 1;\n");
	INDENT(-1);
	OUT("}\n");
	if(native_real) {
		OUT("*st = (%s)(%s);\n", ctype, literal);
		OUT("return 0;\n");
	} else {
		OUT("if(asn_double2REAL((REAL_t *)st, (double)(%s))) {\n", literal);
		INDENT(+1);
		OUT("if(allocated) {\n");
		INDENT(+1);
		OUT("ASN_STRUCT_FREE(asn_DEF_REAL, st);\n");
		OUT("*sptr = 0;\n");
		INDENT(-1);
		OUT("}\n");
		OUT("return -1;\n");
		INDENT(-1);
		OUT("}\n");
		OUT("return 0;\n");
	}
	INDENT(-1);
	OUT("}\n");
	REDIR(save_target);
	return 1;
}

/*
 * Emit the scalar DEFAULT comparison callback body.
 * Inputs: arg/expr identify storage; etype and fits_long select comparison mode;
 * default_name is the safe callback suffix.
 * Returns no value; generated code is written to the redirected output target.
 * Errors: the generator output layer records write failures.
 * Source: ASN.1 DEFAULT callback contract. Version/date: 2026-11-01.
 * Responsible party: asn1c maintainers. History: split from try_inline_default.
 * Example: BOOLEAN DEFAULT TRUE compares nonzero values as true.
 */
static void
emit_scalar_default_cmp(arg_t *arg, asn1p_expr_t *expr,
                        asn1p_expr_type_e etype, int fits_long,
                        const char *default_name) {
	OUT("static int asn_DFL_%d_cmp_%s(const void *sptr) {\n",
		expr->_type_unique_index, default_name);
	INDENT(+1);
	OUT("const %s *st = sptr;\n", asn1c_type_name(arg, expr, TNF_CTYPE));
	OUT("\n");
	OUT("if(!st) {\n");
	OUT("\treturn -1; /* No value is not a default value */\n");
	OUT("}\n");
	OUT("\n");
	OUT("/* Test default value %s */\n",
		asn1p_itoa(expr->marker.default_value->value.v_integer));
	if(etype == ASN_BASIC_BOOLEAN) {
		OUT("return ((*st != 0) != %d);\n",
			expr->marker.default_value->value.v_integer != 0);
	} else if(fits_long) {
		OUT("return (*st != %s);\n",
			asn1p_itoa(expr->marker.default_value->value.v_integer));
	} else {
		OUT("long value;\n");
		OUT("if(asn_INTEGER2long(st, &value))\n");
		OUT("\treturn -1;\n");
		OUT("return (value != %s);\n",
			asn1p_itoa(expr->marker.default_value->value.v_integer));
	}
	INDENT(-1);
	OUT("}\n");
}

/*
 * Emit the scalar DEFAULT setter callback.
 * Inputs: arg/expr identify storage; fits_long selects native or INTEGER_t;
 * default_name is the safe callback suffix.
 * Returns no value; generated code is written to the redirected output target.
 * Errors: the generator output layer records write failures.
 * Source: ASN.1 DEFAULT callback contract. Version/date: 2026-11-01.
 * Responsible party: asn1c maintainers. History: split from try_inline_default.
 * Example: bounded INTEGER DEFAULT 1 uses its selected C storage.
 */
static void
emit_scalar_default_set(arg_t *arg, asn1p_expr_t *expr, int fits_long,
                        const char *default_name) {
	OUT("static int asn_DFL_%d_set_%s(void **sptr) {\n",
		expr->_type_unique_index, default_name);
	INDENT(+1);
	OUT("%s *st = *sptr;\n", asn1c_type_name(arg, expr, TNF_CTYPE));
	OUT("\n");
	OUT("if(!st) {\n");
	OUT("\tst = (*sptr = CALLOC(1, sizeof(*st)));\n");
	OUT("\tif(!st) return -1;\n");
	OUT("}\n");
	OUT("\n");
	OUT("/* Install default value %s */\n",
		asn1p_itoa(expr->marker.default_value->value.v_integer));
	if(fits_long) {
		OUT("*st = ");
		OINT(expr->marker.default_value->value.v_integer);
		OUT(";\n");
		OUT("return 0;\n");
	} else {
		OUT("return asn_long2INTEGER(st, ");
		OINT(expr->marker.default_value->value.v_integer);
		OUT(");\n");
	}
	INDENT(-1);
	OUT("}\n");
}

/*
 * Emit scalar DEFAULT callback references when writing a type descriptor.
 * Inputs: arg is the generator context; expr owns the DEFAULT; default_name
 * is its safe C suffix.
 * Returns one after emitting both references. Errors: output errors are tracked.
 * Source: generated descriptor callback fields. Version/date: 2026-11-01.
 * Responsible party: asn1c maintainers. History: split scalar DEFAULT handling.
 * Example: INTEGER DEFAULT 1 references its cmp_1 and set_1 callbacks.
 */
static int
emit_scalar_default_refs(arg_t *arg, asn1p_expr_t *expr,
                         const char *default_name) {
	if(C99_MODE) OUT(".default_value_cmp = ");
	OUT("&asn_DFL_%d_cmp_%s,", expr->_type_unique_index, default_name);
	OUT("\t/* Compare DEFAULT %s */\n",
		asn1p_itoa(expr->marker.default_value->value.v_integer));
	if(C99_MODE) OUT(".default_value_set = ");
	OUT("&asn_DFL_%d_set_%s,", expr->_type_unique_index, default_name);
	OUT("\t/* Set DEFAULT %s */\n",
		asn1p_itoa(expr->marker.default_value->value.v_integer));
	return 1;
}

/*
 * Emit compare/set callbacks for BOOLEAN, INTEGER, or ENUMERATED DEFAULT.
 * Inputs: arg/expr identify the member; out is zero for descriptor references
 * or nonzero for callback definitions; etype selects the scalar kind.
 * Returns one when supported, zero otherwise. Errors: names that do not fit
 * the local buffer are unsupported. Source: generated C DEFAULT callbacks.
 * Version/date: 2026-11-01. Responsible party: asn1c maintainers.
 * History: storage-aware scalar callbacks. Example: BOOLEAN DEFAULT TRUE.
 */
static int
try_inline_scalar_default(arg_t *arg, asn1p_expr_t *expr, int out,
                          asn1p_expr_type_e etype) {
	int fits_long = etype == ASN_BASIC_BOOLEAN; /* Scalar storage state variable. */
	int save_target; /* Output redirection restoration state variable. */
	char default_name[128];
	if(!expr->marker.default_value
	|| (expr->marker.default_value->type != ATV_INTEGER
	    && expr->marker.default_value->type != ATV_TRUE
	    && expr->marker.default_value->type != ATV_FALSE)) return 0;
	if(asn1p_itoa_s(default_name, sizeof(default_name),
	                expr->marker.default_value->value.v_integer) < 0) return 0;
	if(default_name[0] == '-') default_name[0] = 'm';
	if(etype == ASN_BASIC_INTEGER)
		fits_long = asn1c_select_integer_storage(arg, expr) != AISK_INTEGER_T;
	else if(!fits_long)
		fits_long = asn1c_type_fits_long(arg, expr) != FL_NOTFIT;
	if(fits_long && !expr->marker.default_value->value.v_integer)
		expr->marker.flags &= ~EM_INDIRECT;
	if(!out) return emit_scalar_default_refs(arg, expr, default_name);
	save_target = arg->target->target;
	REDIR(OT_STAT_DEFS);
	emit_scalar_default_cmp(arg, expr, etype, fits_long, default_name);
	emit_scalar_default_set(arg, expr, fits_long, default_name);
	REDIR(save_target);
	return 1;
}

/*
 * Emit DEFAULT callbacks for string and bit-string values.
 * Inputs: arg/expr identify the member; out is zero for descriptor references
 * or nonzero for callback definitions;
 * etype contains its fixed-tree type. Returns one when supported, else zero.
 * Errors: output failures are recorded by the generator. Source: C descriptors.
 * Version/date: 2026-11-01. Responsible party: asn1c maintainers.
 * History: split the blob branch from try_inline_default.
 * Example: OCTET STRING DEFAULT 'AB'H uses byte comparison callbacks.
 */
static int
try_inline_blob_default(arg_t *arg, asn1p_expr_t *expr, int out,
			asn1p_expr_type_e etype) {
	int save_target = arg->target->target; /* Output redirection restoration state variable. */
	if(!expr->marker.default_value
	|| (!(etype & ASN_STRING_KM_MASK)
	    && expr->marker.default_value->type != ATV_STRING
	    && expr->marker.default_value->type != ATV_BITVECTOR)) return 0;
	if(!out) {
		if(C99_MODE) OUT(".default_value_cmp = ");
		OUT("&asn_DFL_%d_cmp,\t/* Compare DEFAULT \"%s\" */\n",
			expr->_type_unique_index, expr->marker.default_value->value.string.buf);
		if(C99_MODE) OUT(".default_value_set = ");
		OUT("&asn_DFL_%d_set,\t/* Set DEFAULT \"%s\" */\n",
			expr->_type_unique_index, expr->marker.default_value->value.string.buf);
		return 1;
	}
	REDIR(OT_STAT_DEFS);
	OUT("static int asn_DFL_%d_cmp(const void *sptr) {\n",
		expr->_type_unique_index);
	INDENT(+1);
	if(expr->marker.default_value->type == ATV_STRING)
		emit_default_string_value(arg, expr->marker.default_value);
	else
		emit_default_bitstring_value(arg, expr->marker.default_value);
	OUT("const %s *st = sptr;\n", asn1c_type_name(arg, expr, TNF_CTYPE));
	OUT("\n");
	OUT("if(!st) {\n");
	OUT("\treturn -1; /* No value is not a default value */\n");
	OUT("}\n");
	OUT("\n");
	if(expr->marker.default_value->type == ATV_STRING) {
		OUT("if(st->size == (sizeof(defv) - 1)\n");
		OUT("&& memcmp(st->buf, &defv, sizeof(defv) - 1) == 0)\n");
	} else {
		OUT("if(st->size == (sizeof(defv))\n");
		OUT("&& memcmp(st->buf, &defv, sizeof(defv)) == 0)\n");
	}
	OUT("\treturn 0;\n");
	OUT("return 1;\n");
	INDENT(-1);
	OUT("}\n");
	OUT("static int asn_DFL_%d_set(void **sptr) {\n", expr->_type_unique_index);
	INDENT(+1);
	if(expr->marker.default_value->type == ATV_STRING)
		emit_default_string_value(arg, expr->marker.default_value);
	else
		emit_default_bitstring_value(arg, expr->marker.default_value);
	OUT("%s *st = *sptr;\n", asn1c_type_name(arg, expr, TNF_CTYPE));
	OUT("uint8_t *nstr = MALLOC(sizeof(defv));\n");
	OUT("\n");
	OUT("if(!nstr) return -1;\n");
	OUT("memcpy(nstr, defv, sizeof(defv));\n");
	OUT("\n");
	OUT("if(st) {\n");
	OUT("\tFREEMEM(st->buf);\n");
	OUT("} else {\n");
	OUT("\tst = (*sptr = CALLOC(1, sizeof(*st)));\n");
	OUT("\tif(!st) { FREEMEM(nstr); return -1; }\n");
	OUT("}\n");
	OUT("st->buf = nstr;\n");
	if(expr->marker.default_value->type == ATV_STRING) {
		OUT("st->size = sizeof(defv) - 1;\n");
	} else {
		OUT("st->size = sizeof(defv);\n");
		if(etype == ASN_BASIC_BIT_STRING)
			OUT("st->bits_unused = %d;\n",
				(8 - expr->marker.default_value->value.binary_vector.size_in_bits % 8) % 8);
	}
	OUT("\n");
	OUT("return 0;\n");
	INDENT(-1);
	OUT("}\n");
	REDIR(save_target);
	return 1;
}

/*
 * Purpose: dispatch inline DEFAULT callbacks for primitive ASN.1 members.
 * Inputs: arg is generator context; expr is a member; out is zero for descriptor
 * references or nonzero for callback definitions.
 * Returns one when emitted, zero for unsupported DEFAULTs. Errors: the output
 * and allocation layers report failures; this helper raises no exceptions.
 * Original source: asn1c C generator, split to keep each unit bounded.
 * Version/date: 1.2, 2026-11-01. Responsible party: asn1c maintainers.
 * History: storage-aware callbacks; BOOLEAN comparison now uses truth values.
 * Example: BOOLEAN DEFAULT TRUE compares `0xff` as true.
 */
static int
try_inline_default(arg_t *arg, asn1p_expr_t *expr, int out) {
	asn1p_expr_type_e etype = expr_get_type(arg, expr);
	if(etype == ASN_BASIC_BOOLEAN || etype == ASN_BASIC_INTEGER
	|| etype == ASN_BASIC_ENUMERATED)
		return try_inline_scalar_default(arg, expr, out, etype);
	if(etype == ASN_BASIC_REAL) return try_inline_real_default(arg, expr, out);
	if(etype == ASN_BASIC_NULL) return 0;
	return try_inline_blob_default(arg, expr, out, etype);
}

static int
emit_member_type_selector(arg_t *arg, asn1p_expr_t *expr, asn1c_ioc_table_and_objset_t *opt_ioc) {
	int save_target = arg->target->target;
    asn1p_expr_t *parent_expr = arg->expr;
    
    /*
     * When processing a member of a SEQUENCE OF or SET OF, the parent_expr
     * (arg->expr) points to the SEQUENCE OF/SET OF itself. However, IOC
     * constraints like {@.field} need to look in the parent of the SEQUENCE OF,
     * not in the SEQUENCE OF itself (which has no named members).
     * 
     * Example: ContributedExtensionBlock ::= SEQUENCE {
     *   contributorId ...,
     *   extns SEQUENCE OF Type({ObjectSet}{@.contributorId})
     * }
     * When processing the SEQUENCE OF member, we need to find 'contributorId'
     * in ContributedExtensionBlock, not in the SEQUENCE OF 'extns'.
     */
    if(parent_expr && (parent_expr->expr_type == ASN_CONSTR_SEQUENCE_OF
                       || parent_expr->expr_type == ASN_CONSTR_SET_OF)) {
        if(parent_expr->parent_expr) {
            parent_expr = parent_expr->parent_expr;
        }
    }

    const asn1p_constraint_t *crc =
        asn1p_get_component_relation_constraint(expr->combined_constraints);
    if(!crc || crc->el_count <= 1) {
        /* Not an Open Type, it seems. */
        OUT("0");
        return 0;
    }

    if(!opt_ioc || !opt_ioc->objset) {
        FATAL("Cannot find an object set for type selector %s", MKID(expr));
        return -1;
    }

    const asn1p_ref_t *objset_ref =
        asn1c_get_information_object_set_reference_from_constraint(arg, crc);

    if(!objset_ref) {
        FATAL("Constraint %s does not look like it refers to a set type %s",
              asn1p_constraint_string(crc),
              opt_ioc->objset->Identifier);
        return -1;
    }

    const char *objset_name;
    if(objset_ref->comp_count == 1) {
        objset_name = objset_ref->components[0].name;
    } else if(objset_ref->comp_count == 2) {
        if(strcmp(objset_ref->components[0].name,
                  opt_ioc->objset->module->ModuleName)
           != 0) {
            FATAL(
                "Composite reference %s (from %s) does not look like it refers "
                "to the same module as %s from an object set type %s",
                asn1p_ref_string(objset_ref), asn1p_constraint_string(crc),
                opt_ioc->objset->module->ModuleName,
                opt_ioc->objset->Identifier);
            return -1;
        }
        objset_name = objset_ref->components[1].name;
    } else {
        FATAL("Reference %s (from %s) does not look like an object set type %s",
              asn1p_ref_string(objset_ref), asn1p_constraint_string(crc),
              opt_ioc->objset->Identifier);
        return -1;
    }
    if(strcmp(objset_name, opt_ioc->objset->Identifier) != 0) {
        FATAL("Object Set references do not match: %s != %s", objset_name,
              opt_ioc->objset->Identifier);
        return -1;
    }

    if(crc->el_count != 2 || crc->elements[1]->type != ACT_EL_VALUE
       || crc->elements[1]->value->type != ATV_REFERENCED
       || crc->elements[1]->value->value.reference->comp_count != 1) {
        FATAL(
            "Do not know how to handle complex IoS constraints (%d components "
            "of constraint, %d components of reference %s) for %s at line "
            "%d",
            crc->el_count,
            crc->el_count >= 2 && crc->elements[1]->type == ACT_EL_VALUE
                    && crc->elements[1]->value->type == ATV_REFERENCED
                ? (signed)crc->elements[1]->value->value.reference->comp_count
                : -1,
            crc->el_count >= 2 && crc->elements[1]->type == ACT_EL_VALUE
                    && crc->elements[1]->value->type == ATV_REFERENCED
                ? asn1p_ref_string(crc->elements[1]->value->value.reference)
                : "?",
            MKID(parent_expr), parent_expr->_lineno);
        OUT("0");
        return -1;
    }

    const asn1p_ref_t *cref = crc->elements[1]->value->value.reference;
    const char *cname = cref->components[0].name;
    if(cname[0] == '@' && cname[1] != '.') {
        cname += 1;
    } else if(cname[0] == '@' && cname[1] == '.' && cname[2] != '.') {
        cname += 2;
    } else {
        FATAL("Complex IoS reference %s can not be processed",
              asn1p_ref_string(cref));
        OUT("0");
        return -1;
    }

    asn1p_expr_t *constraining_memb = NULL;
    TQ_FOR(constraining_memb, &(parent_expr->members), next) {
        if(constraining_memb->Identifier
        && strcmp(constraining_memb->Identifier, cname) == 0) {
            break;
        }
    }
    if(!constraining_memb) {
        FATAL("Can not find \"%s\" in %s at line %d", cname, MKID(parent_expr),
              parent_expr->_lineno);
        return -1;
    }

    if(constraining_memb->meta_type != AMT_TYPEREF
       || constraining_memb->expr_type != A1TC_REFERENCE
       || !constraining_memb->reference
       || constraining_memb->reference->comp_count != 2
       || constraining_memb->reference->components[1].lex_type
              != RLT_Amplowercase) {
        FATAL(
            "Does not look like %s is a CLASS field reference (%s) on line "
            "%d",
            MKID(constraining_memb),
            constraining_memb->reference
                ? asn1p_ref_string(constraining_memb->reference)
                : "<no reference>",
            constraining_memb->_lineno);
        return -1;
    }
    const char *cfield = constraining_memb->reference->components[1].name;

    /* An empty object set has no selector. Both fields of a populated set
     * use the checked, column-bounded lookup. */
    if(!opt_ioc->ioct || opt_ioc->ioct->rows == 0) {
        OUT("0");
        return 0;
    }

    ssize_t constraining_column = find_column_index(arg, opt_ioc, cfield);
    if(constraining_column < 0) {
        FATAL("Can not find referenced object class %s column %s\n",
              asn1p_ref_string(objset_ref), cfield);
        return -1;
    }

    if(expr->meta_type != AMT_TYPEREF
       || expr->expr_type != A1TC_REFERENCE
       || !expr->reference
       || expr->reference->comp_count != 2
       || ((expr->reference->components[1].lex_type
              != RLT_AmpUppercase)
            && (expr->reference->components[1].lex_type
                   != RLT_Amplowercase))) {
        FATAL(
            "Does not look like %s is a CLASS field reference (%s) denoting a type on line "
            "%d",
            MKID(expr),
            expr->reference
                ? asn1p_ref_string(expr->reference)
                : "<no reference>",
            expr->_lineno);
        return -1;
    }
    const char *for_field = expr->reference->components[1].name;

    ssize_t for_column = find_column_index(arg, opt_ioc, for_field);
    if(for_column < 0) {
        FATAL("Can not find referenced object class column %s\n", for_field);
        return -1;
    }

    REDIR(OT_CODE);
    OUT("static asn_type_selector_result_t\n");
    OUT("select_%s_", c_name(arg).compound_name);
    OUT("%s_type(const asn_TYPE_descriptor_t *parent_type, const void *parent_sptr) {\n",
        MKID(expr));
    INDENT(+1);

    OUT("asn_type_selector_result_t result = {0, 0};\n");
    OUT("const asn_ioc_set_t *itable = asn_IOS_%s_%d;\n", MKID(opt_ioc->objset),
        opt_ioc->objset->_type_unique_index);
    OUT("size_t constraining_column = %zu; /* %s */\n", (size_t)constraining_column, cfield);
    OUT("size_t for_column = %zu; /* %s */\n", (size_t)for_column, for_field);
    OUT("size_t row, presence_index = 0;\n");

    /* 
     * Generate struct name for parent_expr where the constraining member is located.
     * We need a temporary arg structure with parent_expr as the expression.
     */
    arg_t parent_arg = *arg;
    parent_arg.expr = parent_expr;
    const char *parent_struct_name = c_name(&parent_arg).full_name;

    const char *tname = asn1c_type_name(arg, constraining_memb, TNF_SAFE);
    if(constraining_memb->marker.flags & EM_INDIRECT) {
        OUT("const void *memb_ptr = *(const void **)");
        OUT("((const char *)parent_sptr + offsetof(%s", parent_struct_name);
        OUT(", %s));", MKID_safe(constraining_memb));
        OUT("if(!memb_ptr) return result;\n");
        OUT("\n");
    }

    switch(asn1c_type_fits_long(arg, constraining_memb)) {
    case FL_NOTFIT:
        OUT("const %s_t *constraining_value = (const %s_t *)", tname, tname);
        break;
    case FL_PRESUMED:
    case FL_FITS_SIGNED:
        OUT("const long *constraining_value = (const long *)");
        break;
    case FL_FITS_UNSIGN:
        OUT("const unsigned long *constraining_value = (const unsigned long *)");
        break;
    }
    if(constraining_memb->marker.flags & EM_INDIRECT) {
        OUT("memb_ptr;\n");
    } else {
        OUT("((const char *)parent_sptr + offsetof(%s", parent_struct_name);
        OUT(", %s));\n", MKID_safe(constraining_memb));
    }
    OUT("\n");

    OUT("for(row=0; row < itable->rows_count; row++) {\n");
    OUT("    const asn_ioc_cell_t *constraining_cell = "
        "&itable->rows[row * itable->columns_count + constraining_column];\n");
    OUT("    const asn_ioc_cell_t *type_cell = "
        "&itable->rows[row * itable->columns_count + for_column];\n");
    OUT("\n");
    OUT("    if(type_cell->cell_kind == aioc__undefined)\n");
    OUT("        continue;\n");
    OUT("\n");
    OUT("    presence_index++;\n");
    OUT("    if(constraining_cell->cell_kind == aioc__undefined\n");
    OUT("       || !constraining_cell->type_descriptor\n");
    OUT("       || !constraining_cell->type_descriptor->op\n");
    OUT("       || !constraining_cell->type_descriptor->op->compare_struct\n");
    OUT("       || !constraining_cell->value_sptr\n");
    OUT("       || !type_cell->type_descriptor)\n");
    OUT("        continue;\n");
    OUT("    if(constraining_cell->type_descriptor->op->compare_struct("
        "constraining_cell->type_descriptor, constraining_value, "
        "constraining_cell->value_sptr) == 0) {\n");
    OUT("        result.type_descriptor = type_cell->type_descriptor;\n");
    OUT("        result.presence_index = presence_index;\n");
    OUT("        break;\n");
    OUT("    }\n");
    OUT("}\n");


    OUT("\n");
    OUT("return result;\n");
    INDENT(-1);
    OUT("}\n");
    OUT("\n");

    REDIR(save_target);
    OUT("select_%s_", c_name(arg).compound_name);
    OUT("%s_type", MKID(expr));

    return 0;
}

/*
 * Purpose: Emit member pointer mode, optionality count, and storage offset.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member.
 * Returns: Nothing.
 * Errors: Asserts the internal anonymous-collection-member invariant.
 * Responsible party: asn1c maintainers.
 * History: Extracted unchanged storage logic during issue #586.
 * Example: Emit offsetof(Field__value, choice.asn1cUnknown).
 */
static void
emit_member_storage(arg_t *arg, asn1p_expr_t *expr) {
    /* Emit the storage ABI before the descriptor's tag and type fields. */
    OUT("%s, ",
		(expr->marker.flags & EM_INDIRECT)?"ATF_POINTER":"ATF_NOFLAGS");
	if((expr->marker.flags & EM_OMITABLE) == EM_OMITABLE) {
		asn1p_expr_t *tv;
		int opts = 0;
		for(tv = expr;
			tv && (tv->marker.flags & EM_OMITABLE) == EM_OMITABLE;
			tv = TQ_NEXT(tv, next), opts++) {
			if(tv->expr_type == A1TC_EXTENSIBLE)
				opts--;
		}
		OUT("%d, ", opts);
	} else {
		OUT("0, ");
	}
    if(expr->_anonymous_type) {
        assert(arg->expr->expr_type == ASN_CONSTR_SET_OF
               || arg->expr->expr_type == ASN_CONSTR_SEQUENCE_OF);
        OUT("0,\n");
    } else {
        OUT("offsetof(%s, ", c_name(arg).full_name);
        if((arg->expr->expr_type == ASN_CONSTR_CHOICE
            || arg->expr->expr_type == ASN_CONSTR_OPEN_TYPE)
           && (!UNNAMED_UNIONS))
            OUT("choice.");
        OUT("%s),\n", MKID_safe(expr));
    }

}

/*
 * Purpose: Emit member flags, optionality, offset, and wire tags.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member; opt_ioc is its IOC table.
 * Returns: Nothing.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Emit ATF_OPEN_TYPE_UNKNOWN on the opaque APER alternative.
 */
static void
emit_member_layout(arg_t *arg, asn1p_expr_t *expr, asn1c_ioc_table_and_objset_t *opt_ioc) {
	struct asn1p_type_tag_s outmost_tag_s;
    int tag_status = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_fetch_outmost_tag_ex(arg->asn, expr_ns, expr->module, expr,
                                 &outmost_tag_s, AFT_IMAGINARY_ANY,
                                 arg->logger_cb,
                                 (arg->flags & A1C_DEBUG) != 0));
    struct asn1p_type_tag_s *outmost_tag = tag_status == 0 ? &outmost_tag_s : NULL;

	OUT("{ ");

    if(is_open_type(arg, expr, opt_ioc)) {
        OUT("ATF_OPEN_TYPE | ");
    } else if(outmost_tag && outmost_tag->tag_value == -1) {
        OUT("ATF_ANY_TYPE | ");
    }
    if((expr->marker.flags & EM_EXTENSION_GROUP)
	&& expr->parent_expr
	&& (expr->parent_expr->expr_type == ASN_CONSTR_SEQUENCE
		|| expr->parent_expr->expr_type == ASN_CONSTR_SET)) {
        OUT("ATF_EXTENSION_GROUP | ");
    }
    if(expr->marker.flags & EM_OPEN_TYPE_UNKNOWN) {
        OUT("ATF_OPEN_TYPE_UNKNOWN |\n");
        OUT("\t");
    }
    emit_member_storage(arg, expr);

    INDENT(+1);
	if(C99_MODE) OUT(".tag = ");
	if(outmost_tag) {
		if(outmost_tag->tag_value == -1)
			OUT("-1 /* Ambiguous tag (ANY?) */");
		else
			_print_tag(arg, outmost_tag, 1);
	} else if(tag_status == ASN1F_TAG_EXTERNAL) {
		/* An OF decoder can delegate the element tag check to its descriptor. */
		OUT("-1 /* Tag supplied by the external type descriptor */");
	} else {
		OUT("-1 /* Ambiguous tag (CHOICE?) */");
	}

	OUT(",\n");
	if(C99_MODE) OUT(".tag_mode = ");
	if(expr->expr_type == ASN_BASIC_ENUMERATED
	   && outmost_tag
	   && outmost_tag->tag_class == TC_CONTEXT_SPECIFIC
	   && expr->tag.tag_class == TC_CONTEXT_SPECIFIC
	   && expr->tag.tag_mode == TM_EXPLICIT) {
		/* The embedded ENUMERATED descriptor already emits its explicit tag. */
		OUT("0,\t/* Explicit tag is carried by the embedded ENUMERATED descriptor */\n");
	} else if((!(expr->expr_type &  ASN_CONSTR_MASK)
	   || expr->expr_type == ASN_CONSTR_CHOICE)
	&& expr->tag.tag_class) {
		if(expr->tag.tag_mode == TM_IMPLICIT)
		OUT("-1,\t/* IMPLICIT tag at current level */\n");
		else
		OUT("+1,\t/* EXPLICIT tag at current level */\n");
	} else {
		OUT("0,\n");
	}

}

/*
 * Purpose: Identify members that need a concrete descriptor.
 * Original source: asn1c C backend member descriptor selection.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member; opt_ioc is its IOC table;
 *             fits_unsigned_integer indicates inline native INTEGER specifics.
 * Returns: Nonzero when the descriptor property applies, zero otherwise.
 * Errors: None; arguments follow the internal compiler contract.
 * Responsible party: asn1c maintainers.
 * History: Extracted unchanged selection logic during issue #586.
 * Example: An embedded OPEN TYPE uses a concrete suffixed descriptor.
 */
static int
member_uses_concrete_descriptor(arg_t *arg, asn1p_expr_t *expr,
    asn1c_ioc_table_and_objset_t *opt_ioc, int fits_unsigned_integer) {
    /* Match the descriptor naming policy used when its definition is emitted. */
	return
		is_open_type(arg, expr, opt_ioc)
		|| type_needs_custom_xer_encoder(arg, expr)
		|| type_needs_custom_jer_encoder(arg, expr)
		|| (expr->expr_type & ASN_CONSTR_MASK)
		|| expr->expr_type == ASN_BASIC_ENUMERATED
		|| fits_unsigned_integer
		|| (expr->expr_type == ASN_BASIC_BIT_STRING
			&& expr_elements_count(arg, expr));

}

/*
 * Purpose: Identify member descriptors that need a unique suffix.
 * Original source: asn1c C backend member descriptor selection.
 * Version: 2026-10-25.
 * Parameters: arg is the generation context; expr is the member; opt_ioc is its IOC table;
 *             fits_unsigned_integer indicates inline native INTEGER specifics.
 * Returns: Nonzero when the descriptor property applies, zero otherwise.
 * Errors: None; arguments follow the internal compiler contract.
 * Responsible party: asn1c maintainers.
 * History: Extracted during issue #586; issue #590 added native INTEGER
 *          members to the embedded descriptor suffix rule.
 * Example: A constrained inline INTEGER stored as uint64_t uses its suffixed descriptor.
 */
static int
member_uses_descriptor_suffix(arg_t *arg, asn1p_expr_t *expr,
    asn1c_ioc_table_and_objset_t *opt_ioc, int fits_unsigned_integer) {
    /* Match the descriptor naming policy used when its definition is emitted. */
	return (is_open_type(arg, expr, opt_ioc)
		   || (arg->flags & A1C_ALL_DEFS_GLOBAL)
		   || type_needs_custom_xer_encoder(arg, expr)
		   || type_needs_custom_jer_encoder(arg, expr)
		   || (expr->parent_expr
		       && ((expr->expr_type & ASN_CONSTR_MASK)
		           || expr->expr_type == ASN_BASIC_ENUMERATED
		           || fits_unsigned_integer
		           || (expr->expr_type == ASN_BASIC_BIT_STRING
		               && expr_elements_count(arg, expr))))
		   || (expr->_anonymous_type && fits_unsigned_integer));

}

/*
 * Purpose: Emit the concrete descriptor reference for one member.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member; opt_ioc is its IOC table.
 * Returns: Nothing.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Emit &asn_DEF_ANY for an opaque alternative.
 */
static void
emit_member_descriptor(arg_t *arg, asn1p_expr_t *expr,
                       asn1c_ioc_table_and_objset_t *opt_ioc,
                       int suffix_index) {
	int fits_unsigned_integer;
	int complex_contents;

	{
		int _w = 0, _u = 0;
		/* Inline INTEGER members carry their own specifics; references
		 * point at the referenced type's descriptor instead. */
		fits_unsigned_integer =
			(expr->expr_type == ASN_BASIC_INTEGER)
			&& asn1c_int_native_specifics(arg, expr, &_w, &_u);
	}

	complex_contents = member_uses_concrete_descriptor(arg, expr, opt_ioc, fits_unsigned_integer);

	if(C99_MODE) OUT(".type = ");
	/*
	 * For constructed/anonymous members (including an OPEN TYPE wrapper),
	 * reference the concrete, suffixed descriptor symbol with the same
	 * suffix policy as emit_type_DEF(). For primitives, keep SAFE.
	 */
	if(complex_contents) {
		OUT("&asn_DEF_%s", MKID(expr));
		/* 
		 * Use suffix when:
		 * - It's an open type (always embedded with suffix)
		 * - Member is embedded (has parent_expr), as embedded types use static 
		 *   storage and get suffixes to avoid runtime ambiguity when same member 
		 *   name appears in different parents with different type definitions
		 * - Global defs flag is set (all types get suffixes)
		 * 
		 * Note: We check expr->parent_expr instead of HIDE_INNER_DEFS because
		 * member table emission happens after returning from embedded type
		 * generation, so arg->embed is back to 0 even though the type descriptor
		 * was generated with static storage.
		 */
		if(member_uses_descriptor_suffix(arg, expr, opt_ioc, fits_unsigned_integer)) {
			OUT("_%d", suffix_index);
		}
		OUT(",\n");
	} else {
		OUT("&asn_DEF_%s,\n", asn1c_type_name(arg, expr, TNF_SAFE));
	}

}

/*
 * Purpose: Emit encoding constraint references without changing output targets.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member.
 * Returns: Nothing.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Emit the optional PER constraints pointer.
 */
static void
emit_member_encoding_constraints(arg_t *arg, asn1p_expr_t *expr,
                                 int suffix_index, int parent_index) {
    asn1p_expr_type_e etype = expr_get_type(arg, expr);
    int has_oer_constraints = member_has_oer_constraints(expr, etype);
    int has_per_constraints = member_has_per_constraints(expr, etype);

    OUT("{\n");
    INDENT(+1);
    OUT_NOINDENT("#if !defined(ASN_DISABLE_OER_SUPPORT)\n");
	if(C99_MODE) OUT(".oer_constraints = ");
	if(arg->flags & A1C_GEN_OER) {
		if(expr->constraints && has_oer_constraints) {
			OUT("&asn_OER_memb_%s_constr_%d",
				MKID(expr),
				suffix_index);
		} else {
			OUT("0");
		}
	} else {
        OUT("0");
	}
    OUT(",\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */\n");
    OUT_NOINDENT("#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)\n");
	if(C99_MODE) OUT(".per_constraints = ");
	if(arg->flags & (A1C_GEN_UPER | A1C_GEN_APER)) {
		if(expr->constraints && has_per_constraints) {
			OUT("&asn_PER_memb_%s_constr_%d",
				MKID(expr),
				suffix_index);
		} else {
			OUT("0");
		}
	} else {
		OUT("0");
	}
    OUT(",\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */\n");
    OUT_NOINDENT("#if !defined(ASN_DISABLE_JER_SUPPORT)\n");
	if(C99_MODE) OUT(".jer_constraints = ");
	if(arg->flags & A1C_GEN_JER) {
		if((expr->constraints && expr_get_type(arg, expr) == ASN_BASIC_BIT_STRING)
		   || expr->encoding_control.encoding_type == EC_JER_NAME) {
			OUT("&asn_JER_memb_%s_constr_%d",
				MKID(expr),
				suffix_index);
		} else {
			OUT("0");
		}
	} else {
        OUT("0");
	}
    OUT(",\n");
    OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */\n");
	if(C99_MODE) OUT(".general_constraints = ");
	if(expr->constraints) {
		if(arg->flags & A1C_NO_CONSTRAINTS) {
			OUT("0\n");
		} else {
			const char *id = MKID(expr);
			if(expr->_anonymous_type >= 2)
				id = asn1c_type_name(arg, expr, TNF_SAFE);
			OUT("memb_%s_constraint_%d\n", id,
				parent_index);
		}
	} else {
		OUT("0\n");
	}
	{
		asn1p_expr_t *contained_type = asn1c_find_contained_type(arg, expr);
		if(contained_type) {
			OUT(",\n");
			if(C99_MODE) OUT(".contained_type = ");
			GEN_POS_INCLUDE_BASE(OT_INCLUDES, contained_type);
			const char *contained_name =
				asn1c_type_name(arg, contained_type, TNF_SAFE);
			OUT("&asn_DEF_%s", contained_name);
			OUT("\n");
		}
	}
    INDENT(-1);
    OUT("},\n");

}

/*
 * Purpose: Emit the general checker and per-codec constraints for a member.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member.
 * Returns: 0 on success or -1 if a constraint emitter fails.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Generate a constrained integer member checker.
 */
static int
emit_member_constraint_code(arg_t *arg, asn1p_expr_t *expr,
                             int suffix_index, int parent_index) {
	int save_target;
	arg_t tmp_arg;
	const char *p;

	if(asn1c_check_contained_type(arg, expr)) return -1;
	if(!expr->constraints || (arg->flags & A1C_NO_CONSTRAINTS)) {
		if(emit_member_JER_constraints(arg, expr, "memb", suffix_index))
			return -1;
		return 0;
	}

	save_target = arg->target->target;
	REDIR(OT_CODE);

	if(expr->_anonymous_type >= 2)
		p = asn1c_type_name(arg, expr, TNF_SAFE);
	else
		p = MKID(expr);
	OUT("static int\n");
	OUT("memb_%s_constraint_%d(const asn_TYPE_descriptor_t *td, const void *sptr,\n",
	    p, parent_index);
	INDENT(+1);
	OUT("\t\tasn_app_constraint_failed_f *ctfailcb, void *app_key) {\n");
	tmp_arg = *arg;
	tmp_arg.expr = expr;
	DEBUG("member constraint checking code for %s", p);
	int constraint_result = asn1c_emit_constraint_checking_code(&tmp_arg);
	if(constraint_result < 0) return -1;
	if(constraint_result == 1) {
		OUT("return td->encoding_constraints.general_constraints"
			"(td, sptr, ctfailcb, app_key);\n");
	}
	INDENT(-1);
	OUT("}\n");
	OUT("\n");

	if(emit_member_OER_constraints(arg, expr, "memb", suffix_index))
		return -1;

	if(emit_member_PER_constraints(arg, expr, "memb", suffix_index))
		return -1;

	if(emit_member_JER_constraints(arg, expr, "memb", suffix_index))
		return -1;

	REDIR(save_target);

	return 0;
}

/*
 * Purpose: Emit one complete member descriptor and its constraint helpers.
 * Original source: asn1c C backend member-table emitter.
 * Version: 2026-10-22.
 * Parameters: arg is the generation context; expr is the member; opt_ioc is its IOC table.
 * Returns: 0 on success, -1 on selector or constraint generation failure.
 * Errors: Compiler diagnostics use existing generation error paths; no exceptions.
 * Responsible party: asn1c maintainers.
 * History: Split for bounded unit size and complexity during issue #586.
 * Example: Emit a Field.value descriptor for its IOC wrapper.
 */
static int
emit_member_table(arg_t *arg, asn1p_expr_t *expr, asn1c_ioc_table_and_objset_t *opt_ioc) {
	int suffix_index = expr->_type_unique_index;
	int parent_index = arg->expr->_type_unique_index;
	if(opt_ioc && opt_ioc->objset) {
		int objset_index = opt_ioc->objset->_type_unique_index;
		if(suffix_index == 0) suffix_index = objset_index;
		if(parent_index == 0) parent_index = objset_index;
	}

	/* Keep layout, descriptor, selector, and constraints in ABI field order. */
	emit_member_layout(arg, expr, opt_ioc);
	emit_member_descriptor(arg, expr, opt_ioc, suffix_index);

	if(C99_MODE) OUT(".type_selector = ");
	if(opt_ioc) {
		if(emit_member_type_selector(arg, expr, opt_ioc) < 0)
			return -1;
	} else {
		OUT("0");
	}
	OUT(",\n");

	emit_member_encoding_constraints(arg, expr, suffix_index, parent_index);
	if(try_inline_default(arg, expr, 0)) {
	} else {
		OUT("0, 0, /* No default value */\n");
	}
	if(C99_MODE) OUT(".name = ");
	if(expr->_anonymous_type >= 2) {
		/* No user-provided name: synthesized identifier, emit empty string. */
		OUT("\"\"\n");
	} else {
		OUT("\"%s\"\n", expr->Identifier);
	}
	OUT("},\n");
	INDENT(-1);

	return emit_member_constraint_code(arg, expr, suffix_index, parent_index);
}

/**
 * Purpose: Emit a type-specific constraint checker for a constrained collection.
 * Original source: The asn1c C code generator.
 * Version: 2026-10-11, generate collection SIZE checks for issue #570.
 * Parameters:
 *   arg - Compiler state and output targets for the type being emitted.
 *   expr - SEQUENCE OF or SET OF expression with combined constraints.
 * Returns: Zero after emitting the checker; one when no checker is required.
 * Exceptions: None; compiler output errors follow the existing failure path.
 * Author: asn1c maintainers.
 * History: Added on 2026-10-11 to validate collection counts before elements.
 * Example: Emits a checker for `SEQUENCE (SIZE (1..2)) OF INTEGER`.
 */
static int
emit_collection_constraint(arg_t *arg, asn1p_expr_t *expr) {
	int saved_target;
	arg_t constraint_arg;
	int idx;

	if(!expr->combined_constraints) return 1;

	idx = expr->_type_unique_index;
	saved_target = arg->target->target;
	REDIR(OT_CODE);
	OUT("/**\n");
	OUT(" * Purpose: Validate collection size bounds and every element.\n");
	OUT(" * Original source: Generated by asn1c.\n");
	OUT(" * Version: asn1c v1.5.3, 2026-10-11.\n");
	OUT(" * Parameters:\n");
	OUT(" *   td - Descriptor for the constrained collection.\n");
	OUT(" *   sptr - Pointer to the collection value.\n");
	OUT(" *   ctfailcb - Callback for reporting constraint failures.\n");
	OUT(" *   app_key - Application context passed to ctfailcb.\n");
	OUT(" * Returns: Zero when valid; negative one when a constraint fails.\n");
	OUT(" * Exceptions: None; invalid values are reported through the return value.\n");
	OUT(" * Author: asn1c maintainers.\n");
	OUT(" * History: Generated collection SIZE checks added on 2026-10-11.\n");
	OUT(" * Example: Called by a constrained SEQUENCE OF or SET OF descriptor.\n");
	OUT(" */\n");
	OUT("static int\n");
	OUT("asn1c_collection_constraint_%d(const asn_TYPE_descriptor_t *td, "
	    "const void *sptr,\n", idx);
	INDENT(+1);
	OUT("\t\tasn_app_constraint_failed_f *ctfailcb, void *app_key) {\n");

	constraint_arg = *arg;
	constraint_arg.expr = expr;
	int constraint_result = asn1c_emit_constraint_checking_code(&constraint_arg);
	if(constraint_result < 0) return -1;
	if(constraint_result == 1) {
		const char *constraint_name =
			expr_get_type(&constraint_arg, expr) == ASN_CONSTR_SET_OF
				? "SET_OF_constraint"
				: "SEQUENCE_OF_constraint";
		OUT("return %s(td, sptr, ctfailcb, app_key);\n", constraint_name);
	}

	INDENT(-1);
	OUT("}\n");
	OUT("\n");
	REDIR(saved_target);

	return 0;
}

/*
 * Check if an expression's identifier collides with any of its ancestors' identifiers.
 * This is used to determine if we should skip generating a weak alias to avoid
 * name collisions when multiple nested structures use the same identifier name.
 */
static int
identifier_collides_with_ancestor(asn1p_expr_t *expr) {
	asn1p_expr_t *ancestor;

	if(!expr || !expr->Identifier) {
		return 0;
	}

	/* Walk up the parent chain looking for matching identifiers */
	ancestor = expr->parent_expr;
	while(ancestor) {
		if(ancestor->Identifier
		    && strcmp(expr->Identifier, ancestor->Identifier) == 0) {
			return 1;  /* Collision detected */
		}
		ancestor = ancestor->parent_expr;
	}

	return 0;  /* No collision */
}

/*
 * Count, in the subtree rooted at `node`, the named (non-anonymous) types
 * carrying the given identifier.
 */
static void
identifier_count_in_subtree(asn1p_expr_t *node, const char *ident, int *count) {
	asn1p_expr_t *child;

	if(!node) return;

	if(node->Identifier && !node->_anonymous_type
	    && strcmp(node->Identifier, ident) == 0) {
		(*count)++;
	}

	TQ_FOR(child, &(node->members), next) {
		identifier_count_in_subtree(child, ident, count);
	}
}

/*
 * Check if an expression's identifier is ambiguous within its compilation
 * unit, i.e. the subtree rooted at its top-level type, which all ends up
 * in a single generated .c file.  With -fcompound-names two SIBLING (or
 * cousin) inner types may carry the same name (e.g. one-name.another-name
 * and two-name.another-name): the suffixed descriptors are unique, but
 * emitting an unsuffixed convenience alias for each would define the same
 * alias symbol twice in one translation unit.  GCC happens to tolerate the
 * duplicate weak alias; clang rejects it with "error: redefinition", and
 * the non-ELF fallback would silently pick whichever constructor ran last.
 * In such ambiguous cases the unsuffixed alias must not be emitted at all.
 */
static int
identifier_ambiguous_in_unit(asn1p_expr_t *expr) {
	asn1p_expr_t *root;
	int count = 0;

	if(!expr || !expr->Identifier) {
		return 0;
	}

	/* Find the top-level type this expression belongs to. */
	root = expr;
	while(root->parent_expr) {
		root = root->parent_expr;
	}

	identifier_count_in_subtree(root, expr->Identifier, &count);

	return count > 1;  /* Ambiguous if the name occurs more than once */
}

/*
 * Generate "asn_DEF_XXX" type definition.
 */
static int
emit_type_DEF(arg_t *arg, asn1p_expr_t *expr, enum tvm_compat tv_mode,
	      int tags_count, int all_tags_count, int elements_count,
	      enum etd_spec spec) {
	asn1p_expr_t *terminal;
	asn1p_expr_type_e terminal_etype;
	int collection_constraint = 0;
	int using_type_name = 0;
	char *p2 = (char *)0;

	terminal = asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
	/* An external member can use a supplied descriptor, but an alias needs
	 * the base type's operations and layout when emitting a new descriptor. */
	if(!terminal && expr->expr_type == A1TC_REFERENCE) {
		if(tv_mode != _TVM_UNAVAILABLE) {
			FATAL("Type %s at line %d has an unresolved base type; "
				"cannot generate a descriptor without its ASN.1 definition",
				expr->Identifier, expr->_lineno);
		}
		return -1;
	}
	char *expr_id = strdup(MKID(expr));
	char *p = expr_id;
	terminal_etype = expr_get_type(arg, expr);

	/*
	 * Type aliases inherit the encoding constraints of their terminal type.
	 * @zhouvlia reported issue #552 after an ENUMERATED alias descriptor left
	 * this slot NULL, making NativeEnumerated unable to determine range_bits.
	 */

	if(emit_member_OER_constraints(arg, expr, "type",
	                               expr->_type_unique_index))
		return -1;

	if(emit_member_PER_constraints(arg, expr, "type",
	                               expr->_type_unique_index))
		return -1;

	if(emit_member_JER_constraints(arg, expr, "type",
	                               expr->_type_unique_index))
		return -1;
	if(!(arg->flags & A1C_NO_CONSTRAINTS)
	&& expr->combined_constraints
	&& (terminal_etype == ASN_CONSTR_SEQUENCE_OF
	    || terminal_etype == ASN_CONSTR_SET_OF)) {
		if(emit_collection_constraint(arg, expr) != 0) return -1;
		collection_constraint = 1;
	}

	if(HIDE_INNER_DEFS)
		OUT("static /* Use -fall-defs-global to expose */\n");
	OUT("asn_TYPE_descriptor_t asn_DEF_%s", p);
    if(HIDE_INNER_DEFS || ((arg->flags & A1C_ALL_DEFS_GLOBAL) && arg->embed))
        OUT("_%d", expr->_type_unique_index);
    OUT(" = {\n");
	INDENT(+1);

		if(expr->_anonymous_type) {
			p = strdup(ASN_EXPR_TYPE2STR(expr->expr_type));
			OUT("\"%s\",\n", p?p:"");
			OUT("\"%s\",\n",
				p ? asn1c_make_identifier(AMI_CHECK_RESERVED,
					0, p, 0) : "");
		} else {
			OUT("\"%s\",\n", expr->Identifier);
			OUT("\"%s\",\n", expr->Identifier);
		}

		if(expr->expr_type & ASN_CONSTR_MASK) {
			using_type_name = 1;
			p = strdup(asn1c_type_name(arg, arg->expr, TNF_SAFE));
		} else {
			if (expr->expr_type == A1TC_REFERENCE) {
				p2 = strdup(asn1c_type_name(arg, terminal, TNF_SAFE));
			} else {
				p2 = strdup(asn1c_type_name(arg, expr, TNF_SAFE));
			}
			p = strdup(expr_id);
		}
		if (!p2)
			p2 = strdup(p);

        /* Use custom operation structure if type has encoding controls */
        if(type_needs_custom_xer_encoder(arg, expr)
        || type_needs_custom_jer_encoder(arg, expr)) {
            OUT("&asn_OP_%s", expr_id);
            if(HIDE_INNER_DEFS) OUT("_%d", expr->_type_unique_index);
            OUT(",  /* Custom operations per ENCODING-CONTROL */\n");
        } else {
            OUT("&asn_OP_%s,\n", p2);
        }

		if(tags_count) {
			OUT("asn_DEF_%s_tags_%d,\n",
				expr_id, expr->_type_unique_index);
			OUT("sizeof(asn_DEF_%s_tags_%d)\n",
				expr_id, expr->_type_unique_index);
			OUT("\t/sizeof(asn_DEF_%s_tags_%d[0])",
				expr_id, expr->_type_unique_index);
			if(tv_mode == _TVM_SUBSET
			&& tags_count != all_tags_count)
				OUT(" - %d", all_tags_count - tags_count);
			OUT(", /* %d */\n", tags_count);
		} else {
			OUT("0,\t/* No effective tags (pointer) */\n");
			OUT("0,\t/* No effective tags (count) */\n");
		}

		if(all_tags_count && tv_mode == _TVM_DIFFERENT) {
			OUT("asn_DEF_%s_all_tags_%d,\n",
				expr_id, expr->_type_unique_index);
			OUT("sizeof(asn_DEF_%s_all_tags_%d)\n",
				expr_id, expr->_type_unique_index);
			OUT("\t/sizeof(asn_DEF_%s_all_tags_%d[0]), /* %d */\n",
				expr_id, expr->_type_unique_index, all_tags_count);
		} else if(all_tags_count) {
			OUT("asn_DEF_%s_tags_%d,\t/* Same as above */\n",
				expr_id, expr->_type_unique_index);
			OUT("sizeof(asn_DEF_%s_tags_%d)\n",
				expr_id, expr->_type_unique_index);
			OUT("\t/sizeof(asn_DEF_%s_tags_%d[0]), /* %d */\n",
				expr_id, expr->_type_unique_index, all_tags_count);
		} else {
			OUT("0,\t/* No tags (pointer) */\n");
			OUT("0,\t/* No tags (count) */\n");
		}

		OUT("{\n");
        INDENT(+1);
        OUT_NOINDENT("#if !defined(ASN_DISABLE_OER_SUPPORT)\n");
		if(arg->flags & A1C_GEN_OER) {
			if(expr->combined_constraints
			|| terminal_etype == ASN_BASIC_ENUMERATED
			|| terminal_etype == ASN_CONSTR_CHOICE) {
				OUT("&asn_OER_type_%s_constr_%d",
					expr_id, expr->_type_unique_index);
			} else {
				OUT("0");
			}
		} else {
			OUT("0");
		}
        OUT(",\n");
        OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */\n");
        OUT_NOINDENT("#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)\n");
		if(arg->flags & (A1C_GEN_UPER | A1C_GEN_APER)) {
            if(member_has_per_constraints(expr, terminal_etype)) {
                OUT("&asn_PER_type_%s_constr_%d",
					expr_id, expr->_type_unique_index);
			} else {
				OUT("0");
			}
		} else {
			OUT("0");
		}
        OUT(",\n");
        OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */\n");
        OUT_NOINDENT("#if !defined(ASN_DISABLE_JER_SUPPORT)\n");
		if(arg->flags & A1C_GEN_JER) {
            if(terminal_etype == ASN_BASIC_BIT_STRING) {
                OUT("&asn_JER_type_%s_constr_%d",
					expr_id, expr->_type_unique_index);
			} else {
				OUT("0");
			}
		} else {
			OUT("0");
		}
        OUT(",\n");
        OUT_NOINDENT("#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */\n");
#define FUNCREF(foo)                              \
    do {                                          \
        OUT("%s", p);                             \
        if(HIDE_INNER_DEFS && !using_type_name)   \
            OUT("_%d", expr->_type_unique_index); \
        OUT("_" #foo "");                         \
    } while(0)

#define FUNCREF2(foo)  \
    do {               \
        OUT("%s", p2); \
        OUT("_" #foo); \
    } while(0)

        if (arg->flags & A1C_NO_CONSTRAINTS) {
			OUT("0");
		} else if(collection_constraint) {
			OUT("asn1c_collection_constraint_%d", expr->_type_unique_index);
		} else {
			if (!expr->combined_constraints) {
                          if(arg->param.localvalidation_expr == expr) {
                             OUT("asn_validate_%s_%d", p, expr->_type_unique_index);
                          } else {
                             OUT("%s_constraint", p2);
                          }
                          arg->param.localvalidation_expr = NULL;
			} else
				FUNCREF(constraint);
		}
		{
			asn1p_expr_t *contained_type =
				asn1c_find_contained_type(arg, expr);
			if(contained_type) {
				OUT(",\n");
				if(C99_MODE) OUT(".contained_type = ");
				GEN_POS_INCLUDE_BASE(OT_INCLUDES, contained_type);
				const char *contained_name =
					asn1c_type_name(arg, contained_type, TNF_SAFE);
				OUT("&asn_DEF_%s", contained_name);
				OUT("\n");
			} else {
				OUT("\n");
			}
		}
        INDENT(-1);
        OUT("},\n");

        free(p);
        p = NULL;
        free(p2);
        p2 = NULL;
        free(expr_id);
        expr_id = NULL;

        if(elements_count ||
           ((expr->expr_type == A1TC_REFERENCE) &&
            (terminal->expr_type & ASN_CONSTR_MASK) &&
            expr_elements_count(arg, terminal))) {

	        if (expr->expr_type == A1TC_REFERENCE) {
		        OUT("asn_MBR_%s_%d,\n", MKID(terminal), terminal->_type_unique_index);

		        if(terminal->expr_type == ASN_CONSTR_SEQUENCE_OF
		           || terminal->expr_type == ASN_CONSTR_SET_OF) {
			        OUT("%d,\t/* Single element */\n",
			            expr_elements_count(arg, terminal));
			        assert(expr_elements_count(arg, terminal) == 1);
		        } else {
			        OUT("%d,\t/* Elements count */\n",
			            expr_elements_count(arg, terminal));
		        }
	        } else {
		        OUT("asn_MBR_%s_%d,\n", c_name(arg).compound_name,
		            expr->_type_unique_index);

		        if(expr->expr_type == ASN_CONSTR_SEQUENCE_OF
		           || expr->expr_type == ASN_CONSTR_SET_OF) {
			        OUT("%d,\t/* Single element */\n",
			            elements_count);
			        assert(elements_count == 1);
		        } else {
			        OUT("%d,\t/* Elements count */\n",
			            elements_count);
		        }
	        }
        } else {
	        if(expr_elements_count(arg, expr))
		        OUT("0, 0,\t/* Defined elsewhere */\n");
	        else
		        OUT("0, 0,\t/* No members */\n");
        }

        switch(spec) {
        case ETD_NO_SPECIFICS:
	        if ((expr->expr_type == A1TC_REFERENCE) &&
	            ((terminal->expr_type & ASN_CONSTR_MASK) ||
	             (terminal->expr_type == ASN_BASIC_ENUMERATED) ||
	             ((terminal->expr_type == ASN_BASIC_INTEGER) &&
	              asn1c_int_has_native_specifics(arg, terminal)) ||
	             ((terminal->expr_type == ASN_BASIC_BIT_STRING) &&
	              expr_elements_count(arg, terminal)))) {
		        OUT("&asn_SPC_%s_specs_%d\t/* Additional specs */\n",
		            c_expr_name(arg, terminal).part_name,
		            terminal->_type_unique_index);
	        } else if ((expr->expr_type == ASN_TYPE_ANY) ||
	                   (expr->expr_type == ASN_BASIC_BIT_STRING) ||
	                   (expr->expr_type == ASN_STRING_BMPString) ||
	                   (expr->expr_type == ASN_BASIC_OCTET_STRING) ||
	                   (expr->expr_type == ASN_STRING_UniversalString)) {
		        OUT("&asn_SPC_%s_specs\t/* Additional specs */\n",
		            c_name(arg).type.part_name);
	        } else if ((expr->expr_type == A1TC_REFERENCE) &&
	                   ((terminal->expr_type == ASN_TYPE_ANY) ||
	                    (terminal->expr_type == ASN_BASIC_BIT_STRING) ||
	                    (terminal->expr_type == ASN_STRING_BMPString) ||
	                    (terminal->expr_type == ASN_BASIC_OCTET_STRING) ||
	                    (terminal->expr_type == ASN_STRING_UniversalString))) {
		        OUT("&asn_SPC_%s_specs\t/* Additional specs */\n",
		            c_expr_name(arg, terminal).type.part_name);
	        } else {
		        OUT("0\t/* No specifics */\n");
	        }
	        break;
        case ETD_HAS_SPECIFICS:
	        OUT("&asn_SPC_%s_specs_%d\t/* Additional specs */\n",
	            c_name(arg).part_name, expr->_type_unique_index);
        }
	INDENT(-1);
	OUT("};\n");
	OUT("\n");

	/*
	 * Provide an unsuffixed descriptor symbol (asn_DEF_<UserType>)
	 * that aliases the concrete symbol we just defined in this TU
	 * (asn_DEF_<UserType>_<index>) when inner defs are hidden.
	 * Only for named (non-anonymous) types.
	 * 
	 * Skip generating the weak alias if the identifier collides with an ancestor's
	 * identifier, or occurs more than once anywhere in this compilation unit
	 * (e.g. same-named siblings/cousins under -fcompound-names), as this would
	 * create multiple definitions of the same alias symbol: clang rejects that
	 * outright, and the fallback path would select the wrong type descriptor
	 * at runtime.
	 */
	if(!expr->_anonymous_type && HIDE_INNER_DEFS
	    && !identifier_collides_with_ancestor(expr)
	    && !identifier_ambiguous_in_unit(expr)) {
		int saved_target2 = arg->target->target;
		REDIR(OT_CODE);

		OUT("#ifndef ASN1C_NO_UNSUFFIXED_PDU_ALIAS\n");
		OUT("#if defined(__ELF__) && (defined(__GNUC__) || defined(__clang__))\n");
		/* Use extern weak alias to work with static targets without storage class mismatch */
		OUT("extern asn_TYPE_descriptor_t asn_DEF_%s __attribute__((weak, alias(\"asn_DEF_%s_%d\")));\n",
		    MKID(expr), MKID(expr), expr->_type_unique_index);
		OUT("#else\n");
		
		/* Forward declaration must match the storage class of the actual definition */
		if(HIDE_INNER_DEFS) {
			OUT("static asn_TYPE_descriptor_t asn_DEF_%s_%d;\n",
			    MKID(expr), expr->_type_unique_index);
		} else {
			OUT("extern asn_TYPE_descriptor_t asn_DEF_%s_%d;\n",
			    MKID(expr), expr->_type_unique_index);
		}
				
		OUT("static asn_TYPE_descriptor_t asn_DEF_%s;\n", MKID(expr));
		OUT("__attribute__((constructor)) static void asn_DEF_%s_%d_alias_init(void) {\n",
		    MKID(expr), expr->_type_unique_index);
		OUT("\tasn_DEF_%s = asn_DEF_%s_%d;\n", MKID(expr), MKID(expr), expr->_type_unique_index);
		OUT("}\n");
		OUT("#endif\n");
		OUT("#endif /* ASN1C_NO_UNSUFFIXED_PDU_ALIAS */\n");

		REDIR(saved_target2);
	}
	
	return 0;
}

static int
expr_as_xmlvaluelist(arg_t *arg, asn1p_expr_t *expr) {
	/*
	 * X.680, 25.5, Table 5
	 */
	switch(expr_get_type(arg, expr)) {
	case ASN_BASIC_BOOLEAN:
	case ASN_BASIC_ENUMERATED:
	case ASN_BASIC_NULL:
		return 1;
	case ASN_CONSTR_CHOICE:
		return 2;
	default:
		return 0;
	}
}

static int
out_name_chain(arg_t *arg, enum onc_flags onc_flags) {
	asn1p_expr_t *expr = arg->expr;
	const char *id;

	if((arg->flags & A1C_COMPOUND_NAMES
	   || onc_flags & ONC_force_compound_name
	   || (0 && arg->embed /* Not yet */))
	&& ((expr->expr_type & ASN_CONSTR_MASK)
	   || expr->expr_type == ASN_BASIC_ENUMERATED
	   || ((expr->expr_type == ASN_BASIC_INTEGER
	   	|| expr->expr_type == ASN_BASIC_BIT_STRING)
		&& expr_elements_count(arg, expr))
	   )
	&& expr->parent_expr) {

		arg_t tmparg = *arg;

		tmparg.expr = expr->parent_expr;
		if(0) tmparg.flags &= ~A1C_COMPOUND_NAMES;

		out_name_chain(&tmparg, onc_flags);

		if(expr->parent_expr->Identifier) OUT("__");	/* a separator between id components */

		/* Fall through */
	}

	if(onc_flags & ONC_avoid_keywords)
		id = MKID_safe(expr);
	else
		id = MKID(expr);
	OUT("%s", id);

	return 0;
}

static int
emit_include_dependencies(arg_t *arg) {
	asn1p_expr_t *expr = arg->expr;
	asn1p_expr_t *memb;

	/* Avoid recursive definitions. */
	TQ_FOR(memb, &(expr->members), next) {
		expr_break_recursion(arg, memb);
	}

	TQ_FOR(memb, &(expr->members), next) {

		if(memb->marker.flags & (EM_INDIRECT | EM_UNRECURSE)) {
			if(terminal_structable(arg, memb)) {
				int saved_target = arg->target->target;
				if(saved_target != OT_FWD_DECLS) {
					REDIR(OT_FWD_DECLS);
					do {
						char *tn = strdup(asn1c_type_name(arg, memb, TNF_SAFE));
						if(tn) {
							/* Ensure it's a real forward declaration */
							if(strncmp(tn, "struct ", 7) == 0) {
								OUT("%s;\n", tn);
							} else {
								OUT("struct %s;\n", tn);
							}
							free(tn);
						}
					} while(0);

				}
				REDIR(saved_target);
			}
		}

		if((!(memb->expr_type & ASN_CONSTR_MASK)
			&& memb->expr_type > ASN_CONSTR_MASK)
		|| memb->meta_type == AMT_TYPEREF) {
			/* IOC (Information Object Class) field members (like 'id', 'criticality' 
			 * from CLASS definitions) must have their type includes in the header file,
			 * never in POST_INCLUDE, because they're used directly in struct definitions.
			 * 
			 * IOC field members are identified by having a reference with comp_count >= 2
			 * where the last component starts with '&', indicating CLASS.&field notation:
			 * - PRIVATE-IE-ID.&id (lowercase ampersand field, not OPEN TYPE)
			 * - PROTOCOL-IE.&criticality
			 * - Module.CLASS.&field (comp_count could be > 2)
			 * 
			 * Without this check, when -fno-include-deps is used, these includes would
			 * go to POST_INCLUDE which ends up in the .c file, causing compilation errors
			 * like "unknown type name 'PrivateIE_ID_t'" in the header file.
			 *
			 * This fix is critical for specifications like F1AP that use parameterized
			 * types with IOC fields.
			 */
			int is_ioc_field = (memb->reference
			                    && memb->reference->comp_count >= 2
			                    && memb->reference->components[
			                        memb->reference->comp_count - 1].name[0] == '&');
			GEN_POS_INCLUDE_BASE((memb->marker.flags & EM_UNRECURSE) && !is_ioc_field ?
					OT_POST_INCLUDE : OT_INCLUDES, memb);
		}
	}

	return 0;
}

/*
 * Check if it is better to make this type indirectly accessed via
 * a pointer.
 * This may be the case for the following recursive definition:
 * Type ::= CHOICE { member Type };
 */
static int
expr_break_recursion(arg_t *arg, asn1p_expr_t *expr) {
	int ret;
	asn1p_expr_t *terminal;

	if(expr->marker.flags & EM_UNRECURSE)
		return 1;	/* Already broken */

	/* -findirect-choice compiles members of CHOICE as indirect pointers */
	if((arg->flags & A1C_INDIRECT_CHOICE)
	 && arg->expr->expr_type == ASN_CONSTR_CHOICE
	 && (expr_get_type(arg, expr) & ASN_CONSTR_MASK)
	) {
		/* Break cross-reference */
		expr->marker.flags |= EM_INDIRECT | EM_UNRECURSE;
		return 1;
	}

	/*
	 * Always make choice-extension members indirect (use pointers) to avoid
	 * incomplete type errors with complex ASN.1 specifications like F1AP.
	 * choice-extension members often reference container types that have
	 * circular dependencies, and using pointers breaks these dependencies.
	 * Check if identifier starts with "choice" (handles various naming conventions).
	 */
	if(arg->expr->expr_type == ASN_CONSTR_CHOICE
	 && expr->Identifier
	 && strncmp(expr->Identifier, "choice", 6) == 0
	 && (expr->Identifier[6] == '-' || expr->Identifier[6] == '_')
	 && (expr_get_type(arg, expr) & ASN_CONSTR_MASK)
	) {
		/* Make choice-extension always use indirection */
		expr->marker.flags |= EM_INDIRECT | EM_UNRECURSE;
		return 1;
	}

	if((expr->marker.flags & EM_INDIRECT)
	|| arg->expr->expr_type == ASN_CONSTR_SET_OF
	|| arg->expr->expr_type == ASN_CONSTR_SEQUENCE_OF) {
		if(terminal_structable(arg, expr)) {
			expr->marker.flags |= EM_UNRECURSE;

			if(arg->expr->expr_type == ASN_CONSTR_SET_OF
			|| arg->expr->expr_type == ASN_CONSTR_SEQUENCE_OF) {
				/* Don't put EM_INDIRECT even if recursion */
				return 1;
			}

			/* Fall through */
		}
	}

	/* Look for recursive back-references */
	ret = expr_defined_recursively(arg, expr);
	switch(ret) {
	case 2: /* Explicitly break the recursion */
	case 1: /* Use safer typing */
		expr->marker.flags |= EM_INDIRECT;
		expr->marker.flags |= EM_UNRECURSE;
		break;
	case 0:
		/* Not directly recursive, but check if this is a complex nested structure
		 * that might benefit from indirection to avoid deep nesting issues.
		 * If the terminal type is a constructed type (SEQUENCE/SET/CHOICE) with
		 * multiple members that themselves reference other constructed types,
		 * use indirection to keep the type graph manageable.
		 */
		terminal = terminal_structable(arg, expr);
		if(terminal && terminal != arg->expr) {
			int complex_members = 0;
			asn1p_expr_t *memb;
			
			/* Count how many members are themselves complex types */
			TQ_FOR(memb, &(terminal->members), next) {
				asn1p_expr_t *memb_terminal = terminal_structable(arg, memb);
				if(memb_terminal && (memb_terminal->expr_type & ASN_CONSTR_MASK)) {
					complex_members++;
				}
			}
			
			/* If the terminal has 4 or more complex members, use indirection
			 * to avoid excessive nesting and potential circular dependencies
			 * that might not be caught by simple recursion detection.
			 * This threshold is configurable via -fcomplex-threshold flag
			 * (default: 4) and is chosen to avoid breaking existing test expectations
			 * while still handling deeply nested structures like F1AP's SRSConfig.
			 */
			if(complex_members >= arg->complex_threshold) {
				expr->marker.flags |= EM_INDIRECT;
				expr->marker.flags |= EM_UNRECURSE;
				return 1;
			}
		}
		break;
	}

	return 0;
}

/*
 * Check if the type can be represented using simple `struct TYPE`.
 */
static asn1p_expr_t *
terminal_structable(arg_t *arg, asn1p_expr_t *expr) {
    asn1p_expr_t *terminal =
        asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
    if(terminal
	&& !terminal->parent_expr
	&& (terminal->expr_type & ASN_CONSTR_MASK)) {
		return terminal;
	}
	return 0;
}

static int
asn1c_recurse(arg_t *arg, asn1p_expr_t *expr, int (*callback)(arg_t *arg, void *key), void *key) {
	arg_t tmp = *arg;
	int maxret = 0;
	int ret;

	if(expr->_mark & TM_RECURSION) return 0;
	expr->_mark |= TM_RECURSION;

	/* Invoke callback for every type going into recursion */
	tmp.expr = expr;
	maxret = callback(&tmp, key);
	if(maxret <= 1) {
		/*
		 * Recursively invoke myself and the callbacks.
		 */
		TQ_FOR(tmp.expr, &(expr->members), next) {
			ret = asn1c_recurse(&tmp, tmp.expr, callback, key);
			if(ret > maxret)
				maxret = ret;
			if(maxret > 1) break;
		}
	}

	expr->_mark &= ~TM_RECURSION;
	return maxret;
}

/*
 * Context structure for enhanced circular dependency detection.
 * Tracks the path through the type dependency graph to detect cycles.
 */
typedef struct {
	asn1p_expr_t **path;      /* Array of types in current path */
	size_t path_len;          /* Current path length */
	size_t path_capacity;     /* Allocated capacity */
	asn1p_expr_t *target;     /* Type we're looking for */
} circ_detect_ctx_t;

/*
 * Enhanced callback for circular dependency detection.
 * Checks if we've encountered the target type or created a cycle.
 */
/*
 * The generic parameterized type a reference with actual parameters
 * (Type{{Set}}) is specialized from, or NULL.
 */
static asn1p_expr_t *
parameterized_template(arg_t *arg, asn1p_expr_t *expr) {
	if(expr->expr_type != A1TC_REFERENCE || !expr->rhs_pspecs
	   || !expr->reference)
		return NULL;

	/* Resolve the actual reference before identifying its owning template. */
	asn1p_expr_t *clone = WITH_MODULE_NAMESPACE(
		expr->module, expr_ns,
		asn1f_lookup_symbol_ex(arg->asn, expr_ns, expr, expr->reference));
	if(!clone || !clone->module || clone->spec_index < 0) return NULL;

	asn1p_expr_t *candidate;
	TQ_FOR(candidate, &(clone->module->members), next) {
		int index = clone->spec_index;
		if(index < candidate->specializations.pspecs_count
		   && candidate->specializations.pspec[index].my_clone == clone)
			return candidate;
	}
	return NULL;
}

static int
circ_detect_visit(circ_detect_ctx_t *ctx, asn1p_expr_t *expr) {
	for(size_t i = 0; i < ctx->path_len; i++) {
		if(ctx->path[i] == expr) return 0;
	}
	if(ctx->path_len >= ctx->path_capacity) {
		ctx->path_capacity = ctx->path_capacity ? ctx->path_capacity * 2 : 16;
		ctx->path = realloc(ctx->path, ctx->path_capacity * sizeof(asn1p_expr_t *));
		assert(ctx->path);
	}
	ctx->path[ctx->path_len++] = expr;
	return 1;
}

static int
check_is_refer_to_enhanced(arg_t *arg, circ_detect_ctx_t *ctx) {
	/*
	 * All specializations of a parameterized type are emitted into the same
	 * header, so a reference to one specialization (Type{{Set}}) pulls in the
	 * member types of all of them. Follow every specialization, once.
	 * Specializations of an alias such as
	 * ProtocolIE-SingleContainer {P} ::= ProtocolIE-Field {{P}}
	 * are references themselves and expand the aliased type in turn.
	 */
	asn1p_expr_t *tmpl = parameterized_template(arg, arg->expr);
	if(tmpl) {
		int maxret = 0;
		int index = ctx->target->spec_index;

		/* Classify the incoming edge before deduplicating the header. */
		if(index >= 0 && index < tmpl->specializations.pspecs_count
		   && tmpl->specializations.pspec[index].my_clone == ctx->target)
			return (arg->expr->marker.flags & EM_INDIRECT) ? 1 : 2;
		if(!circ_detect_visit(ctx, tmpl)) return 0;
		for(int i = 0; i < tmpl->specializations.pspecs_count && maxret <= 1;
		    i++) {
			asn1p_expr_t *clone = tmpl->specializations.pspec[i].my_clone;
			if(!clone) continue;
			arg_t spec_arg = *arg;
			spec_arg.expr = clone;
			int ret = check_is_refer_to_enhanced(&spec_arg, ctx);
			if(ret > maxret) maxret = ret;
		}
		return maxret;
	}

	asn1p_expr_t *terminal = terminal_structable(arg, arg->expr);
	
	if(!terminal) return 0;
	
	/* Check if we found our target */
	if(terminal == ctx->target) {
		if(arg->expr->marker.flags & EM_INDIRECT)
			return 1; /* Safe indirection through pointer */
		return 2; /* Direct circular dependency */
	}
	
	/* Already visited: its result has been accounted for */
	if(!circ_detect_visit(ctx, terminal)) return 0;
	
	/* Recurse through all members of this type */
	int maxret = 0;
	asn1p_expr_t *memb;
	TQ_FOR(memb, &(terminal->members), next) {
		/* Only follow constructed type members that could create circular dependencies.
		 * Pointer and optional members are followed too: they do not make the
		 * structure infinite, but the header of their type is still included
		 * (after the structure definition), so a cycle through them still
		 * requires the type being compiled to be complete before it is used.
		 * Skip non-constructed types (primitive types can't create circular
		 * dependencies).
		 */
		/* Check if this member is a constructed type reference */
		if(memb->expr_type != A1TC_REFERENCE) {
			continue; /* Not a type reference, skip */
		}

		/*
		 * SEQUENCE OF/SET OF elements and members already made indirect are
		 * included after the structure definition. With -fno-include-deps
		 * those includes go to the .c file, so they cannot close a header
		 * include cycle.
		 */
		if((arg->flags & A1C_NO_INCLUDE_DEPS)
		   && ((terminal->expr_type == ASN_CONSTR_SEQUENCE_OF
		        || terminal->expr_type == ASN_CONSTR_SET_OF)
		       || (memb->marker.flags & EM_UNRECURSE))) {
			continue;
		}
		
		/* Create temporary arg for terminal lookup */
		arg_t tmp_arg = *arg;
		tmp_arg.expr = memb;
		if(!parameterized_template(&tmp_arg, memb)) {
			asn1p_expr_t *memb_terminal = terminal_structable(&tmp_arg, memb);
			if(!memb_terminal
			   || !(memb_terminal->expr_type & ASN_CONSTR_MASK)) {
				continue; /* Not a constructed type, skip */
			}
		}
		
		int ret = check_is_refer_to_enhanced(&tmp_arg, ctx);
		if(ret > maxret) maxret = ret;
		if(maxret > 1) break; /* Found explicit circular dependency */

	}

	/*
	 * Open type members (CLASS.&Type({ObjectSet}{@id})) are not plain type
	 * references: their alternatives are the types listed in the object set,
	 * and their headers are included like any other member's. Follow them.
	 */
	if(maxret <= 1 && (terminal->expr_type & ASN_CONSTR_MASK)) {
		arg_t ioc_arg = *arg;
		ioc_arg.expr = terminal;
		asn1c_ioc_table_and_objset_t ioc_tao = asn1c_get_ioc_table(&ioc_arg);
		for(size_t row = 0; ioc_tao.ioct && row < ioc_tao.ioct->rows
		                    && maxret <= 1; row++) {
			const asn1p_ioc_row_t *ioc_row = ioc_tao.ioct->row[row];
			if(!ioc_row || !ioc_row->column) continue;
			for(size_t col = 0; col < ioc_row->columns && maxret <= 1;
			    col++) {
				asn1p_expr_t *value = ioc_row->column[col].value;
				if(!value
				   || (value->meta_type != AMT_TYPE
				       && value->meta_type != AMT_TYPEREF)) {
					continue;
				}
				arg_t tmp_arg = *arg;
				tmp_arg.expr = value;
				int ret = check_is_refer_to_enhanced(&tmp_arg, ctx);
				if(ret > maxret) maxret = ret;
			}
		}
	}

	/*
	 * Keep the terminal in the visited list: whether the target is reachable
	 * from it does not depend on the path taken to get here, and revisiting
	 * makes the search exponential on specifications such as F1AP.
	 */
	
	return maxret;
}

static int
check_is_refer_to(arg_t *arg, void *key) {
	asn1p_expr_t *terminal = terminal_structable(arg, arg->expr);
	if(terminal == key) {
		if(arg->expr->marker.flags & EM_INDIRECT)
			return 1; /* This is almost safe indirection */
		return 2;
	} else if(terminal) {
		/* This might be N-step circular loop. Dive into it. */
		return asn1c_recurse(arg, terminal, check_is_refer_to, key);
	}
	return 0;
}

/*
 * Enhanced circular dependency detection.
 * Builds a full dependency graph to detect cycles through arbitrary depth.
 */
static int
expr_defined_recursively(arg_t *arg, asn1p_expr_t *expr) {
	asn1p_expr_t *terminal;
	asn1p_expr_t *topmost;

	/* If expression is top-level, there's no way it can be recursive. */
	if(expr->parent_expr == 0) return 0;
	if(expr->expr_type != A1TC_REFERENCE)
		return 0;	/* Basic types are never recursive */

	terminal = terminal_structable(arg, expr);
	if(!terminal) return 0;	/* Terminal cannot be indirected */

	/* Search for the parent container for the given expression */
	topmost = expr;
	while(topmost->parent_expr)
		topmost = topmost->parent_expr;

	/* First try the original fast detection */
	int result = asn1c_recurse(arg, terminal, check_is_refer_to, topmost);
	
	/* If no circular dependency found with fast method, try enhanced detection
	 * which can find deeper cycles at the cost of performance */
	if(result == 0) {
		circ_detect_ctx_t ctx = {
			.path = NULL,
			.path_len = 0,
			.path_capacity = 0,
			.target = topmost
		};
		
		/* Start from the member being examined, as the fast method does:
		 * arg->expr is the type being compiled, which is the target itself
		 * and would report every member as a direct circular dependency. */
		arg_t memb_arg = *arg;
		memb_arg.expr = expr;
		result = check_is_refer_to_enhanced(&memb_arg, &ctx);
		
		if(ctx.path) {
			free(ctx.path);
		}
	}
	
	return result;
}

struct canonical_map_element {
	int eidx;
	asn1p_expr_t *expr;
};
static int compar_cameo(const void *ap, const void *bp);
static arg_t *cameo_arg;
static int *
compute_canonical_members_order(arg_t *arg, int el_count) {
	struct canonical_map_element *cmap;
	int *rmap;
	asn1p_expr_t *v;
	int eidx = 0;
	int first_extension = -1;
	int nextmax = -1;
	int already_sorted = 1;

	cmap = calloc(el_count, sizeof *cmap);
	assert(cmap);

	TQ_FOR(v, &(arg->expr->members), next) {
		if(v->expr_type != A1TC_EXTENSIBLE) {
			cmap[eidx].eidx = eidx;
			cmap[eidx].expr = v;
			eidx++;
		} else if(first_extension == -1)
			first_extension = eidx;
	}

	cameo_arg = arg;
	if(first_extension == -1) {
		/* Sort the whole thing */
		qsort(cmap, el_count, sizeof(*cmap), compar_cameo);
	} else {
		/* Sort root and extensions independently */
		qsort(cmap, first_extension, sizeof(*cmap), compar_cameo);
		qsort(cmap + first_extension, el_count - first_extension,
			sizeof(*cmap), compar_cameo);
	}

	/* move data back to a simpler map */
	rmap = calloc(el_count, sizeof *rmap);
	assert(rmap);
	for(eidx = 0; eidx < el_count; eidx++) {
		rmap[eidx] = cmap[eidx].eidx;
		if(rmap[eidx] <= nextmax)
			already_sorted = 0;
		else
			nextmax = rmap[eidx];
	}
	free(cmap);

	if(already_sorted) { free(rmap); rmap = 0; }
	return rmap;
}
static int compar_cameo(const void *ap, const void *bp) {
	const struct canonical_map_element *a = (const void *)ap;
	const struct canonical_map_element *b = (const void *)bp;
	struct asn1p_type_tag_s atag, btag;
	arg_t *arg = cameo_arg;

    if(WITH_MODULE_NAMESPACE(a->expr->module, expr_ns,
                             asn1f_fetch_outmost_tag_ex(
                                 arg->asn, expr_ns, a->expr->module, a->expr,
                                 &atag, AFT_IMAGINARY_ANY | AFT_CANON_CHOICE,
                                 arg->logger_cb,
                                 (arg->flags & A1C_DEBUG) != 0)))
        return 1;

    if(WITH_MODULE_NAMESPACE(
           b->expr->module, expr_ns,
           asn1f_fetch_outmost_tag_ex(arg->asn, expr_ns, b->expr->module, b->expr,
                                   &btag,
                                   AFT_IMAGINARY_ANY | AFT_CANON_CHOICE,
                                   arg->logger_cb,
                                   (arg->flags & A1C_DEBUG) != 0))) {
        return -1;
    }

    if(atag.tag_class < btag.tag_class)
		return -1;
	if(atag.tag_class > btag.tag_class)
		return 1;
	if(atag.tag_value < btag.tag_value)
		return -1;
	if(atag.tag_value > btag.tag_value)
		return 1;
	return 0;

}
