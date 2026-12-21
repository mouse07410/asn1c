#include "asn1c_internal.h"
#include "asn1c_misc.h"
#include <stdint.h>  /* INT64_MAX, UINT64_MAX */

#include <asn1fix_crange.h>	/* constraint groker from libasn1fix */
#include <asn1fix_export.h>	/* other exportable stuff from libasn1fix */


/*
 * Checks that the given string is not a reserved C/C++ keyword [1],[2].
 * _* keywords not included, since asn1 identifiers cannot begin with hyphen [3]
 * [1] ISO/IEC 9899:2011 (C11), 6.4.1
 * [2] ISO/IEC 14882:2014 (C++14), 2.12
 * [3] ISO/IEC 8824-1:2003 (asn1) 11.3
 */
static char *res_kwd[] = {
		/* C */
	"auto", "break", "case", "char", "const", "continue", "default", "do",
	"double", "else", "enum", "extern", "float", "for", "goto", "if",
	"inline", "int", "long", "register", "restrict", "return", "short",
	"signed", "sizeof", "static", "struct", "switch", "typedef", "union",
	"unsigned", "void", "volatile", "while",
		/* C++ */
	"alignas", "alignof", "and", "and_eq", "asm", "bitand", "bitor", "bool",
	"catch", "char16_t", "char32_t", "class", "compl", "const_cast",
	"constexpr", "decltype", "delete", "delete", "dynamic_cast",
	"explicit", "export", "false", "friend", "mutable", "namespace", "new",
	"noexcept", "not", "not_eq", "nullptr", "operator", "or", "or_eq",
	"private", "protected", "public", "reinterpret_cast", "static_assert",
	"static_cast", "template", "this", "thread_local", "throw", "true", "try",
	"typeid", "typename", "using", "virtual", "wchar_t", "xor", "xor_eq"
};
static int
reserved_keyword(const char *str) {
	size_t i;
	for(i = 0 ; i < sizeof(res_kwd)/sizeof(res_kwd[0]); i++) {
		if(strcmp(str, res_kwd[i]) == 0)
			return 1;
	}
	return 0;
}

const char *asn1c_prefix = NULL;

void 
asn1c_prefix_set(const char *prefix) {
    asn1c_prefix = prefix;
}

const char * 
asn1c_prefix_get() {
	const char *prefix;

    prefix = asn1c_prefix;
    if (prefix) 
        return prefix;

    prefix = getenv("ASN1C_PREFIX");
    if (prefix) 
        return prefix;

    prefix = "";

    return prefix;
}

/*
 * Return 1 when expr is a module-level ObjectClassAssignment whose RHS is a
 * DefinedObjectClass or ParameterizedObjectClass reference (X.681 §9.1-§9.2)
 * resolving through a chain of such assignments to an Information Object
 * Class definition. Returns 0 for every other expression and -1 after
 * reporting a cyclic or unresolvable reference chain. All lookups use the
 * expression's module namespace.
 */
int
asn1c_expression_is_defined_object_class_reference(arg_t *arg,
                                                   asn1p_expr_t *expr) {
    enum { OID_CLASS_REF_DEPTH = 64 };
    asn1p_expr_t *seen[OID_CLASS_REF_DEPTH];
    asn1p_expr_t *cur = expr;
    asn1p_t *asn;
    int depth = 0;

    if(!arg) return 0;
    asn = arg->asn;
    if(!asn || !expr) return 0;
    for(;;) {
        asn1p_expr_t *next;
        int saved_errno;

        if(cur->meta_type == AMT_OBJECTCLASS
           && cur->expr_type == A1TC_CLASSDEF) {
            return depth > 0 ? 1 : 0;
        }
        if(cur->meta_type != AMT_TYPEREF
           || cur->expr_type != A1TC_REFERENCE
           || cur->parent_expr != NULL
           || cur->tag.tag_class != TC_NOCLASS
           || cur->constraints != NULL
           || cur->combined_constraints != NULL
           || cur->lhs_params != NULL
           || cur->reference == NULL) {
            return 0;
        }
        if(depth >= OID_CLASS_REF_DEPTH) {
            asn1p_expr_t *saved_expr = arg->expr;
            arg->expr = cur;
            FATAL("Defined object class reference chain too deep at %s line %d",
                  cur->Identifier ? cur->Identifier : "<unnamed>",
                  cur->_lineno);
            arg->expr = saved_expr;
            errno = ELOOP;
            return -1;
        }
        for(int i = 0; i < depth; i++) {
            if(seen[i] == cur) {
                asn1p_expr_t *saved_expr = arg->expr;
                arg->expr = cur;
                FATAL("Circular defined object class reference %s at line %d",
                      cur->Identifier ? cur->Identifier : "<unnamed>",
                      cur->_lineno);
                arg->expr = saved_expr;
                errno = ELOOP;
                return -1;
            }
        }
        seen[depth++] = cur;

        next = cur->reference->ref_expr;
        if(next == NULL) {
            if(cur->module == NULL) return 0;
            saved_errno = errno;
            errno = 0;
            next = WITH_MODULE_NAMESPACE(
                cur->module, expr_ns,
                asn1f_lookup_symbol_ex(asn, expr_ns, cur,
                                       cur->reference));
            if(next == NULL) {
                int lookup_errno = errno;
                asn1p_expr_t *saved_expr;
                if(lookup_errno == EEXIST) {
                    /* A -fknown-extern-type target is not a local class. */
                    errno = saved_errno;
                    return 0;
                }
                saved_expr = arg->expr;
                arg->expr = cur;
                FATAL("Cannot resolve defined object class reference %s at line %d%s%s",
                      cur->Identifier ? cur->Identifier : "<unnamed>",
                      cur->_lineno,
                      lookup_errno ? ": " : "",
                      lookup_errno ? strerror(lookup_errno) : "");
                arg->expr = saved_expr;
                errno = lookup_errno ? lookup_errno : saved_errno;
                return -1;
            }
            errno = saved_errno;
        }
        cur = next;
    }
}

/*
 * Find the parent parameterized type for a specialization.
 * When a parameterized type is instantiated with parameters, a "fork"
 * (specialization) is created. This specialization has spec_index >= 0.
 * This function searches the module for the parent parameterized type
 * that contains the given specialization.
 * Returns NULL if not found.
 */
asn1p_expr_t *
asn1c_find_parent_parameterized_type(asn1p_t *asn, asn1p_expr_t *spec) {
    asn1p_module_t *mod;
    asn1p_expr_t *expr;
    
    if(!spec || spec->spec_index < 0) return NULL;
    
    /* Search all modules */
    TQ_FOR(mod, &(asn->modules), mod_next) {
        TQ_FOR(expr, &(mod->members), next) {
            /* Only look at parameterized types */
            if(!expr->lhs_params) continue;
            
            /* Check if spec is one of this type's specializations */
            for(size_t i = 0; i < (size_t)expr->specializations.pspecs_count; i++) {
                if(expr->specializations.pspec[i].my_clone == spec) {
                    return expr;
                }
            }
        }
    }
    
    return NULL;
}

/*
 * Construct identifier from multiple parts.
 * Convert unsafe characters to underscores.
 */
const char *
asn1c_make_identifier(enum ami_flags_e flags, asn1p_expr_t *expr, ...) {
	static char *storage;
	static int storage_size;
	int nodelimiter = 0;
	va_list ap;
	char *str;
	char *nextstr;
	char *first = 0;
	ssize_t size = 0;
	char *p;
	const char *prefix = NULL;
	char *sptr[4], **psptr = &sptr[0];
	int sptr_cnt = 0;

	if(flags & AMI_USE_PREFIX)
		prefix = asn1c_prefix_get();

	if(expr) {
		/*
		 * Estimate the necessary storage size
		 */
		if(expr->Identifier == NULL)
			return "Member";
		/*
		 * Add MODULE name to resolve clash
		 */
		if(expr->_mark & TM_NAMECLASH) {
			size += strlen(expr->module->ModuleName) + 2;
			sptr[sptr_cnt++] = expr->module->ModuleName;
		} else if (expr->reference && expr->reference->ref_expr &&
			(expr->reference->ref_expr->_mark & TM_NAMECLASH) &&
			(strcmp(expr->Identifier, expr->reference->ref_expr->Identifier) == 0)) {
			size += strlen(expr->reference->ref_expr->module->ModuleName) + 2;
			sptr[sptr_cnt++] = expr->reference->ref_expr->module->ModuleName;
		}

		sptr[sptr_cnt++] = expr->Identifier;

		size += strlen(expr->Identifier);
		if(expr->spec_index != -1 && expr->_lineno) {
			static char buf[32];

			if(expr->_lineno > 0)
				size += 1 + snprintf(buf, sizeof buf, "%dP%d",
					expr->_lineno, expr->spec_index);
			else if(expr->_lineno < 0)
				size += 1 + snprintf(buf, sizeof buf, "%d",
					expr->spec_index);
			sptr[sptr_cnt++] = (char *)&buf;
		}
	} else {
		size = -1;
	}
	sptr[sptr_cnt++] = (char *)0;

	va_start(ap, expr);
	while((str = va_arg(ap, char *)))
		size += 1 + strlen(str);
	va_end(ap);
	if(size == -1) return NULL;

	if(prefix)
		size += 1 + strlen(prefix);
	/*
	 * Make sure we have the required amount of storage.
	 */
	if(storage_size <= size) {
        char *tmp = malloc(size + 1);
        if(tmp) {
            free(storage);
            storage = tmp;
            storage_size = size + 1;
        } else {
            return NULL;
        }
	}

	/*
	 * Fill-in the storage.
	 */
	va_start(ap, expr);
	p = storage;
	if(prefix) {
		strcpy(storage, prefix);
		p += strlen(prefix);
		nodelimiter = 1;
	}
	nextstr = "";
	for(str = 0; str || nextstr; str = nextstr) {
		int subst_made = 0;
		nextstr = *(psptr) ? *(psptr++) : va_arg(ap, char *);

		if(str == 0) {
			str = first = nextstr;
			nextstr = *(psptr) ? *(psptr++) : va_arg(ap, char *);
			if (!first) continue;
		}

		if(str[0] == '\0') {
			nodelimiter = 1;	/* No delimiter */
			continue;
		}

		if(str[0] == ' ' && str[1] == '\0') {
			*p++ = ' ';
			nodelimiter = 1;	/* No delimiter */
			continue;
		}

		if(str != first && !nodelimiter && !(flags & AMI_NODELIMITER))
			*p++ = '_';	/* Delimiter between tokens */
		nodelimiter = 0;

		/*
		 * If it is a single argument, check that it does not clash
		 * with C/C++ language keywords.
		 */
		if((flags & AMI_CHECK_RESERVED)
		&& str == first && !nextstr && reserved_keyword(str)) {
			*p++ = toupper(*str++);
			/* Fall through */
		}

		for(; *str; str++) {
			if(isalnum(*str)) {
				*p++ = *str;
				subst_made = 0;
			} else if(!subst_made++) {
				if((flags & AMI_MASK_ONLY_SPACES)
						&& !isspace(*str)) {
					*p ++ = *str;
				} else {
					*p++ = '_';
				}
			}
		}
	}
	va_end(ap);
	*p = '\0';

	assert((p - storage) <= storage_size);

	return storage;
}

static int
asn1c_filename_caseeq(const char *a, const char *b) {
    const unsigned char *n = (const unsigned char *)a;
    const unsigned char *s = (const unsigned char *)b;

    while(*n && *s && tolower(*n) == tolower(*s)) {
        n++;
        s++;
    }

    return (*n == '\0' && *s == '\0');
}

const char *
asn1c_disambiguate_generated_filename(const char *name) {
    static const char *system_header_names[] = {
        "time",   "string", "assert", "errno", "stdio",  "stdlib",
        "stdint", "stddef", "stdbool", "limits", "math", "memory",
        "setjmp", "signal", "unistd",
    };
    /*
     * Basenames of skeleton files (skeletons/<name>.[ch]) that a legal ASN.1
     * type reference could map onto. ASN.1 identifiers cannot contain '_',
     * so only the underscore-free skeleton names can collide. On
     * case-insensitive filesystems (macOS, Windows) a user type such as
     * "Null" would otherwise produce Null.[ch], which is the same file as
     * the NULL.[ch] skeleton: the skeleton is then "retained local" and the
     * generated code cannot find NULL_t, asn_OP_NULL, etc.
     */
    static const char *skeleton_names[] = {
        "ANY",              "BMPString",       "BOOLEAN",
        "constraints",      "converter-example", "ENUMERATED",
        "GeneralizedTime",  "GeneralString",   "GraphicString",
        "IA5String",        "INTEGER",         "ISO646String",
        "NativeEnumerated", "NativeInteger",   "NativeReal",
        "NULL",             "NumericString",   "ObjectDescriptor",
        "PrintableString",  "REAL",            "RELATIVE-OID",
        "T61String",        "TeletexString",   "UniversalString",
        "UTCTime",          "UTF8String",      "VideotexString",
        "VisibleString",
    };
    static char storage[64];
    size_t i;

    if(asn1c_prefix_get()[0] != '\0') {
        return name;
    }

    for(i = 0; i < sizeof(system_header_names) / sizeof(system_header_names[0]);
        i++) {
        if(asn1c_filename_caseeq(name, system_header_names[i])) {
            snprintf(storage, sizeof(storage), "asn1c_%s",
                     system_header_names[i]);
            return storage;
        }
    }

    for(i = 0; i < sizeof(skeleton_names) / sizeof(skeleton_names[0]); i++) {
        if(asn1c_filename_caseeq(name, skeleton_names[i])) {
            snprintf(storage, sizeof(storage), "asn1c_%s", name);
            return storage;
        }
    }

    return name;
}

/*
 * Purpose: select the generated C name for an ASN.1 type and naming format.
 * Source: asn1c type naming logic; issue #592 and PR #593 refine struct tags.
 * Version: 2026-10-29. Author/responsible party: asn1c maintainers.
 * Inputs: arg is the compiler context; expr is the type; _format selects the name form.
 * Return: a borrowed generated name, or NULL if lookup or allocation fails.
 * Exceptions: none; allocation failure is reported through NULL.
 * History: numbered instance and alias recursion-safe names corrected for issue #592.
 * Example: asn1c_type_name(arg, expr, TNF_RSAFE) yields "struct Foo".
 */
const char *
asn1c_type_name(arg_t *arg, asn1p_expr_t *expr, enum tnfmt _format) {
	asn1p_expr_t *exprid = 0;
	asn1p_expr_t *top_parent;
	asn1p_expr_t *terminal = 0;
	int stdname = 0;
	const char *typename;
	const char *prefix;
	asn1c_integer_storage_kind_e int_isk = AISK_INTEGER_T;

	/* Rewind to the topmost parent expression */
	if((top_parent = expr->parent_expr))
		while(top_parent->parent_expr)
			top_parent = top_parent->parent_expr;

	if(0) DEBUG("asn1c_type_name(%s: 0x%x)",
		expr->Identifier, expr->expr_type);

	switch(expr->expr_type) {
	case A1TC_REFERENCE:
		typename = expr->reference->components[
			expr->reference->comp_count-1].name;
		if(typename[0] == '&') {
			arg_t tmp = *arg;

			/*
			 * This is a reference to a type defined in a class.
			 * Resolve it and use instead.
			 */
            tmp.expr = WITH_MODULE_NAMESPACE(
                arg->expr->module, expr_ns,
                asn1f_class_access_ex(arg->asn, arg->expr->module, expr_ns,
                                      arg->expr, expr->rhs_pspecs,
                                      expr->reference));
            if(!tmp.expr) return NULL;

			return asn1c_type_name(&tmp, tmp.expr, _format);
		}

        terminal = WITH_MODULE_NAMESPACE(
            expr->module, expr_ns,
            (expr->meta_type == AMT_TYPEREF) ? 
                asn1f_lookup_symbol_ex(arg->asn, expr_ns, expr, expr->reference) :
                asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));

        if(_format == TNF_RSAFE) {
			if(terminal && terminal->expr_type & ASN_CONSTR_MASK) {
				typename = terminal->Identifier;
			}
		}

		if(_format == TNF_CTYPE || _format == TNF_CONSTYPE) {
			/*
			 * If the component references the type itself,
			 * switch to a recursion-safe type naming
			 * ("struct foo" instead of "foo_t").
			 */
			if(terminal && terminal == top_parent) {
				_format = TNF_RSAFE;
			}
		}

		if(terminal && ((terminal->spec_index != -1) || (terminal->_mark & TM_NAMECLASH))) {
			/*
			 * For TNF_INCLUDE format, when the terminal is a specialization
			 * (spec_index >= 0), we need to include the parent parameterized
			 * type's file, not a non-existent specialization-specific file.
			 * The specialization is defined inside the parent's .h file.
			 */
			if(_format == TNF_INCLUDE && terminal->spec_index >= 0) {
				asn1p_expr_t *parent = asn1c_find_parent_parameterized_type(arg->asn, terminal);
				if(parent) {
					exprid = parent;
					typename = 0;
				} else {
					/* Fall back to terminal if parent not found */
					exprid = terminal;
					typename = 0;
				}
			} else {
				exprid = terminal;
				typename = 0;
			}
		}

		if(_format == TNF_RSAFE && terminal && !(terminal->expr_type & ASN_CONSTR_MASK)
		 && !(exprid && (exprid->expr_type & ASN_CONSTR_MASK))) {
			/* An alias, including a numbered one, uses the final constructed type's struct. */
			asn1p_expr_t *fin = WITH_MODULE_NAMESPACE(expr->module, expr_ns,
				asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
			if(fin && (fin->expr_type & ASN_CONSTR_MASK)) {
				exprid = fin;
				typename = 0;
			}
		}

		break;
	case ASN_BASIC_INTEGER:
	case ASN_BASIC_ENUMERATED:
	case ASN_BASIC_REAL:
        {
        /*
         * For INTEGER the -finteger-native-type policy (via the storage
         * selector) is authoritative: it decides long / unsigned long /
         * int32_t / uint32_t / int64_t / uint64_t / INTEGER_t.
         * ENUMERATED and REAL keep their traditional decisions.
         */
        int use_native;
        if(expr->expr_type == ASN_BASIC_INTEGER) {
            int_isk = asn1c_select_integer_storage(arg, expr);
            use_native = (int_isk != AISK_INTEGER_T);
        } else {
            use_native = (expr->expr_type == ASN_BASIC_REAL
                && (_format == TNF_CONSTYPE || !(arg->flags & A1C_USE_WIDE_TYPES)
                    || asn1c_REAL_fits(arg, expr) != RL_NOTFIT))
                || asn1c_type_fits_long(arg, expr);
        }
        if(use_native) {
            const char *int_scalar =
                (int_isk == AISK_UINT64) ? "uint64_t" :
                (int_isk == AISK_INT64)  ? "int64_t"  :
                (int_isk == AISK_UINT32) ? "uint32_t" :
                (int_isk == AISK_INT32)  ? "int32_t"  :
                (int_isk == AISK_ULONG)  ? "unsigned long" : "long";
            switch(_format) {
			case TNF_CONSTYPE:
				if(expr->expr_type == ASN_BASIC_REAL) {
                    return "double";
                } else if(expr->expr_type == ASN_BASIC_INTEGER) {
                    return int_scalar;
                } else if(asn1c_type_fits_long(arg, expr) == FL_FITS_UNSIGN) {
                    return "unsigned long";
                } else {
                    return "long";
                }
            case TNF_CTYPE:
            case TNF_RSAFE:
                if(expr->expr_type == ASN_BASIC_INTEGER) {
                    return int_scalar;
                } else if(expr->expr_type == ASN_BASIC_REAL) {
                    asn1cnst_range_t *range = asn1constraint_compute_OER_range(
                        expr->Identifier, ASN_BASIC_REAL,
                        expr->combined_constraints, ACT_EL_RANGE, 0, 0, 0);
                    if(range->narrowing == NARROW_FLOAT32) {
                        asn1constraint_range_free(range);
                        return "float";
                    } else {
                        asn1constraint_range_free(range);
                        return "double";
                    }
                } else if(asn1c_type_fits_long(arg, expr) == FL_FITS_UNSIGN) {
                    return "unsigned long";
                } else {
                    return "long";
                }
            default:
				typename = 0;
				switch(expr->expr_type) {
				case ASN_BASIC_INTEGER:
					typename = "NativeInteger"; break;
				case ASN_BASIC_ENUMERATED:
					typename = "NativeEnumerated"; break;
				case ASN_BASIC_REAL:
					typename = "NativeReal"; break;
				default:
					break;
				}
				break;
			}
			if(typename) {
				if(_format != TNF_INCLUDE)
					return typename;
				stdname = 1;
				break;
			}
		}
		}
		/* Fall through */
	default:
		if(expr->expr_type
		& (ASN_CONSTR_MASK | ASN_BASIC_MASK | ASN_STRING_MASK)) {
			if(_format == TNF_RSAFE)
				_format = TNF_CTYPE;
			stdname = 1;
			typename = ASN_EXPR_TYPE2STR(expr->expr_type);
			if(_format == TNF_INCLUDE) {
				if(expr->expr_type == ASN_CONSTR_SEQUENCE)
					typename = "constr_SEQUENCE";
				else if(expr->expr_type == ASN_CONSTR_CHOICE)
					typename = "constr_CHOICE";
				else if(expr->expr_type == ASN_CONSTR_SET)
					typename = "constr_SET";
				else if(expr->expr_type == ASN_CONSTR_SEQUENCE_OF)
					typename = "constr_SEQUENCE_OF";
				else if(expr->expr_type == ASN_CONSTR_SET_OF)
					typename = "constr_SET_OF";
				else if(expr->expr_type == ASN_CONSTR_OPEN_TYPE)
					typename = "OPEN_TYPE";
			}
		} else {
			_format = TNF_RSAFE;
			typename = expr->Identifier;
		}
	}

	prefix = stdname ? "" : asn1c_prefix_get();

	switch(_format) {
	case TNF_UNMODIFIED:
        return asn1c_make_identifier(
            AMI_MASK_ONLY_SPACES | AMI_NODELIMITER | (stdname ? 0 : AMI_USE_PREFIX), 0,
            prefix, MODULE_NAME_OF(exprid), exprid ? exprid->Identifier : typename,
            (char *)0);
	case TNF_INCLUDE:
        {
            char *open = ((!stdname || (arg->flags & A1C_INCLUDES_QUOTED))
                              ? "\""
                              : "<");
            char *close = ((!stdname || (arg->flags & A1C_INCLUDES_QUOTED))
                               ? ".h\""
                               : ".h>");
            char filename_storage[PATH_MAX];
            const char *filename = asn1c_make_identifier(
                AMI_MASK_ONLY_SPACES | AMI_NODELIMITER, 0, prefix,
                MODULE_NAME_OF(exprid), exprid ? exprid->Identifier : typename,
                (char *)0);
            const char *include_filename = stdname
                                               ? filename
                                               : asn1c_disambiguate_generated_filename(
                                                     filename);

            snprintf(filename_storage, sizeof(filename_storage), "%s",
                     include_filename);
            return asn1c_make_identifier(
                AMI_MASK_ONLY_SPACES | AMI_NODELIMITER, 0, open,
                filename_storage, close, (char *)0);
        }
	case TNF_SAFE:
		return asn1c_make_identifier(stdname ? 0 : AMI_USE_PREFIX, exprid, typename, (char*)0);
	case TNF_CTYPE:	/* C type */
	case TNF_CONSTYPE:	/* C type */
		return asn1c_make_identifier(stdname ? 0 : AMI_USE_PREFIX, exprid,
				exprid?"t":typename, exprid?0:"t", (char*)0);
	case TNF_RSAFE:	/* Recursion-safe type */
		if(exprid) {
			/* state variable. Retain the dynamically sized struct tag until the next call. */
			static char *rsafe_name;
			/* state variable. Track the allocated size of the struct tag. */
			static size_t rsafe_capacity;
			const char *id = asn1c_make_identifier(stdname ? 0 : AMI_USE_PREFIX, exprid, (char*)0);
			size_t id_len;
			size_t needed;
			char *new_name;

			if(!id) return NULL;
			id_len = strlen(id);
			if(id_len > SIZE_MAX - sizeof("struct ")) return NULL;
			needed = id_len + sizeof("struct ");
			if(needed > rsafe_capacity) {
				new_name = realloc(rsafe_name, needed);
				if(!new_name) return NULL;
				rsafe_name = new_name;
				rsafe_capacity = needed;
			}
			/* Preserve the full generated identifier, including any numbered suffix. */
			memcpy(rsafe_name, "struct ", sizeof("struct ") - 1);
			memcpy(rsafe_name + sizeof("struct ") - 1, id, id_len + 1);
			return rsafe_name;
		}
		/*
		 * Keep the recursion-safe "struct" keyword outside the generated
		 * type name, but still apply -fprefix to the struct tag itself.
		 *
		 * Pass an empty token after prefix so asn1c_make_identifier() does
		 * not insert an extra '_' between a prefix such as "S1AP_" and
		 * the generated type name. This yields
		 * "struct S1AP_Foo", not "struct S1AP__Foo".
		 */
		return asn1c_make_identifier(AMI_CHECK_RESERVED | AMI_NODELIMITER, 0,
			"struct", " ", prefix, "", MODULE_NAME_OF(exprid), typename,
			(char*)0);
	}

	assert(!"unreachable");
	return typename;
}

static asn1p_expr_type_e
expr_get_type(arg_t *arg, asn1p_expr_t *expr) {
        asn1p_expr_t *terminal;
        terminal = asn1f_find_terminal_type_ex(arg->asn, arg->ns, expr);
        if(terminal) return terminal->expr_type;
        return A1TC_INVALID;
}

enum asn1c_fitsfloat_e
asn1c_REAL_fits(arg_t *arg, asn1p_expr_t *expr) {
    asn1p_expr_type_e etype = expr_get_type(arg, arg->expr);
    if(etype == ASN_BASIC_REAL) {
        asn1cnst_range_t *range = asn1constraint_compute_OER_range(
            expr->Identifier, etype, expr->combined_constraints, ACT_EL_RANGE,
            0, 0, 0);
        enum asn1c_fitsfloat_e fits;
        switch(range->narrowing) {
        case NARROW_FLOAT32:
            fits = RL_FITS_FLOAT32;
            break;
        case NARROW_DOUBLE64:
            fits = RL_FITS_DOUBLE64;
            break;
        default:
            fits = RL_NOTFIT;
            break;
        }
        asn1constraint_range_free(range);
        return fits;
    } else {
        return 0;
    }
}

static int
asn1c_target_long_bits(void) {
    switch(asn1c_target_long_size) {
    case ASN_TARGET_LONG_32:
        return 32;
    case ASN_TARGET_LONG_64:
        return 64;
    case ASN_TARGET_LONG_AUTO:
    default:
        /*
         * Preserve the historical generated-output contract: without an
         * explicit target model, assume only the portable 32-bit long range.
         */
        return 32;
    }
}

static asn1c_integer_t
asn1c_signed_max_for_bits(int bits) {
    return (bits == 64) ? (asn1c_integer_t)INT64_MAX
                        : (asn1c_integer_t)INT32_MAX;
}

static asn1c_integer_t
asn1c_signed_min_for_bits(int bits) {
    return (bits == 64) ? -(asn1c_integer_t)INT64_MAX - 1
                        : -(asn1c_integer_t)INT32_MAX - 1;
}

static int
asn1c_value_fits_signed_long(asn1c_integer_t value, int bits) {
    return value >= asn1c_signed_min_for_bits(bits)
           && value <= asn1c_signed_max_for_bits(bits);
}

static int
asn1c_value_fits_uint64(asn1c_integer_t value) {
    if(value < 0)
        return 0;
#ifdef HAVE_128_BIT_INT
    return value <= (asn1c_integer_t)UINT64_MAX;
#else
    /*
     * Without __int128, asn1c_integer_t is intmax_t.  Every non-negative
     * representable intmax_t value is within uint64_t.
     */
    return 1;
#endif
}

static int
asn1c_value_fits_unsigned_long(asn1c_integer_t value, int bits) {
    if(value < 0)
        return 0;
    if(bits == 64)
        return asn1c_value_fits_uint64(value);
    return value <= (asn1c_integer_t)UINT32_MAX;
}

/*
 * Check whether the specified INTEGER or ENUMERATED type can be represented
 * using the generic 'long' or 'unsigned long' type.
 */
enum asn1c_fitslong_e
asn1c_type_fits_long(arg_t *arg, asn1p_expr_t *expr) {
	asn1cnst_range_t *range = 0;
	asn1cnst_edge_t left;
	asn1cnst_edge_t right;
	asn1p_expr_t *v;
    int long_bits = asn1c_target_long_bits();

	/* Descend to the terminal type */
    expr = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
    if(expr == 0) return FL_NOTFIT;

	/* The "fits into long" operation is relevant only for integer types */
	switch(expr->expr_type) {
	case ASN_BASIC_INTEGER:
	case ASN_BASIC_ENUMERATED:
		break;
	default:
		return FL_NOTFIT;
	}

	/*
	 * First, evaluate the range of explicitly given identifiers.
	 */
	TQ_FOR(v, &(expr->members), next) {
		if(v->expr_type != A1TC_UNIVERVAL)
			continue;
        if(!asn1c_value_fits_signed_long(v->value->value.v_integer,
                                         long_bits))
			return FL_NOTFIT;
	}

	if(!expr->combined_constraints) 
		return (arg->flags & A1C_USE_WIDE_TYPES)
			? FL_NOTFIT : FL_PRESUMED;

	/*
	 * Second, if -fbless-SIZE is given, the (SIZE()) constraint may be
	 * applied (non-standard! but we can deal with this) to the type.
	 * Check the range.
	 */
	range = asn1constraint_compute_constraint_range(expr->Identifier,
		expr->expr_type,
		expr->combined_constraints, ACT_CT_SIZE, 0, 0,
		CPR_simulate_fbless_SIZE);
	if(range) {
		if(!range->incompatible) {
			right = range->right;
            if(right.type == ARE_VALUE && right.value <= long_bits / 8) {
                asn1constraint_range_free(range);
				return FL_FITS_SIGNED;
            }
		}
		asn1constraint_range_free(range);
	}

	/*
	 * Third, pull up the PER visible range of the INTEGER.
	 */
	range = asn1constraint_compute_PER_range(expr->Identifier, expr->expr_type,
		expr->combined_constraints, ACT_EL_RANGE, 0, 0, 0);

	if(!range
	/* Commenting out
    || range->extensible
     * because this may or may not indicate wide type.
     */
    || (range->extensible && (arg->flags & A1C_USE_WIDE_TYPES))
	|| range->empty_constraint
	|| range->incompatible
	|| range->not_PER_visible
	) {
		asn1constraint_range_free(range);
		return (arg->flags & A1C_USE_WIDE_TYPES)
			? FL_NOTFIT : FL_PRESUMED;
	}

	left = range->left;
	right = range->right;
	asn1constraint_range_free(range);

	/* Special case for unsigned */
    if(!(arg->flags & A1C_USE_WIDE_TYPES) && left.type == ARE_VALUE
       && left.value >= 0
       && asn1c_value_fits_signed_long(left.value, long_bits)
       && right.type == ARE_MAX) {
        return FL_FITS_UNSIGN;
    }

    if(left.type == ARE_VALUE && right.type == ARE_VALUE) {
        if(asn1c_value_fits_signed_long(left.value, long_bits)
           && asn1c_value_fits_signed_long(right.value, long_bits))
            return FL_FITS_SIGNED;
        if(left.value >= 0
           && asn1c_value_fits_unsigned_long(right.value, long_bits))
            return FL_FITS_UNSIGN;
        return FL_NOTFIT;
    }

	/* If some fixed value is outside of signed target range, not fit. */
    if(left.type == ARE_VALUE
       && !asn1c_value_fits_signed_long(left.value, long_bits)) {
        return FL_NOTFIT;
    }
    if(right.type == ARE_VALUE
       && !asn1c_value_fits_signed_long(right.value, long_bits)) {
        return FL_NOTFIT;
    }

	/* If the range is open, fits only unless -fwide-types is given */
	if(left.type != ARE_VALUE || right.type != ARE_VALUE) {
		return (arg->flags & A1C_USE_WIDE_TYPES)
			? FL_NOTFIT : FL_PRESUMED;
	}

    return FL_FITS_SIGNED;
}

/*
 * Fetch the PER-visible value range of an INTEGER as 128-bit edges.
 * Returns 0 and fills the has_lo/lo, has_hi/hi and extensible outputs on
 * success; returns -1 if the range is unusable (incompatible / empty /
 * not PER-visible).
 */
static int
asn1c_int_value_range(arg_t *arg, asn1p_expr_t *expr,
                      int *has_lo, asn1c_integer_t *lo,
                      int *has_hi, asn1c_integer_t *hi,
                      int *extensible) {
    asn1cnst_range_t *range;
    asn1p_expr_t *t;

    *has_lo = *has_hi = *extensible = 0;

    t = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
    if(!t || !t->combined_constraints)
        return -1;

    range = asn1constraint_compute_PER_range(t->Identifier, t->expr_type,
        t->combined_constraints, ACT_EL_RANGE, 0, 0, 0);
    if(!range || range->incompatible || range->empty_constraint
       || range->not_PER_visible) {
        asn1constraint_range_free(range);
        return -1;
    }
    *extensible = range->extensible;
    if(range->left.type == ARE_VALUE) { *has_lo = 1; *lo = range->left.value; }
    if(range->right.type == ARE_VALUE) { *has_hi = 1; *hi = range->right.value; }
    asn1constraint_range_free(range);
    return 0;
}

asn1c_integer_storage_kind_e
asn1c_select_integer_storage(arg_t *arg, asn1p_expr_t *expr) {
    asn_integer_native_type_e mode = asn1c_integer_native_type;
    enum asn1c_fitslong_e fl = asn1c_type_fits_long(arg, expr);
    asn1p_expr_t *t;
    int has_lo = 0, has_hi = 0, ext = 0, bounded;
    asn1c_integer_t lo = 0, hi = 0;
    /* Fixed-width comparison limits expressed in the 128-bit work type. */
    const asn1c_integer_t I32MAX = (asn1c_integer_t)INT32_MAX;
    const asn1c_integer_t I32MIN = (asn1c_integer_t)INT32_MIN;
    const asn1c_integer_t U32MAX = (asn1c_integer_t)UINT32_MAX;
    const asn1c_integer_t I64MAX = (asn1c_integer_t)INT64_MAX;
    const asn1c_integer_t I64MIN = -(asn1c_integer_t)INT64_MAX - 1;

    t = WITH_MODULE_NAMESPACE(
        expr->module, expr_ns,
        asn1f_find_terminal_type_ex(arg->asn, expr_ns, expr));
    if(!t || t->expr_type != ASN_BASIC_INTEGER)
        return AISK_INTEGER_T;

    /*
     * auto preserves the traditional storage decision exactly: signed/
     * unsigned long for ranges that fit the conservative 32-bit native
     * window, INTEGER_t otherwise.  This keeps the default-generated API
     * unchanged.  Fixed-width int32_t/uint32_t/int64_t/uint64_t storage is
     * opt-in through the explicit modes below.
     */
    if(mode == AINT_NATIVE_AUTO) {
        if(fl == FL_FITS_UNSIGN) return AISK_ULONG;
        if(fl == FL_NOTFIT) return AISK_INTEGER_T;
        return AISK_LONG;   /* FL_FITS_SIGNED / FL_PRESUMED */
    }

    bounded = (asn1c_int_value_range(arg, expr, &has_lo, &lo, &has_hi, &hi,
                                     &ext) == 0)
              && !ext && has_lo && has_hi;

    if(!bounded) {
        switch(mode) {
        case AINT_NATIVE_INT32:  return (fl == FL_NOTFIT) ? AISK_INTEGER_T : AISK_INT32;
        case AINT_NATIVE_INT64:  return (fl == FL_NOTFIT) ? AISK_INTEGER_T : AISK_INT64;
        case AINT_NATIVE_UINT32:
        case AINT_NATIVE_UINT64: return AISK_INTEGER_T; /* cannot prove non-negative */
        default:                 return AISK_INTEGER_T;
        }
    }

    switch(mode) {
    case AINT_NATIVE_INT32:
        if(lo >= I32MIN && hi <= I32MAX) return AISK_INT32;
        return AISK_INTEGER_T;
    case AINT_NATIVE_UINT32:
        if(lo >= 0 && hi <= U32MAX) return AISK_UINT32;
        return AISK_INTEGER_T;
    case AINT_NATIVE_INT64:
        if(lo >= I64MIN && hi <= I64MAX) return AISK_INT64;
        return AISK_INTEGER_T;
    case AINT_NATIVE_UINT64:
        if(lo >= 0 && asn1c_value_fits_uint64(hi)) return AISK_UINT64;
        return AISK_INTEGER_T;

    default:            /* AINT_NATIVE_AUTO handled above */
        return AISK_INTEGER_T;
    }
}
