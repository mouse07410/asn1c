#include "asn1c_internal.h"
#include "asn1c_compat.h"
#include "asn1c_fdeps.h"
#include "asn1c_lang.h"
#include "asn1c_misc.h"
#include "asn1c_save.h"
#include "asn1c_out.h"

#ifndef HAVE_SYMLINK
#define symlink(a,b) (errno=ENOSYS, -1)
#endif

/* Pedantically check fprintf's return value. */
static int safe_fprintf(FILE *fp, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int ret = vfprintf(fp, fmt, ap);
    va_end(ap);
    assert(ret >= 0);
    return ret;
}

/* Pedantically check fwrite's return value. */
static size_t safe_fwrite(const void *ptr, size_t size, size_t nitems, FILE *stream) {
    size_t ret = fwrite(ptr, 1, size * nitems, stream);
    assert(ret == size * nitems);
    return ret;
}

#define	HINCLUDE(s)						\
	((arg->flags & A1C_INCLUDES_QUOTED)			\
		? safe_fprintf(fp_h, "#include \"%s\"\n", s)		\
		: safe_fprintf(fp_h, "#include <%s>\n", s))		\

enum include_type_result {
    TI_NOT_INCLUDED,
    TI_INCLUDED_FROM_BULK,
    TI_INCLUDED_FROM_CMDLINE
};

static int asn1c_dump_streams(arg_t *arg, asn1c_dep_chainset *, const char *, int, char **);
static int asn1c_print_streams(arg_t *arg);
static int asn1c_save_streams(arg_t *arg, asn1c_dep_chainset *, const char *,
                              int, char **);
static int asn1c_copy_over(arg_t *arg, const char *destdir, const char *path,
                           const char *msg);
static int identical_files(const char *fname1, const char *fname2);
static int need_to_generate_pdu_collection(arg_t *arg);
static abuf *generate_pdu_collection(arg_t *arg);
static int generate_pdu_collection_file(arg_t *arg, const char *destdir);
static int generate_preamble(arg_t *, FILE *, int optc, char **argv);
static enum include_type_result include_type_to_pdu_collection(arg_t *arg);
static int pdu_collection_has_unused_types(arg_t *arg);
static const char *generate_pdu_C_definition(void);
static void asn1c__cleanup_pdu_type(void);
static int generate_constant_file(arg_t *arg, const char *destdir);
static void warn_if_conflicts_with_system_headers(const char *filename, const char *typename);

static int
asn1c__save_asn_config(arg_t *arg, const char *destdir,
                       const char *cfgfile_name) {
    FILE *mkf;

    mkf = asn1c_open_file(destdir, cfgfile_name, "", 0);
    if(mkf == NULL) {
        perror(cfgfile_name);
        return -1;
    }

    safe_fprintf(mkf, "// Generated automatically. Don't edit manually!\n\n");

    /* Persist the standards policy for every generated runtime build. */
    if(arg->flags & A1C_STRICT_MODE)
        safe_fprintf(mkf, "#define ASN_STRICT_MODE 1\n");

    /* Persist the compatibility policy for every generated runtime build. */
    if(arg->flags & A1C_TOLERANT_UTC_TIME)
        safe_fprintf(mkf, "#define ASN_ENABLE_TOLERANT_UTCTIME 1\n");

    if(!(arg->flags & A1C_GEN_BER))
        safe_fprintf(mkf, "#define ASN_DISABLE_BER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_XER))
        safe_fprintf(mkf, "#define ASN_DISABLE_XER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_OER))
        safe_fprintf(mkf, "#define ASN_DISABLE_OER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_UPER))
        safe_fprintf(mkf, "#define ASN_DISABLE_UPER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_APER))
        safe_fprintf(mkf, "#define ASN_DISABLE_APER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_PRINT))
        safe_fprintf(mkf, "#define ASN_DISABLE_PRINT_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_RFILL))
        safe_fprintf(mkf, "#define ASN_DISABLE_RFILL_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_JER))
        safe_fprintf(mkf, "#define ASN_DISABLE_JER_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_CBOR))
        safe_fprintf(mkf, "#define ASN_DISABLE_CBOR_SUPPORT 1\n");
    if(!(arg->flags & A1C_GEN_CER))
        safe_fprintf(mkf, "#define ASN_DISABLE_CER_SUPPORT 1\n");

    fclose(mkf);
    safe_fprintf(stderr, "Generated %s%s\n", destdir, cfgfile_name);

    return 0;
}

static int
asn1c__save_library_makefile(arg_t *arg, const asn1c_dep_chainset *deps,
                             const char *datadir, const char *destdir,
                             const char *makefile_name) {
    asn1p_module_t *mod;
    FILE *mkf;

	mkf = asn1c_open_file(destdir, makefile_name, "", 0);
	if(mkf == NULL) {
		perror(makefile_name);
		return -1;
	}

	safe_fprintf(mkf, "ASN_MODULE_SRCS=");
	TQ_FOR(mod, &(arg->asn->modules), mod_next) {
		TQ_FOR(arg->expr, &(mod->members), next) {
			int is_class_reference;

			/* Skip encoding instructions */
			if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;

			is_class_reference =
				asn1c_expression_is_defined_object_class_reference(
					arg, arg->expr);
			if(is_class_reference < 0) {
				fclose(mkf);
				return -1;
			}
			if(is_class_reference > 0) continue;
			
			/* Skip types that are not PDU dependencies if -fgen-only-pdu-deps is set */
			if((arg->flags & A1C_GEN_ONLY_PDU_DEPS) && 
			   !(arg->expr->_mark & TM_PDU_DEPENDENCY)) {
				continue;
			}
			if(asn1_lang_map[arg->expr->meta_type]
				[arg->expr->expr_type].type_cb &&
				(arg->expr->meta_type != AMT_VALUE)) {
                const char *filename = asn1c_disambiguate_generated_filename(
                    asn1c_make_identifier(AMI_MASK_ONLY_SPACES | AMI_USE_PREFIX,
                                          arg->expr, (char *)0));
				safe_fprintf(mkf, "\t\\\n\t%s%s.c", destdir, filename);
			}
		}
	}
	safe_fprintf(mkf, "\n\nASN_MODULE_HDRS=");
	TQ_FOR(mod, &(arg->asn->modules), mod_next) {
		TQ_FOR(arg->expr, &(mod->members), next) {
			int is_class_reference;

			/* Skip encoding instructions */
			if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;

			is_class_reference =
				asn1c_expression_is_defined_object_class_reference(
					arg, arg->expr);
			if(is_class_reference < 0) {
				fclose(mkf);
				return -1;
			}
			if(is_class_reference > 0) continue;
			
			/* Skip types that are not PDU dependencies if -fgen-only-pdu-deps is set */
			if((arg->flags & A1C_GEN_ONLY_PDU_DEPS) && 
			   !(arg->expr->_mark & TM_PDU_DEPENDENCY)) {
				continue;
			}
			if(asn1_lang_map[arg->expr->meta_type]
				[arg->expr->expr_type].type_cb &&
				(arg->expr->meta_type != AMT_VALUE)) {
                const char *filename = asn1c_disambiguate_generated_filename(
                    asn1c_make_identifier(AMI_MASK_ONLY_SPACES | AMI_USE_PREFIX,
                                          arg->expr, (char *)0));
                safe_fprintf(mkf, "\t\\\n\t%s%s.h", destdir, filename);
            }
		}
	}
	safe_fprintf(mkf, "\n\n");

	/*
	 * Move necessary skeleton files and add them to Makefile.am.targets.
	 */
    asn1c_dep_chain *dlist = asn1c_deps_flatten(deps, ~FDEP_CONVERTER);
    if(dlist) {
		char dstpath[PATH_MAX];
		char *dir_end;
		size_t dlen = strlen(datadir);

		assert(dlen < (sizeof(dstpath) / 2 - 2));
		memcpy(dstpath, datadir, dlen);
		dir_end = dstpath + dlen;
		*dir_end++ = '/';

		for(size_t i = 0; i < dlist->deps_count; i++) {
			char where[32]; /* Location of the */
			char *what_kind;	/* HDRS or SRCS */
			const asn1c_dep_filename *dep_file = dlist->deps[i];
			char *fname = dep_file->filename;
			char *dotH;

			assert(strlen(fname) < (sizeof(dstpath) / 2));
			strcpy(dir_end, fname);

			if(arg->flags & A1C_DEBUG) {
				snprintf(where, sizeof(where), "(line %d col %d)",
				dep_file->lineno, dep_file->column);
			} else {
				where[0] = '\0';
			}

            if(asn1c_copy_over(arg, destdir, dstpath, where) == -1) {
                safe_fprintf(mkf, ">>>ABORTED<<<");
				fclose(mkf);
                asn1c_dep_chain_free(dlist);
				return -1;
			}

			/* HDRS versus SRCS */
			dotH = strrchr(fname, 'h');
			if(dotH && fname < dotH && dotH[-1] == '.' && !dotH[1]) {
				what_kind = "HDRS";
			} else {
				what_kind = "SRCS";
			}
            safe_fprintf(mkf, "ASN_MODULE_%s+=%s%s\n", what_kind, destdir,
                         fname);
        }

		asn1c_dep_chain_free(dlist);
	}

	safe_fprintf(
		mkf,
		"\n"
		"ASN_MODULE_CFLAGS=%s%s%s%s%s%s%s%s%s%s",
		(arg->flags & A1C_GEN_BER) ? "" : "-DASN_DISABLE_BER_SUPPORT ",
		(arg->flags & A1C_GEN_CER) ? "" : "-DASN_DISABLE_CER_SUPPORT ",
		(arg->flags & A1C_GEN_XER) ? "" : "-DASN_DISABLE_XER_SUPPORT ",
		(arg->flags & A1C_GEN_OER) ? "" : "-DASN_DISABLE_OER_SUPPORT ",
		(arg->flags & A1C_GEN_UPER) ? "" : "-DASN_DISABLE_UPER_SUPPORT ",
		(arg->flags & A1C_GEN_APER) ? "" : "-DASN_DISABLE_APER_SUPPORT ",
		(arg->flags & A1C_GEN_PRINT) ? "" : "-DASN_DISABLE_PRINT_SUPPORT ",
		(arg->flags & A1C_GEN_RFILL) ? "" : "-DASN_DISABLE_RFILL_SUPPORT ",
		(arg->flags & A1C_GEN_JER) ? "" : "-DASN_DISABLE_JER_SUPPORT ",
		(arg->flags & A1C_GEN_CBOR) ? "" : "-DASN_DISABLE_CBOR_SUPPORT ");

	safe_fprintf(
		mkf,
		"\n\n"
		"lib_LTLIBRARIES+=libasncodec.la\n"
		"libasncodec_la_SOURCES="
		"$(ASN_MODULE_SRCS) $(ASN_MODULE_HDRS)\n"
		"libasncodec_la_CPPFLAGS=-I$(top_srcdir)/%s\n"
		"libasncodec_la_CFLAGS=$(ASN_MODULE_CFLAGS)\n"
		"libasncodec_la_LDFLAGS=-lm\n", destdir);
	fclose(mkf);
    safe_fprintf(stderr, "Generated %s%s\n", destdir, makefile_name);

    return 0;
}

static int
asn1c__save_example_mk_makefile(arg_t *arg, const asn1c_dep_chainset *deps,
                                const char *datadir, const char *destdir,
                                const char *makefile_name,
                                const char *library_makefile_name, int argc,
                                char **argv) {
    FILE *mkf;
    asn1c_dep_chain *dlist = asn1c_deps_flatten(deps, FDEP_CONVERTER);

    /* Generate converter-example.mk snippet */
    mkf = asn1c_open_file(destdir, makefile_name, "", 0);
    if(mkf == NULL) {
        perror(makefile_name);
        asn1c_dep_chain_free(dlist);
        return -1;
    }
    
    int has_pdu_collection = need_to_generate_pdu_collection(arg);
    const char *prefix = asn1c_prefix_get();
    
    safe_fprintf(
        mkf,
        "# Generated by asn1c. Use 'make' to compile the converter example.\n"
        "#\n"
        "# If compiling manually without make, you must:\n"
        "# 1. Use the -S flag when running asn1c to copy all required skeleton files\n"
        "# 2. Compile with: -I. -lm flags\n"
        "# 3. Include ALL .c files in the directory\n"
        "#\n"
        "# Recommended: just use 'make' instead of manual compilation\n");
    
    /* Add helpful comments for PDU collection usage */
    if(has_pdu_collection) {
        safe_fprintf(mkf,
            "#\n"
            "# PDU COLLECTION MODE: Multiple PDU types are available.\n"
            "# The converter-example will default to the first PDU in pdu_collection.c\n"
            "#\n"
            "# To use a specific PDU type, add -DPDU=<TypeName> to CFLAGS below.\n");
        if(prefix && prefix[0]) {
            safe_fprintf(mkf,
                "# NOTE: With -fprefix=%s, type names are prefixed.\n"
                "# Example: -DPDU=%sYourTypeName\n",
                prefix, prefix);
        } else {
            safe_fprintf(mkf,
                "# Example: -DPDU=Certificate\n");
        }
        safe_fprintf(mkf,
            "#\n"
            "# See pdu_collection.c for the list of available PDU types.\n");
    }
    
    safe_fprintf(mkf, "\n"
        "include %s%s\n\n"
        "LIBS += -lm\n"
        "CFLAGS += $(ASN_MODULE_CFLAGS) %s%s%s%s%s%s%s%s%s%s-I.\n"
        "ASN_LIBRARY ?= libasncodec.a\n"
        "ASN_PROGRAM ?= converter-example\n"
        "ASN_PROGRAM_SRCS ?= ",
        destdir, library_makefile_name,
        (arg->flags & A1C_PDU_TYPE) ? generate_pdu_C_definition() : "",
        (arg->flags & A1C_GEN_BER) ? "": "-DASN_DISABLE_BER_SUPPORT ",
        (arg->flags & A1C_GEN_CER) ? "": "-DASN_DISABLE_CER_SUPPORT ",
        (arg->flags & A1C_GEN_XER) ? "": "-DASN_DISABLE_XER_SUPPORT ",
        (arg->flags & A1C_GEN_OER) ? "": "-DASN_DISABLE_OER_SUPPORT ",
        (arg->flags & A1C_GEN_UPER) ? "": "-DASN_DISABLE_UPER_SUPPORT ",
        (arg->flags & A1C_GEN_APER) ? "": "-DASN_DISABLE_APER_SUPPORT ",
        (arg->flags & A1C_GEN_PRINT) ? "": "-DASN_DISABLE_PRINT_SUPPORT ",
        (arg->flags & A1C_GEN_RFILL) ? "": "-DASN_DISABLE_RFILL_SUPPORT ",
        has_pdu_collection ? "-DASN_PDU_COLLECTION " : "");

    if(dlist) {
        for(size_t i = 0; i < dlist->deps_count; i++) {
            char dstpath[PATH_MAX];
            int ret = snprintf(dstpath, sizeof(dstpath), "%s/%s", datadir,
                               dlist->deps[i]->filename);
            assert(ret > 0 && (size_t)ret < sizeof(dstpath));
            if(asn1c_copy_over(arg, destdir, dstpath, "implicit") == -1) {
                safe_fprintf(mkf, ">>>ABORTED<<<");
                fclose(mkf);
                asn1c_dep_chain_free(dlist);
                return -1;
			}
            safe_fprintf(mkf, "\\\n\t%s%s", destdir, dlist->deps[i]->filename);
        }
        asn1c_dep_chain_free(dlist);
    }

    if(need_to_generate_pdu_collection(arg)) {
        safe_fprintf(mkf, "\\\n\t%spdu_collection.c", destdir);
        if(generate_pdu_collection_file(arg, destdir)) {
            fclose(mkf);
            return -1;
        }
    }

	safe_fprintf(
		mkf,
		"\n\nall: $(ASN_PROGRAM)\n"
		"\n$(ASN_PROGRAM): $(ASN_LIBRARY) $(ASN_PROGRAM_SRCS:.c=.o)"
		"\n\t$(CC) $(CFLAGS) $(CPPFLAGS) -o $(ASN_PROGRAM) "
		"$(ASN_PROGRAM_SRCS:.c=.o) $(LDFLAGS) $(ASN_LIBRARY) $(LIBS)\n"
		"\n$(ASN_LIBRARY): $(ASN_MODULE_SRCS:.c=.o)"
		"\n\t$(AR) rcs $@ $(ASN_MODULE_SRCS:.c=.o)\n"
		"\n# Track header dependencies so that objects are rebuilt when any"
		"\n# included header (e.g. a skeleton header) changes. Without this,"
		"\n# stale objects compiled against an older header layout may be"
		"\n# linked together, causing hard-to-debug memory corruption."
		"\nDEPFLAGS = -MMD -MP\n"
		"\n%%.o: %%.c"
		"\n\t$(CC) $(CFLAGS) $(DEPFLAGS) -o $@ -c $<\n"
		"\n-include $(ASN_MODULE_SRCS:.c=.d) $(ASN_PROGRAM_SRCS:.c=.d)\n"
		"\nclean:"
		"\n\trm -f $(ASN_PROGRAM) $(ASN_LIBRARY)"
		"\n\trm -f $(ASN_MODULE_SRCS:.c=.o) $(ASN_PROGRAM_SRCS:.c=.o)"
		"\n\trm -f $(ASN_MODULE_SRCS:.c=.d) $(ASN_PROGRAM_SRCS:.c=.d)\n"
		"\nregen: regenerate-from-asn1-source\n"
		"\nregenerate-from-asn1-source:\n\t");

    for(int i = 0; i < argc; i++) {
        safe_fprintf(mkf, "%s%s", i ? " " : "", argv[i]);
    }
    safe_fprintf(mkf, "\n\n");

    fclose(mkf);
    safe_fprintf(stderr, "Generated %s%s\n", destdir, makefile_name);

	return 0;
}

static int
asn1c__save_example_am_makefile(arg_t *arg, const asn1c_dep_chainset *deps, const char *datadir,
                                const char *destdir, const char *makefile_name,
                                const char *library_makefile_name, int argc,
                                char **argv) {
	FILE *mkf;
	asn1c_dep_chain *dlist = asn1c_deps_flatten(deps, FDEP_CONVERTER);

	/* Generate example.am snippet */
	mkf = asn1c_open_file(destdir, makefile_name, "", 0);
	if(mkf == NULL) {
		asn1c_dep_chain_free(dlist);
		return -1;
	}
	safe_fprintf(mkf,
	             "include %s%s\n\n"
	             "bin_PROGRAMS += asn1convert\n"
	             "asn1convert_CFLAGS = $(ASN_MODULE_CFLAGS) %s%s%s%s%s%s%s%s%s%s%s%s\n"
	             "asn1convert_CPPFLAGS = -I$(top_srcdir)/%s\n"
	             "asn1convert_LDADD = libasncodec.la\n"
	             "asn1convert_SOURCES = ",
	             destdir, library_makefile_name,
	             (arg->flags & A1C_PDU_TYPE) ? generate_pdu_C_definition() : "",
                 (arg->flags & A1C_GEN_BER) ? "": "-DASN_DISABLE_BER_SUPPORT ",
                 (arg->flags & A1C_GEN_CER) ? "": "-DASN_DISABLE_CER_SUPPORT ",
                 (arg->flags & A1C_GEN_XER) ? "": "-DASN_DISABLE_XER_SUPPORT ",
                 (arg->flags & A1C_GEN_OER) ? "": "-DASN_DISABLE_OER_SUPPORT ",
                 (arg->flags & A1C_GEN_UPER) ? "": "-DASN_DISABLE_UPER_SUPPORT ",
                 (arg->flags & A1C_GEN_APER) ? "": "-DASN_DISABLE_APER_SUPPORT ",
                 (arg->flags & A1C_GEN_PRINT) ? "": "-DASN_DISABLE_PRINT_SUPPORT ",
                 (arg->flags & A1C_GEN_RFILL) ? "": "-DASN_DISABLE_RFILL_SUPPORT ",
                 (arg->flags & A1C_GEN_JER) ? "": "-DASN_DISABLE_JER_SUPPORT ",
                 (arg->flags & A1C_GEN_CBOR) ? "": "-DASN_DISABLE_CBOR_SUPPORT ",
	             need_to_generate_pdu_collection(arg) ? "-DASN_PDU_COLLECTION " : "", destdir);

	if(dlist) {
		for(size_t i = 0; i < dlist->deps_count; i++) {
			char dstpath[PATH_MAX];
			int ret = snprintf(dstpath, sizeof(dstpath), "%s/%s", datadir,
			                   dlist->deps[i]->filename);
			assert(ret > 0 && (size_t)ret < sizeof(dstpath));
			if(asn1c_copy_over(arg, destdir, dstpath, "implicit") == -1) {
				safe_fprintf(mkf, ">>>ABORTED<<<");
				fclose(mkf);
				asn1c_dep_chain_free(dlist);
				return -1;
			}
			safe_fprintf(mkf, "\\\n\t%s%s", destdir, dlist->deps[i]->filename);
		}
		asn1c_dep_chain_free(dlist);
	}

	if(need_to_generate_pdu_collection(arg)) {
		safe_fprintf(mkf, "\\\n\t%spdu_collection.c", destdir);
		if(generate_pdu_collection_file(arg, destdir)) {
			fclose(mkf);
			return -1;
		}
	}

	safe_fprintf(mkf,
	             "\nregen: regenerate-from-asn1-source\n"
	             "\nregenerate-from-asn1-source:\n\t");

	for(int i = 0; i < argc; i++)
		safe_fprintf(mkf, "%s%s", i ? " " : "", argv[i]);
	safe_fprintf(mkf, "\n\n");

	fclose(mkf);
	safe_fprintf(stderr, "Generated %s%s\n", destdir, makefile_name);

	return 0;
}

static int
asn1c__save_autotools_example(const char *destdir,
                              const char *program_makefile_name) {
	FILE *fd;
	const char* confac = "configure.ac";
	const char* makeam = "Makefile.am";

	if ((access(confac, F_OK) != -1)
	    || (access(makeam, F_OK) != -1))
	{
		safe_fprintf(stderr, "Refusing to overwrite existing '%s' or '%s'\n", confac, makeam);
		return -1;
	}

	fd = asn1c_open_file("", confac, "", 0);
	if(fd == NULL) {
		perror(confac);
		return -1;
	}

	safe_fprintf(fd,
	             "AC_INIT([asn1convert],[0.1])\n"
	             "AM_INIT_AUTOMAKE([-Werror foreign subdir-objects])\n"
	             "AC_PREREQ([2.62])\n"
	             "AC_PROG_CC\n"
	             "LT_INIT\n"
	             "AM_SILENT_RULES([yes])\n"
	             "AC_CONFIG_FILES([Makefile])\n"
	             "AC_OUTPUT\n");
	fclose(fd);
	safe_fprintf(stderr, "Generated minimal example %s\n", confac);

	fd = asn1c_open_file("", makeam, "", 0);
	if(fd == NULL) {
		perror(makeam);
		return -1;
	}

	safe_fprintf(fd,
	             "bin_PROGRAMS =\n"
	             "lib_LTLIBRARIES =\n"
	             "include %s%s\n\n",
	             destdir, program_makefile_name);

	fclose(fd);
	safe_fprintf(stderr, "Generated minimal example %s\n", makeam);
	safe_fprintf(stderr, "\nRun the following to generate a configure script:\n");
	safe_fprintf(stderr, "$ autoreconf --force --install\n");
	return 0;
}

static int
can_generate_pdu_collection(arg_t *arg) {
    abuf *buf = generate_pdu_collection(arg);
    if(!buf) {
        return -1;
    }
    abuf_free(buf);
    return 0;
}

int
asn1c_save_compiled_output(arg_t *arg, const char *datadir, const char *destdir,
                           int argc, int optc, char **argv) {
    int ret = -1;

    const char* example_am_makefile = "Makefile.am.asn1convert";
    const char* program_makefile = "converter-example.mk";
    const char* library_makefile = "Makefile.am.libasncodec";
    const char* cfgfile_name = "asn_config.h";

    /*
     * Early check that we can properly generate PDU collection.
     */
    if(can_generate_pdu_collection(arg) == -1) {
        return -1;
    }

    asn1c_dep_chainset *deps;
    do {
        asn1p_module_t *mod;

        deps = asn1c_read_file_dependencies(arg, datadir);
        if(!deps && datadir) {
            WARNING(
                "Cannot read file-dependencies information "
                "from %s\n",
                datadir);
        }

        ret = 0;
        TQ_FOR(mod, &(arg->asn->modules), mod_next) {
            TQ_FOR(arg->expr, &(mod->members), next) {
                int is_class_reference;

                /* Skip encoding instructions */
                if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;

                is_class_reference =
                    asn1c_expression_is_defined_object_class_reference(
                        arg, arg->expr);
                if(is_class_reference < 0) {
                    ret = -1;
                    break;
                }
                if(is_class_reference > 0) continue;
                
                /* Skip types that are not PDU dependencies if -fgen-only-pdu-deps is set */
                if((arg->flags & A1C_GEN_ONLY_PDU_DEPS) && 
                   !(arg->expr->_mark & TM_PDU_DEPENDENCY)) {
                    continue;
                }

                if(asn1_lang_map[arg->expr->meta_type][arg->expr->expr_type]
                       .type_cb &&
                   (arg->expr->meta_type != AMT_VALUE)) {
                    ret = asn1c_dump_streams(arg, deps, destdir, optc, argv);
                    if(ret) break;
                }
            }
            if(ret) break;
        }

        /*
         * Dump out the Makefile template and the rest of the support code.
         */
        if((arg->flags & A1C_PRINT_COMPILED)
           || (arg->flags & A1C_OMIT_SUPPORT_CODE)) {
            /* Preserve an earlier failure; return already holds 0 on success. */
            break;
        }

        if(ret) break;

        ret = asn1c__save_asn_config(arg, destdir, cfgfile_name);
        if(ret) break;

        ret = asn1c__save_library_makefile(arg, deps, datadir, destdir,
                                           library_makefile);
        if(ret) break;

        if(arg->flags & A1C_GEN_EXAMPLE) {
            ret = asn1c__save_example_mk_makefile(arg, deps, datadir, destdir,
                                                  program_makefile,
                                                  library_makefile, argc, argv);
            if(ret) break;
            ret = asn1c__save_example_am_makefile(arg, deps, datadir, destdir,
                                                  example_am_makefile,
                                                  library_makefile, argc, argv);
            if(ret) break;

            if(arg->flags & A1C_GEN_AUTOTOOLS_EXAMPLE) {
                ret = asn1c__save_autotools_example(destdir, example_am_makefile);
                if(ret) break;
            }
        }
    } while(0);

    asn1c_dep_chainset_free(deps);
    asn1c__cleanup_pdu_type();

    if(generate_constant_file(arg, destdir) && ret == 0)
        ret = -1;

    return ret;
}

/*
 * Dump the streams.
 */
static int
asn1c_dump_streams(arg_t *arg, asn1c_dep_chainset *deps, const char *destdir,
                   int optc, char **argv) {
    if(arg->flags & A1C_PRINT_COMPILED) {
		return asn1c_print_streams(arg);
	} else {
		return asn1c_save_streams(arg, deps, destdir, optc, argv);
	}
}

static int
asn1c_print_streams(arg_t *arg)  {
	compiler_streams_t *cs = arg->expr->data;
	asn1p_expr_t *expr = arg->expr;
	int i;

	for(i = 1; i < OT_MAX; i++) {
		out_chunk_t *ot;
		if(TQ_FIRST(&cs->destination[i].chunks) == NULL)
			continue;

		printf("\n/*** <<< %s [%s] >>> ***/\n\n",
			_compiler_stream2str[i],
			expr->Identifier);

		TQ_FOR(ot, &(cs->destination[i].chunks), next) {
			safe_fwrite(ot->buf, ot->len, 1, stdout);
		}
	}

	return 0;
}

/*
 * Purpose: Write a compiled type's C and header output streams to disk.
 * Source: asn1c compiler output writer, extended in 2026.
 * Version: 2026-10-23.
 * Inputs: arg is the compiler context; deps tracks skeleton dependencies;
 * destdir is the output directory; optc and argv describe compiler options.
 * Return: Zero on success, negative on a file or compilation error.
 * Exceptions: None; file failures are reported by return.
 * Responsible party: asn1c maintainers.
 * History: Place forward declarations before courtesy includes for #588.
 * Example: Called by asn1c_dump_streams for each generated type.
 */
static int
asn1c_save_streams(arg_t *arg, asn1c_dep_chainset *deps, const char *destdir,
                   int optc, char **argv) {
    asn1p_expr_t *expr = arg->expr;
	compiler_streams_t *cs = expr->data;
	out_chunk_t *ot;
	FILE *fp_c, *fp_h;
	char *tmpname_c, *tmpname_h;
	char name_buf[FILENAME_MAX];
	const char *header_id;
	const char *c_retained = "";
	const char *h_retained = "";
	char *filename;

	if(cs == NULL) {
		safe_fprintf(stderr, "Cannot compile %s at line %d\n",
			expr->Identifier, expr->_lineno);
		return -1;
	}

	filename = strdup(asn1c_disambiguate_generated_filename(
        asn1c_make_identifier(AMI_MASK_ONLY_SPACES | AMI_USE_PREFIX, expr,
                              (char *)0)));
	
	/* Warn if filename might conflict with system headers on case-insensitive filesystems */
	/* Only warn if no prefix is being used (prefix would avoid the conflict) */
	if(asn1c_prefix_get()[0] == '\0') {
		warn_if_conflicts_with_system_headers(filename, expr->Identifier);
	}
	
	fp_c = asn1c_open_file(destdir, filename, ".c", &tmpname_c);
    if(fp_c == NULL) {
        free(filename);
        return -1;
    }
    fp_h = asn1c_open_file(destdir, filename, ".h", &tmpname_h);
    if(fp_h == NULL) {
        unlink(tmpname_c);
        free(tmpname_c);
        fclose(fp_c);
        free(filename);
        return -1;
    }

	generate_preamble(arg, fp_c, optc, argv);
	generate_preamble(arg, fp_h, optc, argv);

	header_id = asn1c_make_identifier(AMI_USE_PREFIX, expr, NULL);
	safe_fprintf(fp_h,
		"#ifndef\t_%s_H_\n"
		"#define\t_%s_H_\n"
		"\n", header_id, header_id);

	safe_fprintf(fp_h, "\n");
	HINCLUDE("asn_application.h");

#define	SAVE_STREAM(fp, idx, msg, actdep)	do {			\
	if(TQ_FIRST(&(cs->destination[idx].chunks)) && *msg)		\
		safe_fprintf(fp, "\n/* %s */\n", msg);			\
	TQ_FOR(ot, &(cs->destination[idx].chunks), next) {		\
		if(actdep) asn1c_activate_dependency(deps, ot->buf, header_id);	\
		safe_fwrite(ot->buf, ot->len, 1, fp);			\
	}								\
} while(0)

	/* Forward declarations, including struct-safe aliases, must precede
	 * courtesy includes that can recursively reach this guarded header. */
	SAVE_STREAM(fp_h, OT_FWD_DECLS,	"Forward declarations", 0);
	SAVE_STREAM(fp_h, OT_INCLUDES,	"Including external dependencies", 1);

	safe_fprintf(fp_h, "\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n");
	SAVE_STREAM(fp_h, OT_DEPS,	"Dependencies", 0);
	SAVE_STREAM(fp_h, OT_FWD_DEFS,	"Forward definitions", 0);
	SAVE_STREAM(fp_h, OT_TYPE_DECLS, filename, 0);
	SAVE_STREAM(fp_h, OT_FUNC_DECLS,"Implementation", 0);
	safe_fprintf(fp_h, "\n#ifdef __cplusplus\n}\n#endif\n");

	if(!(arg->flags & A1C_NO_INCLUDE_DEPS))
	SAVE_STREAM(fp_h, OT_POST_INCLUDE, "Referred external types", 1);

	safe_fprintf(fp_h, "\n#endif\t/* _%s_H_ */\n", header_id);

	HINCLUDE("asn_internal.h");
	safe_fprintf(fp_c, "#include \"%s.h\"\n\n", filename);
	if(arg->flags & A1C_NO_INCLUDE_DEPS)
		SAVE_STREAM(fp_c, OT_POST_INCLUDE, "", 1);
	TQ_FOR(ot, &(cs->destination[OT_IOC_TABLES].chunks), next)
		safe_fwrite(ot->buf, ot->len, 1, fp_c);
	TQ_FOR(ot, &(cs->destination[OT_CTABLES].chunks), next)
		safe_fwrite(ot->buf, ot->len, 1, fp_c);
	TQ_FOR(ot, &(cs->destination[OT_CODE].chunks), next)
		safe_fwrite(ot->buf, ot->len, 1, fp_c);
	TQ_FOR(ot, &(cs->destination[OT_CTDEFS].chunks), next)
		safe_fwrite(ot->buf, ot->len, 1, fp_c);
	TQ_FOR(ot, &(cs->destination[OT_STAT_DEFS].chunks), next)
		safe_fwrite(ot->buf, ot->len, 1, fp_c);

	assert(OT_MAX == 13);	/* Protection from reckless changes */

	fclose(fp_c);
	fclose(fp_h);

    int ret = snprintf(name_buf, sizeof(name_buf), "%s%s.c", destdir, filename);
    assert(ret > 0 && ret < (ssize_t)sizeof(name_buf));

	if(identical_files(name_buf, tmpname_c)) {
		c_retained = " (contents unchanged)";
		unlink(tmpname_c);
	} else {
		if(rename(tmpname_c, name_buf)) {
			unlink(tmpname_c);
			perror(tmpname_c);
			free(tmpname_c);
			free(tmpname_h);
			free(filename);
			return -1;
		}
	}

	sprintf(name_buf, "%s%s.h", destdir, filename);
	if(identical_files(name_buf, tmpname_h)) {
		h_retained = " (contents unchanged)";
		unlink(tmpname_h);
	} else {
		if(rename(tmpname_h, name_buf)) {
			unlink(tmpname_h);
			perror(tmpname_h);
			free(tmpname_c);
			free(tmpname_h);
			free(filename);
			return -1;
		}
	}

	free(tmpname_c);
	free(tmpname_h);

	safe_fprintf(stderr, "Compiled %s%s.c%s\n",
		destdir, filename, c_retained);
	safe_fprintf(stderr, "Compiled %s%s.h%s\n",
		destdir, filename, h_retained);
	free(filename);
	return 0;
}

static int
generate_preamble(arg_t *arg, FILE *fp, int optc, char **argv) {
	safe_fprintf(fp,
	"/*\n"
	" * Generated by asn1c-" VERSION " (" PACKAGE_BUGREPORT ")\n"
	" * From ASN.1 module \"%s\"\n"
	" * \tfound in \"%s\"\n",
		arg->expr->module->ModuleName,
		arg->expr->module->source_file_name);
	if(optc > 1) {
		int i;
		safe_fprintf(fp, " * \t`asn1c ");
		for(i = 1; i < optc; i++)
			safe_fprintf(fp, "%s%s", i>1?" ":"", argv[i]);
		safe_fprintf(fp, "`\n");
	}
	safe_fprintf(fp, " */\n\n");
	return 0;
}

static int
identical_files(const char *fname1, const char *fname2) {
	char buf[2][4096];
	FILE *fp1, *fp2;
	size_t olen, nlen;
	int retval = 1;	/* Files are identical */

	fp1 = fopen(fname1, "r");
	if(!fp1) { return 0; }
	fp2 = fopen(fname2, "r");
	if(!fp2) { fclose(fp1); return 0; }

	while((olen = fread(buf[0], 1, sizeof(buf[0]), fp1))) {
		nlen = fread(buf[1], 1, olen, fp2);
		if(nlen != olen || memcmp(buf[0], buf[1], nlen)) {
			retval = 0;
			break;
		}
	}
	nlen = fread(buf[1], 1, 1, fp2);
	if(nlen) retval = 0;

	fclose(fp1);
	fclose(fp2);
	return retval;
}

/*
 * Copy file for real.
 */
static int
real_copy(const char *src, const char *dst) {
	unsigned char buf[4096];
	char *tmpname;
	FILE *fpsrc, *fpdst;
	size_t len;
	int retval = 0;

	if(identical_files(src, dst))
		return retval;	/* Success, no need to copy for real. */

	fpsrc = fopen(src, "r");
	if(!fpsrc) { errno = EIO; return -1; }
	fpdst = asn1c_open_file(NULL, dst, "", &tmpname);
	if(!fpdst) { fclose(fpsrc); errno = EIO; return -1; }

	while(!feof(fpsrc)) {
		len = fread(buf, 1, sizeof(buf), fpsrc);
		if(safe_fwrite(buf, 1, len, fpdst) != len) {
			perror(tmpname);
			errno = EIO;
			retval = -1;
			break;
		}
	}
	fclose(fpsrc);
	fclose(fpdst);

	/* Check if copied correctly, and rename into a permanent name */
	if(retval) {
		unlink(tmpname);
	} else if(rename(tmpname, dst)) {
		unlink(tmpname);
		perror(tmpname);
		retval = -1;
	}
	free(tmpname);
	return retval;
}

static int
asn1c_copy_over(arg_t *arg, const char *destdir, const char *path,
                const char *msg) {
#ifdef	_WIN32
	int use_real_copy = 1;
#else
	int use_real_copy = !(arg->flags & A1C_LINK_SKELETONS);
#endif

	const char *fname = a1c_basename(path, destdir);
	if(!fname
	|| (use_real_copy ? real_copy(path, fname) : symlink(path, fname))
	) {
		if(errno == EEXIST) {
			struct stat sb1, sb2;
			if(stat(path, &sb1) == 0
			&& stat(fname, &sb2) == 0
			&& sb1.st_dev == sb2.st_dev
			&& sb1.st_ino == sb2.st_ino) {
				/*
				 * Nothing to do.
				 */
				safe_fprintf(stderr,
					"File %s is already here as %s\n",
					path, fname);
				return 1;
			} else {
				safe_fprintf(stderr,
					"Retaining local %s (%s suggested)\n",
					fname, path);
				return 1;
			}
		} else if(errno == ENOENT) {
			/* Ignore this */
			return 0;
		} else {
			safe_fprintf(stderr, "%s %s -> %s failed: %s\n",
				use_real_copy ? "Copy" : "Symlink",
				path, fname, strerror(errno));
			return -1;
		}
	}

    const int has_msg = msg && *msg;
    safe_fprintf(stderr, "%s %s\t-> %s%s%s\n",
                 use_real_copy ? "Copied" : "Symlinked", path, fname,
                 has_msg ? " " : "", has_msg ? msg : "");

    return 1;
}


static int
generate_pdu_collection_file(arg_t *arg, const char *destdir) {
    abuf *buf = generate_pdu_collection(arg);
    if(buf == NULL) return -1;

    FILE *fp = asn1c_open_file(destdir, "pdu_collection", ".c", 0);
	if(fp == NULL) {
		perror("pdu_collection.c");
		abuf_free(buf);
		return -1;
	}
    safe_fwrite(buf->buffer, buf->length, 1, fp);
    fclose(fp);

	safe_fprintf(stderr, "Generated pdu_collection.c\n");
	
	/* Print helpful guidance for PDU collection usage */
	const char *prefix = asn1c_prefix_get();
	safe_fprintf(stderr, 
	    "NOTE: Multiple PDU types available. The converter-example uses the first PDU by default.\n"
	    "      To decode a specific PDU type, add -DPDU=%sYourTypeName to CFLAGS in converter-example.mk\n"
	    "      See pdu_collection.c for the complete list of available PDU types.\n",
	    (prefix && prefix[0]) ? prefix : "");
	
    abuf_free(buf);
    return 0;
}

static abuf *
generate_pdu_collection(arg_t *arg) {
	asn1p_module_t *mod;
    abuf *buf = abuf_new();

    abuf_printf(buf, "/*\n * Generated by asn1c-" VERSION
                     " (" PACKAGE_BUGREPORT ")\n */\n\n");
    abuf_printf(buf,
                "struct asn_TYPE_descriptor_s;\t"
                "/* Forward declaration */\n\n");


    TQ_FOR(mod, &(arg->asn->modules), mod_next) {
        TQ_FOR(arg->expr, &(mod->members), next) {
            int is_class_reference;

            /* Skip encoding instructions */
            if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;

            is_class_reference =
                asn1c_expression_is_defined_object_class_reference(
                    arg, arg->expr);
            if(is_class_reference < 0) {
                abuf_free(buf);
                return NULL;
            }
            if(is_class_reference > 0) continue;
            if(include_type_to_pdu_collection(arg) == TI_NOT_INCLUDED) continue;
            abuf_printf(buf,
                        "extern struct asn_TYPE_descriptor_s "
                        "asn_DEF_%s;\n",
                        asn1c_make_identifier(AMI_USE_PREFIX, arg->expr, NULL));
        }
    }

    abuf_printf(buf, "\n\n");
	abuf_printf(buf, "struct asn_TYPE_descriptor_s *asn_pdu_collection[] = {\n");
    TQ_FOR(mod, &(arg->asn->modules), mod_next) {
        int mod_printed = 0;
        TQ_FOR(arg->expr, &(mod->members), next) {
            int is_class_reference;

            /* Skip encoding instructions */
            if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;
            is_class_reference =
                asn1c_expression_is_defined_object_class_reference(
                    arg, arg->expr);
            if(is_class_reference < 0) {
                abuf_free(buf);
                return NULL;
            }
            if(is_class_reference > 0) continue;
            switch(include_type_to_pdu_collection(arg)) {
            case TI_NOT_INCLUDED:
                continue;
            case TI_INCLUDED_FROM_BULK:
                /* Increment */
                asn1c__pdu_type_lookup(arg->expr->Identifier);
                break;
            case TI_INCLUDED_FROM_CMDLINE:
                break;
            }
            if(!mod_printed++) {
                abuf_printf(buf, "\t/* From module %s in %s */\n",
                             arg->expr->module->ModuleName,
                             arg->expr->module->source_file_name);
            }
            abuf_printf(buf, "\t&asn_DEF_%s,\t\n",
                         asn1c_make_identifier(AMI_USE_PREFIX, arg->expr, NULL));
        }
    }

    abuf_printf(buf, "\t0\n};\n\n");

    if(pdu_collection_has_unused_types(arg)) {
        abuf_free(buf);
        return NULL;
    }

	return buf;
}

static struct PDUType {
	char *typename;
	int used;
} *pduType;
static size_t pduTypes;

static const char *
generate_pdu_C_definition(void) {
    const char *src;
    const char *prefix;
    char *def;
	char *dst;
    if(pduTypes == 0) return "";
    
    /* Get the prefix if one is set (never returns NULL, returns "" if not set) */
    prefix = asn1c_prefix_get();
    
    /* Allocate space for "-DPDU=" + prefix + typename + " \0" */
    def = malloc(strlen(prefix) + strlen(pduType[0].typename) + 20);
    assert(def);
    strcpy(def, "-DPDU=");
    dst = def + 6;
    
    /* Add prefix if present */
    if(prefix[0]) {
        for(src = prefix; *src; src++, dst++) {
            *dst = *src;
        }
    }
    
    /* Add typename */
	for(src = pduType[0].typename; *src; src++, dst++) {
        if((*dst = *src) == '-') {
            *dst = '_';
        }
    }
    *dst++ = ' ';
    *dst = 0;
    return def;
}

void
asn1c__add_pdu_type(const char *ctypename) {
	char *typename = strdup(ctypename);
	assert(typename && *typename);

	pduType = realloc(pduType, sizeof(pduType[0]) * (pduTypes + 1));
	assert(pduType);
	pduType[pduTypes].used = 0;
	pduType[pduTypes].typename = typename;
	pduTypes++;
}

static void
asn1c__cleanup_pdu_type() {
    for(size_t i = 0; i < pduTypes; i++) {
        free(pduType[i].typename);
    }
    free(pduType);
	pduType = NULL;
    pduTypes = 0;
}

int
asn1c__pdu_type_lookup(const char *typename) {
    for(size_t i = 0; i < pduTypes; i++) {
        struct PDUType *pt = &pduType[i];
        if(strcmp(pt->typename, typename) == 0) {
            pt->used++;
            return 1;
        }
    }
    return 0;
}

static int
need_to_generate_pdu_collection(arg_t *arg) {
    /* If -pdu=all or -pdu=auto are given, we need to generate one. */
	if(arg->flags & (A1C_PDU_ALL|A1C_PDU_AUTO))
		return 1;

    /*
     * If no -pdu=... flags were given, need to do it, too,
     * effectively producing -pdu=auto.
     */
    if(!(arg->flags & (A1C_PDU_ALL | A1C_PDU_AUTO | A1C_PDU_TYPE))) return 1;

    if(arg->flags & A1C_PDU_TYPE) {
        return (pduTypes > 1) ? 1 : 0;
    }
	return 0;
}

static int
pdu_collection_has_unused_types(arg_t *arg) {
    int ret = 0;

    for(size_t i = 0; i < pduTypes; i++) {
        struct PDUType *pt = &pduType[i];
        if(!pt->used) {
            FATAL("Unknown ASN.1 type specified in -pdu=%s", pt->typename);
            ret = -1;
        }
    }

    return ret;
}

static enum include_type_result
include_type_to_pdu_collection(arg_t *arg) {
    if(!asn1_lang_map[arg->expr->meta_type][arg->expr->expr_type].type_cb ||
        (arg->expr->meta_type == AMT_VALUE))
        return 0;

    /* Parameterized types can't serve as PDU's without instantiation. */
    if(arg->expr->lhs_params) {
        return 0;
    }

    if((arg->flags & A1C_PDU_ALL)
       /* -pdu=auto */
       || ((arg->flags & A1C_PDU_AUTO) && !arg->expr->_type_referenced)
       /* No -pdu=... whatsoever, act as if -pdu=auto */
       || (!(arg->flags & (A1C_PDU_ALL | A1C_PDU_AUTO | A1C_PDU_TYPE))
           && !arg->expr->_type_referenced)
       || asn1c__pdu_type_lookup(arg->expr->Identifier)) {
        return 1;
    }

    return 0;
}

/*
 * Check if a generated filename might conflict with common system headers
 * on case-insensitive filesystems. Issue a warning with suggestion to use -fprefix.
 */
static void
warn_if_conflicts_with_system_headers(const char *filename, const char *typename) {
    /* List of common system header names (without .h extension) that might conflict.
     * These are headers commonly included by generated code or skeleton files. */
    static const char *system_headers[] = {
        "time",      /* <time.h> - conflicts with ASN.1 Time type (RFC 3280 PKIX) */
        "string",    /* <string.h> - could conflict with ASN.1 String types */
        "assert",    /* <assert.h> */
        "errno",     /* <errno.h> */
        "stdio",     /* <stdio.h> */
        "stdlib",    /* <stdlib.h> */
        "stdint",    /* <stdint.h> */
        "stddef",    /* <stddef.h> */
        "stdbool",   /* <stdbool.h> */
        "limits",    /* <limits.h> */
        "math",      /* <math.h> */
        "memory",    /* <memory.h> */
        "setjmp",    /* <setjmp.h> */
        "signal",    /* <signal.h> */
        "unistd",    /* <unistd.h> */
    };
    const size_t num_headers = sizeof(system_headers) / sizeof(system_headers[0]);

    /* Check if filename (case-insensitively) matches any system header */
    for(size_t i = 0; i < num_headers; i++) {
        const char *hdr = system_headers[i];
        
        /* Manual case-insensitive comparison for portability across platforms.
         * strcasecmp() is POSIX but not C standard. */
        int match = 1;
        const char *f = filename;
        const char *h = hdr;
        while(*f && *h) {
            int fc = tolower((unsigned char)*f);
            int hc = tolower((unsigned char)*h);
            if(fc != hc) {
                match = 0;
                break;
            }
            f++;
            h++;
        }
        if(match && *f == '\0' && *h == '\0') {
            const char *prefix = asn1c_prefix_get();
            const char *example_prefix = prefix[0] ? prefix : "PREFIX";
            
            fprintf(stderr, 
                "WARNING: Generated file '%s.h' may conflict with system header <%s.h> on\n"
                "         case-insensitive filesystems (e.g., macOS HFS+, Windows).\n"
                "         This occurs when ASN.1 type '%s' generates a filename that matches\n"
                "         a system header name (case-insensitive match).\n"
                "\n"
                "         To avoid this conflict, use the -fprefix flag:\n"
                "           asn1c -fprefix=<PREFIX>_ ...\n"
                "\n"
                "         For example:\n"
                "           asn1c -fprefix=ASN1_ your-schema.asn1\n"
                "\n"
                "         This will generate '%s_%s.h' instead of '%s.h', preventing the conflict.\n",
                filename, hdr, typename,
                example_prefix,
                filename, filename
            );
            break; /* Only warn once per file */
        }
    }
}

static abuf *
generate_constant_collection(arg_t *arg) {
    asn1p_module_t *mod;
    abuf *buf = abuf_new();
    int empty_file = 1;

    abuf_printf(buf, "/*\n * Generated by asn1c-" VERSION
                     " (" PACKAGE_BUGREPORT ")\n */\n\n");
    abuf_printf(buf, "#ifndef _%sASN_CONSTANT_H\n#define _%sASN_CONSTANT_H\n\n",
                asn1c_prefix_get(), asn1c_prefix_get());

    abuf_printf(buf, "#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");

    TQ_FOR(mod, &(arg->asn->modules), mod_next) {
        TQ_FOR(arg->expr, &(mod->members), next) {
            /* Skip encoding instructions */
            if(arg->expr->_mark & TM_ENCODING_INSTRUCTION) continue;
            
            if(arg->expr->expr_type != ASN_BASIC_INTEGER)
                continue;

            if(arg->expr->meta_type == AMT_VALUE) {
                abuf_printf(buf, "#define %s (%s)\n",
                            asn1c_make_identifier(AMI_USE_PREFIX, arg->expr, (char *)0),
                            asn1p_itoa(arg->expr->value->value.v_integer));
                empty_file = 0;
            }

            if(arg->expr->meta_type == AMT_TYPE) {
                if(arg->expr->constraints) {
                    if(arg->expr->constraints->el_count == 1 &&
                       arg->expr->constraints->elements[0]->type == ACT_EL_RANGE) {
                        abuf_printf(buf, "#define min_val_%s (%s)\n",
                                    asn1c_make_identifier(AMI_USE_PREFIX, arg->expr, (char *)0),
                                    asn1p_itoa(arg->expr->constraints->elements[0]->range_start->value.v_integer));
                        abuf_printf(buf, "#define max_val_%s (%s)\n",
                                    asn1c_make_identifier(AMI_USE_PREFIX, arg->expr, (char *)0),
                                    asn1p_itoa(arg->expr->constraints->elements[0]->range_stop->value.v_integer));
                        empty_file = 0;
                    } 
                }
            }
        }
    }

    abuf_printf(buf, "\n\n#ifdef __cplusplus\n}\n#endif\n\n#endif /* _%sASN_CONSTANT_H */\n", asn1c_prefix_get());

    if(empty_file) {
        abuf_free(buf);
        return 0;
    }
    return buf;
}

static int
generate_constant_file(arg_t *arg, const char *destdir) {
    abuf *buf = generate_constant_collection(arg);
    char *filename;
    int filename_len;

    if(!buf) return 0;

    filename_len = strlen(asn1c_prefix_get()) + strlen("asn_constant");
    filename = calloc(filename_len + 1, 1);
    snprintf(filename, filename_len + 1, "%sasn_constant", asn1c_prefix_get());

    if(arg->flags & A1C_PRINT_COMPILED) {
        printf("\n/*** <<< asn_constant.h >>> ***/\n\n");
        safe_fwrite(buf->buffer, buf->length, 1, stdout);
    } else {

        FILE *fp = asn1c_open_file(destdir, filename, ".h", 0);
        if(fp == NULL) {
            perror("asn_constant.h");
            free(filename);
            abuf_free(buf);
            return -1;
        }
        /* A buffered write can fail either here or when fclose flushes it. */
        size_t written = fwrite(buf->buffer, 1, buf->length, fp);
        int close_result = fclose(fp);
        if(written != buf->length || close_result == EOF) {
            fprintf(stderr, "Cannot write %s.h\n", filename);
            free(filename);
            abuf_free(buf);
            return -1;
        }
    }
    safe_fprintf(stderr, "Generated %s.h\n", filename);
    free(filename);
    abuf_free(buf);
    return 0;
}
