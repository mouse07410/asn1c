#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>

#include "asn1parser.h"
#include "asn1p_list.h"

int asn1p_parse(void **param);
void asn1p_parser_discard_partial_module(void);

void *asn1p__scan_bytes(const char *, int len);
void *asn1p_restart(FILE *);
void asn1p_lexer_reset_position(void);

extern int asn1p_lineno;

/*
 * The diagnostic state variables are visible to yyerror() while parsing.
 * Both are cleared before the public entry point returns.
 */
asn1c_diag_cb asn1p_diag_cb;
void *asn1p_diag_key;

static int _asn1p_set_flags(enum asn1p_flags flags);
static int _asn1p_fix_modules(asn1p_t *a, const char *fname);

/*
 * Parse the given buffer.
 */
asn1p_t *
asn1p_parse_buffer(const char *buffer, int size, const char *debug_filename,
                   int initial_lineno, enum asn1p_flags flags) {
	return asn1p_parse_buffer_diag(buffer, size, debug_filename,
		initial_lineno, flags, NULL, NULL);
}

/**
 * Purpose: Parse a byte buffer with optional structured diagnostics.
 * Original source: asn1c's buffer parser.
 * Version: 2026-11-28, PR #625.
 * Parameters: buffer contains the input, size is its byte count (negative
 * for a NUL-terminated string), debug_filename labels the input,
 * initial_lineno sets the first source line, and flags select parser options.
 * cb receives diagnostics synchronously with the supplied key.
 * Returns: An owned tree on success or NULL on failure.
 * Exceptions: None. EBUSY indicates callback re-entry.
 * Author: Javier (@mr-j0nes) and the asn1c maintainers.
 * History: Added keyed diagnostics and checked Flex's input length limit.
 * Example: asn1p_parse_buffer_diag(text, -1, "schema.asn1", 1, A1P_NOFLAGS, cb, key).
 */
asn1p_t *
asn1p_parse_buffer_diag(const char *buffer, int size, const char *debug_filename,
                        int initial_lineno, enum asn1p_flags flags, asn1c_diag_cb cb, void *key) {
	asn1p_t *a = 0;
	void *ap;
	void *ybuf;
	int ret;

	/* Reject callback re-entry before changing any scanner state. */
	if(asn1p_diag_cb) {
		errno = EBUSY;
		return NULL;
	}
	if(!buffer) {
		errno = EINVAL;
		return NULL;
	}

	/* Flex uses an int length and appends two end-of-buffer bytes. */
	if(size < 0) {
		size_t len = strlen(buffer);
		if(len > INT_MAX - 2) {
			errno = EOVERFLOW;
			return NULL;
		}
		size = (int)len;
	}
	if(size > INT_MAX - 2) {
		errno = EOVERFLOW;
		return NULL;
	}

	if(_asn1p_set_flags(flags)) {
		/* EINVAL */
		return 0;
	}

	ybuf = asn1p__scan_bytes(buffer, size);
	if(!ybuf) {
		assert(ybuf);
		return 0;
	}

	asn1p_lineno = initial_lineno;
	asn1p_lexer_reset_position();

	ap = (void *)&a;
	asn1p_parse_debug_filename = debug_filename;
	asn1p_diag_cb = cb;
	asn1p_diag_key = key;
	ret = asn1p_parse(ap);
	asn1p_diag_cb = NULL;
	asn1p_diag_key = NULL;
	asn1p_parse_debug_filename = NULL;

	/* Release the scanner buffer and start-condition stack. */
	asn1p_lex_destroy();

	if(ret == 0) {
		assert(a);
		if(_asn1p_fix_modules(a, "-")) {
			asn1p_delete(a);
			return NULL;	/* FIXME: destroy (a) */
		}
	} else {
		/*
		 * A module under construction when the error hit is not part
		 * of (a); the parser still owns it.
		 */
		asn1p_parser_discard_partial_module();
		if(a) {
			asn1p_delete(a);
			a = NULL;
		}
	}

	return a;
}


/*
 * Parse the file identified by its name.
 * On failure, errno tells why: the errno value of fopen() if the file
 * cannot be opened, EINVAL otherwise (not a regular file, or not valid
 * ASN.1).
 */
asn1p_t *
asn1p_parse_file(const char *filename, enum asn1p_flags flags) {
	return asn1p_parse_file_diag(filename, flags, NULL, NULL);
}

/**
 * Purpose: Parse a file with optional structured diagnostics.
 * Original source: asn1c's file parser.
 * Version: 2026-11-28, PR #625.
 * Parameters: filename names the file, flags select parser options, and cb
 * receives diagnostics synchronously with the supplied key.
 * Returns: An owned tree on success or NULL on failure.
 * Exceptions: None. File input errors go to stderr. EBUSY indicates re-entry.
 * Author: Javier (@mr-j0nes) and the asn1c maintainers.
 * History: Added the keyed entry point alongside asn1p_parse_file().
 * Example: asn1p_parse_file_diag("schema.asn1", A1P_NOFLAGS, cb, key).
 */
asn1p_t *
asn1p_parse_file_diag(const char *filename, enum asn1p_flags flags, asn1c_diag_cb cb, void *key) {
#ifndef	_WIN32
	struct stat sb;
#endif
	asn1p_t *a = 0;
	void *ap;
	FILE *fp;
	int ret;

	/* Reject callback re-entry before opening a file or touching the lexer. */
	if(asn1p_diag_cb) {
		errno = EBUSY;
		return NULL;
	}
	if(!filename) {
		errno = EINVAL;
		return NULL;
	}

	if(_asn1p_set_flags(flags)) {
		errno = EINVAL;
		return 0;
	}

	fp = fopen(filename, "r");
	if(fp == NULL) {
		int open_errno = errno;
		perror(filename);
		errno = open_errno;
		return NULL;
	}

#ifndef	_WIN32
	if(fstat(fileno(fp), &sb)
	|| !S_ISREG(sb.st_mode)) {
		fclose(fp);
		fprintf(stderr, "%s file not recognized: Bad file format\n",
			filename);
		errno = EINVAL;
		return NULL;
	}
#endif	/* _WIN32 */

	asn1p_lineno = 1;
	asn1p_lexer_reset_position();

	asn1p_restart(fp);

	ap = (void *)&a;
	asn1p_parse_debug_filename = filename;
	asn1p_diag_cb = cb;
	asn1p_diag_key = key;
	ret = asn1p_parse(ap);
	asn1p_diag_cb = NULL;
	asn1p_diag_key = NULL;
	asn1p_parse_debug_filename = NULL;

	/* The scanner owns its buffer; the wrapper owns the file. */
	asn1p_lex_destroy();
	fclose(fp);

	if(ret == 0) {
		assert(a);
		if(_asn1p_fix_modules(a, filename)) {
			asn1p_delete(a);
			errno = EINVAL;
			return NULL;	/* FIXME: destroy (a) */
		}
	} else {
		/* Free a module the parser was still building, see above. */
		asn1p_parser_discard_partial_module();
		if(a) asn1p_delete(a);
		a = NULL;
		errno = EINVAL;
	}

	return a;
}

extern int asn1p_lexer_types_year;
extern int asn1p_lexer_constructs_year;
extern int asn1p_lexer_extended_values;
extern int asn1p__flex_debug;
extern int asn1p_debug;

static int
_asn1p_set_flags(enum asn1p_flags flags) {

	asn1p_lexer_types_year = 0;
	asn1p_lexer_constructs_year = 0;
	asn1p__flex_debug = 0;
	asn1p_debug = 0;

	if(flags & A1P_DEBUG_LEXER) {
		flags &= ~A1P_DEBUG_LEXER;
		asn1p__flex_debug = 1;
    }

	if(flags & A1P_DEBUG_PARSER) {
		flags &= ~A1P_DEBUG_PARSER;
		asn1p_debug = 1;
    }

    if(flags & A1P_EXTENDED_VALUES) {
        flags &= ~A1P_EXTENDED_VALUES;
        asn1p_lexer_extended_values = 1;
    } else {
        asn1p_lexer_extended_values = 0;
    }

    /*
	 * Check that we haven't missed an unknown flag.
	 */
	if(flags) {
		errno = EINVAL;
		return -1;
	}

	return 0;
}

static int
_asn1p_fix_modules(asn1p_t *a, const char *fname) {
	asn1p_module_t *mod;
	TQ_FOR(mod, &(a->modules), mod_next) {
		mod->source_file_name = strdup(fname);
		if(mod->source_file_name == NULL)
			return -1;
		mod->asn1p = a;
	}
	return 0;
}
