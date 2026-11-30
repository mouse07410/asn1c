#ifndef	ASN1_COMPILER_INTERNAL_H
#define	ASN1_COMPILER_INTERNAL_H

#ifdef	HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>		/* for strlen(3) and memset(3) */
#include <ctype.h>		/* for isalnum(3) */
#include <sys/types.h>		/* for fstat(2) */
#include <limits.h>		/* for PATH_MAX */
#include <stdarg.h>
#include <errno.h>
#include <assert.h>

#ifdef	HAVE_SYS_STAT_H
#include <sys/stat.h>		/* for fstat(2) */
#endif

#ifdef	HAVE_UNISTD_H
#include <unistd.h>		/* for unlink(2) */
#endif

#ifndef PATH_MAX
#define PATH_MAX    1024
#endif

#ifdef	_WIN32
#include <io.h>
#include <malloc.h>
#include <fcntl.h>
#define	open	_open
#define	close	_close
#define	snprintf	_snprintf
#define	vsnprintf	_vsnprintf
#else
#include <glob.h>		/* for glob(3) */
#endif
#include <fcntl.h>		/* for open(2) */

#include "asn1compiler.h"
#include "asn1_namespace.h"

struct asn1c_ioc_table_and_objset_s;

typedef struct arg_s {

	enum asn1c_flags flags;

	void (*logger_cb)(int _severity, const char *fmt, ...);

	/*
	 * Structured diagnostic channel.  When set, diagnostics go here and
	 * the logger above is not called, so nothing is printed twice.
	 */
	asn1c_diag_cb diag_cb;
	void *diag_key;

	int (*default_cb)(struct arg_s *, const struct asn1c_ioc_table_and_objset_s *opt);

	struct compiler_streams *target;

	int complex_threshold; // threshold for switching structures to ptrs (#398)

    asn1p_t *asn;
    asn1_namespace_t *ns;
    asn1p_expr_t *expr;

    int embed;
    union {
       asn1p_expr_t *localvalidation_expr;
    } param;
} arg_t;

/*
 * Logging.
 *
 * One diagnostic is formatted once and handed to whichever channel is
 * installed: the structured callback, or the legacy stderr logger.  A FATAL
 * is counted on the channel that receives it, so a FATAL that lets the
 * compile continue still fails it.  The legacy logger counts its own FATALs
 * because the fixer tag helpers call it directly.
 */
void asn1c_log(arg_t *arg, int severity, const char *fmt, ...);

#define	LOG(ll, fmt, args...)	asn1c_log(arg, (ll), fmt, ##args)
#define	DEBUG(fmt, args...)	do {		\
		if(arg->flags & A1C_DEBUG)	\
			LOG(-1, fmt, ##args);	\
	} while(0)
#define	WARNING(fmt, args...)	LOG(0, fmt, ##args);
#define	FATAL(fmt, args...)	LOG(1, fmt, ##args);

#endif	/* ASN1_COMPILER_INTERNAL_H */
