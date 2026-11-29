
AM_CFLAGS = @ADD_CFLAGS@
AM_CPPFLAGS = -I$(top_srcdir)/libasn1common
AM_YFLAGS = -p asn1p_ -d -Wno-yacc
AM_LFLAGS = -s -p -Cem -Pasn1p_ -olex.yy.c

noinst_LTLIBRARIES = libasn1parser.la

BUILT_SOURCES = asn1p_y.h

libasn1parser_la_LIBADD = $(top_builddir)/libasn1common/libasn1common.la
libasn1parser_la_SOURCES =              \
    asn1parser.c asn1parser.h           \
	asn1p_y.y \
	asn1p_l.l \
    asn1p_module.c asn1p_module.h       \
    asn1p_oid.c asn1p_oid.h             \
    asn1p_value.c asn1p_value.h         \
    asn1p_expr.c asn1p_expr.h           \
    asn1p_expr_str.h                    \
    asn1p_expr2uclass.h                 \
    asn1p_xports.c asn1p_xports.h       \
    asn1p_constr.c asn1p_constr.h       \
    asn1p_param.c asn1p_param.h         \
    asn1p_class.c asn1p_class.h         \
    asn1p_integer.c asn1p_integer.h     \
    asn1p_list.h

check_PROGRAMS = check_asn1p_integer

LDADD = $(top_builddir)/libasn1common/libasn1common.la libasn1parser.la

TESTS = $(check_PROGRAMS)
check_PROGRAMS += check_parse_cleanup
check_PROGRAMS += check_asn1p_column
check_PROGRAMS += check_asn1p_grammar

# The leak regression test needs the sanitizer flags the check target provides.
check_parse_cleanup_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_parse_cleanup_LDFLAGS = $(TESTSUITE_CFLAGS)

# Use a distributed input fixture without creating a file in the build tree.
check_parse_cleanup_CPPFLAGS = $(AM_CPPFLAGS) -DPARSE_CLEANUP_INPUT='"$(srcdir)/parse-cleanup-invalid.asn1"'

asn1parser.h: asn1p_expr_str.h

asn1p_expr_str.h: expr-h.pl asn1p_expr.h
	./expr-h.pl asn1p_expr.h > $@

EXTRA_DIST = expr-h.pl parse-cleanup-invalid.asn1
