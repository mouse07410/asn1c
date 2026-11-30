@CODE_COVERAGE_RULES@

# Search the skeletons before the build root: generated copies of runtime
# headers (asn_application.h, asn_config.h, ...) left in the top build
# directory by a compile must not shadow the skeletons this tool embeds.
# nostdinc drops automake's implicit "-I. -I$(top_builddir)", which is
# re-added after the skeletons for config.h.
AUTOMAKE_OPTIONS = nostdinc

AM_CFLAGS = @ADD_CFLAGS@
AM_CPPFLAGS =                       \
    -I${top_srcdir}/skeletons       \
    -I${top_srcdir}/libasn1common   \
    -I${top_srcdir}/libasn1parser   \
    -I${srcdir}                     \
    -I${top_builddir}

noinst_LTLIBRARIES = libasn1-unber-tool.la

libasn1_unber_tool_la_SOURCES =     \
    libasn1_unber_tool.c libasn1_unber_tool.h

bin_PROGRAMS = unber

unber_LDADD = libasn1-unber-tool.la                 \
    $(top_builddir)/libasn1common/libasn1common.la

check_PROGRAMS = check_unber
check_unber_CFLAGS = $(TESTSUITE_CFLAGS) $(LIBFUZZER_CFLAGS)
check_unber_LDADD = libasn1-unber-tool.la           \
    $(top_builddir)/libasn1common/libasn1common.la

dist_check_SCRIPTS=check_unber.sh

# This jump through the shell is needed to run ./check_unber binary with
# proper fuzzing options.
TESTS_ENVIRONMENT=                      \
    ASAN_ENV_FLAGS="@ASAN_ENV_FLAGS@"   \
    FUZZ_ASAN_OPTIONS="${FUZZ_ASAN_OPTIONS}" \
    builddir=${builddir}
TESTS= check_unber.sh
