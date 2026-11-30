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

bin_PROGRAMS = enber
