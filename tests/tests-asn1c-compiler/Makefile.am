
dist_check_SCRIPTS = check-parsing.sh check-version-string.sh check-options.sh \
    check-generated-warnings.sh check-exit-status.sh \
    check-tagged-choice-sequence-of.sh \
    check-pdu-deps-primitive-helpers.sh check-issue-586.sh
dist_check_SCRIPTS += check-no-applicable-constraints.sh
dist_check_SCRIPTS += check-xer-text-bitstring.sh
dist_check_SCRIPTS += check-issue-592.sh
dist_check_SCRIPTS += check-standard-module-order.sh
dist_check_SCRIPTS += check-reversed-ranges.sh
dist_check_SCRIPTS += check-boundary-ranges.sh
dist_check_SCRIPTS += check-tag-debug.sh
dist_check_SCRIPTS += check-external-tags.sh
dist_check_SCRIPTS += check-parser-column.sh
TESTS_ENVIRONMENT= top_srcdir=${top_srcdir} top_builddir=${top_builddir} \
	CC="$(CC)"
TESTS = $(dist_check_SCRIPTS) $(check_PROGRAMS)
CLEANFILES = .check-parsing.*.tmp check-diag.log check-bless-size.log
CLEANFILES += check-dep-chain-leak.log
CLEANFILES += check-compile-error-leak.log
CLEANFILES += check-pdu-collection-leak.log
CLEANFILES += check-save-deps-leak.log
CLEANFILES += check-save-filename-leak.log
CLEANFILES += check-constant-file-leak.log
CLEANFILES += check-defined-object-class.log

# The structured-diagnostics test exercises the core libraries directly.
AM_CPPFLAGS =                       \
    -I$(top_srcdir)/libasn1common   \
    -I$(top_srcdir)/libasn1parser   \
    -I$(top_srcdir)/libasn1print    \
    -I$(top_srcdir)/libasn1compiler \
    -I$(top_srcdir)/libasn1fix
check_PROGRAMS = check-diag check-bless-size
check_diag_SOURCES = check-diag.c
check_diag_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-defined-object-class
check_defined_object_class_SOURCES = check-defined-object-class.c
check_defined_object_class_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_defined_object_class_LDFLAGS = $(TESTSUITE_CFLAGS)
check_defined_object_class_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
# The bless-SIZE case is a leak guard: without the suite sanitizers the
# unchecked free passes in both directions.
check_bless_size_SOURCES = check-bless-size.c
check_bless_size_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_bless_size_LDFLAGS = $(TESTSUITE_CFLAGS)
check_bless_size_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-dep-chain-leak
# The dependency-chain node must be freed on both owner paths.
check_dep_chain_leak_SOURCES = check-dep-chain-leak.c
check_dep_chain_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_dep_chain_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_dep_chain_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-compile-error-leak
# Every post-attach compiler error exit must free its streams.
check_compile_error_leak_SOURCES = check-compile-error-leak.c
check_compile_error_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_compile_error_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_compile_error_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-pdu-collection-leak
# The PDU-collection buffer must be freed on every exit.
check_pdu_collection_leak_SOURCES = check-pdu-collection-leak.c
check_pdu_collection_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_pdu_collection_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_pdu_collection_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-save-deps-leak
# Every save-helper error exit must free its flattened dependency list.
check_save_deps_leak_SOURCES = check-save-deps-leak.c
check_save_deps_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_save_deps_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_save_deps_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-save-filename-leak
# asn1c_save_streams() must free its generated filename on every error exit.
check_save_filename_leak_SOURCES = check-save-filename-leak.c
check_save_filename_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_save_filename_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_save_filename_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm
check_PROGRAMS += check-constant-file-leak
# generate_constant_file() must free its buffer and filename on failure.
check_constant_file_leak_SOURCES = check-constant-file-leak.c
check_constant_file_leak_CFLAGS = $(AM_CFLAGS) $(TESTSUITE_CFLAGS)
check_constant_file_leak_LDFLAGS = $(TESTSUITE_CFLAGS)
check_constant_file_leak_LDADD = $(top_builddir)/libasn1compiler/libasn1compiler.la \
    $(top_builddir)/libasn1fix/libasn1fix.la \
    $(top_builddir)/libasn1print/libasn1print.la \
    $(top_builddir)/libasn1parser/libasn1parser.la \
    $(top_builddir)/libasn1common/libasn1common.la -lm

ASN1C = $(top_builddir)/asn1c/asn1c

$(ASN1C):
	$(MAKE) -C $(top_builddir)/asn1c asn1c

check-parsing.sh.log check-version-string.sh.log check-options.sh.log \
check-generated-warnings.sh.log check-exit-status.sh.log \
check-tagged-choice-sequence-of.sh.log \
check-pdu-deps-primitive-helpers.sh.log \
check-issue-586.sh.log check-no-applicable-constraints.sh.log \
check-xer-text-bitstring.sh.log check-issue-592.sh.log \
check-standard-module-order.sh.log check-reversed-ranges.sh.log \
check-boundary-ranges.sh.log check-tag-debug.sh.log \
check-external-tags.sh.log check-parser-column.sh.log check-diag.log \
check-bless-size.log check-defined-object-class.log: $(ASN1C)

# Automake omits its generated recipe when a test log is named literally in a
# single-target rule; keep the prerequisite rule and let it merge.
check_dep_chain_leak_log = check-dep-chain-leak.log
$(check_dep_chain_leak_log): $(ASN1C)
check_compile_error_leak_log = check-compile-error-leak.log
$(check_compile_error_leak_log): $(ASN1C)
check_pdu_collection_leak_log = check-pdu-collection-leak.log
$(check_pdu_collection_leak_log): $(ASN1C)
check_save_deps_leak_log = check-save-deps-leak.log
$(check_save_deps_leak_log): $(ASN1C)
check_save_filename_leak_log = check-save-filename-leak.log
$(check_save_filename_leak_log): $(ASN1C)
check_constant_file_leak_log = check-constant-file-leak.log
$(check_constant_file_leak_log): $(ASN1C)

EXTRA_DIST = README $(srcdir)/*asn1* $(srcdir)/exit-status/*.asn1 \
    $(srcdir)/issue-586/OpenV1.asn1 \
    $(srcdir)/issue-586/issue-586.c \
    $(srcdir)/no-applicable-constraints/NoApplicable.asn1 \
    $(srcdir)/no-applicable-constraints/check-no-applicable-constraints.c \
    $(srcdir)/214-xer-text-bitstring-OK.asn1 \
    $(srcdir)/check-xer-text-bitstring.c \
    $(srcdir)/check-diag.c \
    $(srcdir)/check-bless-size.c \
    $(srcdir)/issue-592/StructTags.asn1
EXTRA_DIST += $(srcdir)/check-dep-chain-leak.c
EXTRA_DIST += $(srcdir)/check-compile-error-leak.c
EXTRA_DIST += $(srcdir)/check-pdu-collection-leak.c
EXTRA_DIST += $(srcdir)/check-save-deps-leak.c
EXTRA_DIST += $(srcdir)/check-save-filename-leak.c
EXTRA_DIST += $(srcdir)/check-constant-file-leak.c
EXTRA_DIST += $(srcdir)/check-defined-object-class.c
