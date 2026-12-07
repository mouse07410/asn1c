dist_check_SCRIPTS = run.sh
TESTS = $(dist_check_SCRIPTS)
TESTS_ENVIRONMENT = CC="$(CC)" \
    ASN1C="$(abs_top_builddir)/asn1c/asn1c" \
    SKELDIR="$(abs_top_srcdir)/skeletons"

ASN1C = $(top_builddir)/asn1c/asn1c

$(ASN1C):
	$(MAKE) -C $(top_builddir)/asn1c asn1c

$(TEST_LOGS): $(ASN1C)

EXTRA_DIST = README.md oversized-integers.asn1 issue-590.asn1 issue-591.asn1 \
    test_bigint.c test_cval.c test_constraints.c test_int32.c \
    test_issue590.c test_issue591.c
