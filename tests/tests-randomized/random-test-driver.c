#include <asn_application.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sysexits.h>

/*
 * The generated project lists its entry points in this zero-terminated
 * array, so the driver never needs a per-schema header or a concrete
 * structure type.
 */
extern asn_TYPE_descriptor_t *asn_pdu_collection[];

#define MAX_PDU_NAMES 64

static const struct encoding_map {
    const char *name;
    const char *dir_name;
    enum asn_transfer_syntax syntax;
} encodings[] = {
    {"BER", "ber", ATS_BER},
    {"DER", "der", ATS_DER},
    {"OER", "oer", ATS_CANONICAL_OER},
    {"PER", "per", ATS_UNALIGNED_BASIC_PER},
    {"UPER", "uper", ATS_UNALIGNED_CANONICAL_PER},
    {"APER", "aper", ATS_ALIGNED_CANONICAL_PER},
    {"XER", "xer", ATS_CANONICAL_XER},
    {"JER", "jer", ATS_JER},
};

static enum asn_transfer_syntax
lookup_syntax(const char *name) {
    if(name) {
        for(size_t i = 0; i < sizeof(encodings) / sizeof(encodings[0]); i++) {
            struct encoding_map enc = encodings[i];
            if(strcasecmp(name, enc.name) == 0) {
                return enc.syntax;
            }
        }
    }
    return ATS_INVALID;
}

/*
 * Candidates are in command line order; the selected descriptors are in the
 * generated collection's order. Candidates come from repeated -p options
 * ("P" for "PDU") and the selected set is resolved from the collection.
 */
static const char *candidate_names[MAX_PDU_NAMES];
static int candidate_count;
static asn_TYPE_descriptor_t *selected_pdus[MAX_PDU_NAMES];
static int selected_count;

/*
 * Purpose: Append the comma- or space-separated names in a list to an array.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-07.
 * Inputs: list is the text to split; names/count are the accumulated array.
 * Returns: nothing. Exceptions: exits EX_SOFTWARE when the array is full and
 * EX_OSERR when a name cannot be allocated. Responsible party: asn1c
 * maintainers. History: initial version. Example: append_pdu_names("T,U",
 * candidate_names, &candidate_count).
 */
static void
append_pdu_names(const char *list, const char **names, int *count) {
    const char *p = list;

    for(;;) {
        const char *start;
        size_t len;
        char *copy;

        p += strspn(p, ", \t");
        if(!*p) {
            break;
        }
        start = p;
        len = strcspn(p, ", \t");
        p += len;

        if(*count >= MAX_PDU_NAMES) {
            fprintf(stderr, "Too many PDU names (at most %d supported)\n",
                    MAX_PDU_NAMES);
            exit(EX_SOFTWARE);
        }
        copy = malloc(len + 1);
        if(copy == NULL) {
            fprintf(stderr, "Out of memory\n");
            exit(EX_OSERR);
        }
        memcpy(copy, start, len);
        copy[len] = '\0';
        names[(*count)++] = copy;
    }
}

/*
 * Purpose: Tell whether a name was given as a candidate PDU name.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-07.
 * Inputs: name is the descriptor name reported by the generated collection.
 * Returns: non-zero when the name is a candidate. Exceptions: none.
 * Responsible party: asn1c maintainers. History: initial version.
 * Example: name_is_candidate("T").
 */
static int
name_is_candidate(const char *name) {
    for(int i = 0; i < candidate_count; i++) {
        if(strcmp(candidate_names[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * Purpose: Find the generated collection entry with the given ASN.1 name.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: name is a top-level candidate name. Returns: the matching descriptor,
 * or NULL when the collection has no such entry. Exceptions: none.
 * Responsible party: asn1c maintainers. History: extracted from select_pdus().
 * Example: find_collection_pdu("T").
 */
static asn_TYPE_descriptor_t *
find_collection_pdu(const char *name) {
    asn_TYPE_descriptor_t **p;

    for(p = asn_pdu_collection; *p; p++) {
        if(strcmp((*p)->name, name) == 0) {
            return *p;
        }
    }
    return NULL;
}

/*
 * Purpose: Report candidates that the generated collection does not expose.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: none; candidate_names/candidate_count must be set. Returns: nothing.
 * Exceptions: none; an unresolved candidate is expected because a referenced
 * type is legitimately not a top-level PDU. Responsible party: asn1c
 * maintainers. History: extracted from select_pdus().
 * Example: after selection, report_unresolved_candidates().
 */
static void
report_unresolved_candidates(void) {
    for(int i = 0; i < candidate_count; i++) {
        if(find_collection_pdu(candidate_names[i]) == NULL) {
            fprintf(stderr,
                    "Note: \"%s\" is not a top-level PDU in this schema\n",
                    candidate_names[i]);
        }
    }
}

/*
 * Purpose: Fail because no candidate resolved to a collection entry.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: none; candidate_names/candidate_count must be set. Returns: nothing.
 * Exceptions: always exits EX_SOFTWARE after naming the candidates.
 * Responsible party: asn1c maintainers. History: extracted from select_pdus().
 * Example: report_no_selection().
 */
static void
report_no_selection(void) {
    fprintf(stderr, "No top-level PDU selected");
    if(candidate_count) {
        fprintf(stderr, " for candidate(s)");
        for(int i = 0; i < candidate_count; i++) {
            fprintf(stderr, " %s", candidate_names[i]);
        }
    }
    fprintf(stderr, "\n");
    exit(EX_SOFTWARE);
}

/*
 * Purpose: Resolve candidate names against the generated PDU collection.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-07.
 * Inputs: none; candidate_names/candidate_count must be set. Returns:
 * nothing. Exceptions: exits EX_SOFTWARE when no entry point is selected;
 * candidates that match no collection entry are only reported, because a
 * referenced type is legitimately not a top-level PDU. Responsible party:
 * asn1c maintainers. History: initial version; lookup and reporting were
 * extracted so the selection itself reads as a small collection scan.
 * Example: after reading -p names, select_pdus() fills selected_pdus[].
 */
static void
select_pdus(void) {
    asn_TYPE_descriptor_t **p;

    if(candidate_count == 0) {
        /* No -p: the converter's own default, the first entry point. */
        if(!asn_pdu_collection[0]) {
            fprintf(stderr, "The generated PDU collection is empty\n");
            exit(EX_SOFTWARE);
        }
        selected_pdus[selected_count++] = asn_pdu_collection[0];
        return;
    }

    for(p = asn_pdu_collection; *p; p++) {
        if(name_is_candidate((*p)->name)) {
            if(selected_count >= MAX_PDU_NAMES) {
                fprintf(stderr, "Too many selected PDUs (at most %d)\n",
                        MAX_PDU_NAMES);
                exit(EX_SOFTWARE);
            }
            selected_pdus[selected_count++] = *p;
        }
    }

    report_unresolved_candidates();

    if(selected_count == 0) {
        report_no_selection();
    }
}

#ifdef  ENABLE_LIBFUZZER

static int initialized;
static enum asn_transfer_syntax syntax;
static asn_TYPE_descriptor_t *fuzz_pdu;
static void __attribute__((constructor)) initialize() {
    initialized = 1;
    const char *data_dir = getenv("ASN1_DATA_DIR");
    const char *pdu_names = getenv("ASN1_PDU");
    if(data_dir && strrchr(data_dir, '/')) {
        data_dir = strrchr(data_dir, '/') + 1;
    }
    syntax = lookup_syntax(data_dir);
    if(syntax == ATS_INVALID) {
        fprintf(stderr,
                "Expected ASN1_DATA_DIR={ber,der,oer,per,uper,aper,xer,jer} "
                "environment variable.\n");
        exit(EX_UNAVAILABLE);
    }
    if(pdu_names && !*pdu_names) {
        /*
         * An empty ASN1_PDU is a generation bug, not "use the default": the
         * generated fuzz target always names its PDU, so an empty value would
         * silently fuzz the first collection entry instead of the intended one.
         */
        fprintf(stderr, "ASN1_PDU requires a non-empty PDU name\n");
        exit(EX_USAGE);
    }
    if(pdu_names) {
        append_pdu_names(pdu_names, candidate_names, &candidate_count);
    }
    select_pdus();
    /*
     * The corpus directory layout and fuzz-target discovery name one PDU
     * per case, so fuzzing covers the first selected PDU only.
     */
    fuzz_pdu = selected_pdus[0];
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);

#if !defined(ASN_DISABLE_BER_SUPPORT) && !defined(ASN_DISABLE_CER_SUPPORT)
/*
 * Consume CER fuzz output without retaining bytes or adding output allocation.
 * Source: new asn1c encoder fuzz integration. Version/date: 2026-10-11.
 * Parameters: data/size are encoded bytes; key is unused. Returns zero;
 * raises no exception. Responsible party: asn1c maintainers. History:
 * added to exercise CER after BER-family decoding. Example:
 * asn_encode(0, ATS_CER, pdu, value, discard_cer_bytes, 0).
 */
static int
discard_cer_bytes(const void *data, size_t size, void *key) {
    (void)data;
    (void)size;
    (void)key;
    return 0;
}
#endif

/*
 * Fuzz decoding and CER encoding of successfully decoded BER-family values.
 * Source: existing asn1c random-test-driver decoder fuzz entrypoint.
 * Version/date: 2026-12-07. Parameters: Data contains arbitrary wire bytes;
 * Size is their length. Returns zero; codec failures are expected and do not
 * terminate fuzzing. Responsible party: asn1c maintainers. History: adds CER
 * encoder coverage while preserving existing decoder corpora; the PDU is now
 * selected at runtime from ASN1_PDU instead of a compile-time asn_DEF_T.
 * Example: libFuzzer invokes this entrypoint with a mutated BER corpus value.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    asn_dec_rval_t decoded;
    void *structure = 0;
    if(!initialized) exit(0);

    /*
     * Try to decode whatever garbage that comes in Data/Size.
     * The idea is that we should not crash, and we should not leak memory,
     * no matter what garbage we're dealing with.
     */
    decoded = asn_decode(0, syntax, fuzz_pdu, (void **)&structure, Data, Size);
#if !defined(ASN_DISABLE_BER_SUPPORT) && !defined(ASN_DISABLE_CER_SUPPORT)
    /* Exercise canonicalization and safe rejection using the decoded value.
     * Encoder failure is valid for unsupported canonical forms or exhausted
     * limits; a BER round trip alone does not prove canonical CER output. */
    if(decoded.code == RC_OK && structure
       && (syntax == ATS_BER || syntax == ATS_DER || syntax == ATS_CER)) {
        (void)asn_encode(0, ATS_CER, fuzz_pdu, structure,
                         discard_cer_bytes, 0);
    }
#else
    (void)decoded;
#endif
    ASN_STRUCT_FREE(*fuzz_pdu, structure);

    return 0;
}

#else   /* The usual check */

static const char *expected_names[MAX_PDU_NAMES];
static int expected_count;

/*
 * Purpose: Tell whether the selected PDU set contains the given name.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-07.
 * Inputs: name is an expected PDU name. Returns: non-zero when a selected
 * descriptor has that name. Exceptions: none. Responsible party: asn1c
 * maintainers. History: initial version. Example: pdu_is_selected("U").
 */
static int
pdu_is_selected(const char *name) {
    for(int i = 0; i < selected_count; i++) {
        if(strcmp(selected_pdus[i]->name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

static void
usage(const char *progname) {
    fprintf(stderr,
            "Usage: %s {-c|-g <dir>|-y} [-n <number>] [-e <encoding> ...]\n"
            "       [-p <Name> ...] [-E <Name[,Name...]>]\n"
            "OPTIONS:\n"
            "  -c               Check encode-decode round-trip on random data\n"
            "  -y               Check copy-and-compare on random data\n"
            "  -g <dir>         Generate random data for selected encodings\n"
            "  -s <size>        Approximate max random value size for -c and -g\n"
            "  -n <number>      Number of iterations for -c and -g\n"
            "  -e <encoding>    Encodings to test or generate random data for\n"
            "  -p <Name>        Candidate top-level PDU; may be repeated\n"
            "  -E <Name,...>    Exact set of top-level PDUs the case expects\n"
            "With no -p, the first PDU of the generated collection is used.\n"
            "LibFuzzer builds read the PDU names from ASN1_PDU instead.\n"
            "Encodings (ASN.1 Transfer Syntaxes):\n"
            "   DER             Distinguished Encoding Rules (compatible with "
            "BER)\n"
            "   BER             Basic Encoding Rules\n"
            "   OER             Canonical Octet Encoding Rules\n"
            "   PER             Basic Unaligned Packed Encoding Rules\n"
            "   UPER            Canonical Unaligned Packed Encoding Rules\n"
            "   APER            Canonical Aligned Packed Encoding Rules\n"
            "   XER             XML Encoding Rules\n"
            "   JER             JSON Encoding Rules\n",
            progname);
}

static int
file_write_cb(const void *data, size_t size, void *key) {
    return fwrite(data, 1, size, (FILE *)key) == size ? 0 : -1;
}

#ifndef PATH_MAX
#define PATH_MAX        255
#endif

static void
generate_random_data(asn_TYPE_descriptor_t *pdu,
                     enum asn_transfer_syntax syntax,
                     const char *top_dirname,
                     size_t max_random_value_size, int iterations, int debug) {
    char dirname[PATH_MAX];
    size_t dirname_len = 0;
    dirname[dirname_len] = '\0';

    for(size_t i = 0; i < sizeof(encodings)/sizeof(encodings[0]); i++) {
        struct encoding_map enc = encodings[i];
        if(enc.syntax == syntax) {
            int r = snprintf(dirname, sizeof(dirname), "%s/%s", top_dirname,
                             enc.dir_name);
            if(r < 0 || (size_t)r >= sizeof(dirname) - sizeof("filename.bin")) {
                fprintf(stderr, "Too long filenames\n");
                exit(EX_SOFTWARE);
            }
            dirname_len = r;
            fprintf(stderr, "Generating %d random %s values of %s into %s\n",
                    iterations, enc.name, pdu->name, dirname);
            break;
        }
    }
    assert(dirname[0]);

    (void)mkdir(top_dirname, 0777);

    if(mkdir(dirname, 0777) == -1) {
        if(errno == EEXIST) {
            fprintf(stderr, "%s: is already present, remove.\n", dirname);
            fprintf(stderr, "%s: not overwriting potentially valuable data.\n",
                    dirname);
        }
        perror(dirname);
        exit(2);
    }

    size_t generated_ok = 0;
    for(int i = 0; i < iterations; i++) {
        void *structure = 0;
        FILE *f;
        snprintf(&dirname[dirname_len], sizeof(dirname) - dirname_len,
                 "/%03d.bin", i);

        if(asn_random_fill(pdu, &structure, max_random_value_size) == -1) {
            assert(structure == 0);
            fprintf(stderr, "Can't generate %d'th value, skipping\n", i);
            continue;
        }
        assert(structure != 0);

        const char *filename = dirname;
        f = fopen(filename, "wb");
        if(!f) {
            perror(filename);
            assert(f);
            exit(EX_SOFTWARE);
        }
        asn_enc_rval_t rval =
            asn_encode(0, syntax, pdu, structure, file_write_cb, f);
        fclose(f);
        if(rval.encoded == -1) {
            fprintf(stderr, "Cannot encode a random value of %s into %s:\n",
                    pdu->name, filename);
            if(rval.failed_type) {
                fprintf(stderr, "(Failed type: %s)\n", rval.failed_type->name);
            }
            asn_fprint(stderr, pdu, structure);
            exit(EX_SOFTWARE);
        }

        if(debug) {
            if(i < 5 || debug > 1) {
                fprintf(stderr, "[%s] ", &filename[dirname_len+1]);
                asn_fprint(stderr, pdu, structure);
            } else if(i == 5) {
                fprintf(stderr, "... and so on\n");
            }
        }

        ASN_STRUCT_FREE(*pdu, structure);
        generated_ok++;
    }

    if(!generated_ok) {
        fprintf(stderr, "Requested to generate %d values, but failed.\n",
                iterations);
        exit(EX_SOFTWARE);
    }

}

static void
check_random_roundtrip(asn_TYPE_descriptor_t *pdu,
                       enum asn_transfer_syntax syntax,
                       size_t max_random_value_size, int iterations,
                       int debug) {
    struct encoding_map enc;

    for(size_t i = 0; i < sizeof(encodings)/sizeof(encodings[0]); i++) {
        enc = encodings[i];
        if(enc.syntax == syntax) {
            fprintf(stderr,
                    "Testing %d iterations of round-trip for %s of PDU %s\n",
                    iterations, enc.name, pdu->name);
            break;
        }
    }

    for(int i = 0; i < iterations; i++) {
        char tmp_buffer[512];
        char *buffer = tmp_buffer;
        size_t buffer_size = sizeof(tmp_buffer);
        void *structure = 0;
        void *decoded_structure = 0;

        if(asn_random_fill(pdu, &structure, max_random_value_size) == -1) {
            assert(structure == 0);
            fprintf(stderr, "Can't generate %d'th value, skipping\n", i);
            continue;
        }
        assert(structure != 0);

        if(debug) {
            fprintf(stderr, "Random structure %s:\n", pdu->name);
            asn_fprint(stderr, pdu, structure);
            xer_fprint(stderr, pdu, structure);
        }

        asn_enc_rval_t er;
        for(;;) {
            er = asn_encode_to_buffer(
                0, syntax, pdu, structure, buffer, buffer_size);
            if(er.encoded < 0) {
                fprintf(stderr, "Encoded %s into %zd bytes\n", pdu->name,
                        er.encoded);
                fprintf(stderr, "Structure %s:\n", pdu->name);
                asn_fprint(stderr, pdu, structure);
                assert(er.encoded >= 0);
                exit(EX_SOFTWARE);
            }
            if((size_t)er.encoded > buffer_size && buffer == tmp_buffer) {
                if(debug) {
                    fprintf(
                        stderr,
                        "Reallocate output buffer %zu -> %zu (iteration %d)\n",
                        buffer_size, er.encoded, i);
                }
                buffer = malloc(er.encoded + 1);
                assert(buffer);
                buffer[er.encoded] = '\0';
                buffer_size = er.encoded;
                continue;
            }
            break;
        }
        if((size_t)er.encoded > buffer_size) {
            fprintf(stderr, "Data %zd does not fit into buffer %zu\n",
                    er.encoded, buffer_size);
            assert((size_t)er.encoded <= buffer_size);
        }

        asn_dec_rval_t rval =
            asn_decode(0, syntax, pdu, (void **)&decoded_structure,
                       buffer, er.encoded);
        if(rval.code == RC_OK) {
            /* Everything's cool... or is it? Expecting a proper consumed */
            if((ssize_t)rval.consumed != er.encoded) {
                fprintf(stderr, "Encoded into %zd, yet consumed %zu\n",
                        er.encoded, rval.consumed);
                fprintf(stderr, "Original random structure:\n");
                asn_fprint(stderr, pdu, structure);
                fprintf(stderr, "Partially decoded %s value:\n", pdu->name);
                asn_fprint(stderr, pdu, decoded_structure);
                assert((ssize_t)rval.consumed == er.encoded);
                exit(EX_SOFTWARE);
            }
        } else {
            fprintf(stderr,
                    "Decoding %zu bytes of %s yielded %s after byte %zu\n",
                    er.encoded, pdu->name,
                    rval.code == RC_FAIL ? "RC_FAIL" : "RC_WMORE",
                    rval.consumed);
            fprintf(stderr, "Original random structure:\n");
            asn_fprint(stderr, pdu, structure);
            exit(EX_SOFTWARE);
        }

        /*
         * Confirm that we decoded the same data.
         */
        int cmp = pdu->op->compare_struct(pdu, structure, decoded_structure);
        if(cmp != 0 || debug) {
            fprintf(stderr, "Random %s value:\n", pdu->name);
            asn_fprint(stderr, pdu, structure);
            xer_fprint(stderr, pdu, structure);
            fprintf(stderr, "Decoded %s value:\n", pdu->name);
            asn_fprint(stderr, pdu, decoded_structure);
            xer_fprint(stderr, pdu, decoded_structure);
            assert(cmp == 0);
        }
        ASN_STRUCT_FREE(*pdu, structure);
        ASN_STRUCT_FREE(*pdu, decoded_structure);

        if(buffer != tmp_buffer) {
            free(buffer);
        }

        if(i < 5) {
            fprintf(stderr, "[%03d] round-trip in %zd bytes OK\n", i,
                    er.encoded);
        } else if(i == 5) {
            fprintf(stderr, "... and so on\n");
        }
    }

    fprintf(stderr, "OK %d iterations of round-trip for %s of PDU %s\n",
            iterations, enc.name, pdu->name);
}

static void
check_copy_op(asn_TYPE_descriptor_t *pdu, enum asn_transfer_syntax syntax,
              size_t max_random_value_size, int iterations, int debug) {
    struct encoding_map enc;

    for(size_t i = 0; i < sizeof(encodings)/sizeof(encodings[0]); i++) {
        enc = encodings[i];
        if(enc.syntax == syntax) {
            fprintf(stderr,
                    "Testing %d iterations of copy for %s of PDU %s\n",
                    iterations, enc.name, pdu->name);
            break;
        }
    }

    for(int i = 0; i < iterations; i++) {
        void *structure = 0;
        void *new_structure = 0;

        if(asn_random_fill(pdu, &structure, max_random_value_size) == -1) {
            assert(structure == 0);
            fprintf(stderr, "Can't generate %d'th value, skipping\n", i);
            continue;
        }
        assert(structure != 0);

        if(debug) {
            fprintf(stderr, "Random structure %s:\n", pdu->name);
            asn_fprint(stderr, pdu, structure);
            xer_fprint(stderr, pdu, structure);
        }

        int cr = pdu->op->copy_struct(pdu, (void**)&new_structure, structure);
        if(cr != 0) {
            fprintf(stderr, "Copying structure %s:\n", pdu->name);
            asn_fprint(stderr, pdu, structure);
            assert(cr == 0);
            exit(EX_SOFTWARE);
        }
        assert(new_structure != 0);

        /*
         * Confirm that we decoded the same data.
         */
        int cmp = pdu->op->compare_struct(pdu, structure, new_structure);
        if(cmp != 0 || debug) {
            fprintf(stderr, "Random %s value:\n", pdu->name);
            asn_fprint(stderr, pdu, structure);
            xer_fprint(stderr, pdu, structure);
            fprintf(stderr, "Copied %s value:\n", pdu->name);
            asn_fprint(stderr, pdu, new_structure);
            xer_fprint(stderr, pdu, new_structure);
            assert(cmp == 0);
        }
        ASN_STRUCT_FREE(*pdu, structure);
        ASN_STRUCT_FREE(*pdu, new_structure);

        if(i < 5) {
            fprintf(stderr, "[%03d] copy OK\n", i);
        } else if(i == 5) {
            fprintf(stderr, "... and so on\n");
        }
    }

    fprintf(stderr, "OK %d iterations of copy-op for %s of PDU %s\n",
            iterations, enc.name, pdu->name);
}

/*
 * Purpose: Reject an expected name that was not given as a candidate.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: none; expected_names/expected_count and the candidate list are set.
 * Returns: nothing. Exceptions: exits EX_SOFTWARE on the first name that is
 * not among the -p candidates. With no -p, "-E Name" asserts what the default
 * selection is, so the expected names are not drawn from a candidate list and
 * are accepted; rejecting them here would make the documented default
 * unreachable. Responsible party: asn1c maintainers. History: extracted from
 * check_expected_pdus(). Example: check_expected_candidates().
 */
static void
check_expected_candidates(void) {
    if(candidate_count == 0) {
        return;
    }

    for(int i = 0; i < expected_count; i++) {
        if(!name_is_candidate(expected_names[i])) {
            fprintf(stderr,
                    "-E %s: not among the candidate (-p) PDU names\n",
                    expected_names[i]);
            exit(EX_SOFTWARE);
        }
    }
}

/*
 * Purpose: Compare the selected PDU set with the expected PDU set.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: none; selection and -E names must already be resolved. Returns:
 * non-zero when the two sets are equal, zero when any name is only in one of
 * them. Exceptions: none. Responsible party: asn1c maintainers. History:
 * extracted from check_expected_pdus(). Example:
 * expected_set_matches_selection().
 */
static int
expected_set_matches_selection(void) {
    for(int i = 0; i < expected_count; i++) {
        if(!pdu_is_selected(expected_names[i])) {
            return 0;
        }
    }
    for(int i = 0; i < selected_count; i++) {
        int found = 0;
        for(int j = 0; j < expected_count; j++) {
            if(strcmp(selected_pdus[i]->name, expected_names[j]) == 0) {
                found = 1;
                break;
            }
        }
        if(!found) {
            return 0;
        }
    }
    return 1;
}

/*
 * Purpose: Report both PDU sets after a set comparison failed.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
 * Inputs: none; selection and -E names must already be resolved. Returns:
 * nothing. Exceptions: always exits EX_SOFTWARE after printing both sets.
 * Responsible party: asn1c maintainers. History: extracted from
 * check_expected_pdus(). Example: report_pdu_set_mismatch().
 */
static void
report_pdu_set_mismatch(void) {
    fprintf(stderr, "PDU set mismatch:\n");
    fprintf(stderr, "  selected:");
    for(int i = 0; i < selected_count; i++) {
        fprintf(stderr, " %s", selected_pdus[i]->name);
    }
    fprintf(stderr, "\n  expected:");
    for(int i = 0; i < expected_count; i++) {
        fprintf(stderr, " %s", expected_names[i]);
    }
    fprintf(stderr, "\n");
    exit(EX_SOFTWARE);
}

/*
 * Purpose: Assert that the selected PDUs are exactly the expected PDU set.
 * Source: multi-PDU randomized coverage. Version/date: 2026-12-07.
 * Inputs: none; selection and -E names must already be resolved.
 * Returns: nothing. Exceptions: exits EX_SOFTWARE when an expected name is
 * not a candidate while -p candidates were given, or when the sets differ;
 * both sets are printed on a mismatch. With no -p there is no candidate set,
 * so the expectation is compared against the driver's default selection (the
 * first collection entry) instead. Responsible party: asn1c maintainers.
 * History: initial version; the candidate-membership check became conditional
 * so "-E T" can assert the default selection without a redundant "-p T";
 * validation, comparison and reporting were extracted so this function only
 * states the two checks. Example: after select_pdus(), check_expected_pdus()
 * turns PDUS=T into an assertion.
 */
static void
check_expected_pdus(void) {
    if(expected_count == 0) {
        return;
    }

    check_expected_candidates();

    if(!expected_set_matches_selection()) {
        report_pdu_set_mismatch();
    }
}

int main(int argc, char **argv) {
    uint32_t enabled_encodings = 0;
    enum {
        MODE_UNKNOWN,
        MODE_GENERATE_RANDOM_DATA,
        MODE_CHECK_RANDOM_ROUNDTRIP,
        MODE_CHECK_COPY_OP
    } mode = MODE_UNKNOWN;
    const char *generate_into_dir = NULL;
    int iterations = 100;
    size_t max_random_value_size = 128;
    int debug = 0;
    int c;

    while((c = getopt(argc, argv, "cde:E:g:hn:p:s:y")) != -1) {
        switch(c) {
        case 'c':
            mode = MODE_CHECK_RANDOM_ROUNDTRIP;
            break;
        case 'd':
            debug++;
            break;
        case 'e':
            enabled_encodings |= 1 << lookup_syntax(optarg);
            if(enabled_encodings & (1 << ATS_INVALID)) {
                fprintf(stderr, "-e %s: Unknown (unsupported?) encoding\n",
                        optarg);
                exit(EX_UNAVAILABLE);
            }
            break;
        case 'E':
            if(!*optarg) {
                fprintf(stderr, "-E requires a non-empty PDU name\n");
                exit(EX_USAGE);
            }
            append_pdu_names(optarg, expected_names, &expected_count);
            break;
        case 'g':
            mode = MODE_GENERATE_RANDOM_DATA;
            generate_into_dir = optarg;
            break;
        case 'h':
            usage(argv[0]);
            exit(0);
        case 'n':
            iterations = atoi(optarg);
            if(iterations <= 0) {
                fprintf(stderr, "-n %s: positive value expected\n", optarg);
                exit(EX_DATAERR);
            }
            break;
        case 'p':
            if(!*optarg) {
                fprintf(stderr, "-p requires a non-empty PDU name\n");
                exit(EX_USAGE);
            }
            append_pdu_names(optarg, candidate_names, &candidate_count);
            break;
        case 's':
            if(atoi(optarg) <= 0) {
                fprintf(stderr, "-s %s: positive value expected\n", optarg);
                exit(EX_DATAERR);
            }
            max_random_value_size = atoi(optarg);
            break;
        case 'y':
            mode = MODE_CHECK_COPY_OP;
            break;
        default:
            usage(argv[0]);
            exit(2);
        }
    }

    if(mode == MODE_UNKNOWN) {
        usage(argv[0]);
        exit(2);
    } else if(!enabled_encodings) {
        for(size_t i = 0; i < sizeof(encodings)/sizeof(encodings[0]); i++) {
            enabled_encodings |= 1 << encodings[i].syntax;
        }
    }

    select_pdus();
    check_expected_pdus();

    /*
     * Round-trip and copy checks run for every selected PDU and encoding.
     * Corpus generation covers only the first selected PDU, because the
     * random-data/<encoding> layout and fuzz target discovery name one PDU
     * per case.
     */
    for(int p = 0; p < selected_count; p++) {
        asn_TYPE_descriptor_t *pdu = selected_pdus[p];
        if(mode == MODE_GENERATE_RANDOM_DATA && p > 0) {
            break;
        }
        /* Enumerate requested encodings (-e ...) */
        for(unsigned i = 0; i < 8*sizeof(enabled_encodings)-1; i++) {
            if(enabled_encodings & (1 << i)) {
                enum asn_transfer_syntax syntax = i;
                switch(mode) {
                case MODE_UNKNOWN:
                    assert(mode != MODE_UNKNOWN);
                    break;
                case MODE_GENERATE_RANDOM_DATA:
                    generate_random_data(pdu, syntax, generate_into_dir,
                                         max_random_value_size, iterations,
                                         debug);
                    break;
                case MODE_CHECK_RANDOM_ROUNDTRIP:
                    check_random_roundtrip(pdu, syntax, max_random_value_size,
                                           iterations, debug);
                    break;
                case MODE_CHECK_COPY_OP:
                    check_copy_op(pdu, syntax, max_random_value_size,
                                  iterations, debug);
                    break;
                }
            }
        }
    }

    return 0;
}

#endif
