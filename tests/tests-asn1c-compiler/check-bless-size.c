/*
 * -fbless-SIZE must not leak the constraint range that
 * asn1c_type_fits_long() computes for a small SIZE().
 *
 * A bound of 4 takes the early return that reports the type fits in a native
 * long; a bound of 5 falls through to the PER range path. Both paths must
 * release the range. The program is linked with the suite sanitizer flags, so
 * LeakSanitizer fails the run at exit if either free is missing; the printed
 * type is asserted too, so the case cannot pass vacuously if the type mapping
 * changes.
 *
 * The data directory deliberately has no file-dependencies file: reading it
 * allocates dependency chains unrelated to this check, which would mask the
 * range leak under LeakSanitizer. The resulting "cannot read
 * file-dependencies" warning goes to the diagnostic callback and is not an
 * error.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#define dup _dup
#define dup2 _dup2
#define fileno _fileno
#define close _close
#else
#include <unistd.h>
#endif

#include "asn1parser.h"
#include "asn1fix.h"
#include "asn1compiler.h"

static const char schema_early[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER (SIZE (4))\n"
    "END\n";

static const char schema_fallthrough[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER (SIZE (5))\n"
    "END\n";

/* Diagnostic state records unexpected compiler errors while allowing the
 * deliberate missing-file-dependencies warning described above. */
typedef struct {
    int errors; /* Number of error-severity diagnostics received. */
} diagnostic_state_t;

static void
record_diag(void *key, const asn1c_diag_t *diag) {
    diagnostic_state_t *state = key;

    if(diag->severity == ASN1C_DIAG_ERROR) state->errors++;
}

/* Redirect stdout into a temporary file so the compile's printed type can be
 * asserted instead of polluting the test log. */
static int
capture_start(int *saved_fd, FILE **tmp) {
    FILE *f = tmpfile();
    int fd;

    if(f == NULL) return -1;
    if(fflush(stdout) != 0) {
        fclose(f);
        return -1;
    }
    fd = dup(fileno(stdout));
    if(fd < 0 || dup2(fileno(f), fileno(stdout)) < 0) {
        if(fd >= 0) close(fd);
        fclose(f);
        return -1;
    }
    *saved_fd = fd;
    *tmp = f;
    return 0;
}

/* Restore stdout and copy the captured bytes into a bounded, terminated
 * buffer. Any stream or descriptor failure makes the test fail rather than
 * allowing incomplete output to look like a compiler regression. */
static int
capture_stop(int saved_fd, FILE *tmp, char *buf, size_t size) {
    long len;
    int failed = 0;

    if(size == 0) failed = 1;
    if(fflush(stdout) != 0) failed = 1;
    if(dup2(saved_fd, fileno(stdout)) < 0) failed = 1;
    if(close(saved_fd) != 0) failed = 1;
    len = (fseek(tmp, 0, SEEK_END) == 0) ? ftell(tmp) : -1;
    if(len < 0 || (size_t)len >= size || fseek(tmp, 0, SEEK_SET) != 0) {
        failed = 1;
        len = 0;
    }
    if(len > 0 && fread(buf, 1, (size_t)len, tmp) != (size_t)len) {
        failed = 1;
        len = 0;
    }
    if(size > 0) buf[len] = '\0';
    if(fclose(tmp) != 0) failed = 1;
    return failed ? -1 : 0;
}

static int
compile_and_expect(const char *name, const char *text, const char *expected) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    diagnostic_state_t diagnostics = {0};
    char out[16384];
    asn1p_t *asn;
    int saved;
    FILE *tmp;
    int ret;

    asn = asn1p_parse_buffer(text, -1, name, 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the bless-SIZE schema %s\n", name);
        return 1;
    }
    if(asn1f_process(asn, A1F_EXTENDED_SizeConstraint, NULL) < 0) {
        fprintf(stderr, "FAIL: cannot fix the bless-SIZE schema %s\n", name);
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(&saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target_diag(asn, "", "",
                                        A1C_PRINT_COMPILED
                                        | A1C_USE_WIDE_TYPES,
                                        0, 0, NULL, 0, &opts, record_diag,
                                        &diagnostics);
    if(capture_stop(saved, tmp, out, sizeof(out)) != 0) {
        fprintf(stderr, "FAIL: cannot finish capturing compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: %s did not compile (%d)\n", name, ret);
        return 1;
    }
    if(diagnostics.errors != 0) {
        fprintf(stderr, "FAIL: %s reported %d compiler error(s)\n", name,
                diagnostics.errors);
        return 1;
    }
    if(strstr(out, expected) == NULL) {
        fprintf(stderr, "FAIL: %s did not take the expected type (\"%s\"): "
                        "\"%s\"\n", name, expected, out);
        return 1;
    }
    return 0;
}

int
main(void) {
    if(compile_and_expect("bless-size.asn1", schema_early, "typedef long"))
        return 1;
    if(compile_and_expect("bless-size-fallthrough.asn1", schema_fallthrough,
                          "typedef INTEGER_t"))
        return 1;
    printf("PASS: blessed SIZE (4) and (5) compile without leaking their "
           "ranges\n");
    return 0;
}
