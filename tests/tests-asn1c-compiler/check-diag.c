/*
 * Structured parser, fixer and compiler diagnostics.
 *
 * Invariant: with a diagnostic callback installed, the parser reports the
 * errors raised by yyerror() and the fixer reports its diagnostics through the
 * structured callback, and neither of those paths prints; without one, the
 * historical printed text, return values and error codes are unchanged.  This
 * is not a complete capture of parser output: the grammar actions and the
 * lexer still print their warnings directly to stderr, and those never reach
 * the callback.  A record carries the location the core actually knows: the
 * parser fills file, line, column and token. The fixer fills the expression's
 * available coordinates and leaves the token NULL.
 *
 * The compiler passes its log diagnostics to the same callback and counts a
 * FATAL on whichever channel receives it, so a compile that continues for
 * debugging still fails.  Its capture is partial too: the tag helpers the C
 * backend calls with the legacy logger print and fail the compile but do not
 * produce records, and encoding-control errors stay on stderr.
 *
 * The structured channel is callback-scoped: it must never outlive the
 * asn1f_process_diag() call that installed it, while the legacy channel may
 * persist for later lookups.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/stat.h>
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
#include "asn1fix_export.h"
#include "asn1_namespace.h"
#include "asn1c_diag.h"
#include "asn1compiler.h"

#define MAX_RECS 64

/* Captured stderr is a handful of lines; this bounds every check. */
#define STDERR_MAX 4096

/*
 * Diagnostic capture.  The core's pointers are valid only during the
 * callback, so every string is copied and the stored record is re-pointed at
 * the copies.
 */
typedef struct {
    int count;
    asn1c_diag_t rec[MAX_RECS];
    char file[MAX_RECS][128];
    char token[MAX_RECS][128];
    char message[MAX_RECS][1024];
} capture_t;

static void
capture_cb(void *key, const asn1c_diag_t *diag) {
    capture_t *c = key;
    int i;

    if(c->count >= MAX_RECS) return;
    i = c->count++;
    c->rec[i] = *diag;
    c->file[i][0] = '\0';
    c->token[i][0] = '\0';
    c->message[i][0] = '\0';
    if(diag->file)
        snprintf(c->file[i], sizeof(c->file[i]), "%s", diag->file);
    if(diag->token)
        snprintf(c->token[i], sizeof(c->token[i]), "%s", diag->token);
    if(diag->message)
        snprintf(c->message[i], sizeof(c->message[i]), "%s", diag->message);
    c->rec[i].file = diag->file ? c->file[i] : NULL;
    c->rec[i].token = diag->token ? c->token[i] : NULL;
    c->rec[i].message = c->message[i];
}

static int
first_of_severity(const capture_t *c, asn1c_diag_severity severity) {
    int i;
    for(i = 0; i < c->count; i++) {
        if(c->rec[i].severity == severity) return i;
    }
    return -1;
}

/*
 * Redirect one stream into a temporary file for a check, so the historical
 * printed text can be compared exactly.  capture_stop() always restores the
 * original descriptor, whatever the check does in between.
 */
static int
capture_start(FILE *stream, int *saved_fd, FILE **tmp) {
    FILE *f = tmpfile();
    int fd;

    if(f == NULL) return -1;
    fflush(stream);
    fd = dup(fileno(stream));
    if(fd < 0 || dup2(fileno(f), fileno(stream)) < 0) {
        if(fd >= 0) close(fd);
        fclose(f);
        return -1;
    }
    *saved_fd = fd;
    *tmp = f;
    return 0;
}

static void
capture_stop(FILE *stream, int saved_fd, FILE *tmp, char *buf, size_t size) {
    long len;

    fflush(stream);
    dup2(saved_fd, fileno(stream));
    close(saved_fd);
    len = (fseek(tmp, 0, SEEK_END) == 0) ? ftell(tmp) : -1;
    if(len < 0) len = 0;
    rewind(tmp);
    if((size_t)len >= size) len = (long)size - 1;
    if(len > 0 && fread(buf, 1, (size_t)len, tmp) != (size_t)len)
        len = 0;
    buf[len] = '\0';
    fclose(tmp);
}

/* A schema the parser rejects on a real token. */
static const char bad_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "some garbage\n"
    "END\n";

/* A schema the fixer rejects: U does not exist. */
static const char unknown_type_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= U\n"
    "END\n";

/* A schema the fixer only warns about: one module name, two OIDs. */
static const char warning_schema[] =
    "M { iso(1) 1 } DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER\n"
    "END\n"
    "M { iso(1) 2 } DEFINITIONS ::= BEGIN\n"
    "END\n";

/* A clean schema used to exercise lookups after a fixer call returned. */
static const char clean_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER\n"
    "END\n";

/*
 * A schema whose grammar action prints a NOTE while parsing.  It is a stated
 * boundary: the callback must not receive it, and it must still reach stderr.
 */
static const char notice_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "BinaryData ::= OCTET STRING\n"
    "ENCODING-CONTROL XER\n"
    "    BinaryData OCTET STRING ::= hexadecimal\n"
    "END\n"
    "END\n";

/*
 * Two declarations that generate the same C name: Foo-PR maps to Foo_PR, which
 * is also the presence type of Foo.  -fcompound-names cannot resolve this, so
 * the compiler reports a FATAL and continues only for debugging: the compile
 * must still fail.
 */
static const char clash_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "Foo ::= INTEGER\n"
    "Foo-PR ::= INTEGER\n"
    "END\n";

/*
 * An "external" type under an explicit tag: the type is registered as known
 * external, so the tag chain cannot be resolved and the fixer tag helper
 * raises "Tagging mode ... dangerously incompatible" through the logger the
 * C backend hands it.  That call bypasses the compiler's LOG path: the line
 * prints and the compile fails, but it is not a record.
 */
static const char external_tag_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= [2] EXPLICIT ExternalUnknown\n"
    "END\n";

#define EXTERNAL_TAG_TYPE "ExternalUnknown"

/*
 * An identifier comfortably longer than the compiler's 256-byte stack buffer.
 * The "Cannot compile ..." FATAL then has to be formatted on the heap, where
 * a truncating vsnprintf must not cost the message its tail.
 */
#define LONG_TYPE_LEN 400

/*
 * Parser: a syntax error reaches the callback with file, line and message,
 * the parse still fails, and nothing is printed.
 */
static int
check_parser_diag(void) {
    capture_t cap;
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved;
    FILE *tmp;
    int i;

    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    asn = asn1p_parse_buffer_diag(bad_schema, -1, "bad-schema.asn1", 1,
                                  A1P_NOFLAGS, capture_cb, &cap);
    capture_stop(stderr, saved, tmp, err, sizeof(err));
    if(asn != NULL) {
        fprintf(stderr, "FAIL: parser accepted a broken schema\n");
        asn1p_delete(asn);
        return 1;
    }
    if(err[0] != '\0') {
        fprintf(stderr, "FAIL: parser printed with a callback: %s\n", err);
        return 1;
    }
    if(cap.count < 1) {
        fprintf(stderr, "FAIL: parser reported no diagnostics\n");
        return 1;
    }
    i = first_of_severity(&cap, ASN1C_DIAG_ERROR);
    if(i < 0) {
        fprintf(stderr, "FAIL: no ERROR record from the parser\n");
        return 1;
    }
    if(cap.rec[i].file == NULL
       || strcmp(cap.rec[i].file, "bad-schema.asn1") != 0) {
        fprintf(stderr, "FAIL: parser record has no file (%s)\n",
                cap.rec[i].file ? cap.rec[i].file : "(null)");
        return 1;
    }
    if(cap.rec[i].line != 2 || cap.rec[i].column != 6) {
        fprintf(stderr, "FAIL: parser record is at %d:%d, want 2:6\n",
                cap.rec[i].line, cap.rec[i].column);
        return 1;
    }
    if(cap.rec[i].token == NULL
       || strcmp(cap.rec[i].token, "garbage") != 0) {
        fprintf(stderr, "FAIL: parser record token is %s\n",
                cap.rec[i].token ? cap.rec[i].token : "(null)");
        return 1;
    }
    if(cap.rec[i].message == NULL || cap.rec[i].message[0] == '\0') {
        fprintf(stderr, "FAIL: parser record has no message\n");
        return 1;
    }
    printf("PASS: parser record file=%s line=%d token=\"%s\" message=\"%s\"\n",
           cap.rec[i].file, cap.rec[i].line, cap.rec[i].token,
           cap.rec[i].message);
    return 0;
}

/*
 * Parser: without a callback the printed line keeps its historical shape and
 * the caller still gets NULL.  This pins the exact text, file, line and token.
 */
static int
check_parser_legacy(void) {
    static const char expected[] =
        "ASN.1 grammar parse error near bad-schema.asn1:2:6 "
        "(token \"garbage\"): syntax error\n";
    char text[STDERR_MAX];
    asn1p_t *asn;
    int saved;
    FILE *tmp;

    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr\n");
        return 1;
    }
    asn = asn1p_parse_buffer(bad_schema, -1, "bad-schema.asn1", 1,
                             A1P_NOFLAGS);
    capture_stop(stderr, saved, tmp, text, sizeof(text));
    if(asn != NULL) {
        fprintf(stderr, "FAIL: parser accepted a broken schema\n");
        asn1p_delete(asn);
        return 1;
    }
    if(strcmp(text, expected) != 0) {
        fprintf(stderr, "FAIL: no-callback parser text is \"%s\", want \"%s\"\n",
                text, expected);
        return 1;
    }
    printf("PASS: parser without a callback prints the pinned text\n");
    return 0;
}

/*
 * Parser: a message a grammar action prints directly keeps going to stderr
 * while a callback is installed, and never becomes a record.
 */
static int
check_parser_direct_print(void) {
    capture_t cap;
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved;
    FILE *tmp;

    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    asn = asn1p_parse_buffer_diag(notice_schema, -1, "notice.asn1", 1,
                                  A1P_NOFLAGS, capture_cb, &cap);
    capture_stop(stderr, saved, tmp, err, sizeof(err));
    if(asn == NULL) {
        fprintf(stderr, "FAIL: parser rejected the encoding-control schema\n");
        return 1;
    }
    asn1p_delete(asn);
    if(strstr(err, "NOTE: ENCODING-CONTROL XER at notice.asn1:5") == NULL) {
        fprintf(stderr,
                "FAIL: the grammar-action note is not on stderr: \"%s\"\n",
                err);
        return 1;
    }
    if(cap.count != 0) {
        fprintf(stderr,
                "FAIL: the grammar-action note became a record: %s\n",
                cap.rec[0].message ? cap.rec[0].message : "(null)");
        return 1;
    }
    printf("PASS: grammar-action note stays on stderr and off the callback\n");
    return 0;
}

/*
 * Fixer: an unknown type is an ERROR with the module file and the
 * expression's line, the message has no printed location suffix, and nothing
 * is printed.
 */
static int
check_fixer_diag(void) {
    capture_t cap;
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved;
    FILE *tmp;
    int ret;
    int i;

    asn = asn1p_parse_buffer(unknown_type_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the fixer schema\n");
        return 1;
    }
    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr\n");
        asn1p_delete(asn);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1f_process_diag(asn, A1F_NOFLAGS, capture_cb, &cap);
    capture_stop(stderr, saved, tmp, err, sizeof(err));
    if(ret != -1) {
        fprintf(stderr, "FAIL: fixer returned %d, want -1\n", ret);
        asn1p_delete(asn);
        return 1;
    }
    if(err[0] != '\0') {
        fprintf(stderr, "FAIL: fixer printed with a callback: %s\n", err);
        asn1p_delete(asn);
        return 1;
    }
    i = first_of_severity(&cap, ASN1C_DIAG_ERROR);
    if(i < 0) {
        fprintf(stderr, "FAIL: no ERROR record from the fixer\n");
        asn1p_delete(asn);
        return 1;
    }
    if(cap.rec[i].file == NULL) {
        fprintf(stderr, "FAIL: fixer record has no file\n");
        asn1p_delete(asn);
        return 1;
    }
    if(cap.rec[i].line <= 0) {
        fprintf(stderr, "FAIL: fixer record has no line (%d)\n",
                cap.rec[i].line);
        asn1p_delete(asn);
        return 1;
    }
    if(cap.rec[i].column <= 0) {
        fprintf(stderr, "FAIL: fixer record has no column (%d)\n",
                cap.rec[i].column);
        asn1p_delete(asn);
        return 1;
    }
    if(cap.rec[i].token != NULL) {
        fprintf(stderr, "FAIL: fixer record carries a token\n");
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(cap.rec[i].message, "Unknown type \"U\"") == NULL) {
        fprintf(stderr, "FAIL: fixer message lost its detail: %s\n",
                cap.rec[i].message);
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(cap.rec[i].message, " in -") != NULL) {
        fprintf(stderr,
                "FAIL: fixer record message keeps the file suffix: %s\n",
                cap.rec[i].message);
        asn1p_delete(asn);
        return 1;
    }
    printf("PASS: fixer record file=%s line=%d message=\"%s\"\n",
           cap.rec[i].file, cap.rec[i].line, cap.rec[i].message);
    asn1p_delete(asn);
    return 0;
}



typedef struct {
    asn1p_t *asn;
    int nested_result;
    int nested_errno;
    int called;
} reentry_capture_t;

/* A nested fixer call must be rejected before it can alter active state. */
static void
reentry_cb(void *key, const asn1c_diag_t *diag) {
    reentry_capture_t *state = key;
    capture_t nested;

    (void)diag;
    if(state->called) return;
    state->called = 1;
    memset(&nested, 0, sizeof(nested));
    errno = 0;
    state->nested_result = asn1f_process_diag(state->asn, A1F_NOFLAGS,
                                               capture_cb, &nested);
    state->nested_errno = errno;
}

static int
check_fixer_reentry(void) {
    reentry_capture_t state;
    asn1p_t *asn = asn1p_parse_buffer(unknown_type_schema, -1, "-", 1,
                                      A1P_NOFLAGS);
    int ret;

    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the reentry schema\n");
        return 1;
    }
    memset(&state, 0, sizeof(state));
    state.asn = asn;
    ret = asn1f_process_diag(asn, A1F_NOFLAGS, reentry_cb, &state);
    asn1p_delete(asn);
    if(ret != -1 || !state.called || state.nested_result != -1
       || state.nested_errno != EBUSY) {
        fprintf(stderr,
                "FAIL: nested fixer result=%d errno=%d called=%d\n",
                state.nested_result, state.nested_errno, state.called);
        return 1;
    }
    printf("PASS: nested fixer call is rejected with EBUSY\n");
    return 0;
}


/* This existing exit-status fixture reports FATAL while the legacy fixer
 * returns success; the structured API must preserve the event in its result. */
static const char fatal_continued_schema[] =
    "ModuleExitParamA { iso org(3) dod(6) internet(1) private(4) "
    "enterprise(1) spelio(9363) software(1) asn1c(5) test(1) 167 1 }\n"
    "DEFINITIONS AUTOMATIC TAGS ::=\nBEGIN\n"
    "EXPORTS X;\nX ::= INTEGER\nY ::= BOOLEAN\nEND\n"
    "ModuleExitParamB { iso org(3) dod(6) internet(1) private(4) "
    "enterprise(1) spelio(9363) software(1) asn1c(5) test(1) 167 2 }\n"
    "DEFINITIONS AUTOMATIC TAGS ::=\nBEGIN\n"
    "EXPORTS Wrapper;\nIMPORTS X, Y FROM ModuleExitParamA;\n"
    "Wrapper {P} ::= SEQUENCE { p P, y Y }\nEND\n"
    "ModuleExitParamD { iso org(3) dod(6) internet(1) private(4) "
    "enterprise(1) spelio(9363) software(1) asn1c(5) test(1) 167 3 }\n"
    "DEFINITIONS AUTOMATIC TAGS ::=\nBEGIN\n"
    "IMPORTS Wrapper FROM ModuleExitParamB;\n"
    "Y ::= IA5String\nU ::= Wrapper {INTEGER}\nEND\n";

static int
check_fixer_continued_fatal(void) {
    capture_t cap;
    asn1p_t *asn = asn1p_parse_buffer(fatal_continued_schema, -1,
                                      "continued-fatal.asn1", 1,
                                      A1P_NOFLAGS);
    int ret;

    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse continued-fatal schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1f_process_diag(asn, A1F_COMPOUND_NAMES,
                             capture_cb, &cap);
    asn1p_delete(asn);
    if(ret != -1 || first_of_severity(&cap, ASN1C_DIAG_ERROR) < 0) {
        fprintf(stderr,
                "FAIL: structured fixer lost a continued FATAL (ret=%d)\n",
                ret);
        return 1;
    }
    printf("PASS: structured fixer returns failure for continued FATAL\n");
    return 0;
}

/*
 * Long fixer messages use the allocated formatter path when possible and
 * remain complete in the callback record.
 */
static int
check_fixer_long_message(void) {
    char schema[1024];
    char unknown[401];
    capture_t cap;
    asn1p_t *asn;
    int ret;
    int i;

    memset(unknown, 'U', sizeof(unknown) - 1);
    unknown[sizeof(unknown) - 1] = '\0';
    snprintf(schema, sizeof(schema),
             "M DEFINITIONS ::= BEGIN\nT ::= %s\nEND\n", unknown);
    asn = asn1p_parse_buffer(schema, -1, "long.asn1", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the long-message schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1f_process_diag(asn, A1F_NOFLAGS, capture_cb, &cap);
    asn1p_delete(asn);
    i = first_of_severity(&cap, ASN1C_DIAG_ERROR);
    if(ret != -1 || i < 0 || strlen(cap.rec[i].message) <= 256
       || strstr(cap.rec[i].message, unknown) == NULL) {
        fprintf(stderr, "FAIL: long fixer diagnostic was incomplete\n");
        return 1;
    }
    printf("PASS: long fixer diagnostic is delivered completely\n");
    return 0;
}

/*
 * Tag collection inside fixer constraints uses the active structured sink.
 * The external explicit tag generates an error; A1F_DEBUG includes tag traces.
 */
static int
check_fixer_tag_diagnostics(void) {
    static const char schema[] =
        "M DEFINITIONS ::=\nBEGIN\n"
        "T ::= SET { a [1] INTEGER, b [1] BOOLEAN }\n"
        "END\n";
    capture_t cap;
    asn1p_t *asn;
    int ret;
    int saw_tag_trace = 0;
    int saw_error = 0;
    int i;

    asn = asn1p_parse_buffer(schema, -1, "tag-error.asn1", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the tag diagnostic schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1f_process_diag(asn, A1F_DEBUG, capture_cb, &cap);
    asn1p_delete(asn);
    for(i = 0; i < cap.count; i++) {
        if(cap.rec[i].severity == ASN1C_DIAG_DEBUG
           && strstr(cap.rec[i].message, "Fetching tag from") != NULL)
            saw_tag_trace = 1;
        if(cap.rec[i].severity == ASN1C_DIAG_ERROR
           && strstr(cap.rec[i].message, "same tag") != NULL)
            saw_error = 1;
    }
    if(ret != -1 || !saw_tag_trace || !saw_error) {
        fprintf(stderr,
                "FAIL: tag trace/error missing (ret=%d, trace=%d, error=%d)\n",
                ret, saw_tag_trace, saw_error);
        return 1;
    }
    printf("PASS: fixer tag trace and error use the structured callback\n");
    return 0;
}
/* Fixer: a warning-only schema reports a WARNING and returns 1. */
static int
check_fixer_warning(void) {
    capture_t cap;
    asn1p_t *asn;
    asn1p_module_t *second;
    char *second_file;
    int ret;
    int i;

    asn = asn1p_parse_buffer(warning_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the warning schema\n");
        return 1;
    }
    /* Give the duplicate module a distinct source to detect stale locations. */
    second = TQ_NEXT(TQ_FIRST(&asn->modules), mod_next);
    second_file = strdup("second.asn1");
    if(second == NULL || second_file == NULL) {
        free(second_file);
        asn1p_delete(asn);
        return 1;
    }
    free(second->source_file_name);
    second->source_file_name = second_file;
    memset(&cap, 0, sizeof(cap));
    ret = asn1f_process_diag(asn, A1F_NOFLAGS, capture_cb, &cap);
    if(ret != 1) {
        fprintf(stderr, "FAIL: fixer returned %d, want 1\n", ret);
        asn1p_delete(asn);
        return 1;
    }
    i = first_of_severity(&cap, ASN1C_DIAG_WARNING);
    if(i < 0) {
        fprintf(stderr, "FAIL: no WARNING record from the fixer\n");
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(cap.rec[i].message, "defined more than once") == NULL) {
        fprintf(stderr, "FAIL: unexpected warning text: %s\n",
                cap.rec[i].message);
        asn1p_delete(asn);
        return 1;
    }
    if(cap.rec[i].file == NULL || strcmp(cap.rec[i].file, "second.asn1") != 0
       || cap.rec[i].line != 0 || cap.rec[i].column != 0) {
        fprintf(stderr, "FAIL: warning inherited a previous expression's location\n");
        asn1p_delete(asn);
        return 1;
    }
    printf("PASS: fixer warning severity=%d message=\"%s\"\n",
           (int)cap.rec[i].severity, cap.rec[i].message);
    asn1p_delete(asn);
    return 0;
}

/* Debug notes for the tiny clean schema fit easily; keep a wide margin. */
static char legacy_text[8192];

static void
legacy_cb(int severity, const char *fmt, ...) {
    size_t used = strlen(legacy_text);
    va_list ap;

    (void)severity;
    if(used >= sizeof(legacy_text) - 1) return;
    va_start(ap, fmt);
    vsnprintf(legacy_text + used, sizeof(legacy_text) - used, fmt, ap);
    va_end(ap);
}

/* asn1f_process() keeps today's text, including the " in <src>" suffix. */
static int
check_fixer_legacy(void) {
    asn1p_t *asn;
    int ret;

    asn = asn1p_parse_buffer(unknown_type_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the fixer schema\n");
        return 1;
    }
    legacy_text[0] = '\0';
    ret = asn1f_process(asn, A1F_NOFLAGS, legacy_cb);
    if(ret != -1) {
        fprintf(stderr, "FAIL: fixer returned %d, want -1\n", ret);
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(legacy_text, "Unknown type \"U\"") == NULL) {
        fprintf(stderr, "FAIL: legacy callback lost the detail: %s\n",
                legacy_text);
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(legacy_text, " in -") == NULL) {
        fprintf(stderr,
                "FAIL: legacy callback lost the file suffix: %s\n",
                legacy_text);
        asn1p_delete(asn);
        return 1;
    }
    printf("PASS: legacy callback text=\"%s\"\n", legacy_text);
    asn1p_delete(asn);
    return 0;
}

/*
 * Fixer: without a callback the internal default logger keeps printing the
 * historical "FATAL: <message> in <src>" text on stderr.
 */
static int
check_fixer_default_text(void) {
    static const char expected[] =
        "FATAL: Unknown type \"U\" referenced by \"T\" at line 3 in -\n";
    char text[STDERR_MAX];
    asn1p_t *asn;
    int saved;
    FILE *tmp;
    int ret;

    asn = asn1p_parse_buffer(unknown_type_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the fixer schema\n");
        return 1;
    }
    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1f_process(asn, A1F_NOFLAGS, NULL);
    capture_stop(stderr, saved, tmp, text, sizeof(text));
    asn1p_delete(asn);
    if(ret != -1) {
        fprintf(stderr, "FAIL: fixer returned %d, want -1\n", ret);
        return 1;
    }
    if(strcmp(text, expected) != 0) {
        fprintf(stderr,
                "FAIL: default fixer text is \"%s\", want \"%s\"\n",
                text, expected);
        return 1;
    }
    printf("PASS: default fixer text is pinned\n");
    return 0;
}

/*
 * The -Wdebug legacy text appends " in <src> (<C-file>:<line>)".  Pin the
 * shape but not the line number, which moves with the source.
 */
static int
has_debug_suffix(const char *text) {
    const char *p = strstr(text, " in - (");
    const char *ext;
    const char *q;

    if(p == NULL) return 0;
    p += strlen(" in - (");
    ext = strstr(p, ".c:");
    if(ext == NULL) return 0;
    /* The C-file part must belong to this note, not to an earlier one. */
    if(memchr(p, ')', (size_t)(ext - p)) != NULL) return 0;
    q = ext + 3;
    if(*q < '0' || *q > '9') return 0;
    while(*q >= '0' && *q <= '9') q++;
    return *q == ')';
}

/*
 * Fixer: A1F_DEBUG through a legacy callback keeps today's debug text,
 * including the " in <src> (<C-file>:<line>)" suffix.
 */
static int
check_fixer_debug_text(void) {
    asn1p_t *asn;
    int ret;

    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    legacy_text[0] = '\0';
    ret = asn1f_process(asn, A1F_DEBUG, legacy_cb);
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: fixer returned %d, want 0\n", ret);
        return 1;
    }
    if(strstr(legacy_text, "Called asn1f_process() with flags") == NULL) {
        fprintf(stderr, "FAIL: -Wdebug lost its call preamble: %s\n",
                legacy_text);
        return 1;
    }
    if(!has_debug_suffix(legacy_text)) {
        fprintf(stderr,
                "FAIL: -Wdebug text lacks the \"<src> (<C-file>:<line>)\" "
                "suffix: %s\n", legacy_text);
        return 1;
    }
    printf("PASS: -Wdebug legacy text keeps the (%%s:%%d) suffix shape\n");
    return 0;
}

/*
 * Fixer: A1F_DEBUG also gates the structured channel.  Without it no DEBUG
 * record is delivered; with it the preamble arrives as a record, without the
 * printed " in <src>" suffix.
 */
static int
check_fixer_debug_records(void) {
    capture_t cap;
    asn1p_t *asn;
    int i;

    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    if(asn1f_process_diag(asn, A1F_NOFLAGS, capture_cb, &cap) != 0) {
        fprintf(stderr, "FAIL: the clean schema did not fix cleanly\n");
        asn1p_delete(asn);
        return 1;
    }
    asn1p_delete(asn);
    if(first_of_severity(&cap, ASN1C_DIAG_DEBUG) >= 0) {
        fprintf(stderr, "FAIL: debug records without A1F_DEBUG\n");
        return 1;
    }

    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    if(asn1f_process_diag(asn, A1F_EXTENDED_SizeConstraint,
                          capture_cb, &cap) != 0) {
        fprintf(stderr, "FAIL: extended-size clean schema did not fix\n");
        asn1p_delete(asn);
        return 1;
    }
    asn1p_delete(asn);
    if(first_of_severity(&cap, ASN1C_DIAG_DEBUG) >= 0) {
        fprintf(stderr,
                "FAIL: option preamble debug records without A1F_DEBUG\n");
        return 1;
    }

    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    if(asn1f_process_diag(asn, A1F_DEBUG, capture_cb, &cap) != 0) {
        fprintf(stderr, "FAIL: the clean schema did not fix cleanly\n");
        asn1p_delete(asn);
        return 1;
    }
    asn1p_delete(asn);
    i = first_of_severity(&cap, ASN1C_DIAG_DEBUG);
    if(i < 0) {
        fprintf(stderr, "FAIL: A1F_DEBUG produced no DEBUG record\n");
        return 1;
    }
    if(strstr(cap.rec[i].message, "Called asn1f_process() with flags") == NULL) {
        fprintf(stderr, "FAIL: unexpected debug record text: %s\n",
                cap.rec[i].message);
        return 1;
    }
    if(strstr(cap.rec[i].message, " in -") != NULL) {
        fprintf(stderr,
                "FAIL: debug record keeps the file suffix: %s\n",
                cap.rec[i].message);
        return 1;
    }
    printf("PASS: A1F_DEBUG gates the structured debug records\n");
    return 0;
}

/* The finder used by both halves of the lifetime check. */static asn1p_expr_t *
find_type(asn1p_module_t *mod, const char *name) {
    asn1p_expr_t *expr;

    TQ_FOR(expr, &mod->members, next) {
        if(expr->Identifier && strcmp(expr->Identifier, name) == 0)
            return expr;
    }
    return NULL;
}

/*
 * The two-component reference "NoSuchModule.Member".  Resolving it makes the
 * lookup helper report a FATAL, which is the post-fixer diagnostic path the
 * lifetime rule must keep away from the structured channel.
 */
static asn1p_ref_t *
missing_module_ref(asn1p_module_t *mod, int lineno) {
    asn1p_ref_t *ref = asn1p_ref_new(lineno, mod);

    if(ref == NULL) return NULL;
    if(asn1p_ref_add_component(ref, "NoSuchModule", RLT_UNKNOWN)
       || asn1p_ref_add_component(ref, "Member", RLT_UNKNOWN)) {
        asn1p_ref_free(ref);
        return NULL;
    }
    return ref;
}

/*
 * The structured channel is callback-scoped to asn1f_process_diag(); the
 * legacy channel is the caller's own function and may persist.  A lookup that
 * runs after the fixer returned must therefore reach only the legacy channel.
 */
static int
check_diag_lifetime(void) {
    capture_t cap;
    asn1p_t *asn;
    asn1p_module_t *mod;
    asn1p_expr_t *expr;
    asn1p_ref_t *ref;
    asn1_namespace_t *ns;
    int before;
    int saved;
    FILE *tmp;
    char fallback[STDERR_MAX];

    /* (1) The diag channel must be dead once asn1f_process_diag() returns. */
    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    if(asn1f_process_diag(asn, A1F_NOFLAGS, capture_cb, &cap) != 0) {
        fprintf(stderr, "FAIL: the clean schema did not fix cleanly\n");
        asn1p_delete(asn);
        return 1;
    }
    mod = TQ_FIRST(&asn->modules);
    expr = mod ? find_type(mod, "T") : NULL;
    ref = expr ? missing_module_ref(mod, expr->_lineno) : NULL;
    ns = mod ? asn1_namespace_new_from_module(mod, 0) : NULL;
    if(expr == NULL || ref == NULL || ns == NULL) {
        fprintf(stderr, "FAIL: cannot set up the post-fixer lookup\n");
        if(ref) asn1p_ref_free(ref);
        if(ns) asn1_namespace_free(ns);
        asn1p_delete(asn);
        return 1;
    }
    before = cap.count;
    if(capture_start(stderr, &saved, &tmp) != 0) {
        fprintf(stderr, "FAIL: cannot capture post-fixer stderr\n");
        asn1_namespace_free(ns);
        asn1p_ref_free(ref);
        asn1p_delete(asn);
        return 1;
    }
    (void)asn1f_lookup_symbol_ex(asn, ns, expr, ref);
    capture_stop(stderr, saved, tmp, fallback, sizeof(fallback));
    asn1_namespace_free(ns);
    asn1p_ref_free(ref);
    if(cap.count != before) {
        fprintf(stderr,
                "FAIL: a lookup after asn1f_process_diag() reached the "
                "structured callback\n");
        asn1p_delete(asn);
        return 1;
    }
    if(strstr(fallback, "FATAL:") == NULL
       || strstr(fallback, "is not found") == NULL) {
        fprintf(stderr,
                "FAIL: post-fixer lookup lost the default legacy logger: %s\n",
                fallback);
        asn1p_delete(asn);
        return 1;
    }
    printf("PASS: callback lifetime ends and post-fixer lookup falls back\n");
    asn1p_delete(asn);

    /* (2) The legacy channel may persist: it is the caller's own function. */
    asn = asn1p_parse_buffer(clean_schema, -1, "-", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the clean schema\n");
        return 1;
    }
    legacy_text[0] = '\0';
    if(asn1f_process(asn, A1F_NOFLAGS, legacy_cb) != 0) {
        fprintf(stderr, "FAIL: the clean schema did not fix cleanly\n");
        asn1p_delete(asn);
        return 1;
    }
    mod = TQ_FIRST(&asn->modules);
    expr = mod ? find_type(mod, "T") : NULL;
    ref = expr ? missing_module_ref(mod, expr->_lineno) : NULL;
    ns = mod ? asn1_namespace_new_from_module(mod, 0) : NULL;
    if(expr == NULL || ref == NULL || ns == NULL) {
        fprintf(stderr, "FAIL: cannot set up the post-fixer lookup\n");
        if(ref) asn1p_ref_free(ref);
        if(ns) asn1_namespace_free(ns);
        asn1p_delete(asn);
        return 1;
    }
    (void)asn1f_lookup_symbol_ex(asn, ns, expr, ref);
    asn1_namespace_free(ns);
    asn1p_ref_free(ref);
    if(strstr(legacy_text, "is not found") == NULL
       || strstr(legacy_text, " in -") == NULL) {
        fprintf(stderr,
                "FAIL: a lookup after asn1f_process() lost the legacy "
                "channel: %s\n", legacy_text);
        asn1p_delete(asn);
        return 1;
    }
    printf("PASS: the legacy channel survives asn1f_process()\n");
    asn1p_delete(asn);

    return 0;
}

/*
 * Parse and fix a schema from memory.  A fixer warning is acceptable; an
 * error is not, because the compiler cases need a fixed tree.
 */
static asn1p_t *
fix_schema(const char *text, const char *filename, enum asn1f_flags flags) {
    asn1p_t *asn = asn1p_parse_buffer(text, -1, filename, 1, A1P_NOFLAGS);

    if(asn == NULL) return NULL;
    if(asn1f_process(asn, flags, NULL) < 0) {
        asn1p_delete(asn);
        return NULL;
    }
    return asn;
}

/*
 * The C asset directory this suite exports; it carries the file-dependency
 * data, so a compile that reaches the save step does not warn about it.
 */
static const char *
skeletons_dir(void) {
    static char path[1024];
    char dependency[1024];
    const char *top = getenv("top_srcdir");

    if(top == NULL || top[0] == '\0') top = "../..";
    snprintf(path, sizeof(path), "%s/skeletons", top);
    snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path);
    if(access(dependency, 0) != 0) {
        snprintf(path, sizeof(path), "./skeletons");
        if(access(path, 0) != 0) snprintf(path, sizeof(path), ".");
    }
    return path;
}

/* Compiler: a clean compile succeeds and produces no record at all. */
static int
check_compiler_success(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;

    asn = fix_schema(clean_schema, "clean.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the clean schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: the clean schema did not compile (%d)\n", ret);
        return 1;
    }
    if(cap.count != 0) {
        fprintf(stderr, "FAIL: a successful compile reported a record: %s\n",
                cap.rec[0].message ? cap.rec[0].message : "(null)");
        return 1;
    }
    if(err[0] != '\0') {
        fprintf(stderr, "FAIL: a successful compile printed: %s\n", err);
        return 1;
    }
    printf("PASS: successful compile has no record\n");
    return 0;
}

/*
 * Compiler: a FATAL that lets compilation continue for debugging
 * (-fcompound-names with an unresolvable clash) still fails the call when a
 * diagnostic callback is installed, and the incomplete output is still
 * printed because the compile reached the save step.  The count that makes it
 * fail happens on the callback path, which never reaches the stderr logger:
 * without that increment this call would return 0.
 */
static int
check_compiler_fatal_counter(void) {
    static const char expected[] =
        "Name clashes encountered even with -fcompound-names flag";
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;
    int i;
    int clash = -1;

    asn = fix_schema(clash_schema, "clash.asn1", A1F_COMPOUND_NAMES);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the name-clash schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_COMPOUND_NAMES
                                        | A1C_PRINT_COMPILED,
                                        0, 0, NULL, 0, &opts,
                                        capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr,
                "FAIL: a continuing FATAL made the compile succeed with a "
                "diagnostic callback\n");
        return 1;
    }
    if(err[0] != '\0') {
        fprintf(stderr, "FAIL: compiler printed with a callback: %s\n", err);
        return 1;
    }
    for(i = 0; i < cap.count; i++) {
        if(cap.rec[i].severity == ASN1C_DIAG_ERROR
           && cap.rec[i].message
           && strcmp(cap.rec[i].message, expected) == 0) {
            clash = i;
            break;
        }
    }
    if(clash < 0) {
        fprintf(stderr,
                "FAIL: the compiler reported no name-clash FATAL record\n");
        return 1;
    }
    /*
     * The clash verdict runs after the per-module loop, which has already
     * advanced arg->expr past the last member, so its record has no location
     * today.  Locations are advisory; a record that carries a file must carry
     * a line.  The located case is checked in check_compiler_external_tag().
     */
    if(cap.rec[clash].file != NULL && cap.rec[clash].line <= 0) {
        fprintf(stderr,
                "FAIL: the clash verdict record has a file but no line "
                "(%s:%d)\n",
                cap.rec[clash].file, cap.rec[clash].line);
        return 1;
    }
    if(cap.rec[clash].token != NULL) {
        fprintf(stderr, "FAIL: the clash record carries a token\n");
        return 1;
    }
    if(strstr(out, "Foo_t") == NULL) {
        fprintf(stderr,
                "FAIL: the compile did not reach the save step; printed "
                "output is \"%s\"\n", out);
        return 1;
    }
    printf("PASS: continuing FATAL fails the compile and still prints "
           "output\n");
    return 0;
}

/*
 * Compiler: the same clash without a callback still prints its FATAL and
 * returns nonzero, as it did before the diagnostic variant existed.
 */
static int
check_compiler_fatal_legacy(void) {
    static const char expected[] =
        "FATAL: Name clashes encountered even with -fcompound-names flag\n";
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;

    asn = fix_schema(clash_schema, "clash.asn1", A1F_COMPOUND_NAMES);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the name-clash schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target(asn, skeletons_dir(), "",
                                   A1C_COMPOUND_NAMES | A1C_PRINT_COMPILED,
                                   0, 0, NULL, 0, &opts);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr, "FAIL: a continuing FATAL made the compile succeed\n");
        return 1;
    }
    if(strstr(err, expected) == NULL) {
        fprintf(stderr,
                "FAIL: no-callback compiler text is \"%s\", want a line "
                "\"%s\"\n", err, expected);
        return 1;
    }
    if(strstr(out, "Foo_t") == NULL) {
        fprintf(stderr,
                "FAIL: the compile did not reach the save step; printed "
                "output is \"%s\"\n", out);
        return 1;
    }
    printf("PASS: no-callback name clash still fails and still prints "
           "output\n");
    return 0;
}

typedef struct {
    capture_t capture;
    asn1p_t *asn;
    const asn1c_target_options_t *opts;
    int diag_ret;
    int diag_errno;
    int plain_ret;
    int plain_errno;
} reentry_state_t;

/* State used by the naming callback reentry test. */
typedef struct {
    asn1p_t *asn;
    int called;
    int naming_errno;
} naming_reentry_state_t;

/*
 * Capture a compiler record and attempt both compiler entry points recursively.
 * Original source: PR #626 reentry regression helper. Version/date: 2026-11-30.
 * Parameters: key is reentry_state_t; diag is the current compiler record.
 * Returns: nothing. Exceptions: nested calls return EBUSY. Responsible party:
 * asn1c maintainers. History: added with the compiler guard test. Example:
 * passed as the callback to asn1_compile_with_target_diag().
 */
static void
compiler_reentry_cb(void *key, const asn1c_diag_t *diag) {
    reentry_state_t *state = key;
    capture_cb(&state->capture, diag);
    if(state->capture.count != 1) return;
    errno = 0;
    state->diag_ret = asn1_compile_with_target_diag(
        state->asn, skeletons_dir(), "", A1C_COMPOUND_NAMES | A1C_PRINT_COMPILED,
        0, 0, NULL, 0, state->opts, NULL, NULL);
    state->diag_errno = errno;
    errno = 0;
    state->plain_ret = asn1_compile(state->asn, skeletons_dir(), "",
                                    A1C_COMPOUND_NAMES | A1C_PRINT_COMPILED,
                                    0, 0, NULL, 0);
    state->plain_errno = errno;
}

/*
 * Attempt naming diagnostics from an active compiler callback.
 * Original source: PR #626 compiler guard regression helper. Version/date:
 * 2026-11-30. Parameters: key is naming_reentry_state_t; diag is the record.
 * Returns: nothing. Exceptions: the nested naming call returns via EBUSY.
 * Responsible party: asn1c maintainers. History: added for guard coverage.
 * Example: passed to asn1_compile_with_target_diag().
 */
static void
compiler_naming_reentry_cb(void *key, const asn1c_diag_t *diag) {
    naming_reentry_state_t *state = key;
    char *names[] = {"Foo", NULL};

    (void)diag;
    if(state->called) return;
    state->called = 1;
    errno = 0;
    asn1c_debug_type_naming(state->asn, 0, names);
    state->naming_errno = errno;
}

/*
 * Verify compiler entry points reject callback reentry and release the guard.
 * Original source: regression coverage for the compiler global-state guard.
 * Version/date: 2026-11-30. Parameters: none. Returns: zero on success or
 * one on failure. Exceptions: none. Responsible party: asn1c maintainers.
 * History: added for PR #626 hardening. Example: check_compiler_reentry().
 */
static int
check_compiler_reentry(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    reentry_state_t state;
    asn1p_t *asn;
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;

    asn = fix_schema(clash_schema, "reentry.asn1", A1F_COMPOUND_NAMES);
    if(asn == NULL) return 1;
    memset(&state, 0, sizeof(state));
    state.asn = asn;
    state.opts = &opts;
    if(capture_start(stdout, &saved_out, &tmp_out) != 0
       || capture_start(stderr, &saved_err, &tmp_err) != 0) {
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_COMPOUND_NAMES | A1C_PRINT_COMPILED,
                                        0, 0, NULL, 0, &opts,
                                        compiler_reentry_cb, &state);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != -1 || state.capture.count < 1 || state.diag_ret != -1
       || state.plain_ret != -1 || state.diag_errno != EBUSY
       || state.plain_errno != EBUSY) {
        fprintf(stderr, "FAIL: compiler reentry guard result is invalid\n");
        return 1;
    }
    asn = fix_schema(clean_schema, "reentry-clean.asn1", A1F_NOFLAGS);
    if(asn == NULL) return 1;
    if(capture_start(stdout, &saved_out, &tmp_out) != 0
       || capture_start(stderr, &saved_err, &tmp_err) != 0) {
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "", A1C_PRINT_COMPILED,
                                        0, 0, NULL, 0, &opts, NULL, NULL);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: compiler guard was not released\n");
        return 1;
    }
    printf("PASS: compiler reentry is rejected and guard is released\n");
    return 0;
}

/*
 * Verify a failed compiler call does not poison the next clean call.
 * Original source: compiler global-state regression coverage. Version/date:
 * 2026-11-30. Parameters: none. Returns: zero on success, one on failure.
 * Exceptions: none. Responsible party: asn1c maintainers. History: added for
 * PR #626 hardening. Example: check_compiler_failure_then_clean().
 */
static int
check_compiler_failure_then_clean(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char out[STDERR_MAX], err[STDERR_MAX];
    int saved_out, saved_err, ret;
    FILE *tmp_out, *tmp_err;
    asn1p_t *asn;

    asn = fix_schema(clash_schema, "failed.asn1", A1F_NOFLAGS);
    if(asn == NULL) return 1;
    memset(&cap, 0, sizeof(cap));
    if(capture_start(stdout, &saved_out, &tmp_out) != 0
       || capture_start(stderr, &saved_err, &tmp_err) != 0) return 1;
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != -1 || first_of_severity(&cap, ASN1C_DIAG_ERROR) < 0) return 1;

    asn = fix_schema(clean_schema, "after-failure.asn1", A1F_NOFLAGS);
    if(asn == NULL) return 1;
    memset(&cap, 0, sizeof(cap));
    if(capture_start(stdout, &saved_out, &tmp_out) != 0
       || capture_start(stderr, &saved_err, &tmp_err) != 0) return 1;
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != 0 || cap.count != 0) return 1;
    printf("PASS: failed compiler call is followed by clean success\n");
    return 0;
}

/*
 * Verify naming diagnostics reject callback reentry.
 * Original source: compiler guard regression test. Version/date: 2026-11-30.
 * Parameters: none. Returns: zero on success, one on failure. Exceptions: none.
 * Responsible party: asn1c maintainers. History: added for PR #626. Example:
 * check_compiler_debug_naming_reentry().
 */
static int
check_compiler_debug_naming_reentry(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    naming_reentry_state_t state = {0};
    capture_t cap;
    char out[STDERR_MAX], err[STDERR_MAX];
    int saved_out, saved_err, ret;
    FILE *tmp_out, *tmp_err;
    asn1p_t *asn = fix_schema(clash_schema, "naming.asn1", A1F_COMPOUND_NAMES);

    if(asn == NULL) return 1;
    state.asn = asn;
    memset(&cap, 0, sizeof(cap));
    if(capture_start(stdout, &saved_out, &tmp_out) != 0
       || capture_start(stderr, &saved_err, &tmp_err) != 0) return 1;
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_COMPOUND_NAMES | A1C_PRINT_COMPILED,
                                        0, 0, NULL, 0, &opts,
                                        compiler_naming_reentry_cb, &state);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != -1 || !state.called || state.naming_errno != EBUSY) return 1;
    printf("PASS: compiler naming reentry is rejected\n");
    return 0;
}

/*
 * Verify negative expression columns are clamped in compiler records.
 * The external-tag schema yields "Cannot compile" records that carry the
 * expression's line, so the column is actually reported; every expression
 * is given a negative column and each located record must report zero.
 * Original source: diagnostic coordinate regression test. Version/date:
 * 2026-11-30. Parameters: none. Returns: zero on success, one on failure.
 * Exceptions: none. Responsible party: asn1c maintainers. History: added for
 * PR #626; uses a located record so a missing clamp is detected.
 * Example: check_compiler_negative_column().
 */
static int
check_compiler_negative_column(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char out[STDERR_MAX], err[STDERR_MAX];
    int saved_out, saved_err, ret, i;
    int located = 0;
    FILE *tmp_out, *tmp_err;
    asn1p_t *asn;
    asn1p_module_t *mod;
    asn1p_expr_t *expr;

    if(asn1f_make_known_external_type(EXTERNAL_TAG_TYPE) != 0
       && errno != EEXIST) {
        fprintf(stderr, "FAIL: cannot register the known external type\n");
        return 1;
    }
    asn = fix_schema(external_tag_schema, "negative-column.asn1",
                     A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the negative-column schema\n");
        return 1;
    }
    /* Forge a negative column on every top-level expression. */
    TQ_FOR(mod, &asn->modules, mod_next)
        TQ_FOR(expr, &mod->members, next) expr->_column = -7;
    memset(&cap, 0, sizeof(cap));
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != -1) {
        fprintf(stderr, "FAIL: negative-column schema compiled (%d)\n", ret);
        return 1;
    }
    /* Every record must have a non-negative column; located ones zero. */
    for(i = 0; i < cap.count; i++) {
        if(cap.rec[i].column < 0
           || (cap.rec[i].line > 0 && cap.rec[i].column != 0)) {
            fprintf(stderr, "FAIL: record %d line=%d column=%d\n", i,
                    cap.rec[i].line, cap.rec[i].column);
            return 1;
        }
        if(cap.rec[i].line > 0) located++;
    }
    if(located == 0) {
        fprintf(stderr, "FAIL: no located record to check the column on\n");
        return 1;
    }
    printf("PASS: negative compiler columns are clamped\n");
    return 0;
}

/*
 * Compiler: the tag helper the C backend calls with the legacy logger raises
 * "Tagging mode ... dangerously incompatible" for an external type under an
 * explicit tag.  It is a stated boundary: with a callback installed the line
 * still prints (legacy logger), the compile still fails, and no record with
 * that text is delivered.  The compiler's own messages around it are records
 * with a callback and print without one; the tag-helper line is the same on
 * both runs.
 */
static int
check_compiler_external_tag(void) {
    static const char expected[] =
        "FATAL: Tagging mode T -> " EXTERNAL_TAG_TYPE
        " dangerously incompatible in -\n";
    static const char own_expected[] = "FATAL: Cannot compile \"T\"";
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char with_sink[STDERR_MAX];
    char without_sink[STDERR_MAX];
    char out[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;
    int i;
    int own_record = -1;

    if(asn1f_make_known_external_type(EXTERNAL_TAG_TYPE) != 0
       && errno != EEXIST) {
        fprintf(stderr, "FAIL: cannot register the known external type\n");
        return 1;
    }

    /* With a callback: the tag-helper line prints; its own lines record. */
    asn = fix_schema(external_tag_schema, "extern-tag.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the external-tag schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, with_sink, sizeof(with_sink));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr,
                "FAIL: the external-tag FATAL made the compile succeed\n");
        return 1;
    }
    if(strstr(with_sink, expected) == NULL) {
        fprintf(stderr,
                "FAIL: the tag-helper FATAL is not printed with a callback: "
                "\"%s\"\n", with_sink);
        return 1;
    }
    if(strstr(with_sink, own_expected) != NULL) {
        fprintf(stderr,
                "FAIL: the compiler's own FATAL was printed with a "
                "callback: \"%s\"\n", with_sink);
        return 1;
    }
    for(i = 0; i < cap.count; i++) {
        if(cap.rec[i].message
           && strstr(cap.rec[i].message, "dangerously incompatible") != NULL) {
            fprintf(stderr,
                    "FAIL: the tag-helper FATAL became a record: %s\n",
                    cap.rec[i].message);
            return 1;
        }
        if(cap.rec[i].severity == ASN1C_DIAG_ERROR
           && cap.rec[i].message
           && strstr(cap.rec[i].message, "Cannot compile") != NULL)
            own_record = i;
    }
    if(own_record < 0) {
        fprintf(stderr,
                "FAIL: the compiler delivered none of its own FATAL "
                "records\n");
        return 1;
    }
    if(cap.rec[own_record].file == NULL
       || strcmp(cap.rec[own_record].file, "-") != 0
       || cap.rec[own_record].line != 3) {
        fprintf(stderr,
                "FAIL: the compiler record has no location (%s:%d)\n",
                cap.rec[own_record].file ? cap.rec[own_record].file : "(null)",
                cap.rec[own_record].line);
        return 1;
    }

    /* Without a callback: the tag-helper line is the same, it all prints. */
    asn = fix_schema(external_tag_schema, "extern-tag.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the external-tag schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target(asn, skeletons_dir(), "",
                                   A1C_PRINT_COMPILED, 0, 0, NULL, 0, &opts);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, without_sink,
                 sizeof(without_sink));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr,
                "FAIL: the external-tag FATAL made the compile succeed "
                "without a callback\n");
        return 1;
    }
    if(strstr(without_sink, expected) == NULL
       || strstr(without_sink, own_expected) == NULL) {
        fprintf(stderr,
                "FAIL: the no-callback run lost a FATAL: \"%s\"\n",
                without_sink);
        return 1;
    }
    printf("PASS: tag-helper FATAL prints and fails on both channels but "
           "is not a record\n");
    return 0;
}

/*
 * Compiler: a diagnostic longer than the 256-byte stack buffer is formatted
 * on the heap and keeps its whole text on both channels.  The failing type
 * name is the part that does not fit, so a truncating formatter would lose
 * it.  Without the heap path the record is a placeholder and the legacy line
 * the raw format string, and the assertions below fail.
 */
static int
check_compiler_long_message(void) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char long_name[LONG_TYPE_LEN + 1];
    char needle[LONG_TYPE_LEN + 32];
    char schema[LONG_TYPE_LEN + 128];
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;
    int i;
    int record = -1;

    if(asn1f_make_known_external_type(EXTERNAL_TAG_TYPE) != 0
       && errno != EEXIST) {
        fprintf(stderr, "FAIL: cannot register the known external type\n");
        return 1;
    }
    memset(long_name, 'L', LONG_TYPE_LEN);
    long_name[LONG_TYPE_LEN] = '\0';
    snprintf(needle, sizeof(needle), "Cannot compile \"%s\"", long_name);
    snprintf(schema, sizeof(schema),
             "M DEFINITIONS ::= BEGIN\n%s ::= [2] EXPLICIT %s\nEND\n",
             long_name, EXTERNAL_TAG_TYPE);
    if(strlen(needle) <= 256) {
        fprintf(stderr, "FAIL: the long-message needle is not long enough\n");
        return 1;
    }

    /* With a callback: one record keeps the full name, nothing prints it. */
    asn = fix_schema(schema, "long-name.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the long-name schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED, 0, 0, NULL, 0,
                                        &opts, capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr,
                "FAIL: the long-name type compiled successfully\n");
        return 1;
    }
    for(i = 0; i < cap.count; i++) {
        if(cap.rec[i].severity == ASN1C_DIAG_ERROR
           && cap.rec[i].message
           && strstr(cap.rec[i].message, needle) != NULL) {
            record = i;
            break;
        }
    }
    if(record < 0) {
        fprintf(stderr,
                "FAIL: no compiler record carries the full type name\n");
        return 1;
    }
    if(strlen(cap.rec[record].message) <= 256) {
        fprintf(stderr,
                "FAIL: the long message is %u bytes, want more than 256\n",
                (unsigned)strlen(cap.rec[record].message));
        return 1;
    }
    if(strncmp(cap.rec[record].message, "FATAL: ", 7) == 0
       || strstr(cap.rec[record].message, "diagnostic formatting failed")
          != NULL) {
        fprintf(stderr,
                "FAIL: the long record is not the formatted message: %s\n",
                cap.rec[record].message);
        return 1;
    }
    if(strstr(err, "Cannot compile") != NULL) {
        fprintf(stderr,
                "FAIL: the compiler printed its long FATAL with a "
                "callback: \"%s\"\n", err);
        return 1;
    }

    /* Without a callback: the same full text reaches stderr. */
    asn = fix_schema(schema, "long-name.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the long-name schema\n");
        return 1;
    }
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target(asn, skeletons_dir(), "",
                                   A1C_PRINT_COMPILED, 0, 0, NULL, 0, &opts);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr,
                "FAIL: the long-name type compiled successfully without a "
                "callback\n");
        return 1;
    }
    if(strstr(err, needle) == NULL
       || strstr(err, "diagnostic formatting failed") != NULL) {
        fprintf(stderr,
                "FAIL: the no-callback run lost the long FATAL: \"%s\"\n",
                err);
        return 1;
    }
    printf("PASS: long compiler diagnostic keeps its full name on both "
           "channels\n");
    return 0;
}

/*
 * Compiler: -fbless-SIZE maps a small INTEGER SIZE() to the native C long.
 * asn1c_type_fits_long() returns FL_FITS_SIGNED from its bless-SIZE early
 * return, so that return wins over -fwide-types: a plain INTEGER and
 * SIZE (5) stay INTEGER_t, while SIZE (4) becomes long.  This pins both
 * directions of that early return; the leak guard for the range it allocates
 * is check-bless-size.c, which is linked with the suite sanitizers (this
 * program cannot be: it leaks other, unrelated compiler state).
 */
static int
check_compiler_bless_size_case(const char *body, const char *expected,
                               const char *label) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    capture_t cap;
    char schema[128];
    /* The PRINT_COMPILED stream holds whole generated files, so it does not
     * fit the small diagnostic buffers. */
    char out[16384];
    char err[STDERR_MAX];
    asn1p_t *asn;
    int saved_out;
    int saved_err;
    FILE *tmp_out;
    FILE *tmp_err;
    int ret;

    snprintf(schema, sizeof(schema),
             "M DEFINITIONS ::= BEGIN\nT ::= %s\nEND\n", body);
    asn = fix_schema(schema, "bless-size.asn1", A1F_EXTENDED_SizeConstraint);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the %s schema\n", label);
        return 1;
    }
    memset(&cap, 0, sizeof(cap));
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
        fprintf(stderr, "FAIL: cannot capture the compiler output\n");
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1_compile_with_target_diag(asn, skeletons_dir(), "",
                                        A1C_PRINT_COMPILED
                                        | A1C_USE_WIDE_TYPES,
                                        0, 0, NULL, 0, &opts,
                                        capture_cb, &cap);
    capture_stop(stdout, saved_out, tmp_out, out, sizeof(out));
    capture_stop(stderr, saved_err, tmp_err, err, sizeof(err));
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: the %s schema did not compile (%d)\n",
                label, ret);
        return 1;
    }
    if(err[0] != '\0' || cap.count != 0) {
        fprintf(stderr, "FAIL: the %s compile reported a diagnostic: %s\n",
                label, err[0] ? err : cap.rec[0].message);
        return 1;
    }
    if(strstr(out, expected) == NULL) {
        fprintf(stderr,
                "FAIL: the %s compile does not map to \"%s\": \"%s\"\n",
                label, expected, out);
        return 1;
    }
    printf("PASS: %s compiles as \"%s\"\n", label, expected);
    return 0;
}

static int
check_compiler_bless_size(void) {
    int failures = 0;

    failures += check_compiler_bless_size_case("INTEGER", "typedef INTEGER_t",
                                               "plain INTEGER");
    failures += check_compiler_bless_size_case("INTEGER (SIZE (4))",
                                               "typedef long",
                                               "blessed SIZE (4)");
    failures += check_compiler_bless_size_case("INTEGER (SIZE (5))",
                                               "typedef INTEGER_t",
                                               "blessed SIZE (5)");
    return failures;
}

int
main(void) {
    int failures = 0;

    failures += check_parser_diag();
    failures += check_parser_legacy();
    failures += check_parser_direct_print();
    failures += check_fixer_diag();
    failures += check_fixer_reentry();
    failures += check_fixer_continued_fatal();
    failures += check_fixer_long_message();
    failures += check_fixer_tag_diagnostics();
    failures += check_fixer_warning();
    failures += check_fixer_legacy();
    failures += check_fixer_default_text();
    failures += check_fixer_debug_text();
    failures += check_fixer_debug_records();
    failures += check_diag_lifetime();
    failures += check_compiler_success();
    failures += check_compiler_fatal_counter();
    failures += check_compiler_fatal_legacy();
    failures += check_compiler_reentry();
    failures += check_compiler_failure_then_clean();
    failures += check_compiler_debug_naming_reentry();
    failures += check_compiler_negative_column();
    failures += check_compiler_external_tag();
    failures += check_compiler_long_message();
    failures += check_compiler_bless_size();

    if(failures) {
        fprintf(stderr, "FAILED: %d check(s)\n", failures);
        return 1;
    }
    printf("All diagnostic checks passed\n");
    return 0;
}
