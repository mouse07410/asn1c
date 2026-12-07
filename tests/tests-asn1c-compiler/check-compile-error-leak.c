/*
 * A failed C compile must detach and free the output streams it
 * attached, and the chunks inside them.
 *
 * The compiler attaches a stream structure to every type it starts emitting.
 * Three error exits return after that point: asn1c_compile_modules() fails,
 * the name-clash fatal, and a failed save. The fatal-count exit already
 * cleans up; the other three must do the same.
 *
 * Each case asserts the expected failure and relies on LeakSanitizer at exit:
 * a leftover stream or chunk fails the run. The program is linked with the
 * suite sanitizer flags.
 */
#define _XOPEN_SOURCE 700
/* Darwin exposes mkdtemp through its extended POSIX declarations. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>

#include "asn1parser.h"
#include "asn1fix.h"
#include "asn1fix_export.h"
#include "asn1c_diag.h"
#include "asn1compiler.h"

/* Two declarations that generate the same C name (Foo and Foo_PR). */
static const char clash_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "Foo ::= INTEGER\n"
    "Foo-PR ::= INTEGER\n"
    "END\n";

/*
 * An external type under an explicit tag: once registered as known external,
 * the tag helper returns -1 and asn1c_compile_modules() fails.
 */
static const char external_tag_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= [2] EXPLICIT ExternalUnknown\n"
    "END\n";

#define EXTERNAL_TAG_TYPE "ExternalUnknown"

static const char clean_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER\n"
    "END\n";

static const char *
skeletons_dir(void) {
    static char path[1024];
    char dependency[4096];
    const char *top = getenv("top_srcdir");

    if(top == NULL || top[0] == '\0') top = "../..";
    snprintf(path, sizeof(path), "%s/skeletons", top);
    snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path);
    if(access(dependency, 0) == 0) return path;
    snprintf(path, sizeof(path), "./skeletons");
    snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path);
    if(access(dependency, 0) == 0) return path;
    /*
     * Without the dependency file the compiler's save step is not the one
     * this suite exercises, so refuse to run instead of falling back to ".".
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

/* The message pointers are valid only during the callback; copy them. */
#define MAX_RECS 64
typedef struct {
    int count;
    asn1c_diag_severity severity[MAX_RECS];
    char message[MAX_RECS][1024];
} capture_t;

static void
capture_cb(void *key, const asn1c_diag_t *diag) {
    capture_t *c = key;
    int i;

    if(c->count >= MAX_RECS) return;
    i = c->count++;
    c->severity[i] = diag->severity;
    c->message[i][0] = '\0';
    if(diag->message)
        snprintf(c->message[i], sizeof(c->message[i]), "%s", diag->message);
}

static int
has_record(const capture_t *c, asn1c_diag_severity severity,
           const char *needle) {
    int i;

    for(i = 0; i < c->count; i++) {
        if(c->severity[i] == severity
           && strstr(c->message[i], needle) != NULL)
            return 1;
    }
    return 0;
}

static int
remove_entry(const char *path, const struct stat *sb, int flag,
             struct FTW *ftw) {
    (void)sb;
    (void)flag;
    (void)ftw;
    return remove(path);
}

static int
remove_tree(const char *dir) {
    return nftw(dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* The save step dumps the streams before the support-file step fails; require
 * their files so this case cannot pass because the compile failed earlier. */
static int
require_dest_file(const char *destdir, const char *name) {
    char path[9216];

    if((size_t)snprintf(path, sizeof(path), "%s%s", destdir, name)
       >= sizeof(path)) {
        fprintf(stderr, "FAIL: path for %s is too long\n", name);
        return -1;
    }
    if(access(path, F_OK) != 0) {
        fprintf(stderr, "FAIL: the save step did not write %s before the "
                        "support-file step failed: %s\n", path,
                strerror(errno));
        return -1;
    }
    return 0;
}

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

static int
compile_once(asn1p_t *asn, const char *datadir, const char *destdir,
             enum asn1c_flags flags, capture_t *cap) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};

    memset(cap, 0, sizeof(*cap));
    return asn1_compile_with_target_diag(asn, datadir, destdir, flags,
                                         0, 0, NULL, 0, &opts, capture_cb,
                                         cap);
}

int
main(void) {
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    char tmpl[1024];
    char blocker[4096];
    char destdir[8192];
    capture_t cap;
    asn1p_t *asn;
    int ret;

    if(skeletons == NULL) return 1;

    /* 1. Name clash: compile with neither -fcompound-names nor -print. */
    asn = fix_schema(clash_schema, "clash.asn1", A1F_COMPOUND_NAMES);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the name-clash schema\n");
        return 1;
    }
    ret = compile_once(asn, skeletons, "", 0, &cap);
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr, "FAIL: the name-clash compile succeeded\n");
        return 1;
    }
    if(!has_record(&cap, ASN1C_DIAG_ERROR, "-fcompound-names")) {
        fprintf(stderr, "FAIL: the name-clash compile did not reach the "
                        "-fcompound-names fatal\n");
        return 1;
    }

    /* 2. A type that cannot be compiled fails asn1c_compile_modules(). */
    if(asn1f_make_known_external_type(EXTERNAL_TAG_TYPE) != 0
       && errno != EEXIST) {
        fprintf(stderr, "FAIL: cannot register the known external type\n");
        return 1;
    }
    asn = fix_schema(external_tag_schema, "extern-tag.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the external-tag schema\n");
        return 1;
    }
    ret = compile_once(asn, skeletons, "", 0, &cap);
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr, "FAIL: the external-tag compile succeeded\n");
        return 1;
    }
    /*
     * The tag helper reports on the legacy logger, which prints, so the only
     * record that proves this exit is the compiler's own failure message,
     * emitted when asn1c_compile_expr() returns -1.
     */
    if(!has_record(&cap, ASN1C_DIAG_ERROR, "Cannot compile")) {
        fprintf(stderr, "FAIL: the external-tag compile did not reach the "
                        "compile_modules() failure exit\n");
        return 1;
    }

    /* 3. A save failure after the streams were attached and written. The
     *    per-type files open, then the support-file step fails because
     *    asn_config.h already exists as a directory. This reaches the same
     *    :324-325 exit without the unrelated filename strdup leak that an
     *    unusable destdir exposes at asn1c_save_streams()'s first open; that
     *    is a separate leak in asn1c_save_streams(), not this guard's
     *    subject. With datadir="" no dependency chains are built here. */
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";
    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-error-leak-XXXXXX",
                        tmp) >= sizeof(tmpl)) {
        fprintf(stderr, "FAIL: temporary path is too long\n");
        return 1;
    }
    if(mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: cannot create the temporary directory: %s\n",
                strerror(errno));
        return 1;
    }
    snprintf(blocker, sizeof(blocker), "%s/asn_config.h", tmpl);
    if(mkdir(blocker, 0700) != 0) {
        fprintf(stderr, "FAIL: cannot create the support-file blocker: %s\n",
                strerror(errno));
        remove_tree(tmpl);
        return 1;
    }
    snprintf(destdir, sizeof(destdir), "%s/", tmpl);

    asn = fix_schema(clean_schema, "clean.asn1", A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the clean schema\n");
        remove_tree(tmpl);
        return 1;
    }
    ret = compile_once(asn, "", destdir, 0, &cap);
    asn1p_delete(asn);
    if(ret == 0) {
        fprintf(stderr, "FAIL: the save-failure compile succeeded\n");
        remove_tree(tmpl);
        return 1;
    }
    /*
     * asn1c_save_streams() writes the per-type files before the support-file
     * step fails. Without them the compile stopped earlier than the exit this
     * case is about, so the leak assertion would be meaningless.
     */
    if(require_dest_file(destdir, "T.c") != 0
       || require_dest_file(destdir, "T.h") != 0) {
        remove_tree(tmpl);
        return 1;
    }
    if(remove_tree(tmpl) != 0) {
        fprintf(stderr, "FAIL: cannot remove the temporary directory\n");
        return 1;
    }
    printf("case 3 save failure emitted %d compiler diagnostic record(s)\n",
           cap.count);

    printf("PASS: failed compiles free their streams and chunks\n");
    return 0;
}
