/*
 * The save step must report a failed asn_constant.h write, and
 * generate_constant_file() must free the rendered buffer and the generated
 * filename on that failure exit.
 *
 * generate_constant_file() renders the constant collection into an abuf and
 * builds the output filename with calloc. When the header cannot be opened
 * (for example, the destination already holds a directory with that name) the
 * failure must reach the caller, but asn1c_save_compiled_output() used to
 * discard the return value and still report success.
 *
 * Five cases compile into a mkdtemp() destination with the real skeletons
 * directory. Each case carries its own expected outcome, and the diagnostics
 * run before the return-value check so a failing case still proves the stage
 * it reached:
 *   1. failure: asn_constant.h is pre-created as a directory, so the ranged
 *      schema's write fails after both allocations. The compile must return
 *      non-zero, stderr must carry the exact open failure, the success message
 *      must be absent, and the blocker must still be a directory.
 *      LeakSanitizer at exit proves the frees.
 *   2. success: the same schema into a fresh destination writes
 *      asn_constant.h with min_val_T/max_val_T.
 *   3. empty: a BOOLEAN-only schema renders no constant collection, so the
 *      function returns before allocating the filename and no asn_constant.h
 *      appears.
 *   4. no masking: blocking the earlier asn_config.h support file makes that
 *      step fail, but the constant file is then written successfully. The
 *      compile must still return non-zero and stderr must show both stages:
 *      the later success must not turn the earlier failure into success.
 *   5. nothing to write: a BOOLEAN-only schema with asn_constant.h blocked
 *      must still return 0, because there is nothing to write and no failure.
 * The program is linked with the suite sanitizer flags.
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
#include "asn1compiler.h"

/*
 * A leak guard must not pass vacuously: without LeakSanitizer the missing
 * frees go unnoticed, so refuse to build under --disable-test-asan.
 */
#if defined(__has_feature)
# if !__has_feature(address_sanitizer)
#  error "check-constant-file-leak needs AddressSanitizer/LeakSanitizer; --disable-test-asan makes this guard vacuous"
# endif
#elif !defined(__SANITIZE_ADDRESS__)
# error "check-constant-file-leak needs AddressSanitizer/LeakSanitizer; --disable-test-asan makes this guard vacuous"
#endif

/* Same codec set the command-line defaults enable. */
#define DEFAULT_CODEC_FLAGS                                        \
    (A1C_NO_C99 | A1C_GEN_BER | A1C_GEN_XER | A1C_GEN_OER          \
     | A1C_GEN_UPER | A1C_GEN_APER | A1C_GEN_PRINT | A1C_GEN_RFILL \
     | A1C_GEN_JER | A1C_GEN_CBOR | A1C_GEN_CER)

/* An INTEGER type with a single range element produces the constant file. */
static const char constant_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= INTEGER (0..10)\n"
    "END\n";

/* No INTEGER value and no single-range INTEGER type: the collection is empty. */
static const char empty_schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "B ::= BOOLEAN\n"
    "END\n";

/*
 * The C asset directory this suite exports; it carries file-dependencies, so
 * the save step is the one this suite exercises.
 */
static const char *
skeletons_dir(void) {
    static char path[1024];
    char dependency[4096];
    const char *top = getenv("top_srcdir");

    if(top == NULL || top[0] == '\0') top = "../..";
    if(snprintf(path, sizeof(path), "%s/skeletons", top)
       >= (int)sizeof(path)) {
        fprintf(stderr, "FAIL: skeletons path is too long (top_srcdir=%s)\n",
                top);
        return NULL;
    }
    if(snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path)
       >= (int)sizeof(dependency)) {
        fprintf(stderr, "FAIL: skeletons dependency path is too long "
                        "(top_srcdir=%s)\n", top);
        return NULL;
    }
    if(access(dependency, 0) == 0) return path;
    if(snprintf(path, sizeof(path), "./skeletons") >= (int)sizeof(path)) {
        fprintf(stderr, "FAIL: skeletons path is too long\n");
        return NULL;
    }
    if(snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path)
       >= (int)sizeof(dependency)) {
        fprintf(stderr, "FAIL: skeletons dependency path is too long\n");
        return NULL;
    }
    if(access(dependency, 0) == 0) return path;
    /*
     * Without the dependency file the save step is not the one this suite
     * exercises, so refuse to run instead of falling back to ".".
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

static asn1p_t *
fix_schema(const char *schema) {
    asn1p_t *asn = asn1p_parse_buffer(schema, -1, "constant-file-leak.asn1", 1,
                                      A1P_NOFLAGS);

    if(asn == NULL) return NULL;
    if(asn1f_process(asn, A1F_NOFLAGS, NULL) < 0) {
        asn1p_delete(asn);
        return NULL;
    }
    return asn;
}

static int
compile_once(asn1p_t *asn, const char *datadir, const char *destdir,
             enum asn1c_flags flags) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};

    return asn1_compile_with_target(asn, datadir, destdir, flags,
                                    0, 0, NULL, 0, &opts);
}

static int
capture_start(int *saved_fd, FILE **tmp) {
    FILE *f = tmpfile();

    if(f == NULL) return -1;
    if(fflush(stderr) != 0) {
        fclose(f);
        return -1;
    }
    *saved_fd = dup(fileno(stderr));
    if(*saved_fd < 0) {
        fclose(f);
        return -1;
    }
    if(dup2(fileno(f), fileno(stderr)) < 0) {
        close(*saved_fd);
        fclose(f);
        return -1;
    }
    *tmp = f;
    return 0;
}

static int
capture_stop(int saved_fd, FILE *tmp, char *buf, size_t size) {
    long len;
    size_t got;

    if(fflush(stderr) != 0) {
        close(saved_fd);
        fclose(tmp);
        return -1;
    }
    if(dup2(saved_fd, fileno(stderr)) < 0) {
        int err = errno;
        (void)dprintf(saved_fd, "FAIL: cannot restore stderr: %s\n",
                      strerror(err));
        close(saved_fd);
        fclose(tmp);
        return -1;
    }
    close(saved_fd);
    if(fseek(tmp, 0, SEEK_END) != 0) {
        fclose(tmp);
        return -1;
    }
    len = ftell(tmp);
    if(len < 0) {
        fclose(tmp);
        return -1;
    }
    if((size_t)len >= size) {
        fprintf(stderr, "FAIL: the captured stderr is too large (%ld bytes)\n",
                len);
        fclose(tmp);
        return -1;
    }
    if(fseek(tmp, 0, SEEK_SET) != 0) {
        fclose(tmp);
        return -1;
    }
    got = fread(buf, 1, (size_t)len, tmp);
    if(got != (size_t)len || ferror(tmp)) {
        fclose(tmp);
        return -1;
    }
    buf[len] = '\0';
    if(fclose(tmp) != 0) return -1;
    return 0;
}

/* 1 = needle found, 0 = not found, -1 = I/O error. */
static int
file_contains(const char *path, const char *needle) {
    char buf[1 << 20];
    FILE *f;
    size_t got;
    int found;

    f = fopen(path, "rb");
    if(f == NULL) {
        fprintf(stderr, "FAIL: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    got = fread(buf, 1, sizeof(buf) - 1, f);
    if(ferror(f)) {
        fprintf(stderr, "FAIL: cannot read %s: %s\n", path, strerror(errno));
        fclose(f);
        return -1;
    }
    if(!feof(f)) {
        fprintf(stderr, "FAIL: %s is larger than the check buffer\n", path);
        fclose(f);
        return -1;
    }
    buf[got] = '\0';
    if(fclose(f) != 0) {
        fprintf(stderr, "FAIL: cannot close %s: %s\n", path, strerror(errno));
        return -1;
    }
    found = strstr(buf, needle) != NULL;
    return found;
}

/* 1 = a line starts with prefix, 0 = no such line. */
static int
has_line_prefix(const char *text, const char *prefix) {
    const char *line = text;
    size_t len = strlen(prefix);

    for(;;) {
        if(strncmp(line, prefix, len) == 0) return 1;
        line = strchr(line, '\n');
        if(line == NULL) return 0;
        line++;
    }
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

typedef struct {
    const char *name;
    const char *schema;
    const char *blocker;        /* directory created in the destination, or NULL */
    int expect_success;         /* 1 = the save step returns 0 */
    const char *expect_error;   /* exact perror line the failing step must print */
    int expect_generated;       /* 1 = "Generated asn_constant.h" must appear */
    int expect_constant_file;   /* 1 = written with min_val_T/max_val_T */
} constant_case_t;

static int
check_stderr(const char *captured, const char *needle, int expect,
             const char *name) {
    int present = strstr(captured, needle) != NULL;

    if(present != expect) {
        fprintf(stderr, "FAIL: case %s: stderr must %scontain \"%s\"\n",
                name, expect ? "" : "not ", needle);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        return -1;
    }
    return 0;
}

/*
 * The reported line must start a line. asn1c_open_file() also prints a
 * full-path variant ("<destdir>/asn_constant.h: Is a directory"), which
 * contains the bare needle as a substring, so a plain strstr() search would
 * still pass if the step's own perror() disappeared.
 */
static int
check_stderr_line_prefix(const char *captured, const char *prefix,
                         const char *name) {
    if(!has_line_prefix(captured, prefix)) {
        fprintf(stderr, "FAIL: case %s: stderr must contain a line starting "
                        "with \"%s\"\n", name, prefix);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        return -1;
    }
    return 0;
}

static int
check_blocker(const char *blocker, const char *name) {
    struct stat st;

    if(lstat(blocker, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "FAIL: case %s: the blocker is no longer a "
                        "directory\n", name);
        return -1;
    }
    return 0;
}

static int
check_constant_file(const char *destdir, int expect, const char *name) {
    char path[8192];

    if((size_t)snprintf(path, sizeof(path), "%sasn_constant.h", destdir)
       >= sizeof(path)) {
        fprintf(stderr, "FAIL: case %s: asn_constant.h path is too long\n",
                name);
        return -1;
    }
    if(!expect) {
        if(access(path, F_OK) == 0) {
            fprintf(stderr, "FAIL: case %s: asn_constant.h was created\n",
                    name);
            return -1;
        }
        if(errno != ENOENT) {
            fprintf(stderr, "FAIL: case %s: cannot check asn_constant.h: %s\n",
                    name, strerror(errno));
            return -1;
        }
        return 0;
    }

    if(file_contains(path, "min_val_T") != 1) {
        fprintf(stderr, "FAIL: case %s: asn_constant.h has no min_val_T\n",
                name);
        return -1;
    }
    if(file_contains(path, "max_val_T") != 1) {
        fprintf(stderr, "FAIL: case %s: asn_constant.h has no max_val_T\n",
                name);
        return -1;
    }
    return 0;
}

static int
run_case(const constant_case_t *c, const char *skeletons, const char *tmp) {
    static char captured[1 << 20];
    char tmpl[1024];
    char destdir[8192];
    char blocker[8192];
    asn1p_t *asn;
    FILE *tmp_stderr;
    int saved_fd;
    int ret;
    int rc = 1;

    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-constant-leak-XXXXXX",
                        tmp) >= sizeof(tmpl)) {
        fprintf(stderr, "FAIL: temporary path is too long\n");
        return 1;
    }
    if(mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: cannot create the temporary directory: %s\n",
                strerror(errno));
        return 1;
    }
    if((size_t)snprintf(destdir, sizeof(destdir), "%s/", tmpl)
       >= sizeof(destdir)) {
        fprintf(stderr, "FAIL: case %s: destination path is too long\n",
                c->name);
        remove_tree(tmpl);
        return 1;
    }
    if(c->blocker != NULL) {
        if((size_t)snprintf(blocker, sizeof(blocker), "%s%s", destdir,
                            c->blocker) >= sizeof(blocker)) {
            fprintf(stderr, "FAIL: case %s: blocker path is too long\n",
                    c->name);
            remove_tree(tmpl);
            return 1;
        }
        if(mkdir(blocker, 0700) != 0) {
            fprintf(stderr, "FAIL: case %s: cannot create the %s blocker: "
                            "%s\n", c->name, c->blocker, strerror(errno));
            remove_tree(tmpl);
            return 1;
        }
    }

    asn = fix_schema(c->schema);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the schema for case %s\n", c->name);
        remove_tree(tmpl);
        return 1;
    }
    if(capture_start(&saved_fd, &tmp_stderr) != 0) {
        fprintf(stderr, "FAIL: cannot capture stderr for case %s\n", c->name);
        asn1p_delete(asn);
        remove_tree(tmpl);
        return 1;
    }
    ret = compile_once(asn, skeletons, destdir, DEFAULT_CODEC_FLAGS);
    asn1p_delete(asn);
    if(capture_stop(saved_fd, tmp_stderr, captured, sizeof(captured)) != 0) {
        fprintf(stderr, "FAIL: cannot read the captured stderr for case %s\n",
                c->name);
        remove_tree(tmpl);
        return 1;
    }

    /*
     * Per-case diagnostics first: they must be proven even when the compile
     * return value is the thing the fix changes.
     */
    if(c->expect_error != NULL
       && check_stderr_line_prefix(captured, c->expect_error, c->name) != 0)
        goto out;
    if(check_stderr(captured, "Generated asn_constant.h",
                    c->expect_generated, c->name) != 0)
        goto out;
    if(c->blocker != NULL && check_blocker(blocker, c->name) != 0)
        goto out;
    if(c->expect_constant_file) {
        if(check_constant_file(destdir, 1, c->name) != 0) goto out;
    } else if(c->blocker == NULL) {
        /*
         * A blocker that occupies asn_constant.h makes the absence check
         * meaningless; the directory check above covers that case instead.
         */
        if(check_constant_file(destdir, 0, c->name) != 0) goto out;
    }

    if((ret == 0) != c->expect_success) {
        fprintf(stderr, "FAIL: case %s: the compile returned %d, but the "
                        "case expects %s\n", c->name, ret,
                c->expect_success ? "success" : "failure");
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        goto out;
    }

    printf("case %s: exit status %s, asn_constant.h %s%s\n",
           c->name, c->expect_success ? "0" : "non-zero",
           c->expect_generated ? "generated" : "not generated",
           c->blocker == NULL ? "" : ", blocker still a directory");
    rc = 0;

out:
    if(remove_tree(tmpl) != 0) {
        fprintf(stderr, "FAIL: case %s: cannot remove the temporary "
                        "directory\n", c->name);
        rc = 1;
    }
    return rc;
}

int
main(void) {
    static const constant_case_t cases[] = {
        /* 1. Write failure: the constant file is rendered, then cannot be
         * opened, so the save step must fail and the error exit frees the
         * buffer and filename. */
        {"write-failure", constant_schema, "asn_constant.h",
         0, "asn_constant.h: Is a directory", 0, 0},
        /* 2. Success: the file is written, then the normal frees run. */
        {"success", constant_schema, NULL, 1, NULL, 1, 1},
        /* 3. Empty collection: the function returns before allocating. */
        {"empty", empty_schema, NULL, 1, NULL, 0, 0},
        /* 4. No masking: asn_config.h fails first, the constant file is
         * written afterwards, and the earlier failure must survive. */
        {"no-masking", constant_schema, "asn_config.h",
         0, "asn_config.h: Is a directory", 1, 1},
        /* 5. Empty collection with a blocked constant path: nothing to
         * write, so the compile still succeeds. */
        {"empty-blocked", empty_schema, "asn_constant.h",
         1, NULL, 0, 0},
    };
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    size_t i;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if(run_case(&cases[i], skeletons, tmp) != 0) return 1;
    }

    printf("PASS: the constant file is written or its failure is reported, "
           "and the constant-file buffer and filename are freed on every "
           "exit\n");
    return 0;
}
