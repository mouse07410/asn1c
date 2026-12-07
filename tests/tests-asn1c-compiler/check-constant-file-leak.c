/*
 * generate_constant_file() must free the rendered buffer and the
 * generated filename on its open-failure exit.
 *
 * The function renders the constant collection into an abuf and builds the
 * output filename with calloc. When asn_constant.h cannot be opened (for
 * example, the destination already has a directory with that name) it returns
 * without freeing either allocation. The caller ignores the return value, so
 * the compile still succeeds and the only leak marker is LeakSanitizer.
 *
 * Three cases compile into a mkdtemp() destination with the real skeletons
 * directory:
 *   1. open failure: asn_constant.h is pre-created as a directory, so the
 *      write fails after both allocations. The compile must still return 0
 *      (the caller ignores the error), stderr must carry the open failure,
 *      the success message must be absent, and the blocker must still be a
 *      directory. LeakSanitizer at exit proves the frees.
 *   2. success: the same schema into a fresh destination writes
 *      asn_constant.h with min_val_T/max_val_T, so the free after the write is
 *      exercised while the written file still proves the write ran first.
 *   3. empty: a BOOLEAN-only schema renders no constant collection, so the
 *      function returns before allocating the filename and no asn_constant.h
 *      appears. This case is green before and after by design.
 * The program is linked with the suite sanitizer flags.
 */
#define _XOPEN_SOURCE 700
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
    int expect_constant_file;   /* 1 = written with macros, 0 = absent */
} constant_case_t;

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
    struct stat st;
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
     * generate_constant_file()'s return value is ignored by the caller, so
     * every case compiles successfully; the save step does not report the failure.
     */
    if(ret != 0) {
        fprintf(stderr, "FAIL: case %s: the compile failed unexpectedly\n",
                c->name);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        goto out;
    }

    if(c->blocker != NULL) {
        if(strstr(captured, "asn_constant.h: Is a directory") == NULL) {
            fprintf(stderr, "FAIL: case %s: stderr does not carry the "
                            "asn_constant.h open failure\n", c->name);
            fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
            goto out;
        }
        if(strstr(captured, "Generated asn_constant.h") != NULL) {
            fprintf(stderr, "FAIL: case %s: stderr claims the constant file "
                            "was generated\n", c->name);
            fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
            goto out;
        }
        if(lstat(blocker, &st) != 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "FAIL: case %s: the blocker is no longer a "
                            "directory\n", c->name);
            goto out;
        }
        printf("case %s: the error exit ran and the blocker is still a "
               "directory\n", c->name);
    } else {
        if(check_constant_file(destdir, c->expect_constant_file, c->name) != 0)
            goto out;
        printf("case %s: the compile succeeded and the constant file is %s\n",
               c->name, c->expect_constant_file ? "present" : "absent");
    }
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
        /* 1. Open failure: the constant file is rendered, then cannot be
         * opened, so the error exit must free the buffer and filename. */
        {"open-failure", constant_schema, "asn_constant.h", 0},
        /* 2. Success: the file is written, then the normal frees run. */
        {"success", constant_schema, NULL, 1},
        /* 3. Empty collection: the function returns before allocating. */
        {"empty", empty_schema, NULL, 0},
    };
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    size_t i;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if(run_case(&cases[i], skeletons, tmp) != 0) return 1;
    }

    printf("PASS: the constant-file buffer and filename are freed on every "
           "exit\n");
    return 0;
}
