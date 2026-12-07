/*
 * asn1c_save_streams() must free the generated filename on every error
 * exit.
 *
 * The function strdup()s the per-type output filename and frees it only after
 * both the .c and .h files were renamed into place. A destination that cannot
 * be opened, or a rename that fails because the target is a directory, used to
 * return without freeing the string.
 *
 * Each failing case compiles the same schema with the real skeletons
 * directory into a mkdtemp() destination that fails one specific step. The
 * compile must fail, the step-specific perror text must be present, and
 * LeakSanitizer at exit must report no leak. A final case compiles into an
 * unblocked destination and asserts success, exercising the normal
 * free(filename) path. The program is linked with the suite sanitizer flags.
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

/* Same codec set the command-line defaults enable. */
#define DEFAULT_CODEC_FLAGS                                        \
    (A1C_NO_C99 | A1C_GEN_BER | A1C_GEN_XER | A1C_GEN_OER          \
     | A1C_GEN_UPER | A1C_GEN_APER | A1C_GEN_PRINT | A1C_GEN_RFILL \
     | A1C_GEN_JER | A1C_GEN_CBOR | A1C_GEN_CER)

static const char schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= SEQUENCE { a INTEGER }\n"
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
    snprintf(path, sizeof(path), "%s/skeletons", top);
    snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path);
    if(access(dependency, 0) == 0) return path;
    snprintf(path, sizeof(path), "./skeletons");
    snprintf(dependency, sizeof(dependency), "%s/file-dependencies", path);
    if(access(dependency, 0) == 0) return path;
    /*
     * Without the dependency file the save step would not be the one this
     * suite exercises, so refuse to run instead of falling back to ".".
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

static asn1p_t *
fix_schema(void) {
    asn1p_t *asn = asn1p_parse_buffer(schema, -1, "save-filename-leak.asn1", 1,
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
    const char *blocker;   /* directory created in the destination, or NULL */
    const char *dest_subdir; /* missing destination subdirectory, or NULL */
    const char *needle1;   /* both must appear in the compiler stderr */
    const char *needle2;
    int expect_success;    /* no blockers: the compile must succeed */
} filename_case_t;

static int
run_case(const filename_case_t *c, const char *skeletons, const char *tmp) {
    static char captured[1 << 20];
    char tmpl[1024];
    char destdir[8192];
    char blocker[8192];
    asn1p_t *asn;
    FILE *tmp_stderr;
    int saved_fd;
    int ret;
    int rc = 1;

    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-save-name-XXXXXX", tmp)
       >= sizeof(tmpl)) {
        fprintf(stderr, "FAIL: temporary path is too long\n");
        return 1;
    }
    if(mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: cannot create the temporary directory: %s\n",
                strerror(errno));
        return 1;
    }
    if(c->dest_subdir != NULL) {
        if((size_t)snprintf(destdir, sizeof(destdir), "%s/%s", tmpl,
                            c->dest_subdir) >= sizeof(destdir)) {
            fprintf(stderr, "FAIL: case %s: destination path is too long\n",
                    c->name);
            remove_tree(tmpl);
            return 1;
        }
    } else {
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
                fprintf(stderr, "FAIL: case %s: cannot create the %s "
                                "blocker: %s\n", c->name, c->blocker,
                        strerror(errno));
                remove_tree(tmpl);
                return 1;
            }
        }
    }

    asn = fix_schema();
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

    if(c->expect_success) {
        if(ret != 0) {
            fprintf(stderr, "FAIL: case %s: the compile failed unexpectedly\n",
                    c->name);
            fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
            goto out;
        }
        printf("case %s: the compile succeeded as expected\n", c->name);
        rc = 0;
        goto out;
    }

    if(ret == 0) {
        fprintf(stderr, "FAIL: case %s: the compile succeeded\n", c->name);
        goto out;
    }
    if(strstr(captured, c->needle1) == NULL
       || strstr(captured, c->needle2) == NULL) {
        fprintf(stderr, "FAIL: case %s: stderr does not carry '%s' and "
                        "'%s'\n", c->name, c->needle1, c->needle2);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        goto out;
    }

    printf("case %s: failed at the expected stage\n", c->name);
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
    static const filename_case_t cases[] = {
        /* 1. First open failure: the destination does not exist. */
        {"first-open", NULL, "missing/", "No such directory",
         "missing/: No such directory", 0},
        /* 2. First rename failure: T.c exists as a directory. */
        {"rename-c", "T.c", NULL, "T.c.", "Is a directory", 0},
        /* 3. Second rename failure: T.h exists as a directory. */
        {"rename-h", "T.h", NULL, "T.h.", "Is a directory", 0},
        /* 4. Success: the final free(filename) runs on the normal path. */
        {"success", NULL, NULL, NULL, NULL, 1},
    };
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    size_t i;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if(run_case(&cases[i], skeletons, tmp) != 0) return 1;
    }

    printf("PASS: the generated filename is freed on success and failure\n");
    return 0;
}
