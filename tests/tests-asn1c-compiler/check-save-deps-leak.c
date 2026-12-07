/*
 * The save helpers must free the flattened dependency list on every error
 * exit.
 *
 * Three helpers flatten the dependency chainset into a list of filenames
 * (the library makefile and the two example-makefile helpers). A copy or
 * open failure used to return without freeing that list, leaking the list
 * node, its entries, the filename strings and the entry array.
 *
 * Each failing case compiles the same schema with the real skeletons
 * directory (so the dependency file is read and the flatten step runs) into a
 * mkdtemp() destination that blocks one support file with a directory of the
 * same name. The compile must fail, the stage-specific evidence below must be
 * present, and LeakSanitizer at exit must report no leak.
 *
 * Covered error exits: the skeleton copy in asn1c__save_library_makefile();
 * the converter-example.mk open and the converter-example.c copy in
 * asn1c__save_example_mk_makefile(); and the Makefile.am.asn1convert open in
 * asn1c__save_example_am_makefile(). The failed
 * generate_pdu_collection_file() call in both example helpers is exercised by
 * the PDU-collection guard (check-pdu-collection-leak.c), which blocks
 * pdu_collection.c with a multi-PDU schema. The example-am dependency copy is
 * still inspection-only because the mk helper already installed the only
 * converter dependency.
 *
 * A final case compiles into an unblocked destination and asserts success, so
 * the success-path frees and the makefile close also run under LeakSanitizer.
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

/* The library-makefile case runs without codec flags, which gives the compact
 * common dependency list of the reported reproduction (91 entries). The
 * example cases only need the converter list. */
static const char schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= SEQUENCE { a INTEGER }\n"
    "END\n";

/*
 * The C asset directory this suite exports; it carries file-dependencies, so
 * the save step builds real dependency chains.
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
     * Without the dependency file the flatten step builds no list and the
     * guard would pass vacuously, so refuse to run.
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

static asn1p_t *
fix_schema(void) {
    asn1p_t *asn = asn1p_parse_buffer(schema, -1, "save-deps-leak.asn1", 1,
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
    const char *blocker;      /* directory created in the destination, or NULL */
    enum asn1c_flags flags;
    const char *stderr_needle;/* must appear in the compiler stderr, or NULL */
    const char *marker_file;  /* must contain ">>>ABORTED<<<", or NULL */
    int expect_success;       /* no blocker: the compile must succeed */
} save_case_t;

static int
run_case(const save_case_t *c, const char *skeletons, const char *tmp) {
    static char captured[1 << 20];
    char tmpl[1024];
    char destdir[8192];
    char blocker[8192];
    char marker[8192];
    asn1p_t *asn;
    FILE *tmp_stderr;
    int saved_fd;
    int ret;
    int rc = 1;

    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-save-deps-XXXXXX", tmp)
       >= sizeof(tmpl)) {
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
        fprintf(stderr, "FAIL: destination path is too long\n");
        remove_tree(tmpl);
        return 1;
    }
    if(c->blocker != NULL) {
        if((size_t)snprintf(blocker, sizeof(blocker), "%s%s", destdir,
                            c->blocker) >= sizeof(blocker)) {
            fprintf(stderr, "FAIL: blocker path is too long\n");
            remove_tree(tmpl);
            return 1;
        }
        if(mkdir(blocker, 0700) != 0) {
            fprintf(stderr, "FAIL: cannot create the %s blocker: %s\n",
                    c->blocker, strerror(errno));
            remove_tree(tmpl);
            return 1;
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
    ret = compile_once(asn, skeletons, destdir, c->flags);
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
    if(c->stderr_needle != NULL && strstr(captured, c->stderr_needle) == NULL) {
        fprintf(stderr, "FAIL: case %s: stderr does not name %s\n", c->name,
                c->stderr_needle);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        goto out;
    }
    if(c->marker_file != NULL) {
        if((size_t)snprintf(marker, sizeof(marker), "%s%s", destdir,
                            c->marker_file) >= sizeof(marker)) {
            fprintf(stderr, "FAIL: case %s: marker path is too long\n",
                    c->name);
            goto out;
        }
        {
            int found = file_contains(marker, ">>>ABORTED<<<");
            if(found < 0) goto out;
            if(found == 0) {
                fprintf(stderr, "FAIL: case %s: %s lacks the >>>ABORTED<<< "
                                "marker\n", c->name, c->marker_file);
                goto out;
            }
        }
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
    static const save_case_t cases[] = {
        /* 1. Library makefile: the ANY.h copy fails. */
        {"library-copy", "ANY.h", 0, NULL, "Makefile.am.libasncodec", 0},
        /* 2. Example makefile: the converter-example.mk open fails. */
        {"example-mk-open", "converter-example.mk", A1C_GEN_EXAMPLE,
         "converter-example.mk: Is a directory", NULL, 0},
        /* 3. Example makefile: the converter-example.c copy fails. */
        {"example-mk-copy", "converter-example.c", A1C_GEN_EXAMPLE, NULL,
         "converter-example.mk", 0},
        /* 4. Example automake file: the Makefile.am.asn1convert open fails. */
        {"example-am-open", "Makefile.am.asn1convert",
         A1C_GEN_EXAMPLE | A1C_GEN_AUTOTOOLS_EXAMPLE,
         "Makefile.am.asn1convert: Is a directory", NULL, 0},
        /* 5. Success: every helper frees its flattened list, closes its
         *    makefile and frees the PDU-collection buffer on the normal path.
         *    The automake example is not requested because it writes
         *    configure.ac/Makefile.am into the current directory. */
        {"success", NULL, A1C_GEN_EXAMPLE, NULL, NULL, 1},
    };
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    size_t i;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if(run_case(&cases[i], skeletons, tmp) != 0) return 1;
    }

    printf("PASS: save helpers free the flattened dependency lists\n");
    return 0;
}
