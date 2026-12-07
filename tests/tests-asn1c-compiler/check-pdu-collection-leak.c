/*
 * generate_pdu_collection_file() must free the rendered buffer on every
 * exit.
 *
 * The function renders pdu_collection.c into an abuf and writes it out. It
 * used to return without freeing that buffer on both exits: after the file
 * was written and when pdu_collection.c could not be opened. Both example
 * makefile helpers call it, so a -fexample compile of a two-PDU schema leaks
 * one abuf (plus its backing store) per helper.
 *
 * Both cases compile the same two-PDU schema with the real skeletons
 * directory (so the example helpers run) into a mkdtemp() destination:
 *   1. success: pdu_collection.c must be written with both PDU descriptors
 *      and both example makefiles must be produced, so the free after the
 *      write is exercised while the written file still proves the write ran
 *      before the free;
 *   2. open failure: pdu_collection.c is pre-created as a directory, so the
 *      open fails after the buffer was rendered. The compile must fail, the
 *      success message must be absent, and stderr must carry a bare
 *      "pdu_collection.c: " line: asn1c_open_file()'s own perror already
 *      prints the full path, so only this function's perror proves its
 *      failure exit ran.
 * The two cases share one process, so the red run reports a single
 * process-wide LeakSanitizer total (three abufs: two from the success compile
 * and one from the blocked one); the guard does not attribute leaks per case.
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

/* Two unreferenced types: with no -pdu flag both land in the collection. */
static const char schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "A ::= INTEGER\n"
    "B ::= BOOLEAN\n"
    "END\n";

/*
 * The C asset directory this suite exports; it carries file-dependencies, so
 * the example helpers run and reach generate_pdu_collection_file().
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
     * Without the dependency file the example helpers build no dependency
     * list, but they still run; keep the check to fail loudly rather than
     * compile against an unintended directory.
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

static asn1p_t *
fix_schema(void) {
    asn1p_t *asn = asn1p_parse_buffer(schema, -1, "pdu-collection-leak.asn1", 1,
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
    const char *blocker;   /* directory created in the destination, or NULL */
    int expect_success;    /* no blocker: the compile must succeed */
} pdu_case_t;

/*
 * Success-direction checks: the write happened (pdu_collection.c exists and
 * names both descriptors) and both example helpers completed.
 */
static int
check_written_output(const char *destdir, const char *name) {
    char path[8192];
    int found;

    if((size_t)snprintf(path, sizeof(path), "%spdu_collection.c", destdir)
       >= sizeof(path)) {
        fprintf(stderr, "FAIL: case %s: pdu_collection.c path is too long\n",
                name);
        return -1;
    }
    found = file_contains(path, "asn_DEF_A");
    if(found < 0) return -1;
    if(found == 0) {
        fprintf(stderr, "FAIL: case %s: pdu_collection.c does not name "
                        "asn_DEF_A\n", name);
        return -1;
    }
    found = file_contains(path, "asn_DEF_B");
    if(found < 0) return -1;
    if(found == 0) {
        fprintf(stderr, "FAIL: case %s: pdu_collection.c does not name "
                        "asn_DEF_B\n", name);
        return -1;
    }

    if((size_t)snprintf(path, sizeof(path), "%sconverter-example.mk", destdir)
       >= sizeof(path)) {
        fprintf(stderr, "FAIL: case %s: converter-example.mk path is too "
                        "long\n", name);
        return -1;
    }
    if(access(path, F_OK) != 0) {
        fprintf(stderr, "FAIL: case %s: %s was not produced\n", name, path);
        return -1;
    }
    if((size_t)snprintf(path, sizeof(path), "%sMakefile.am.asn1convert",
                        destdir) >= sizeof(path)) {
        fprintf(stderr, "FAIL: case %s: Makefile.am.asn1convert path is too "
                        "long\n", name);
        return -1;
    }
    if(access(path, F_OK) != 0) {
        fprintf(stderr, "FAIL: case %s: %s was not produced\n", name, path);
        return -1;
    }

    return 0;
}

static int
run_case(const pdu_case_t *c, const char *skeletons, const char *tmp) {
    static char captured[1 << 20];
    char tmpl[1024];
    char destdir[8192];
    char blocker[8192];
    asn1p_t *asn;
    FILE *tmp_stderr;
    int saved_fd;
    int ret;
    int rc = 1;

    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-pdu-coll-XXXXXX", tmp)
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
    ret = compile_once(asn, skeletons, destdir, A1C_GEN_EXAMPLE);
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
        if(check_written_output(destdir, c->name) != 0) goto out;
        printf("case %s: the compile succeeded and wrote the collection\n",
               c->name);
        rc = 0;
        goto out;
    }

    if(ret == 0) {
        fprintf(stderr, "FAIL: case %s: the compile succeeded\n", c->name);
        goto out;
    }
    if(strstr(captured, "Generated pdu_collection.c") != NULL) {
        fprintf(stderr, "FAIL: case %s: stderr claims the collection was "
                        "generated\n", c->name);
        fprintf(stderr, "---- captured stderr ----\n%s\n", captured);
        goto out;
    }
    /*
     * The success message above is printed only after the write, so its
     * absence is the primary proof that the error exit ran. The bare line
     * pins this function's own perror("pdu_collection.c"): asn1c_open_file()
     * has already printed the full destination path with its colon line.
     */
    if(!has_line_prefix(captured, "pdu_collection.c: ")) {
        fprintf(stderr, "FAIL: case %s: stderr has no bare "
                        "'pdu_collection.c: ' line\n", c->name);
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
    static const pdu_case_t cases[] = {
        /* 1. Success: the write happens, then both helpers free their abuf. */
        {"success", NULL, 1},
        /* 2. Open failure: the collection is rendered, then cannot be opened. */
        {"open-failure", "pdu_collection.c", 0},
    };
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    size_t i;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if(run_case(&cases[i], skeletons, tmp) != 0) return 1;
    }

    printf("PASS: the PDU-collection buffer is freed on success and failure\n");
    return 0;
}
