/*
 * asn1c_dep_chain_free() must release the chain node it allocated.
 *
 * The C backend reads skeletons/file-dependencies when it saves its output and
 * builds a chain for every dependency line. Two owners free a chain: the
 * chainset teardown after a save and the flattened list used by the library
 * makefile. Both must release the node, not only its entries and array.
 *
 * The patch compiles twice, so both owners run:
 *   1. with A1C_PRINT_COMPILED (stdout discarded), where the chainset is
 *      freed after printing;
 *   2. into a mkdtemp() destination with default flags, where
 *      asn1c__save_library_makefile() frees a flattened list.
 *
 * The program is linked with the suite sanitizer flags, so LeakSanitizer
 * fails the run at exit if a chain node leaks. The temporary destination is
 * removed afterwards.
 *
 * Both compiles must also report no error-severity diagnostics, and the save
 * compile must leave the files its steps write (T.c, T.h and
 * Makefile.am.libasncodec), so the chain free cannot pass because the save
 * path silently did not run.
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
#include "asn1c_diag.h"
#include "asn1compiler.h"

static const char schema[] =
    "M DEFINITIONS ::= BEGIN\n"
    "T ::= SEQUENCE { a INTEGER, b BOOLEAN }\n"
    "END\n";

/* Count error-severity diagnostics; a successful compile must report none. */
typedef struct {
    int errors;
} diag_state_t;

static void
count_diag(void *key, const asn1c_diag_t *diag) {
    diag_state_t *state = key;

    if(diag->severity == ASN1C_DIAG_ERROR) state->errors++;
}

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
     * Without the dependency file the save step builds no chains and the
     * guard would pass vacuously, so refuse to run.
     */
    fprintf(stderr, "FAIL: cannot find skeletons/file-dependencies "
                    "(top_srcdir=%s)\n", top);
    return NULL;
}

/* Redirect stdout into a temporary file; the printed output is irrelevant. */
static int
discard_stdout_start(int *saved_fd) {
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
    fclose(f);
    *saved_fd = fd;
    return 0;
}

static int
discard_stdout_stop(int saved_fd) {
    int failed = 0;

    if(fflush(stdout) != 0) failed = 1;
    if(dup2(saved_fd, fileno(stdout)) < 0) failed = 1;
    if(close(saved_fd) != 0) failed = 1;
    return failed ? -1 : 0;
}

/* Every artifact the save step must leave, so the guard cannot pass if the
 * step it exercises stopped running. */
static int
require_dest_file(const char *destdir, const char *name) {
    char path[9216];

    if((size_t)snprintf(path, sizeof(path), "%s%s", destdir, name)
       >= sizeof(path)) {
        fprintf(stderr, "FAIL: path for %s is too long\n", name);
        return -1;
    }
    if(access(path, F_OK) != 0) {
        fprintf(stderr, "FAIL: the save step did not write %s: %s\n", path,
                strerror(errno));
        return -1;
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

static asn1p_t *
fix_schema(void) {
    asn1p_t *asn = asn1p_parse_buffer(schema, -1, "dep-chain.asn1", 1,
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
             enum asn1c_flags flags, diag_state_t *diag) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};

    diag->errors = 0;
    return asn1_compile_with_target_diag(asn, datadir, destdir, flags,
                                         0, 0, NULL, 0, &opts, count_diag,
                                         diag);
}

int
main(void) {
    const char *skeletons = skeletons_dir();
    const char *tmp = getenv("TMPDIR");
    char tmpl[1024];
    char destdir[8192];
    asn1p_t *asn;
    diag_state_t diag;
    int saved_fd;
    int ret;

    if(skeletons == NULL) return 1;
    if(tmp == NULL || tmp[0] == '\0') tmp = "/tmp";
    if((size_t)snprintf(tmpl, sizeof(tmpl), "%s/asn1c-dep-chain-XXXXXX",
                        tmp) >= sizeof(tmpl)) {
        fprintf(stderr, "FAIL: temporary path is too long\n");
        return 1;
    }
    if(mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: cannot create the temporary directory: %s\n",
                strerror(errno));
        return 1;
    }
    snprintf(destdir, sizeof(destdir), "%s/", tmpl);

    asn = fix_schema();
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix the dependency-chain schema\n");
        remove_tree(tmpl);
        return 1;
    }

    /* 1. A1C_PRINT_COMPILED frees the chainset after printing. */
    if(discard_stdout_start(&saved_fd) != 0) {
        fprintf(stderr, "FAIL: cannot discard the compiler output\n");
        asn1p_delete(asn);
        remove_tree(tmpl);
        return 1;
    }
    ret = compile_once(asn, skeletons, "", A1C_PRINT_COMPILED, &diag);
    if(discard_stdout_stop(saved_fd) != 0) {
        fprintf(stderr,
                "FAIL: cannot restore stdout after the print compile\n");
        asn1p_delete(asn);
        remove_tree(tmpl);
        return 1;
    }
    if(ret != 0) {
        fprintf(stderr, "FAIL: the print compile failed (%d)\n", ret);
        asn1p_delete(asn);
        remove_tree(tmpl);
        return 1;
    }
    if(diag.errors != 0) {
        fprintf(stderr, "FAIL: the print compile reported %d compiler "
                        "error(s)\n", diag.errors);
        asn1p_delete(asn);
        remove_tree(tmpl);
        return 1;
    }

    /* 2. A default save frees the flattened library-makefile list. */
    ret = compile_once(asn, skeletons, destdir, 0, &diag);
    asn1p_delete(asn);
    if(ret != 0) {
        fprintf(stderr, "FAIL: the save compile failed (%d)\n", ret);
        remove_tree(tmpl);
        return 1;
    }
    if(diag.errors != 0) {
        fprintf(stderr, "FAIL: the save compile reported %d compiler "
                        "error(s)\n", diag.errors);
        remove_tree(tmpl);
        return 1;
    }
    /*
     * asn1c__save_library_makefile() owns the flattened list and writes the
     * library makefile; the dump step writes the per-type streams. Requiring
     * all three proves the path whose free this guard checks actually ran.
     */
    if(require_dest_file(destdir, "Makefile.am.libasncodec") != 0
       || require_dest_file(destdir, "T.c") != 0
       || require_dest_file(destdir, "T.h") != 0) {
        remove_tree(tmpl);
        return 1;
    }
    if(remove_tree(tmpl) != 0) {
        fprintf(stderr, "FAIL: cannot remove the temporary directory\n");
        return 1;
    }

    printf("PASS: chainset and flattened dependency lists free their nodes\n");
    return 0;
}
