/*
 * Defined object class reference diagnostics (X.681 §9.1-§9.2).
 *
 * The shared defined-object-class-reference helper must report cyclic and
 * over-deep chains through the structured compiler diagnostic callback,
 * propagate the failure through compile and dependency-marking modes, and
 * leave stderr untouched when a callback is installed.
 */
#define _XOPEN_SOURCE 700
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <dirent.h>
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
#include "asn1c_internal.h"
#include "asn1c_misc.h"

#define MAX_RECS 64
#define MESSAGE_MAX 1024
#define STDERR_MAX 4096

typedef struct {
    int count;
    int overflow;
    asn1c_diag_t rec[MAX_RECS];
    char file[MAX_RECS][128];
    char message[MAX_RECS][MESSAGE_MAX];
} capture_t;

static void
capture_cb(void *key, const asn1c_diag_t *diag) {
    capture_t *c = key;
    int i;
    int n;

    if(c->count >= MAX_RECS) {
        c->overflow = 1;
        return;
    }
    i = c->count++;
    c->rec[i] = *diag;
    c->file[i][0] = '\0';
    c->message[i][0] = '\0';
    if(diag->file) {
        n = snprintf(c->file[i], sizeof(c->file[i]), "%s", diag->file);
        if(n < 0 || (size_t)n >= sizeof(c->file[i])) c->overflow = 1;
    }
    if(diag->message) {
        n = snprintf(c->message[i], sizeof(c->message[i]), "%s", diag->message);
        if(n < 0 || (size_t)n >= sizeof(c->message[i])) c->overflow = 1;
    }
    c->rec[i].file = diag->file ? c->file[i] : NULL;
    c->rec[i].message = c->message[i];
}

static void
capture_set_error(int *failed, int *error) {
    if(!*failed) {
        *failed = 1;
        *error = errno ? errno : EIO;
    }
}

static int
capture_start(FILE *stream, int *saved_fd, FILE **tmp) {
    FILE *f;
    int stream_fd;
    int tmp_fd;
    int fd;
    int saved_errno;

    if(stream == NULL || saved_fd == NULL || tmp == NULL) {
        errno = EINVAL;
        return -1;
    }
    f = tmpfile();
    if(f == NULL) return -1;
    if(fflush(stream) != 0) goto fail_file;
    stream_fd = fileno(stream);
    if(stream_fd < 0) goto fail_file;
    tmp_fd = fileno(f);
    if(tmp_fd < 0) goto fail_file;
    fd = dup(stream_fd);
    if(fd < 0) goto fail_file;
    if(dup2(tmp_fd, stream_fd) < 0) goto fail_fd;
    *saved_fd = fd;
    *tmp = f;
    return 0;

fail_fd:
    saved_errno = errno;
    if(close(fd) != 0 && saved_errno == 0)
        saved_errno = errno;
    errno = saved_errno;
fail_file:
    saved_errno = errno;
    if(fclose(f) != 0 && saved_errno == 0)
        saved_errno = errno;
    errno = saved_errno;
    return -1;
}

static int
capture_stop(FILE *stream, int saved_fd, FILE *tmp, char *buf, size_t size) {
    int failed = 0;
    int error = 0;
    int stream_fd;
    long len = -1;

    if(stream == NULL || tmp == NULL || buf == NULL || size == 0) {
        errno = EINVAL;
        return -1;
    }
    if(fflush(stream) != 0) capture_set_error(&failed, &error);
    stream_fd = fileno(stream);
    if(stream_fd < 0 || dup2(saved_fd, stream_fd) < 0)
        capture_set_error(&failed, &error);
    if(close(saved_fd) != 0) capture_set_error(&failed, &error);
    buf[0] = '\0';
    if(!failed && fseek(tmp, 0, SEEK_END) != 0)
        capture_set_error(&failed, &error);
    if(!failed) {
        len = ftell(tmp);
        if(len < 0) capture_set_error(&failed, &error);
    }
    if(!failed && (size_t)len >= size) {
        errno = EOVERFLOW;
        capture_set_error(&failed, &error);
    }
    if(!failed && fseek(tmp, 0, SEEK_SET) != 0)
        capture_set_error(&failed, &error);
    if(!failed && len > 0
       && fread(buf, 1, (size_t)len, tmp) != (size_t)len) {
        errno = EIO;
        capture_set_error(&failed, &error);
    }
    if(!failed) buf[len] = '\0';
    if(fclose(tmp) != 0) capture_set_error(&failed, &error);
    if(failed) {
        buf[0] = '\0';
        errno = error;
        return -1;
    }
    return 0;
}

/*
 * Parse and fix a schema from memory. A fixer warning is acceptable; an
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
 * Locate the C asset directory this suite exports; it carries the
 * file-dependencies data, so a compile that reaches the save step does not
 * warn about it. Missing directories or truncation are hard failures.
 */
static int
skeletons_dir(char *out, size_t out_size) {
    const char *top = getenv("top_srcdir");
    char *dependency;
    size_t dependency_size;
    int n;

    if(out == NULL || out_size == 0) {
        errno = EINVAL;
        return -1;
    }
    if(top == NULL || top[0] == '\0') top = "../..";
    n = snprintf(out, out_size, "%s/skeletons", top);
    if(n < 0 || (size_t)n >= out_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    dependency_size = (size_t)n + sizeof("/file-dependencies");
    dependency = malloc(dependency_size);
    if(dependency == NULL) return -1;
    n = snprintf(dependency, dependency_size, "%s/file-dependencies", out);
    if(n < 0 || (size_t)n >= dependency_size) {
        free(dependency);
        errno = ENAMETOOLONG;
        return -1;
    }
    if(access(out, F_OK) != 0 || access(dependency, R_OK) != 0) {
        int saved_errno = errno;
        free(dependency);
        errno = saved_errno;
        return -1;
    }
    free(dependency);
    return 0;
}

static int
directory_is_empty(const char *path, int *empty) {
    DIR *dir;
    struct dirent *entry;
    int read_errno = 0;

    if(path == NULL || empty == NULL) {
        errno = EINVAL;
        return -1;
    }
    dir = opendir(path);
    if(dir == NULL) return -1;
    *empty = 1;
    for(;;) {
        errno = 0;
        entry = readdir(dir);
        if(entry == NULL) {
            read_errno = errno;
            break;
        }
        if(strcmp(entry->d_name, ".") != 0
           && strcmp(entry->d_name, "..") != 0) {
            *empty = 0;
        }
    }
    if(closedir(dir) != 0 && read_errno == 0)
        read_errno = errno;
    if(read_errno != 0) {
        errno = read_errno;
        return -1;
    }
    return 0;
}

static void
cleanup_temp_directory(const char *path, int *failed) {
    int empty = 0;

    if(directory_is_empty(path, &empty) != 0) {
        fprintf(stderr, "FAIL: cannot inspect destination directory %s: %s\n",
                path, strerror(errno));
        *failed = 1;
    } else if(!empty) {
        fprintf(stderr,
                "FAIL: compiler wrote artifacts into destination directory %s\n",
                path);
        *failed = 1;
    }
    if(rmdir(path) != 0) {
        fprintf(stderr, "FAIL: cannot remove destination directory %s: %s\n",
                path, strerror(errno));
        *failed = 1;
    }
}

/*
 * Run one compiler mode in a fresh mkdtemp destination and verify the
 * structured callback behavior. The destination must remain empty; all
 * capture and directory cleanup errors fail the check.
 */
static int
run_compiler_mode(int index, unsigned long mode, const char *schema,
                  const char *filename, const char *skeleton_path,
                  int expect_failure, const char *expected_message) {
    const asn1c_target_options_t opts = {ASN1C_TARGET_C, NULL, 0};
    char tmpl[] = "check-defined-object-class.XXXXXX";
    char destdir[sizeof(tmpl) + 2];
    char out[STDERR_MAX];
    char err[STDERR_MAX];
    capture_t cap;
    asn1p_t *asn = NULL;
    int saved_out = 0;
    int saved_err = 0;
    FILE *tmp_out = NULL;
    FILE *tmp_err = NULL;
    int out_started = 0;
    int err_started = 0;
    int stop_out_errno = 0;
    int stop_err_errno = 0;
    int dir_ready = 0;
    int n;
    int ret = 0;
    int found = 0;
    int failed = 0;

    if(mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "FAIL: cannot create temporary destination: %s\n",
                strerror(errno));
        return 1;
    }
    dir_ready = 1;
    n = snprintf(destdir, sizeof(destdir), "%s/", tmpl);
    if(n < 0 || (size_t)n >= sizeof(destdir)) {
        fprintf(stderr, "FAIL: temporary destination path is too long\n");
        failed = 1;
        goto cleanup;
    }
    asn = fix_schema(schema, filename, A1F_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot fix schema %s\n", filename);
        failed = 1;
        goto cleanup;
    }
    memset(&cap, 0, sizeof(cap));
    out[0] = err[0] = '\0';
    if(capture_start(stdout, &saved_out, &tmp_out) != 0) {
        fprintf(stderr, "FAIL: cannot capture compiler stdout: %s\n",
                strerror(errno));
        failed = 1;
        goto cleanup;
    }
    out_started = 1;
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        int capture_errno = errno;
        if(capture_stop(stdout, saved_out, tmp_out, out, sizeof(out)) != 0) {
            fprintf(stderr, "FAIL: cannot restore compiler stdout: %s\n",
                    strerror(errno));
            failed = 1;
        }
        out_started = 0;
        fprintf(stderr, "FAIL: cannot capture compiler stderr: %s\n",
                strerror(capture_errno));
        failed = 1;
        goto cleanup;
    }
    err_started = 1;
    ret = asn1_compile_with_target_diag(asn, skeleton_path, destdir, mode,
                                        0, 0, NULL, 0, &opts,
                                        capture_cb, &cap);
    if(capture_stop(stdout, saved_out, tmp_out, out, sizeof(out)) != 0)
        stop_out_errno = errno;
    out_started = 0;
    if(capture_stop(stderr, saved_err, tmp_err, err, sizeof(err)) != 0)
        stop_err_errno = errno;
    err_started = 0;
    asn1p_delete(asn);
    asn = NULL;
    if(stop_out_errno != 0 || stop_err_errno != 0) {
        fprintf(stderr,
                "FAIL: compiler capture restore failed (stdout: %s; stderr: %s)\n",
                stop_out_errno ? strerror(stop_out_errno) : "ok",
                stop_err_errno ? strerror(stop_err_errno) : "ok");
        failed = 1;
        goto cleanup;
    }
    if(cap.overflow) {
        fprintf(stderr,
                "FAIL: structured diagnostic capture overflowed in mode %d\n",
                index);
        failed = 1;
        goto cleanup;
    }
    if(expect_failure) {
        if(ret == 0) {
            fprintf(stderr,
                    "FAIL: object class schema mode %d unexpectedly succeeded\n",
                    index);
            failed = 1;
            goto cleanup;
        }
        if(err[0] != '\0') {
            fprintf(stderr,
                    "FAIL: object class schema mode %d printed raw stderr: %s\n",
                    index, err);
            failed = 1;
            goto cleanup;
        }
        for(int r = 0; r < cap.count; r++) {
            if(cap.rec[r].severity == ASN1C_DIAG_ERROR
               && cap.rec[r].message
               && strstr(cap.rec[r].message, expected_message) != NULL) {
                found = 1;
                break;
            }
        }
        if(!found) {
            fprintf(stderr,
                    "FAIL: object class schema mode %d reported no structured "
                    "error matching \"%s\"\n", index, expected_message);
            failed = 1;
            goto cleanup;
        }
    } else {
        if(ret != 0) {
            fprintf(stderr,
                    "FAIL: object class schema mode %d failed (%d)\n",
                    index, ret);
            failed = 1;
            goto cleanup;
        }
        if(cap.count != 0) {
            fprintf(stderr,
                    "FAIL: successful object class schema mode %d reported a "
                    "diagnostic: %s\n", index,
                    cap.rec[0].message ? cap.rec[0].message : "(null)");
            failed = 1;
            goto cleanup;
        }
        if(err[0] != '\0') {
            fprintf(stderr,
                    "FAIL: successful object class schema mode %d printed "
                    "stderr: %s\n", index, err);
            failed = 1;
            goto cleanup;
        }
    }

cleanup:
    if(err_started) {
        if(capture_stop(stderr, saved_err, tmp_err, err, sizeof(err)) != 0) {
            fprintf(stderr, "FAIL: cannot restore compiler stderr: %s\n",
                    strerror(errno));
            failed = 1;
        }
    }
    if(out_started) {
        if(capture_stop(stdout, saved_out, tmp_out, out, sizeof(out)) != 0) {
            fprintf(stderr, "FAIL: cannot restore compiler stdout: %s\n",
                    strerror(errno));
            failed = 1;
        }
    }
    if(asn != NULL) asn1p_delete(asn);
    if(dir_ready) cleanup_temp_directory(tmpl, &failed);
    return failed ? 1 : 0;
}

/*
 * Compiler: an over-deep defined object class reference chain must fail via
 * the structured callback, leave stderr empty, and propagate through the
 * dependency-marking modes instead of masking the helper's -1.
 */
static int
check_compiler_defined_object_class_depth(void) {
    static const char expected[] =
        "Defined object class reference chain too deep";
    char schema[4096];
    char skeleton_path[1024];
    size_t used = 0;
    int i;
    int n;
    static const unsigned long modes[] = {
        A1C_PRINT_COMPILED,
        A1C_LIST_DEPS | A1C_PDU_ALL,
        A1C_GEN_ONLY_PDU_DEPS | A1C_PDU_ALL
    };

    n = snprintf(schema + used, sizeof(schema) - used,
                 "DeepClass DEFINITIONS ::= BEGIN\n"
                 "CLASSBASE ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type }\n");
    if(n < 0 || (size_t)n >= sizeof(schema) - used) {
        fprintf(stderr, "FAIL: cannot build the deep class schema\n");
        return 1;
    }
    used += (size_t)n;
    for(i = 1; i <= 65; i++) {
        n = snprintf(schema + used, sizeof(schema) - used,
                     "A%d ::= A%d\n", i, i + 1);
        if(n < 0 || (size_t)n >= sizeof(schema) - used) {
            fprintf(stderr, "FAIL: cannot build the deep class schema\n");
            return 1;
        }
        used += (size_t)n;
    }
    n = snprintf(schema + used, sizeof(schema) - used,
                 "A66 ::= CLASSBASE\nEND\n");
    if(n < 0 || (size_t)n >= sizeof(schema) - used) {
        fprintf(stderr, "FAIL: cannot build the deep class schema\n");
        return 1;
    }
    used += (size_t)n;
    if(skeletons_dir(skeleton_path, sizeof(skeleton_path)) != 0) {
        fprintf(stderr, "FAIL: cannot locate skeletons directory: %s\n",
                strerror(errno));
        return 1;
    }
    for(i = 0; i < (int)(sizeof(modes) / sizeof(modes[0])); i++) {
        if(run_compiler_mode(i, modes[i], schema, "deep-class.asn1",
                             skeleton_path, 1, expected) != 0)
            return 1;
    }
    printf("PASS: deep object class reference fails through the structured "
           "compiler callback\n");
    return 0;
}

/*
 * Compiler: a parameterized ObjectClassAssignment (X.681 §9.2) such as
 * SCLASS ::= PCLASS {REAL, 111, {1 | 2 | 3}} is a class reference, not a
 * Type; it must compile without runtime class-reference artifacts.
 */
static int
check_compiler_parameterized_class_assignment(void) {
    static const char schema[] =
        "ParamClass DEFINITIONS ::= BEGIN\n"
        "PCLASS {Type, INTEGER:value, INTEGER:ValueSet} ::= CLASS {\n"
        "    &valueField1 Type,\n"
        "    &valueField2 INTEGER DEFAULT value,\n"
        "    &valueField3 INTEGER ({ValueSet}),\n"
        "    &ValueSetField INTEGER DEFAULT {ValueSet}\n"
        "} WITH SYNTAX {\n"
        "    &valueField1, &valueField2, &valueField3, &ValueSetField\n"
        "}\n"
        "SCLASS ::= PCLASS {REAL, 111, {1 | 2 | 3}}\n"
        "END\n";
    char skeleton_path[1024];

    if(skeletons_dir(skeleton_path, sizeof(skeleton_path)) != 0) {
        fprintf(stderr, "FAIL: cannot locate skeletons directory: %s\n",
                strerror(errno));
        return 1;
    }
    if(run_compiler_mode(0, A1C_PRINT_COMPILED, schema,
                         "param-class.asn1", skeleton_path, 0, NULL) != 0)
        return 1;
    printf("PASS: parameterized object class assignment compiles without "
           "runtime artifacts\n");
    return 0;
}

/*
 * Helper: a cyclic chain of un-fixed parsed references must return -1 and
 * report its cycle through the callback without writing stderr.
 */
static int
check_helper_cyclic_reference(void) {
    static const char schema[] =
        "CycleClass DEFINITIONS ::= BEGIN\n"
        "A ::= B\n"
        "B ::= A\n"
        "END\n";
    static const char expected[] =
        "Circular defined object class reference";
    asn1p_t *asn;
    asn1p_module_t *mod;
    asn1p_expr_t *a = NULL;
    arg_t arg;
    capture_t cap;
    char err[STDERR_MAX];
    int saved_err;
    FILE *tmp_err;
    int ret;
    int found = 0;

    asn = asn1p_parse_buffer(schema, -1, "cycle.asn1", 1, A1P_NOFLAGS);
    if(asn == NULL) {
        fprintf(stderr, "FAIL: cannot parse the cyclic class schema\n");
        return 1;
    }
    mod = TQ_FIRST(&asn->modules);
    if(mod == NULL) {
        fprintf(stderr, "FAIL: cyclic schema has no module\n");
        asn1p_delete(asn);
        return 1;
    }
    {
        asn1p_expr_t *expr;
        TQ_FOR(expr, &mod->members, next) {
            if(expr->Identifier && strcmp(expr->Identifier, "A") == 0) {
                a = expr;
                break;
            }
        }
    }
    if(a == NULL) {
        fprintf(stderr, "FAIL: cyclic schema has no expression A\n");
        asn1p_delete(asn);
        return 1;
    }

    memset(&arg, 0, sizeof(arg));
    memset(&cap, 0, sizeof(cap));
    arg.asn = asn;
    arg.expr = a;
    arg.diag_cb = capture_cb;
    arg.diag_key = &cap;
    err[0] = '\0';
    if(capture_start(stderr, &saved_err, &tmp_err) != 0) {
        fprintf(stderr, "FAIL: cannot capture cyclic helper stderr: %s\n",
                strerror(errno));
        asn1p_delete(asn);
        return 1;
    }
    ret = asn1c_expression_is_defined_object_class_reference(&arg, a);
    if(capture_stop(stderr, saved_err, tmp_err, err, sizeof(err)) != 0) {
        int capture_errno = errno;
        asn1p_delete(asn);
        fprintf(stderr, "FAIL: cannot restore cyclic helper stderr: %s\n",
                strerror(capture_errno));
        return 1;
    }
    asn1p_delete(asn);
    if(cap.overflow) {
        fprintf(stderr,
                "FAIL: cyclic helper diagnostic capture overflowed\n");
        return 1;
    }
    if(ret >= 0) {
        fprintf(stderr,
                "FAIL: cyclic object class reference helper returned %d\n",
                ret);
        return 1;
    }
    if(err[0] != '\0') {
        fprintf(stderr, "FAIL: cyclic helper printed raw stderr: %s\n", err);
        return 1;
    }
    for(int r = 0; r < cap.count; r++) {
        if(cap.rec[r].severity == ASN1C_DIAG_ERROR
           && cap.rec[r].message
           && strstr(cap.rec[r].message, expected) != NULL) {
            found = 1;
            break;
        }
    }
    if(!found) {
        fprintf(stderr, "FAIL: cyclic helper reported no structured error\n");
        return 1;
    }
    printf("PASS: cyclic object class reference helper reports cleanly\n");
    return 0;
}

int
main(void) {
    int failures = 0;

    failures += check_compiler_defined_object_class_depth();
    failures += check_compiler_parameterized_class_assignment();
    failures += check_helper_cyclic_reference();
    if(failures) {
        fprintf(stderr, "FAILED: %d check(s)\n", failures);
        return 1;
    }
    printf("All defined object class reference checks passed\n");
    return 0;
}
