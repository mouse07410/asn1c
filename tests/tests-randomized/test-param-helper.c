/*
 * Since working awk is not present on every supported platform
 * (notably Solaris), and nawk is not the same on Solaris and Linux,
 * this program is a replacement for it to extract test parameter from the.
 * string specified in the command line.
 */
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>

static void
usage(const char *progname) {
    fprintf(stderr, "Search PARAM=VALUE pattern in the given string\n");
    fprintf(stderr, "Usage: %s <parameter-name> <default-value> <string>\n",
            progname);
    fprintf(stderr, "       %s --strip-comments <string>\n", progname);
    fprintf(stderr, "       %s --mask-comments-and-strings <string>\n", progname);
    fprintf(stderr, "       %s --extract-pdus <string>\n", progname);
}

/*
 * Purpose: Find the end of an ASN.1 character string, honoring doubled quotes.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: p points to an opening quote. Returns: next byte or NULL if unterminated.
 * Exceptions: none. Responsible party: asn1c maintainers.
 * History: shared by declaration and annotation scanning. Example: quoted_end("\"a\"\"b\"").
 */
static const char *
quoted_end(const char *p) {
    while ((p = strchr(p + 1, '"')) != NULL) {
        if (p[1] != '"') return p + 1;
        p++;
    }
    return NULL;
}

/*
 * Purpose: Bound the text of a dash comment.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: p points after the opening dashes. Returns: first closing dash, line break or NUL.
 * Exceptions: none. Responsible party: asn1c maintainers.
 * History: uses the lexer line boundaries. Example: dash_comment_end("note--T").
 */
static const char *
dash_comment_end(const char *p) {
    for (; *p && *p != '\r' && *p != '\n'; p++) {
        if (p[0] == '-' && p[1] == '-') break;
    }
    return p;
}

/*
 * Purpose: Skip a possibly nested block comment using the ASN.1 lexer delimiters.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: p points at the opening slash. Returns: next byte or the terminal NUL.
 * Exceptions: none. Responsible party: asn1c maintainers.
 * History: added for C-style comments. Example: block_comment_end(opening_slash).
 */
static const char *
block_comment_end(const char *p) {
    size_t depth = 1;  /* state variable: number of open block comments */
    for (p += 2; *p && depth;) {
        if (p[0] == '/' && p[1] == '*') {
            depth++;
            p += 2;
        } else if (p[0] == '*' && p[1] == '/') {
            depth--;
            p += 2;
        } else {
            p++;
        }
    }
    return p;
}

/*
 * Purpose: Emit source code with comments removed and optional string masking.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: text is NUL-terminated ASN.1, mask_quotes hides quoted contents when true.
 * Returns: nothing. Exceptions: none. Responsible party: asn1c maintainers.
 * History: preserve a token separator after each closed comment.
 * Example: print_code("T ::= INTEGER--comment--U ::= BOOLEAN", 1).
 */
static void
print_code(const char *text, int mask_quotes) {
    const char *p = text;
    while (*p) {
        if (*p == '"') {
            const char *end = quoted_end(p);
            if (!end) end = p + strlen(p);
            if (mask_quotes) fputs("\"\"", stdout);
            else fwrite(p, 1, (size_t)(end - p), stdout);
            p = end;
        } else if (p[0] == '-' && p[1] == '-') {
            p = dash_comment_end(p + 2);
            if (*p == '-') {
                p += 2;
                putchar(' ');
            }
        } else if (p[0] == '/' && p[1] == '*') {
            p = block_comment_end(p);
            putchar(' ');
        } else {
            putchar(*p++);
        }
    }
    putchar('\n');
}

/*
 * Purpose: Find a PDUS= annotation within one dash comment.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: begin and end delimit a valid span of one source string.
 * Returns: annotation value start, or NULL. Exceptions: none.
 * Responsible party: asn1c maintainers. History: restrict scanning to comments.
 * Example: find_pdu_value(begin, end) for the span " PDUS=T,U RMAX=128".
 */
static const char *
find_pdu_value(const char *begin, const char *end) {
    const char marker[] = "PDUS=";
    const size_t length = sizeof(marker) - 1;
    const char *p;
    for (p = begin; (size_t)(end - p) >= length; p++) {
        if (p != begin && !isspace((unsigned char)p[-1])) continue;
        if (memcmp(p, marker, length) == 0) return p + length;
    }
    return NULL;
}

/*
 * Purpose: Print the comma-separated names at the start of a bounded annotation value.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: value and end delimit the rest of a dash comment.
 * Returns: zero, or EX_DATAERR if there are no names. Exceptions: none.
 * Responsible party: asn1c maintainers. History: reject empty annotated lists.
 * Example: emit_pdu_names(value, end) for "T,U RMAX=16".
 */
static int
emit_pdu_names(const char *value, const char *end) {
    size_t length = strspn(value,
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-,");
    if (length > (size_t)(end - value)) length = (size_t)(end - value);
    if (strspn(value, ",") >= length) return EX_DATAERR;
    fwrite(value, 1, length, stdout);
    putchar('\n');
    return 0;
}

/*
 * Purpose: Print a bundle's expected names only from a dash comment.
 * Source: randomized test harness, PR #635. Version/date: 2026-12-10.
 * Inputs: text is NUL-terminated ASN.1. Returns: zero or EX_DATAERR for an empty list.
 * Exceptions: none. Responsible party: asn1c maintainers.
 * History: ignore quoted strings and block comments during annotation lookup.
 * Example: print_pdus("T ::= INTEGER -- PDUS=T").
 */
static int
print_pdus(const char *text) {
    const char *p = text;
    while (*p) {
        if (*p == '"') {
            p = quoted_end(p);
            if (!p) break;
        } else if (p[0] == '-' && p[1] == '-') {
            const char *end = dash_comment_end(p + 2);
            const char *value = find_pdu_value(p + 2, end);
            if (value) return emit_pdu_names(value, end);
            p = *end == '-' ? end + 2 : end;
        } else if (p[0] == '/' && p[1] == '*') {
            p = block_comment_end(p);
        } else {
            p++;
        }
    }
    return 0;
}

static const char *
search(const char *param, const char *haystack) {

    const char *p = strstr(haystack, param);
    if(p && p[strlen(param)] == '=') {
        const char *param_begin = &p[strlen(param) + 1];
        const char *param_end = param_begin;
        for(param_end = param_begin; param_end; param_end++) {
            switch(*param_end) {
            case '0' ... '9':
                continue;
            default:
                break;
            }
            break;
        }

        static char static_buf[64];

        if((param_end - param_begin) <= 0) {
            fprintf(stderr, "Parameter %s is malformed after '='\n", param);
            return NULL;
        }

        if((param_end - param_begin) >= (ssize_t)sizeof(static_buf)) {
            fprintf(stderr, "Parameter %s value exceeds buffer size %zu\n",
                    param, sizeof(static_buf));
            return NULL;
        }

        memcpy(static_buf, param_begin, param_end - param_begin);
        static_buf[param_end - param_begin] = '\0';
        return static_buf;
    } else if(p) {
        fprintf(stderr, "Parameter %s should contain '='\n", param);
        return NULL;
    }

    return NULL;
}

int
main(int ac, char **av) {
    if(ac == 3 && strcmp(av[1], "--strip-comments") == 0) {
        print_code(av[2], 0);
        return 0;
    }
    if(ac == 3 && strcmp(av[1], "--mask-comments-and-strings") == 0) {
        print_code(av[2], 1);
        return 0;
    }
    if(ac == 3 && strcmp(av[1], "--extract-pdus") == 0) {
        return print_pdus(av[2]);
    }

    if(ac != 4) {
        usage(av[0]);
        exit(EX_USAGE);
    }

    const char *value = search(av[1], av[3]);
    if(value) {
        printf("%s\n", value);
    } else {
        printf("%s\n", av[2]);
    }
}
