/*
 * A small diagnostic record shared by the core libraries.
 *
 * Contextual fixer messages and parser errors reported by yyerror() can
 * go to a keyed callback. Direct stderr writes, including scanner and
 * grammar-action messages and standalone constraint-range checks, remain
 * on stderr. A null callback selects default diagnostics.
 * Every pointer in a record is borrowed: it is valid only for the duration of
 * the callback, and a caller that needs to keep a string must copy it.
 *
 * Zero coordinates and NULL file/token indicate unavailable information.
 * Parser locations are token starts. Fixer expression locations are advisory
 * because the parser records them when reducing a production. Token text is
 * supplied by the parser only, with an empty string at end of input.
 */
#ifndef	ASN1C_DIAG_H
#define	ASN1C_DIAG_H

/*
 * Numeric values match the severity convention the fixer and the compiler
 * loggers already use: -1 debug, 0 warning, 1 error.
 */
typedef enum {
    ASN1C_DIAG_DEBUG = -1,
    ASN1C_DIAG_WARNING = 0,
    ASN1C_DIAG_ERROR = 1
} asn1c_diag_severity;

/* Location, severity, and display text for one diagnostic. */
typedef struct {
    asn1c_diag_severity severity; /* Debug, warning, or error */
    const char *file;     /* NULL when unknown; callback-scoped */
    int line;             /* 0 when unknown */
    int column;           /* 0 when unknown */
    const char *token;    /* NULL when unknown; callback-scoped */
    const char *message;  /* formatted message; callback-scoped */
} asn1c_diag_t;

typedef void (*asn1c_diag_cb)(void *key, const asn1c_diag_t *diag);

#endif	/* ASN1C_DIAG_H */
