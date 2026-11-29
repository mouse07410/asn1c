# Parser and fixer diagnostics

Javier (@mr-j0nes) identified the need for structured frontend diagnostics and
contributed the original implementations in
[PR #624](https://github.com/mouse07410/asn1c/pull/624) and
[PR #625](https://github.com/mouse07410/asn1c/pull/625).

## Library callbacks

Use `asn1p_parse_file_diag`, `asn1p_parse_buffer_diag`, or `asn1f_process_diag`
to receive diagnostics from one operation. Each callback receives an opaque key
provided by the caller and a pointer to an `asn1c_diag_t`. Copy any strings
needed after the callback returns. The return value of the operation remains
the way to check success and failure. Passing a null callback selects the
default stderr behavior.

```c
static void
write_diagnostic(void *key, const asn1c_diag_t *diag) {
    FILE *out = key;
    fprintf(out, "%s:%d:%d: %s\n", diag->file ? diag->file : "<input>",
            diag->line, diag->column, diag->message);
}

/* Call from the application and check the returned tree for NULL. */
asn1p_t *tree = asn1p_parse_file_diag(path, A1P_NOFLAGS, write_diagnostic, stderr);
```

The parser passes its `yyerror` messages to the callback. File input failures
and messages printed directly by the scanner or grammar actions still go to
stderr. The fixer passes diagnostics from its contextual logging path,
including tag resolution. Messages from standalone constraint-range routines
still go to stderr. Set `A1F_DEBUG` to receive the fixer's debug records.

## Source coordinates

Parser diagnostics use one-based token-start lines and columns. Columns count
bytes, including one byte for a tab. A line feed starts a new line, and a
UTF-8 byte order mark at the beginning of the input has zero width. A multiline
token reports its start, and end of input reports the next scan position with
empty token text. The diagnostic cursor saturates at `INT_MAX`. The token field
contains the scanner match. For a quoted string assembled across several scanner
rules, that text can be the closing quote alone.

Fixer diagnostics use any coordinates stored on the expression. These are
advisory because a grammar reduction can happen after the parser has already
read the next token. Synthesized expressions can have unknown coordinates,
represented by zero. The structured fixer returns failure when it reports an
error, including when its internal processing continues.

Serialize calls to each library. Both libraries use shared state. Callbacks
run synchronously and must return normally. Later fixer lookups use the
legacy logger because the structured callback and key belong to one call.
The command-line compiler uses its legacy fixer logger to preserve fatal
accounting through the code-generation stage.
