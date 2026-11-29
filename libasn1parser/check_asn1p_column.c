/*
 * Source columns in the parser (ASN1-0112).
 *
 * Invariant: the lexer records the 1-based start line and column of each
 * returned token. Tabs count as one character, only '\n' advances the line,
 * and columns saturate at INT_MAX. Flex rescans after REJECT and unput(); a
 * multiline quoted string is also assembled from multiple matches. These
 * mechanics must not shift the coordinates of the following token.
 *
 * Expressions keep the parser's historical reduce-time location semantics;
 * reductions that read lookahead can refer to that token. The simple schema
 * cases below reduce without lookahead and pin the source type locations.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "asn1parser.h"
#include "asn1p_list.h"
#include "asn1p_y.h"

/*
 * The lexer-level cases drive the scanner directly, because the quoted
 * string, the rejected keyword and the encoding-control re-scan are token
 * events that no expression reports.
 */
void *asn1p__scan_bytes(const char *, int);
void asn1p_restart(FILE *);
void asn1p_lexer_reset_position(void);
void asn1p_lexer_hack_push_encoding_control(void);
int asn1p_lex(void);
extern int asn1p_column;
extern int asn1p_lineno;
extern int asn1p_token_lineno;
int asn1p_lexer_at_eof(void);
extern int asn1p_lexer_types_year;
extern char *asn1p_text;

static int failures;

static void
fail(const char *what, const char *detail) {
	fprintf(stderr, "FAIL: %s%s%s\n", what, detail ? ": " : "",
		detail ? detail : "");
	failures++;
}

/*
 * A type token after six spaces of indentation: the BOOLEAN starts in
 * column 18 on line 2.  The second assignment and END exist so that the
 * module is complete.
 */
static const char indented_schema[] =
	"TestModule DEFINITIONS ::= BEGIN\n"
	"      Spaced ::= BOOLEAN\n"
	"Second ::= BOOLEAN\n"
	"END\n";

/*
 * The element type on its own line: BOOLEAN starts in column 1 of line 3.
 */
static const char next_line_schema[] =
	"TestModule DEFINITIONS ::= BEGIN\n"
	"Seq ::= SEQUENCE OF\n"
	"BOOLEAN\n"
	"END\n";

static asn1p_expr_t *
find_member(asn1p_t *tree, const char *name) {
	asn1p_module_t *mod;
	asn1p_expr_t *expr;

	TQ_FOR(mod, &tree->modules, mod_next) {
		TQ_FOR(expr, &mod->members, next) {
			if(expr->Identifier
			&& strcmp(expr->Identifier, name) == 0)
				return expr;
		}
	}
	return NULL;
}

/*
 * Check one expression's source location, then release the tree.
 */
static void
check_member(const char *schema, const char *name, int lineno, int column) {
	asn1p_t *tree;
	asn1p_expr_t *expr;

	tree = asn1p_parse_buffer(schema, -1, "<check_asn1p_column>", 1,
		A1P_NOFLAGS);
	if(tree == NULL) {
		fail(name, "schema did not parse");
		return;
	}
	expr = find_member(tree, name);
	if(expr == NULL) {
		fail(name, "expression not found");
	} else if(expr->_lineno != lineno) {
		char detail[128];
		snprintf(detail, sizeof(detail), "line %d, want %d",
			expr->_lineno, lineno);
		fail(name, detail);
	} else if(expr->_column != column) {
		char detail[128];
		snprintf(detail, sizeof(detail), "column %d, want %d",
			expr->_column, column);
		fail(name, detail);
	} else {
		printf("PASS: %s is at %d:%d\n", name, expr->_lineno,
			expr->_column);
	}
	asn1p_delete(tree);
}

/*
 * A type after leading spaces keeps its line and reports its start column.
 */
static void
check_indented_type(void) {
	check_member(indented_schema, "Spaced", 2, 18);
}

/*
 * The element type that starts the next line is column 1.
 */
static void
check_next_line_type(void) {
	asn1p_t *tree;
	asn1p_expr_t *expr;
	asn1p_expr_t *element;

	tree = asn1p_parse_buffer(next_line_schema, -1,
		"<check_asn1p_column>", 1, A1P_NOFLAGS);
	if(tree == NULL) {
		fail("next-line type", "schema did not parse");
		return;
	}
	expr = find_member(tree, "Seq");
	element = expr ? TQ_FIRST(&expr->members) : NULL;
	if(element == NULL) {
		fail("next-line type", "element type not found");
	} else if(element->_lineno != 3 || element->_column != 1) {
		char detail[128];
		snprintf(detail, sizeof(detail), "line %d column %d, want 3:1",
			element->_lineno, element->_column);
		fail("next-line type", detail);
	} else {
		printf("PASS: next-line element type is at %d:%d\n",
			element->_lineno, element->_column);
	}
	asn1p_delete(tree);
}

/*
 * Start a direct lexer session on a borrowed buffer, at line 1.
 */
static void
lex_start(const char *text, int push_encoding_control) {
	asn1p__scan_bytes(text, (int)strlen(text));
	asn1p_lineno = 1;
	asn1p_lexer_reset_position();
	if(push_encoding_control)
		asn1p_lexer_hack_push_encoding_control();
}

/*
 * Release the token value of the rules these cases exercise; the scanner
 * does not own the strings it returns.
 */
static void
lex_free_token(int token) {
	if(token == TOK_cstring)
		free(asn1p_lval.tv_opaque.buf);
	else if(token == TOK_typereference || token == TOK_identifier)
		free(asn1p_lval.tv_str);
}

/*
 * Expect one token with a given column.  name identifies the case in the
 * failure text; the token text is reported too.
 */
static void
expect_token(const char *name, int token, int expected_token,
	int expected_column) {
	char detail[256];

	if(token != expected_token) {
		snprintf(detail, sizeof(detail), "token %d, want %d (\"%s\")",
			token, expected_token, asn1p_text);
		fail(name, detail);
	} else if(asn1p_column != expected_column) {
		snprintf(detail, sizeof(detail), "column %d, want %d (\"%s\")",
			asn1p_column, expected_column, asn1p_text);
		fail(name, detail);
	} else {
		printf("PASS: %s: \"%s\" is at %d:%d\n", name, asn1p_text,
			asn1p_token_lineno, asn1p_column);
	}
	lex_free_token(token);
}

/*
 * The quoted-string token starts at the opening quote, not at the closing
 * one. For multiline strings the public token line is the opening line while
 * Flex's runtime line counter continues to reflect the closing line.
 */
static void
check_quoted_string(void) {
	int token;

	lex_start("  \"abc\"", 0);
	token = asn1p_lex();
	expect_token("quoted string", token, TOK_cstring, 3);
	asn1p_lex_destroy();

	lex_start("  \"ab\ncd\"", 0);
	token = asn1p_lex();
	expect_token("quoted string across a newline", token, TOK_cstring, 3);
	if(asn1p_lineno != 2 || asn1p_token_lineno != 1) {
		char detail[128];
		snprintf(detail, sizeof(detail),
			"runtime line %d, token start line %d; want 2 and 1",
			asn1p_lineno, asn1p_token_lineno);
		fail("quoted string across a newline", detail);
	}
	asn1p_lex_destroy();
}

/*
 * A keyword rejected by the year rules is re-matched as a typereference;
 * neither the returned column nor the following token's column may move.
 */
static void
check_reject(void) {
	int token;

	asn1p_lexer_types_year = 1990;
	lex_start("UTF8String Foo", 0);
	token = asn1p_lex();
	expect_token("rejected keyword", token, TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("token after a rejected keyword", token,
		TOK_typereference, 12);
	asn1p_lexer_types_year = 0;
	asn1p_lex_destroy();
}

/*
 * The ENCODING-CONTROL rule unputs its own text and rescans it in the
 * initial state; the token keeps its column and the next token starts right
 * after the 16 characters, not 16 columns further.
 */
static void
check_encoding_control(void) {
	int token;

	lex_start("  ENCODING-CONTROL Foo", 1);
	token = asn1p_lex();
	expect_token("encoding-control keyword", token,
		TOK_ENCODING_CONTROL, 3);
	token = asn1p_lex();
	expect_token("token after encoding-control", token,
		TOK_typereference, 20);
	asn1p_lex_destroy();
}

/*
 * A second parse in the same process starts at column 1 again; asn1de
 * parses several schemas without a new process. The two-token checks verify
 * that each new scanner session starts its coordinate cursor from the input.
 */
static void
check_repeated_parse(void) {
	int token;

	check_member(indented_schema, "Spaced", 2, 18);
	check_member(indented_schema, "Spaced", 2, 18);

	lex_start("Foo Bar", 0);
	token = asn1p_lex();
	expect_token("first scan, first token", token, TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("first scan, second token", token, TOK_typereference, 5);
	asn1p_lex_destroy();

	lex_start("Foo Bar", 0);
	token = asn1p_lex();
	expect_token("second scan, first token", token, TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("second scan, second token", token, TOK_typereference, 5);
	asn1p_lex_destroy();
}

/**
 * Purpose: Check coordinate reset when Flex restarts on the same FILE buffer.
 * Original source: asn1c parser column regression suite.
 * Version: 2026-11-28, PR #624.
 * Parameters: None.
 * Returns: Nothing; reports a failure through the suite's failure counter.
 * Exceptions: None; temporary-file creation failures are reported as checks.
 * Author: asn1c maintainers.
 * History: Replaces pointer-reuse assumptions with repeated-input coverage.
 * Example: Reads "Foo Bar", rewinds, then checks both token columns again.
 */
static void
check_reused_file_input(void) {
	FILE *fp;
	int token;

	fp = tmpfile();
	if(fp == NULL) {
		fail("reused file input", "cannot create a temporary file");
		return;
	}
	fputs("Foo Bar", fp);

	rewind(fp);
	asn1p_lineno = 1;
	asn1p_lexer_reset_position();
	asn1p_restart(fp);
	token = asn1p_lex();
	expect_token("reused file input, previous pass", token,
		TOK_typereference, 1);

	rewind(fp);
	asn1p_lineno = 1;
	asn1p_lexer_reset_position();
	asn1p_restart(fp);
	token = asn1p_lex();
	expect_token("reused file input, first token", token,
		TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("reused file input, second token", token,
		TOK_typereference, 5);

	asn1p_lex_destroy();
	fclose(fp);
}

/**
 * Purpose: Verify empty EOF diagnostics use the next scan position.
 * Original source: asn1c parser column regression suite.
 * Version: 2026-11-28, PR #624.
 * Parameters: None.
 * Returns: Nothing; reports a failure through the suite's failure counter.
 * Exceptions: None.
 * Author: asn1c maintainers.
 * History: Covers EOF after a newline and the lexer's EOF-state accessor.
 * Example: Scans " \n Foo" and expects EOF at line 2, column 5.
 */
static void
check_eof_location(void) {
	int token;

	lex_start(" \n Foo", 0);
	token = asn1p_lex();
	expect_token("token before EOF", token, TOK_typereference, 2);
	token = asn1p_lex();
	if(token != 0 || !asn1p_lexer_at_eof()
	|| asn1p_token_lineno != 2 || asn1p_column != 5) {
		char detail[128];
		snprintf(detail, sizeof(detail),
			"token %d, EOF %d at %d:%d; want EOF at 2:5",
			token, asn1p_lexer_at_eof(), asn1p_token_lineno,
			asn1p_column);
		fail("EOF location", detail);
	} else {
		printf("PASS: EOF is an empty token at 2:5\n");
	}
	asn1p_lex_destroy();
}

/**
 * Purpose: Verify source columns after Flex refills its input buffer.
 * Original source: asn1c parser column regression suite.
 * Version: 2026-11-28, PR #624.
 * Parameters: None.
 * Returns: Nothing; reports a failure through the suite's failure counter.
 * Exceptions: None; temporary-file failures are reported as failed checks.
 * Author: asn1c maintainers.
 * History: Exercises repeated short comment matches before two tokens.
 * Example: Scans multiple buffers of comments followed by "Foo Bar".
 */
static void
check_refilled_input(void) {
	static const char padding[] = "/* padding */";
	const int repeats = 3000;
	const int bytes = repeats * (int)(sizeof(padding) - 1);
	FILE *fp = tmpfile();
	int token;
	int i;

	if(fp == NULL) {
		fail("refilled input", "cannot create a temporary file");
		return;
	}
	for(i = 0; i < repeats; i++) {
		if(fputs(padding, fp) == EOF) {
			fail("refilled input", "cannot write temporary input");
			fclose(fp);
			return;
		}
	}
	if(fputs("Foo Bar", fp) == EOF) {
		fail("refilled input", "cannot write trailing tokens");
		fclose(fp);
		return;
	}
	rewind(fp);
	asn1p_lineno = 1;
	asn1p_lexer_reset_position();
	asn1p_restart(fp);
	token = asn1p_lex();
	expect_token("token after scanner refill", token,
		TOK_typereference, bytes + 1);
	token = asn1p_lex();
	expect_token("second token after scanner refill", token,
		TOK_typereference, bytes + 5);
	asn1p_lex_destroy();
	fclose(fp);
}

/*
 * A UTF-8 byte order mark is consumed before the first column and has no
 * visible width, so it must not shift line 1.  The schema-level checks below
 * only see lines after a newline, where the column resets anyway; the
 * lexer-level case pins the mark's effect on the first line, which no
 * expression can report.  The same schema without the mark is the control.
 */
static void
check_bom(void) {
	static const char bom_schema[] =
		"\xef\xbb\xbf"
		"TestModule DEFINITIONS ::= BEGIN\n"
		"      Spaced ::= BOOLEAN\n"
		"Second ::= BOOLEAN\n"
		"END\n";
	int token;

	lex_start("\xef\xbb\xbf" "Foo Bar", 0);
	token = asn1p_lex();		/* The mark itself, at the line start. */
	expect_token("BOM, mark", token, UTF8_BOM, 1);
	token = asn1p_lex();
	expect_token("BOM line 1, first token", token, TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("BOM line 1, second token", token, TOK_typereference, 5);
	asn1p_lex_destroy();

	lex_start("Foo \xef\xbb\xbf" "Bar", 0);
	token = asn1p_lex();
	expect_token("token before inline BOM", token,
		TOK_typereference, 1);
	token = asn1p_lex();
	expect_token("inline BOM", token, UTF8_BOM, 5);
	token = asn1p_lex();
	expect_token("token after inline BOM", token,
		TOK_typereference, 8);
	asn1p_lex_destroy();

	check_member(indented_schema, "Spaced", 2, 18);
	check_member(bom_schema, "Spaced", 2, 18);
	check_member(bom_schema, "Second", 3, 12);
}

/*
 * A synthesized node has no source location; asn1p_expr_new() keeps 0.
 */
static void
check_synthesized_expr(void) {
	asn1p_expr_t *expr = asn1p_expr_new(7, NULL);

	if(expr == NULL) {
		fail("synthesized expression", "allocation failed");
		return;
	}
	if(expr->_lineno != 7 || expr->_column != 0) {
		char detail[128];
		snprintf(detail, sizeof(detail), "line %d column %d, want 7:0",
			expr->_lineno, expr->_column);
		fail("synthesized expression", detail);
	} else {
		printf("PASS: synthesized expression keeps column 0\n");
	}
	asn1p_expr_free(expr);
}

int
main(void) {
	check_indented_type();
	check_next_line_type();
	check_quoted_string();
	check_reject();
	check_encoding_control();
	check_repeated_parse();
	check_reused_file_input();
	check_eof_location();
	check_refilled_input();
	check_bom();
	check_synthesized_expr();

	if(failures != 0) {
		fprintf(stderr, "%d column check(s) failed\n", failures);
		return 1;
	}
	printf("PASS: token columns are tracked and reported\n");
	return 0;
}
