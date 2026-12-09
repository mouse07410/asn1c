/*
 * Regression guard for the XER null-chunk pointer arithmetic.
 *
 * An XER primitive body decoder can be handed an empty body: the parser sees
 * a self-closing element such as <INTEGER/> and forwards (NULL, 0) to the
 * type's body decoder through XER_GOT_EMPTY(). Several decoders then computed
 * "end of chunk = start + length" even though the start is NULL, which is
 * undefined behaviour: clang's UndefinedBehaviorSanitizer reports it as
 * "applying zero offset to null pointer".
 *
 * The decoded result does not change: an empty OCTET STRING is still a valid
 * empty value, an empty INTEGER is still a decoding error. Only the null
 * pointer arithmetic goes away.
 *
 * The suite builds the skeletons library with the sanitizer flags, so the
 * clang sanitizer job (and a local CC=clang build) makes this guard abort on
 * the pre-fix code and pass after the fix. gcc's UndefinedBehaviorSanitizer
 * does not flag null-plus-zero, so the default gcc suite cannot see it.
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef COMPAT_STDINT_H
#define COMPAT_STDINT_H

/* 1. Check if the compiler natively supports C99+ or provides <stdint.h> */
#if (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L) || \
    (defined(_MSC_VER) && _MSC_VER >= 1600) || \
    defined(__GNUC__) || defined(__clang__)

  #include <stdint.h>

/* 2. Fallback for toolchains with __int8 / __int16 / __int32 / __int64 intrinsics */
#elif defined(_MSC_VER) || defined(__INTEL_COMPILER) || defined(__BORLANDC__) || defined(__WATCOMC__)

  typedef signed __int8      int8_t;
  typedef unsigned __int8    uint8_t;
  typedef signed __int16     int16_t;
  typedef unsigned __int16   uint16_t;
  typedef signed __int32     int32_t;
  typedef unsigned __int32   uint32_t;
  typedef signed __int64     int64_t;
  typedef unsigned __int64   uint64_t;

  /* Pointer-sized integer types */
  #if defined(_WIN64) || defined(__x86_64__) || defined(__LP64__)
    typedef signed __int64   intptr_t;
    typedef unsigned __int64 uintptr_t;
  #else
    typedef signed __int32   intptr_t;
    typedef unsigned __int32 uintptr_t;
  #endif /* _WIN64 || __x86_64__ || __LP64__ */

  /* Standard limit macros */
  #ifndef INT8_MIN
    #define INT8_MIN   (-127i8 - 1)
    #define INT8_MAX   127i8
    #define UINT8_MAX  0xffui8
    #define INT16_MIN  (-32767i16 - 1)
    #define INT16_MAX  32767i16
    #define UINT16_MAX 0xffffui16
    #define INT32_MIN  (-2147483647i32 - 1)
    #define INT32_MAX  2147483647i32
    #define UINT32_MAX 0xffffffffui32
    #define INT64_MIN  (-9223372036854775807i64 - 1)
    #define INT64_MAX  9223372036854775807i64
    #define UINT64_MAX 0xffffffffffffffffui64
  #endif /* INT8_MIN */

/* 3. Fallback for generic C89 compilers using <limits.h> */
#else
  #include <limits.h>

  typedef signed char   int8_t;
  typedef unsigned char uint8_t;

  #if SHRT_MAX == 32767
    typedef signed short   int16_t;
    typedef unsigned short uint16_t;
  #endif

  #if INT_MAX == 2147483647
    typedef signed int   int32_t;
    typedef unsigned int uint32_t;
  #elif LONG_MAX == 2147483647L
    typedef signed long   int32_t;
    typedef unsigned long uint32_t;
  #endif /* INT_MAX */

  #if defined(LLONG_MAX) && LLONG_MAX == 9223372036854775807LL
    typedef signed long long   int64_t;
    typedef unsigned long long uint64_t;
  #endif /* LLONG_MAX */
#endif

#endif /* COMPAT_STDINT_H */

#include <asn_application.h>
#include <INTEGER.h>
#include <NativeInteger.h>
#include <BOOLEAN.h>
#include <OCTET_STRING.h>
#include <UTF8String.h>
#include <UniversalString.h>
#include <BMPString.h>
#include <VisibleString.h>
#include <IA5String.h>
#include <TeletexString.h>
#include <BIT_STRING.h>
#include <OBJECT_IDENTIFIER.h>
#include <RELATIVE-OID.h>
#include <NULL.h>
#include <UTCTime.h>
#include <GeneralizedTime.h>
#include <REAL.h>
#include <NativeReal.h>
#include <xer_decoder.h>

struct empty_case {
    const char *label;
    asn_TYPE_descriptor_t *td;
    const char *xml;
    enum asn_dec_rval_code_e expected;
};

/*
 * Decoding "<Tag/>" must yield a well-defined asn_dec_rval_t for every
 * primitive type: success where the empty value is valid (the octet/bit
 * strings and the string types keep their existing empty-value semantics),
 * failure where it is not (INTEGER-like types and UTCTime). GeneralizedTime
 * is pinned RC_OK: that decoder has no decode-time validation and accepts
 * the empty value.
 */
static const struct empty_case cases[] = {
    { "INTEGER",            &asn_DEF_INTEGER,            "<INTEGER/>", RC_FAIL },
    { "NativeInteger",      &asn_DEF_NativeInteger,      "<INTEGER/>", RC_FAIL },
    { "BOOLEAN",            &asn_DEF_BOOLEAN,            "<BOOLEAN/>", RC_FAIL },
    { "OCTET STRING",       &asn_DEF_OCTET_STRING,       "<OCTET_STRING/>", RC_OK },
    { "UTF8String",         &asn_DEF_UTF8String,         "<UTF8String/>", RC_OK },
    { "UniversalString",    &asn_DEF_UniversalString,    "<UniversalString/>", RC_OK },
    { "BMPString",          &asn_DEF_BMPString,          "<BMPString/>", RC_OK },
    { "VisibleString",      &asn_DEF_VisibleString,      "<VisibleString/>", RC_OK },
    { "IA5String",          &asn_DEF_IA5String,          "<IA5String/>", RC_OK },
    { "TeletexString",      &asn_DEF_TeletexString,      "<TeletexString/>", RC_OK },
    { "BIT STRING",         &asn_DEF_BIT_STRING,         "<BIT_STRING/>", RC_OK },
    { "OBJECT IDENTIFIER",  &asn_DEF_OBJECT_IDENTIFIER,  "<OBJECT_IDENTIFIER/>", RC_FAIL },
    { "RELATIVE-OID",       &asn_DEF_RELATIVE_OID,       "<RELATIVE_OID/>", RC_FAIL },
    { "NULL",               &asn_DEF_NULL,               "<NULL/>", RC_OK },
    { "UTCTime",            &asn_DEF_UTCTime,            "<UTCTime/>", RC_FAIL },
    { "GeneralizedTime",    &asn_DEF_GeneralizedTime,    "<GeneralizedTime/>", RC_OK },
};

/*
 * REAL and NativeReal are exercised through the decimal entry points
 * directly: asn_DEF_REAL's own xer decoder is the other, already-safe body
 * decoder (it returns early on !chunk_size), so a descriptor-table row would
 * not reach the fixed REAL__xer_decimal_body_decode site.
 */
struct decimal_case {
    const char *label;
    asn_TYPE_descriptor_t *td;
    xer_type_decoder_f *decoder;
};

static const struct decimal_case decimal_cases[] = {
    { "REAL", &asn_DEF_REAL, REAL_decode_xer_decimal },
    { "NativeReal", &asn_DEF_NativeReal, NativeReal_decode_xer_decimal },
};

static void
run_empty_case(const struct empty_case *c) {
    void *st = 0;
    asn_dec_rval_t rv;
    size_t in_len = strlen(c->xml);

    rv = xer_decode(0, c->td, &st, c->xml, in_len);

    printf("  %-18s %-20s -> code=%d consumed=%lu\n", c->label, c->xml,
           (int)rv.code, (unsigned long)rv.consumed);

    assert(rv.code == c->expected);
    assert(rv.consumed <= in_len);

    ASN_STRUCT_FREE(*c->td, st);
}

static void
run_decimal_case(const struct decimal_case *c) {
    void *st = 0;
    static const char xml[] = "<REAL/>";
    asn_dec_rval_t rv;

    rv = c->decoder(0, c->td, &st, c->td->xml_tag, xml, sizeof(xml) - 1);

    printf("  %-18s %-20s -> code=%d consumed=%lu\n", c->label, xml,
           (int)rv.code, (unsigned long)rv.consumed);

    assert(rv.code == RC_FAIL);
    assert(rv.consumed <= sizeof(xml) - 1);

    ASN_STRUCT_FREE(*c->td, st);
}

/* Positive control: the same INTEGER path must still decode a real value. */
static void
run_positive_control(void) {
    static const char xml[] = "<INTEGER>1</INTEGER>";
    INTEGER_t *st = 0;
    intmax_t value = 0;
    asn_dec_rval_t rv;

    rv = xer_decode(0, &asn_DEF_INTEGER, (void **)&st, xml, sizeof(xml) - 1);
    printf("  positive control  %s -> code=%d consumed=%lu\n", xml,
           (int)rv.code, (unsigned long)rv.consumed);

    assert(rv.code == RC_OK);
    assert(rv.consumed <= sizeof(xml) - 1);
    assert(st != 0);
    assert(asn_INTEGER2imax(st, &value) == 0);
    assert(value == 1);

    ASN_STRUCT_FREE(asn_DEF_INTEGER, st);
}

int
main(void) {
    size_t i;

    printf("XER empty-body primitive decoders\n");

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        run_empty_case(&cases[i]);

    for(i = 0; i < sizeof(decimal_cases) / sizeof(decimal_cases[0]); i++)
        run_decimal_case(&decimal_cases[i]);

    run_positive_control();

    printf("check-XER-empty-primitive: PASSED\n");
    return 0;
}
