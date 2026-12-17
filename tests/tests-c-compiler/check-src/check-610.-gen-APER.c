/*
 * Regression test: the APER decoder of an extensible SEQUENCE skips every
 * extension addition that the grammar does not declare.
 *
 * SEQUENCE_skip_extension_overflow() stopped after the first unknown
 * addition that was present. The next one stayed in the input and was read
 * as whatever follows the SEQUENCE. Each vector below has two or more
 * unknown additions in a SEQUENCE that is followed by more data.
 *
 * The vectors are written by hand (X.691, ALIGNED variant):
 *   - the extension bit of the SEQUENCE, then its root members;
 *   - the bitmap length minus one as a normally small number (a 0 bit and
 *     six bits), the presence bits, padding to the octet;
 *   - one open type (a length octet and the contents) per bit that is set.
 * The contents of an unknown addition are opaque, so any octets will do.
 */
#undef	NDEBUG
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "Outer.h"
#include "KnownOuter.h"
#include "EntryList.h"

/*
 * Purpose: Decode a complete APER encoding and check that every octet is
 *          used, so that an addition left in the input cannot pass.
 * Original source: New regression coverage for SEQUENCE_decode_aper.
 * Version/date: 2026-12-16.
 * Parameters:
 *   td    Generated descriptor of the type under test.
 *   wire  The encoding.
 *   size  Number of octets in wire.
 * Returns: The decoded structure; assertions end the test on failure.
 * Exceptions: None.
 * Responsible party: asn1c maintainers.
 * History: Added with the fix that skips every unknown extension addition.
 * Example: Outer_t *o = decode_all(&asn_DEF_Outer, bytes, sizeof(bytes));
 */
static void *
decode_all(const asn_TYPE_descriptor_t *td, const uint8_t *wire,
		size_t size) {
	void *decoded = 0;
	asn_dec_rval_t rv;

	rv = aper_decode_complete(0, td, &decoded, wire, size);
	printf("%s: decode code %d, consumed %zu of %zu octets\n", td->name,
		(int)rv.code, rv.consumed, size);
	assert(rv.code == RC_OK);
	assert(rv.consumed == size);
	assert(decoded);
	return decoded;
}

/*
 * Purpose: Encode a structure and compare it with the expected octets.
 * Original source: New regression coverage for SEQUENCE_decode_aper.
 * Version/date: 2026-12-16.
 * Parameters:
 *   td        Generated descriptor of the type under test.
 *   sptr      The structure to encode.
 *   expected  The octets the encoder must write.
 *   size      Number of octets in expected.
 * Returns: Nothing; assertions end the test on failure.
 * Exceptions: None.
 * Responsible party: asn1c maintainers.
 * History: Added with the fix that skips every unknown extension addition.
 * Example: expect_encoding(&asn_DEF_Outer, o, plain, sizeof(plain));
 */
static void
expect_encoding(const asn_TYPE_descriptor_t *td, const void *sptr,
		const uint8_t *expected, size_t size) {
	uint8_t buf[32];
	asn_enc_rval_t er;

	er = aper_encode_to_buffer(td, 0, sptr, buf, sizeof(buf));
	assert(er.encoded > 0);
	assert((size_t)((er.encoded + 7) / 8) == size);
	assert(memcmp(buf, expected, size) == 0);
}

/* Outer { entry { id 5 }, after 7 }, with the additions of entry. */
static void
check_outer(const uint8_t *wire, size_t size) {
	/* What the encoder writes for the same values: entry has no addition. */
	static const uint8_t plain[] = { 0x00, 0x05, 0x07 };
	Outer_t *outer = decode_all(&asn_DEF_Outer, wire, size);

	assert(outer->entry.id == 5);
	assert(outer->after == 7);
	expect_encoding(&asn_DEF_Outer, outer, plain, sizeof(plain));
	ASN_STRUCT_FREE(asn_DEF_Outer, outer);
}

/* Two unknown additions, both present (bitmap 11). */
static const uint8_t two[] = {
    0x80, 0x05,       /* extension bit, id 5 */
    0x03, 0x80,       /* 0 000001 11, padding */
    0x01, 0xaa,       /* addition 1 */
    0x02, 0xbb, 0xcc, /* addition 2 */
    0x07              /* after */
};

/* Three unknown additions, the last one absent (bitmap 110). */
static const uint8_t trailing_absent[] = {
    0x80, 0x05,
    0x05, 0x80,       /* 0 000010 110, padding */
    0x01, 0xaa,
    0x01, 0xbb,
    0x07
};

/* Three unknown additions, all present (bitmap 111). */
static const uint8_t three[] = {
    0x80, 0x05,
    0x05, 0xc0,
    0x01, 0xaa,
    0x01, 0xbb,
    0x01, 0xcc,
    0x07
};

/* An extension bit with a zero-length addition bitmap is invalid. */
static const uint8_t zero_bitmap[] = { 0x80, 0x05, 0x80, 0x00 };

int
main(void) {
	/* One known addition (flag TRUE), then two unknown (bitmap 111). */
	static const uint8_t known_first[] = {
		0x80, 0x05,
		0x05, 0xc0,		/* 0 000010 111, padding */
		0x01, 0x80,		/* flag: BOOLEAN TRUE */
		0x01, 0xaa,
		0x02, 0xbb, 0xcc,
		0x07
	};
	static const uint8_t known_plain[] = {
		0x80, 0x05,
		0x01,			/* 0 000000 1 */
		0x01, 0x80,
		0x07
	};
	/* Two list items: item 1 has additions 1 and 3 (bitmap 101). */
	static const uint8_t list[] = {
		0x28,			/* count 2 in four bits, extension bit */
		0x05,			/* id 5 */
		0x05, 0x40,		/* 0 000010 101, padding */
		0x01, 0xaa,
		0x01, 0xbb,
		0x00, 0x06		/* item 2: no extension, id 6 */
	};
	static const uint8_t list_plain[] = { 0x20, 0x05, 0x00, 0x06 };
    KnownOuter_t *known;
    EntryList_t *entries;
    void *partial = 0;
    void *zero_partial = 0;
    asn_dec_rval_t rv;

    check_outer(two, sizeof(two));
    check_outer(trailing_absent, sizeof(trailing_absent));
    check_outer(three, sizeof(three));

    rv = aper_decode_complete(0, &asn_DEF_Entry, &zero_partial, zero_bitmap,
                              sizeof(zero_bitmap));
    if(zero_partial != 0) ASN_STRUCT_FREE(asn_DEF_Entry, zero_partial);
    assert(rv.code == RC_FAIL);

    /* Omit the second addition's last octet and the outer member. */
    rv = aper_decode_complete(0, &asn_DEF_Entry, &partial, two,
                              sizeof(two) - 2);
    if(partial != 0) ASN_STRUCT_FREE(asn_DEF_Entry, partial);
    assert(rv.code == RC_WMORE);

	known = decode_all(&asn_DEF_KnownOuter, known_first,
		sizeof(known_first));
	assert(known->entry.id == 5);
	assert(known->entry.flag && *known->entry.flag);
	assert(known->after == 7);
	expect_encoding(&asn_DEF_KnownOuter, known, known_plain,
		sizeof(known_plain));
	ASN_STRUCT_FREE(asn_DEF_KnownOuter, known);

	entries = decode_all(&asn_DEF_EntryList, list, sizeof(list));
	assert(entries->list.count == 2);
	assert(entries->list.array[0]->id == 5);
	assert(entries->list.array[1]->id == 6);
	expect_encoding(&asn_DEF_EntryList, entries, list_plain,
		sizeof(list_plain));
	ASN_STRUCT_FREE(asn_DEF_EntryList, entries);

	printf("OK\n");
	return 0;
}
