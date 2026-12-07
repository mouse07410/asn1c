/*-
 * Copyright (c) 2004-2017 Lev Walkin <vlm@lionet.info>. All rights reserved.
 * Redistribution and modifications are permitted subject to BSD license.
 */
#include <asn_internal.h>
#include <stdlib.h>	/* for strtod(3) */
#include <errno.h>
#include <REAL.h>

#undef	INT_MAX
#define	INT_MAX	((int)(((unsigned int)-1) >> 1))

struct specialRealValue_s specialRealValue[] = {
#define SRV_SET(foo, val) { (char *)foo, sizeof(foo) - 1, val }
    SRV_SET("<NOT-A-NUMBER/>", 0),
    SRV_SET("<MINUS-INFINITY/>", -1),
    SRV_SET("<PLUS-INFINITY/>", 1),
#undef SRV_SET
};

#if defined(__clang__)
/*
 * isnan() is defined using generic selections and won't compile in
 * strict C89 mode because of too fancy system's standard library.
 * However, prior to C11 the math had a perfectly working isnan()
 * in the math library.
 * Disable generic selection warning so we can test C89 mode with newer libc.
 */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc11-extensions"
static int asn_isnan(double d) {
    return isnan(d);
}
static int asn_isfinite(double d) {
#ifdef isfinite
    return isfinite(d);  /* ISO C99 */
#else
    return finite(d);    /* Deprecated on Mac OS X 10.9 */
#endif
}
#pragma clang diagnostic pop
#else   /* !clang */
#define asn_isnan(v)    isnan(v)
#ifdef isfinite
#define asn_isfinite(d)   isfinite(d)  /* ISO C99 */
#else
#define asn_isfinite(d)   finite(d)    /* Deprecated on Mac OS X 10.9 */
#endif
#endif  /* clang */

/*
 * REAL basic type description.
 */
static const ber_tlv_tag_t asn_DEF_REAL_tags[] = {
    (ASN_TAG_CLASS_UNIVERSAL | (9 << 2))
};
asn_TYPE_operation_t asn_OP_REAL = {
    .kind = ASN_KIND_PRIMITIVE,
    ASN__PRIMITIVE_TYPE_free,
#if !defined(ASN_DISABLE_PRINT_SUPPORT)
    REAL_print,
#else
    0,
#endif  /* !defined(ASN_DISABLE_PRINT_SUPPORT) */
    REAL_compare,
    REAL_copy,
#if !defined(ASN_DISABLE_BER_SUPPORT)
    ber_decode_primitive,
    der_encode_primitive,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_BER_SUPPORT) */
#if !defined(ASN_DISABLE_XER_SUPPORT)
    REAL_decode_xer,
    REAL_encode_xer,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_XER_SUPPORT) */
#if !defined(ASN_DISABLE_JER_SUPPORT)
    REAL_decode_jer,
    REAL_encode_jer,
#else
	0,
    0,
#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */
#if !defined(ASN_DISABLE_OER_SUPPORT)
    REAL_decode_oer,
    REAL_encode_oer,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */
#if !defined(ASN_DISABLE_UPER_SUPPORT)
    REAL_decode_uper,
    REAL_encode_uper,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) */
#if !defined(ASN_DISABLE_APER_SUPPORT)
    REAL_decode_aper,
    REAL_encode_aper,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_APER_SUPPORT) */
#if !defined(ASN_DISABLE_RFILL_SUPPORT)
    REAL_random_fill,
#else
    0,
#endif  /* !defined(ASN_DISABLE_RFILL_SUPPORT) */
    0  /* Use generic outmost tag fetcher */,
#if !defined(ASN_DISABLE_CBOR_SUPPORT)
    REAL_decode_cbor,
    REAL_encode_cbor,
#else
    0,
    0,
#endif  /* !defined(ASN_DISABLE_CBOR_SUPPORT) */
};
asn_TYPE_descriptor_t asn_DEF_REAL = {
    "REAL",
    "REAL",
    &asn_OP_REAL,
    asn_DEF_REAL_tags,
    sizeof(asn_DEF_REAL_tags) / sizeof(asn_DEF_REAL_tags[0]),
    asn_DEF_REAL_tags,  /* Same as above */
    sizeof(asn_DEF_REAL_tags) / sizeof(asn_DEF_REAL_tags[0]),
    {
#if !defined(ASN_DISABLE_OER_SUPPORT)
        0,
#endif  /* !defined(ASN_DISABLE_OER_SUPPORT) */
#if !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT)
        0,
#endif  /* !defined(ASN_DISABLE_UPER_SUPPORT) || !defined(ASN_DISABLE_APER_SUPPORT) */
#if !defined(ASN_DISABLE_JER_SUPPORT)
        0,
#endif  /* !defined(ASN_DISABLE_JER_SUPPORT) */
        asn_generic_no_constraint
    },
    0, 0,  /* No members */
    0  /* No specifics */
};

ssize_t
REAL__dump(double d, int canonical, asn_app_consume_bytes_f *cb, void *app_key) {
	char local_buf[64];
	char *buf = local_buf;
	ssize_t buflen = sizeof(local_buf);
	ssize_t ret;

	/*
	 * Check whether it is a special value.
	 */
	/* fpclassify(3) is not portable yet */
	if(asn_isnan(d)) {
		buf = specialRealValue[SRV__NOT_A_NUMBER].string;
		buflen = specialRealValue[SRV__NOT_A_NUMBER].length;
		return (cb(buf, buflen, app_key) < 0) ? -1 : buflen;
	} else if(!asn_isfinite(d)) {
		if(copysign(1.0, d) < 0.0) {
			buf = specialRealValue[SRV__MINUS_INFINITY].string;
			buflen = specialRealValue[SRV__MINUS_INFINITY].length;
		} else {
			buf = specialRealValue[SRV__PLUS_INFINITY].string;
			buflen = specialRealValue[SRV__PLUS_INFINITY].length;
		}
		return (cb(buf, buflen, app_key) < 0) ? -1 : buflen;
	} else if(ilogb(d) <= -INT_MAX) {
		if(copysign(1.0, d) < 0.0) {
			buf = "-0";
			buflen = 2;
		} else {
			buf = "0";
			buflen = 1;
		}
		return (cb(buf, buflen, app_key) < 0) ? -1 : buflen;
	}

	/*
	 * Use the libc's double printing, hopefully they got it right.
	 */
	do {
        ret = snprintf(buf,
                       buflen,
                       canonical ? "%.17E" /* Precise */ : "%.15f" /* Pleasant*/,
                       d);
		if(ret < 0) {
			/* There are some old broken APIs. */
			buflen <<= 1;
			if(buflen > 4096) {
				/* Should be plenty. */
				if(buf != local_buf) FREEMEM(buf);
				return -1;
			}
		} else if(ret >= buflen) {
			buflen = ret + 1;
		} else {
			buflen = ret;
			break;
		}
		if(buf != local_buf) FREEMEM(buf);
		buf = (char *)MALLOC(buflen);
		if(!buf) return -1;
	} while(1);

	if(canonical) {
		/*
		 * Transform the "[-]d.dddE+-dd" output into "[-]d.dddE[-]d"
		 * Check that snprintf() constructed the output correctly.
		 */
		char *dot;
		char *end = buf + buflen;
		char *last_zero;
		char *first_zero_in_run;
        char *s;

        enum {
            LZSTATE_NOTHING,
            LZSTATE_ZEROES
        } lz_state = LZSTATE_NOTHING;

		dot = (buf[0] == 0x2d /* '-' */) ? (buf + 2) : (buf + 1);
		if(*dot >= 0x30) {
			if(buf != local_buf) FREEMEM(buf);
			errno = EINVAL;
			return -1;	/* Not a dot, really */
		}
		*dot = 0x2e;		/* Replace possible comma */

        for(first_zero_in_run = last_zero = s = dot + 2; s < end; s++) {
            switch(*s) {
            case 0x45: /* 'E' */
                if(lz_state == LZSTATE_ZEROES) last_zero = first_zero_in_run;
                break;
            case 0x30: /* '0' */
                if(lz_state == LZSTATE_NOTHING) first_zero_in_run = s;
                lz_state = LZSTATE_ZEROES;
                continue;
            default:
                lz_state = LZSTATE_NOTHING;
                continue;
            }
            break;
        }

		if(s == end) {
			if(buf != local_buf) FREEMEM(buf);
			errno = EINVAL;
			return -1;		/* No promised E */
		}

        assert(*s == 0x45);
        {
            int sign;
            char *E = s;
            char *expptr = ++E;

            s = expptr;

            if(*expptr == 0x2b /* '+' */) {
                /* Skip the "+" */
                buflen -= 1;
                sign = 0;
            } else {
                sign = 1;
                s++;
            }
            expptr++;
            if(expptr > end) {
                if(buf != local_buf) FREEMEM(buf);
                errno = EINVAL;
                return -1;
            }
            if(*expptr == 0x30) {
                buflen--;
                expptr++;
            }
            if(lz_state == LZSTATE_ZEROES) {
                *last_zero = 0x45;	/* E */
                buflen -= s - (last_zero + 1);
                s = last_zero + 1;
                if(sign) {
                    *s++ = 0x2d /* '-' */;
                    buflen++;
                }
            }
            for(; expptr <= end; s++, expptr++)
                *s = *expptr;
        }
	} else {
		/*
		 * Remove trailing zeros.
		 */
		char *end = buf + buflen;
		char *last_zero = end;
		int stoplooking = 0;
		char *z;
		for(z = end - 1; z > buf; z--) {
			switch(*z) {
			case 0x30:
				if(!stoplooking)
					last_zero = z;
				continue;
			case 0x31: case 0x32: case 0x33: case 0x34:
			case 0x35: case 0x36: case 0x37: case 0x38: case 0x39:
				stoplooking = 1;
				continue;
			default:	/* Catch dot and other separators */
				/*
				 * Replace possible comma (which may even
				 * be not a comma at all: locale-defined).
				 */
				*z = 0x2e;
				if(last_zero == z + 1) {	/* leave x.0 */
					last_zero++;
				}
				buflen = last_zero - buf;
				*last_zero = '\0';
				break;
			}
			break;
		}
	}

	ret = cb(buf, buflen, app_key);
	if(buf != local_buf) FREEMEM(buf);
	return (ret < 0) ? -1 : buflen;
}

int
REAL_compare(const asn_TYPE_descriptor_t *td, const void *aptr,
             const void *bptr) {
    const REAL_t *a = aptr;
    const REAL_t *b = bptr;

    (void)td;

    if(a && b) {
        double adbl, bdbl;
        int ra, rb;
        ra = asn_REAL2double(a, &adbl);
        rb = asn_REAL2double(b, &bdbl);
        if(ra == 0 && rb == 0) {
            if(asn_isnan(adbl)) {
                if(asn_isnan(bdbl)) {
                    return 0;
                } else {
                    return -1;
                }
            } else if(asn_isnan(bdbl)) {
                return 1;
            }
            /* Value comparison. */
            if(adbl < bdbl) {
                return -1;
            } else if(adbl > bdbl) {
                return 1;
            } else {
                return 0;
            }
        } else if(ra) {
            return -1;
        } else {
            return 1;
        }
    } else if(!a) {
        return -1;
    } else {
        return 1;
    }
}

int
REAL_copy(const asn_TYPE_descriptor_t *td, void **aptr,
          const void *bptr) {
    REAL_t *a = *aptr;
    const REAL_t *b = bptr;

    (void)td;

    if(!b) {
        if(a) {
            FREEMEM(a->buf);
            FREEMEM(a);
            *aptr = 0;
        }
        return 0;
    }

    if(!a) {
        a = *aptr = CALLOC(1, sizeof(*a));
        if(!a) return -1;
    }

    if(b->size) {
        uint8_t* buf = (uint8_t*)MALLOC(b->size);
        if(!buf) return -1;
        memcpy(buf, b->buf, b->size);

        FREEMEM(a->buf);
        a->buf = buf;
        a->size = b->size;
    }

    return 0;
}

/*
 * Purpose: Convert ISO 6093 decimal REAL contents to a double.
 * Source: asn1c REAL.c by Lev Walkin; extracted for issue #585.
 * Version: 2026-10-22. Responsible party: asn1c maintainers.
 * Inputs: st is a validated, nonempty REAL contents buffer; octv is its
 * first octet; dbl_value receives the converted value on success.
 * Returns: 0 on success, -1 on failure with errno set.
 * Exceptions: none; EINVAL for malformed contents, ERANGE for overflow,
 * or allocation errors from MALLOC.
 * History: 2026-10-22 separated decimal conversion from dispatch.
 * Example: REAL__decimal2double(st, 0x03, &value).
 */
static int
REAL__decimal2double(const REAL_t *st, unsigned int octv, double *dbl_value) {
    double d;
    char *source = 0;
    char *endptr;
    int used_malloc = 0;  /* state variable: source buffer ownership. */

    /* Only ISO 6093 NR1, NR2, and NR3 selectors are defined. */
    if(octv == 0 || (octv & 0x3C)) {
        errno = EINVAL;
        return -1;
    }

    /* The runtime contract supplies a trailing NUL. Normalize ISO 6093's
     * optional comma separator when strtod cannot consume the original. */
    if(st->buf[st->size] != '\0' || memchr(st->buf, ',', st->size)) {
        const uint8_t *p, *end;
        char *b;

        b = source = (char *)MALLOC(st->size + 1);
        if(!source) return -1;
        used_malloc = 1;

        /* Copy without the selector, normalize commas, and terminate. */
        for(p = st->buf + 1, end = st->buf + st->size; p < end; b++, p++)
            *b = (*p == ',') ? '.' : *p;
        *b = '\0';
    } else {
        source = (char *)&st->buf[1];
    }

    /* Require complete conversion and release any normalization buffer. */
    endptr = source;
    d = strtod(source, &endptr);
    if(*endptr != '\0') {
        if(used_malloc) FREEMEM(source);
        errno = EINVAL;
        return -1;
    }
    if(used_malloc) FREEMEM(source);

    /* Decimal overflow remains an error, preserving prior behavior. */
    if(asn_isfinite(d)) {
        *dbl_value = d;
        return 0;
    } else {
        errno = ERANGE;
        return -1;
    }
}

/*
 * Purpose: Convert binary REAL contents without consuming mantissa as exponent.
 * Source: asn1c REAL.c by Lev Walkin; extracted for issue #585.
 * Version: 2026-10-22. Responsible party: asn1c maintainers.
 * Inputs: st is a validated, nonempty REAL contents buffer; octv is its
 * first octet; dbl_value receives the converted value on success.
 * Returns: 0 on success, -1 on failure with errno set.
 * Exceptions: none; EINVAL for malformed contents; ERANGE for unsupported range.
 * History: 2026-10-22 use actual exponent byte counts and require mantissa.
 * Example: 83 01 00 01 converts to 1.0 (issue #585).
 */
static int
REAL__binary2double(const REAL_t *st, unsigned int octv, double *dbl_value) {
    double m = 0.0;  /* state variable: accumulated unsigned mantissa. */
    int32_t expval;  /* state variable: accumulated signed exponent. */
    size_t elen = (octv & 0x03) + 1;  /* Actual exponent octet count. */
    size_t offset = 1;  /* Offset of the first exponent octet. */
    int baseF;
    int scaleF = (octv & 0x0C) >> 2;
    const uint8_t *ptr;
    const uint8_t *end;

    /* Convert the encoded base to a multiplier for the binary exponent. */
    switch((octv & 0x30) >> 4) {
    case 0x00: baseF = 1; break;  /* Base 2. */
    case 0x01: baseF = 3; break;  /* Base 8. */
    case 0x02: baseF = 4; break;  /* Base 16. */
    default:
        errno = EINVAL;  /* Reserved base. */
        return -1;
    }

    /* Format 11 carries X itself, unlike the implicit lengths in 00..10.
     * Check the length octet before reading it, including one-octet inputs. */
    if(elen == 4) {
        if(st->size < 2) {
            errno = EINVAL;
            return -1;
        }
        elen = st->buf[1];
        offset = 2;
    }

    /* Require a nonempty exponent and at least one mantissa octet. Both
     * offset and elen are bounded by the format, so their sum cannot wrap. */
    if(elen == 0 || st->size <= offset + elen) {
        errno = EINVAL;
        return -1;
    }
    if(elen >= sizeof(expval)) {
        errno = ERANGE;  /* Preserve the existing three-octet exponent limit. */
        return -1;
    }

    /* Sign extend the first exponent octet, then accumulate exactly elen
     * octets. At most three octets keeps this and base scaling in int32_t. */
    ptr = st->buf + offset;
    end = ptr + elen;
    expval = (*ptr & 0x80) ? (int32_t)*ptr - 256 : *ptr;
    for(ptr++; ptr < end; ptr++)
        expval = expval * 256 + *ptr;

    /* All remaining octets belong to the unsigned mantissa (X.690 8.5.7.5).
     * Retain the existing sign, base, scaling, and finite-result behavior. */
    end = st->buf + st->size;
    for(; ptr < end; ptr++)
        m = ldexp(m, 8) + *ptr;
    m = ldexp(m, expval * baseF + scaleF);
    if(!asn_isfinite(m)) {
        errno = ERANGE;
        return -1;
    }
    *dbl_value = (octv & 0x40) ? -m : m;
    return 0;
}

/*
 * Purpose: Convert BER REAL contents to a native double.
 * Source: asn1c REAL.c by Lev Walkin, maintained by asn1c maintainers.
 * Version: 2026-10-22. Inputs: st supplies contents with the runtime's usual
 * trailing NUL for decimal encodings; dbl_value receives the result.
 * Returns: 0 on success, -1 with errno on invalid input or conversion failure.
 * Exceptions: none; EINVAL, ERANGE, or an allocation error via decimal parsing.
 * History: 2026-10-22 split conversion helpers for issue #585 and validate output.
 * Example: asn_REAL2double(&real, &value).
 */
int
asn_REAL2double(const REAL_t *st, double *dbl_value) {
    unsigned int octv;

    /* Validate the API arguments before dereferencing either pointer. */
    if(!st || !st->buf || !dbl_value) {
        errno = EINVAL;
        return -1;
    }
    if(st->size == 0) {
        *dbl_value = 0;
        return 0;
    }

    /* Dispatch by encoding family, preserving permissive special-value handling. */
    octv = st->buf[0];
    switch(octv & 0xC0) {
    case 0x40:
        switch(octv) {
        case 0x40: *dbl_value = INFINITY; return 0;
        case 0x41: *dbl_value = -INFINITY; return 0;
        case 0x42: *dbl_value = NAN; return 0;
        case 0x43: *dbl_value = -0.0; return 0;
        default: errno = EINVAL; return -1;
        }
    case 0x00:
        return REAL__decimal2double(st, octv, dbl_value);
    default:
        return REAL__binary2double(st, octv, dbl_value);
    }
}

/*
 * Assume IEEE 754 floating point: standard 64 bit double.
 * [1 bit sign]  [11 bits exponent]  [52 bits mantissa]
 */
int
asn_double2REAL(REAL_t *st, double dbl_value) {
	uint8_t buf[16];	/* More than enough for 8-byte dbl_value */
	/* Assertion guards: won't even compile, if unexpected double size */
	char assertion_buffer1[9 - sizeof(dbl_value)] CC_NOTUSED;
	char assertion_buffer2[sizeof(dbl_value) - 7] CC_NOTUSED;
	uint8_t *ptr = buf;
	uint64_t mantissa;	/* Odd integer mantissa */
	size_t mbytes;		/* Octets of the mantissa */
	unsigned int bmsign;	/* binary mask with sign */
	unsigned int buflen;
	int expval;

	if(!st) {
		errno = EINVAL;
		return -1;
	}

	/*
	 * ilogb(+-0) returns -INT_MAX or INT_MIN (platform-dependent)
	 * ilogb(+-inf) returns INT_MAX, logb(+-inf) returns +inf
	 * ilogb(NaN) returns INT_MIN or INT_MAX (platform-dependent)
	 */
	expval = ilogb(dbl_value);
	if(expval <= -INT_MAX	/* Also catches +-0 and maybe isnan() */
	|| expval == INT_MAX	/* catches isfin() and maybe isnan() */
	) {
		if(!st->buf || st->size < 2) {
			ptr = (uint8_t *)MALLOC(2);
			if(!ptr) return -1;
			if(st->buf) FREEMEM(st->buf);
			st->buf = ptr;
		}
		/* fpclassify(3) is not portable yet */
		if(asn_isnan(dbl_value)) {
			st->buf[0] = 0x42;	/* NaN */
			st->buf[1] = 0;
			st->size = 1;
		} else if(!asn_isfinite(dbl_value)) {
			if(copysign(1.0, dbl_value) < 0.0) {
				st->buf[0] = 0x41;	/* MINUS-INFINITY */
			} else {
				st->buf[0] = 0x40;	/* PLUS-INFINITY */
			}
			st->buf[1] = 0;
			st->size = 1;
		} else {
			if(copysign(1.0, dbl_value) >= 0.0) {
				/* no content octets: positive zero */
				st->buf[0] = 0;	/* JIC */
				st->size = 0;
			} else {
				/* Negative zero. #8.5.3, 8.5.9 */
				st->buf[0] = 0x43;
				st->buf[1] = 0;
				st->size = 1;
			}
		}
		return 0;
	}

	{
		/*
		 * |dbl_value| = m * 2^e with 0.5 <= m < 1, hence an exact integer
		 * mantissa of 53 bits; this also holds for subnormal values, which
		 * have no implicit leading 1 bit.
		 */
		int e;
		double m = frexp(fabs(dbl_value), &e);
		mantissa = (uint64_t)ldexp(m, 53);
		expval = e - 53;
		/* DER conformance: mantissa is odd, 11.3.1 */
		while(!(mantissa & 1)) {
			mantissa >>= 1;
			expval++;
		}
		bmsign = 0x80 | (signbit(dbl_value) ? 0x40 : 0);	/* binary mask & - */
	}

	if(expval < 0) {
		if((expval >> 7) == -1) {
			*ptr++ = bmsign | 0x00;
			*ptr++ = expval;
		} else if((expval >> 15) == -1) {
			*ptr++ = bmsign | 0x01;
			*ptr++ = expval >> 8;
			*ptr++ = expval;
		} else {
			*ptr++ = bmsign | 0x02;
			*ptr++ = expval >> 16;
			*ptr++ = expval >> 8;
			*ptr++ = expval;
		}
	} else if(expval <= 0x7f) {
		*ptr++ = bmsign | 0x00;
		*ptr++ = expval;
	} else if(expval <= 0x7fff) {
		*ptr++ = bmsign | 0x01;
		*ptr++ = expval >> 8;
		*ptr++ = expval;
	} else {
		assert(expval <= 0x7fffff);
		*ptr++ = bmsign | 0x02;
		*ptr++ = expval >> 16;
		*ptr++ = expval >> 8;
		*ptr++ = expval;
	}

	/* Mantissa in the minimum number of octets, 8.5.7.5 */
	for(mbytes = 1; mbytes < sizeof(mantissa) && (mantissa >> (8 * mbytes)); mbytes++)
		;
	for(; mbytes > 0; mbytes--)
		*ptr++ = (uint8_t)(mantissa >> (8 * (mbytes - 1)));
	buflen = ptr - buf;

	ptr = (uint8_t *)MALLOC(buflen + 1);
	if(!ptr) return -1;

	memcpy(ptr, buf, buflen);
	buf[buflen] = 0;	/* JIC */

	if(st->buf) FREEMEM(st->buf);
	st->buf = ptr;
	st->size = buflen;

	return 0;
}

int CC_ATTR_NO_SANITIZE("float-cast-overflow")
asn_double2float(double d, float *outcome) {
    float f = d;

    *outcome = f;

    if(asn_isfinite(d) == asn_isfinite(f)) {
        return 0;
    } else {
        return -1;
    }
}
