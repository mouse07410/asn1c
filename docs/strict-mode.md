# Standards policy: `--strict-mode`

`asn1c --strict-mode schema.asn1` selects additional standards checks for
every selected codec. Add `--rust` to select the Rust backend. Regenerate
and rebuild the generated library when changing generation options.

## PER string SIZE

X.691 (02/2021) §10.3 defines PER visibility as a property of a constraint
for encoding and decoding. A constraint still restricts the ASN.1 abstract
value when the codec derives its wire layout without that constraint. For
example, X.680 §51.5.4 measures a character string's ASN.1 `SIZE` in
characters. The generated C `asn_check_constraints()` callback can check that
size, and `--strict-mode` also invokes validation at public codec boundaries.
[X.691 §10.3](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.691-202102-I%21%21PDF-E&lang=e&type=items#page=15)
[X.680 §51.5](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=104)

X.691 §§10.3.7 and 30.1 exclude `UTF8String` and the other restricted string
types without a known multiplier from PER constraint visibility. The
general rule in §10.3.9 for `SIZE` is subject to §10.3.7. Under §§30.6–30.6.3,
even fixed or extensible `SIZE` subtypes use an unconstrained octet count
followed by the base-encoded octets, with APER octet alignment and no SIZE
extension bit. For `UTF8String`, the base octets are UTF-8, as specified in
X.690 §8.23.10. The `SIZE` constraint on a known-multiplier string such as
`IA5String` can still determine its PER length and extensibility.
[X.691 §30](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.691-202102-I%21%21PDF-E&lang=e&type=items#page=33)
[X.690 §8.23.10](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=26)

For the single field `s UTF8String (SIZE(1..24))` in issue #636, `"ACME"`
encodes as `04 41 43 4D 45` in both UPER and APER. A single `é` in
`UTF8String (SIZE(1))` encodes as `02 C3 A9`. The determinant counts two
octets even though the abstract value contains one character.
[Issue #636](https://github.com/mouse07410/asn1c/issues/636)

This is the default for generated C UPER and APER. Use
`-flegacy-per-string-size` for peers that depend on the v1.5.3 generic
restricted-string SIZE fallback introduced in PR #494, including deployments
that use the reported NGAP layout. Peers need matching generation settings.
Regenerate and rebuild the entire C library when changing the option. Either
wire layout is selected at generation time, and decoding uses the selected
layout. The compatibility option is C-only and conflicts with `--strict-mode`.
Rust currently rejects restricted character strings in PER generation.
[PR #491](https://github.com/mouse07410/asn1c/pull/491)
[PR #494](https://github.com/mouse07410/asn1c/pull/494)

UTF8String random-fill checks generated values with the abstract constraint
callbacks. If the initial random length fails and PER provides no length
bounds, it tries character counts up to 512 within the caller's size budget.
Random-fill is best effort and can report failure for values outside that
search or for alphabets the sampler cannot satisfy. Codec support for valid
values is independent of that search.

## Design and standards

The compiler stores one target-independent `A1C_STRICT_MODE` flag. C projects
persist `ASN_STRICT_MODE` in `asn_config.h`; Rust projects enable the vendored
runtime's Cargo `strict-mode` feature. Library dispatch rejects the same policy
compiler-flag conflicts as the CLI; the CLI also forbids the fixer-only
nonstandard SIZE applicability switch. Per-codec options select availability, independently of
this policy. No process-wide mutable runtime mode or new codec-context ABI is
introduced. Constraint validation reuses the existing thread-local syntax and
nested-CONTAINING depth limit; decoded-value validation additionally records a
scoped context so decoder-produced unknown extensions remain distinguishable
from application values that lack a selected CHOICE alternative.

* X.691 11.1 requires zero filler for complete PER encodings and octet
  alignment. Strict C complete decoders reject nonzero final filler; APER also
  rejects nonzero alignment filler. The raw bit-stream decoder retains its
  caller-specified framing contract.
* [X.680 (2021), clause 41](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items)
  defines restricted string types. Strict C subtype callbacks preserve base
  repertoire/alignment checks before SIZE/FROM checks. Strict UTF8String uses
  one-to-four-octet Unicode scalar encodings, excluding surrogates and values
  beyond U+10FFFF, consistent with the ISO/IEC 10646 transformation described
  in [RFC 3629, section 3](https://www.rfc-editor.org/rfc/rfc3629.html#section-3).
* [X.690 (2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en)
  distinguishes BER from DER/CER. BER remains BER: legal BER representation
  alternatives are accepted. Strict C `asn_decode(..., ATS_DER, ...)` compares
  the decoded prefix with DER re-encoding; CER keeps its existing canonical
  validator. Strict mode does not rename BER as DER or turn basic OER/PER/XER
  into canonical variants.
* [X.693 (2021), OCTET STRING and collection rules](https://www.itu.int/rec/T-REC-X.693-202102-I/en):
  strict C rejects the nonstandard `H'...'` OCTET STRING wrapper, implicit
  Base64 guessing, BIT STRING quote/hex guessing, debug `SEQUENCE-OF`/`SET-OF` wrappers, arbitrary collection
  text, and mismatched collection closing tags. Explicit schema BASE64
  instructions continue to select their dedicated decoder. Schema-derived
  wrappers and normal streaming XER remain supported.

Wire encodings for `T ::= SEQUENCE { s UTF8String (SIZE(0..32)) }` with
`s = "ab"`:

| UPER profile | Octets | Meaningful bits |
| --- | --- | --- |
| `-flegacy-per-string-size` | `09 85 88` | 22 |
| Default | `02 61 62` | 24 |
| `--strict-mode` | `02 61 62` | 24 |

The compatibility determinant uses six bits because `SIZE(0..32)` allows
33 possible lengths. The two ASCII octets bring the encoding to 22 bits
before final padding.

## Codec and target coverage

| Format | C strict policy | Rust strict policy within the supported subset |
| --- | --- | --- |
| BER/DER/CER | Validate root constraints before encoding and after successful decode; exact DER verification through `ATS_DER`; existing CER canonical verification | Existing schema bounds and CER canonical checks; feature validates restricted-string content on BER input and DER output, including record fields; scalar UTF-8 |
| UPER/APER | Standards NKM metadata, root constraints, zero complete-encoding filler; APER alignment filler | Existing mandatory bounds and framing checks; unsupported NKM string schemas still fail before crate publication |
| OER | Root constraints; existing OER visibility rules | Existing mandatory supported-schema bounds and framing checks |
| XER | Root constraints; standard default OCTET STRING syntax; schema-derived collection wrappers | Existing field bounds and XML character checks for supported flat record encoding; no generated XER decoder |
| JER | Root constraints in addition to existing JSON grammar checks | Existing mandatory supported-schema bounds and JSON grammar checks |
| CBOR | Root constraints in addition to existing CBOR framing checks | Existing mandatory supported-schema bounds and framing checks |

`--strict-mode` conflicts with `-fno-constraints`, `-fbless-SIZE`,
`-ftolerant-utc-time`, and `-flegacy-per-string-size` in
either argument order and for either target. Duplicate strict switches and
spellings with values are errors. `--` and operands of short options retain
their usual interpretation. C compilation also rejects a runtime configured
with both `ASN_STRICT_MODE` and `ASN_ENABLE_TOLERANT_UTCTIME`.

Strict native ENUMERATED validation checks the full stored `long`, avoiding
C enum-width truncation. Unknown extensions permitted by the selected encoding and extensible schema
remain permitted, including existing skipped-CHOICE and ENUMERATED markers.
`ASN_REJECT_UNKNOWN_EXTENSIONS` remains an independent application policy.
Applications must still inspect the markers described in the README.

## API contracts and limits

C enforcement covers the public root codec functions (`ber_decode`,
`der_encode` and its buffer variant, `cer_encode`/`cer_decode`, `oer_*`,
`uper_*`, `aper_*`, `xer_*`, `jer_*`, and `cbor_*`) and the generic
`asn_encode*`/`asn_decode` APIs. Direct calls to descriptor operations such as
`td->op->ber_decoder` are internal operations and bypass root validation.
For `-R` output or a separately built support library, configure every runtime
translation unit with `ASN_STRICT_MODE`; defining it in application code alone
cannot change an already-built runtime. Do not mix generated PER descriptors
from different profiles.

Ordinary streaming decoders validate only after `RC_OK`. They retain their
consumed units and storage ownership on a constraint failure; callers must
free/reset output as after other decode failures. Strict DER verification is
one-shot, like the existing CER validator: on `RC_WMORE` supply the complete
input again, not just the unconsumed suffix. Partial/error DER output is freed
or caller-owned storage reset and consumption is zero. Successful verification
consumes one PDU prefix, allowing concatenated PDUs. Encoders validate before
publishing callback output.

The profile targets identified compatibility allowances and existing
constraint callbacks. It is not a certification of every ASN.1 rule, adds no
unsupported Rust codec/type combinations, and cannot validate constraints or
character repertoires that the compiler/runtime does not implement. In
particular, the legacy ISO-2022-based string repertoires still have incomplete
semantic validators. Existing canonical-OER/PER/XER support limits also remain.
Opaque ANY/open-type bytes are not independently canonicalized by DER
re-encoding; applications must validate their selected contents. A comparison
against an encoder that preserves opaque bytes cannot certify those bytes.
Rust still exposes BER decoding and DER encoding, not a new DER decode API.
Cargo unifies dependency features: sharing this runtime with a strict crate
also enables its strict checks for other users of the same dependency.

## Security and validation

The security objective is to reduce inconsistent acceptance, value-validation
bypasses and profile ambiguity. Untrusted wire data is checked after bounded
codec parsing, never while a streaming value is incomplete. Existing codec
resource limits, allocation failures and nested-CONTAINING depth bounds remain
in force. DER comparison uses the consumed input length as its output-comparison
budget, without allocating another encoding. Unknown extensions are not treated
as malformed solely because the local schema predates them.

`check-strict-mode.sh` builds default, strict, and legacy SIZE C projects and checks
independent PER bytes, all format families, invalid values, streaming and
canonical distinctions, explicit XER BASE64, collection wrappers, extension
markers, subtype repertoire/alignment and deterministic short-input mutation.
`check-strict-mode-cli.sh` checks policy conflicts, extended SIZE rejection
and long-option parsing. `check-rust-strict-mode.sh` exercises supported scalar codecs in both profiles,
strict XER output, unsupported NKM rejection and exact pedantic/nursery Clippy.
Runtime tests cover feature-dependent character-string acceptance. These tests
are bounded regressions, not exhaustive fuzzing or a standards-conformance
proof. See [the validation record](strict-mode-validation.md) for the checks actually executed.
