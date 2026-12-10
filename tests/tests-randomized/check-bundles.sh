#!/bin/sh

#
# Create an ASN.1 source code project for each line in each of the
# bundles/*.txt files, compile and run that it can be encoded, decoded,
# and fuzzed (if fuzzing is available).
#

set -e

usage() {
    echo "Usage:"
    echo "  $0 -h"
    echo "  $0 [--dirty] -t \"<ASN.1 text defining type T, in string form>\""
    echo "  $0 [--dirty] bundles/<bundle-name.txt> [<line>]"
    echo "Where options are:"
    echo "  -h              Show this help screen"
    echo "  -e <syntax>     Verify a given encoding explicitly (default is ALL)"
    echo "  --asn1c <flag>  Add this flag to asn1c"
    echo "  --dirty         Reuse compile results from the previous run(s)"
    echo "  -t <ASN.1>      Run this particular typel"
    echo "Examples:"
    echo "  $0 -t UTF8String"
    echo "  $0 -t \"T ::= INTEGER (0..1)\""
    echo "  $0 bundles/01-INTEGER-bundle.txt 3"
    exit 1
}

RNDTEMP="${RNDTEMP:-.tmp.random}"

srcdir="${srcdir:-.}"
abs_top_srcdir="${abs_top_srcdir:-`pwd`/../../}"
abs_top_builddir="${abs_top_builddir:-`pwd`/../../}"
abs_builddir="${abs_builddir:-`pwd`}"
export abs_builddir
MAKE="${MAKE:-make}"
FUZZ_TIME="${FUZZ_TIME:-10}"
FUZZ_TARGETS="${FUZZ_TARGETS:-all}"
FUZZ_MAX_CORPUS_BYTES="${FUZZ_MAX_CORPUS_BYTES:-0}"
RANDOM_TEST_TIMEOUT="${RANDOM_TEST_TIMEOUT:-300}"
case "${RANDOM_TEST_TIMEOUT}" in
    ''|*[!0-9]*) echo "RANDOM_TEST_TIMEOUT must be a positive integer" >&2; exit 1 ;;
    *[1-9]*) ;;
    *) echo "RANDOM_TEST_TIMEOUT must be a positive integer" >&2; exit 1 ;;
esac
if [ "${#RANDOM_TEST_TIMEOUT}" -gt 5 ] || [ "$RANDOM_TEST_TIMEOUT" -gt 86400 ]; then
    echo "RANDOM_TEST_TIMEOUT must be at most 86400 seconds" >&2
    exit 1
fi

# Decide corpus generation before any cached result is used.
# Fuzzing requires seeds; ordinary checks can omit the unused filesystem work.
fuzz_enabled=0  # state variable: whether this run has a timed fuzzer consumer.
if echo "${LIBFUZZER_CFLAGS:-}" | grep -i "[a-z]" > /dev/null; then
    fuzz_enabled=1
fi
generate_corpus="${GENERATE_CORPUS:-auto}"  # state variable: requested/effective seed policy.
case "${generate_corpus}" in
    auto) generate_corpus="${fuzz_enabled}" ;;
    yes) generate_corpus=1 ;;
    no)
        if [ "${fuzz_enabled}" = 1 ]; then
            echo "GENERATE_CORPUS=no cannot be used with LibFuzzer" >&2
            exit 1
        fi
        generate_corpus=0
        ;;
    *) echo "GENERATE_CORPUS must be auto, yes, or no" >&2; exit 1 ;;
esac
# state variable: completed corpus/fuzz mode; ordinary results cannot satisfy it.
success_marker="all-tests-succeeded-corpus-${generate_corpus}-fuzz-${fuzz_enabled}"

#
# Bound AddressSanitizer's runtime memory footprint.
#
# The large randomized SEQUENCE OF / SET OF bundles (e.g. RMAX=70000 and
# unbounded SIZE(1..MAX) cases) build and round-trip very large values 100x
# across every encoding.  Under a stacked sanitizer build on a memory-limited
# CI runner this can exhaust host memory and trip the kernel OOM killer, which
# shows up as spurious "Killed: 9" SIGKILLs -- sometimes on unrelated commands
# such as mkdir or grep -- and fails otherwise-correct bundles (notably the
# SEQUENCE-OF and SET-OF ones, which are the heaviest).
#
# These options only tune the AddressSanitizer runtime; they do not change what
# the tests exercise, and they are silently ignored by non-instrumented
# binaries (so this is a no-op when ASan is disabled, e.g. -m32 builds):
#   quarantine_size_mb / malloc_context_size
#       cap the delayed-free quarantine and per-allocation stack depth, the two
#       largest sources of ASan bookkeeping memory under high allocation churn.
#   allocator_may_return_null + max_allocation_size_mb
#       turn a single runaway allocation into a handled NULL (the codec checks
#       its allocations) instead of a host-wide OOM that SIGKILLs the runner.
# Any detect_leaks setting passed in via ASAN_ENV_FLAGS is preserved.
#
ASAN_MEM_OPTS="quarantine_size_mb=64:malloc_context_size=5:allocator_may_return_null=1:max_allocation_size_mb=2048"
case "${ASAN_ENV_FLAGS}" in
    *quarantine_size_mb=*)
        # Already applied (e.g. re-entrant invocation); leave as-is.
        ;;
    *ASAN_OPTIONS=*)
        # Merge our bounds into the existing ASAN_OPTIONS value.
        ASAN_ENV_FLAGS=`echo "${ASAN_ENV_FLAGS}" \
            | sed -e "s#\(ASAN_OPTIONS=[^ ]*\)#\1:${ASAN_MEM_OPTS}#"`
        ;;
    *)
        ASAN_ENV_FLAGS="${ASAN_ENV_FLAGS} ASAN_OPTIONS=${ASAN_MEM_OPTS}"
        ;;
esac
export ASAN_ENV_FLAGS

FUZZ_ASAN_ENV_FLAGS="${ASAN_ENV_FLAGS}"
if [ "x${FUZZ_ASAN_OPTIONS:-}" != "x" ]; then
    case "${FUZZ_ASAN_OPTIONS}" in
        *quarantine_size_mb=*) ;;
        *) FUZZ_ASAN_OPTIONS="${FUZZ_ASAN_OPTIONS}:${ASAN_MEM_OPTS}" ;;
    esac

    case "${FUZZ_ASAN_ENV_FLAGS}" in
        *ASAN_OPTIONS=*)
            FUZZ_ASAN_ENV_FLAGS=`echo "${FUZZ_ASAN_ENV_FLAGS}" \
                | sed -e "s#ASAN_OPTIONS=[^ ]*#ASAN_OPTIONS=${FUZZ_ASAN_OPTIONS}#"`
            ;;
        *)
            FUZZ_ASAN_ENV_FLAGS="${FUZZ_ASAN_ENV_FLAGS} ASAN_OPTIONS=${FUZZ_ASAN_OPTIONS}"
            ;;
    esac
fi

tests_succeeded=0
tests_failed=0
stop_after_failed=1  # We stop after 3 failures.
need_clean_before_bundle=1  # Clean before testing a bundle file
need_clean_before_test=0    # Before each line in a bundle file
encodings=""    # Default is to verify all supported ASN.1 transfer syntaxes
parallelism=""  # State variable: empty inherits the parent's shared job budget.
asn1c_flags=""

make_clean_before_bundle() {
    if [ "${need_clean_before_bundle}" = "1" ] ; then
        (cd "${RNDTEMP}" && Make clean) || :
    fi
}

make_clean_before_test() {
    if [ "${need_clean_before_test}" = "1" ] ; then
        Make clean
    else
        # Low resolution file system mtime prevents rapid testing without
        # recompilation: consecutive cases in a bundle can write a new source
        # with the same whole-second timestamp as the previous object, and make
        # then keeps the stale object. Fast compile times come from reusing the
        # skeleton objects (their .c is a symlink and never regenerated), not
        # from reusing generated module objects.
        #
        # A case may declare several types (T, U, a shared Shared, ...), so
        # removing only T.o is not enough: the next line in the same bundle
        # regenerates U.c/Shared.c in this directory and would otherwise link
        # the previous line's descriptor into libasncodec.a. The names, and
        # therefore the -E assertion, stay the same, so the stale object is
        # silently invisible. Remove every generated module object and its .d,
        # keeping only objects whose source is a skeleton symlink.
        # pdu_collection.c is rewritten for every case as well.
        rm -f libasncodec.a pdu_collection.o pdu_collection.d || :
        for o in *.o; do
            [ -e "$o" ] || continue
            [ -L "${o%.o}.c" ] && continue
            rm -f "$o" "${o%.o}.d" || :
        done
    fi
}

# Get all the type-bearding lines in file and process them individually
verify_asn_types_in_file() {
    filename="$1"
    need_line="$2"
    test "x$filename" != "x" || usage

    make_clean_before_bundle

    echo "Open [$filename]"
    for mode in syntax full; do
      if [ "x${mode}" = "xsyntax" ]; then
        max_failures=1
      else
        max_failures="${stop_after_failed}"
      fi

      line=0
      while read asn; do
        line=`expr ${line} + 1`
        if strip_comments "$asn" | grep -vi "[A-Z]" > /dev/null; then
            # Ignore lines consisting of just comments.
            continue;
        fi
        if [ "x$need_line" != "x" ] && [ "$need_line" != "$line" ]; then
            # We need a different line.
            continue;
        fi
        verify_asn_type "$mode" "$asn" "in $filename $line"
        if [ "${tests_failed}" = "${max_failures}" ]; then
            echo "STOP after ${tests_failed} failures, OK ${tests_succeeded}"
            exit 1
        fi
      done < "$filename"
    done
}

verify_asn_type() {
    mode="$1"
    asn="$2"
    where="$3"
    shift 3
    test "x$asn" != "x" || usage

    if echo "$asn" | grep -v "::=" > /dev/null; then
        asn="T ::= $asn"
    fi
    echo "Testing [$asn] ${where}"

    # Extract every declared type name. Adjacent declarations on one line are
    # ordinary ASN.1 and are the supported multi-PDU form, so scan all of them.
    # Comments are stripped first, but PDUS= is read from the original line.
    names=`strip_comments "$asn" | tr '=' '\n' |
        sed -n -e 's/^[[:space:]]*\([A-Za-z][A-Za-z0-9_-]*\)[[:space:]]*::$/\1/p' \
               -e 's/.*[[:space:]]\([A-Za-z][A-Za-z0-9_-]*\)[[:space:]]*::$/\1/p'`
    if [ -z "${names}" ]; then
        echo "FAIL: cannot extract a type name from [$asn] ${where}" >&2
        tests_failed=`expr ${tests_failed} + 1`
        return 1
    fi

    # A line may assert which declared types are entry points: -- PDUS=T,U
    pdus=`printf '%s' "$asn" | sed -n 's/.*PDUS=\([A-Za-z0-9_,-]*\).*/\1/p'`
    if [ -n "${pdus}" ]; then
        for expected in `printf '%s' "${pdus}" | tr ',' ' '`; do
            found=0
            for name in ${names}; do
                if [ "${name}" = "${expected}" ]; then
                    found=1
                    break
                fi
            done
            if [ "${found}" != 1 ]; then
                echo "FAIL: PDUS=${expected} is not a declared type in [$asn] ${where}" >&2
                tests_failed=`expr ${tests_failed} + 1`
                return 1
            fi
        done
    fi

    mkdir -p ${RNDTEMP}

    if [ "x${mode}" = "xsyntax" ]; then
        if asn1c_invoke "${RNDTEMP}/test.asn1" "$asn" "$where" -P 2>&1 >/dev/null; then
            return 0
        else
            tests_failed=`expr ${tests_failed} + 1`
            echo "FAIL: ASN.1 ERROR ${where}"
            return 1
        fi
    fi

    if (set -e && cd "${RNDTEMP}" && compile_and_test "$asn" "${where}" "$names" "$pdus"); then
        echo "OK [$asn] ${where}"
        tests_succeeded=`expr ${tests_succeeded} + 1`
    else
        tests_failed=`expr ${tests_failed} + 1`
        echo "FAIL [$asn] ${where}"
    fi
}

# Purpose: Run generated-project make without overriding a shared jobserver.
# Source: asn1c randomized harness. Version/date: 2026-10-12.
# Inputs: arguments are make targets/options; parallelism is an optional -j limit.
# Returns: make's exit status. Exceptions: none; command failures are propagated.
# Responsible party: asn1c maintainers. History: inherited jobs replace default -j1.
# Example: Make fuzz; standalone callers may select './check-bundles.sh -j 8 ...'.
Make() {
    if [ -n "${parallelism}" ]; then
        ${MAKE} -j "${parallelism}" "$@" || return $?
    else
        ${MAKE} "$@" || return $?
    fi
}

# Purpose: Limit one generated driver's wall time, including a stuck codec call.
# Source: asn1c randomized harness. Version/date: 2026-10-25.
# Inputs: $1 is a positive timeout in seconds; $2 is the driver command text.
# Returns: driver status, or 124 after the deadline. Exceptions: none.
# Responsible party: asn1c maintainers. History: bound silent randomized runs.
# Example: run_bounded_driver 300 './random-test-driver -s 128 -c'.
run_bounded_driver() {
    driver_limit=$1
    driver_command=$2
    timeout_marker=".random-test-timeout-$$"
    rm -f "$timeout_marker"

    # exec keeps the background PID attached to the driver rather than a shell.
    (eval "exec env ${driver_command}") &
    driver_pid=$!
    (
        # A completed driver must cancel both the timer shell and its sleep.
        timer_child=
        trap 'kill "$timer_child" 2>/dev/null || :; wait "$timer_child" 2>/dev/null || :; exit 0' TERM INT
        sleep "$driver_limit" &
        timer_child=$!
        wait "$timer_child" || exit 0
        if kill -0 "$driver_pid" 2>/dev/null; then
            echo "Timed out after ${driver_limit}s: ${driver_command}" >&2
            : >"$timeout_marker"
            kill -TERM "$driver_pid" 2>/dev/null || :
            sleep 2
            kill -KILL "$driver_pid" 2>/dev/null || :
        fi
    ) &
    timer_pid=$!

    wait "$driver_pid" && driver_status=0 || driver_status=$?
    kill "$timer_pid" 2>/dev/null || :
    wait "$timer_pid" 2>/dev/null || :
    if [ -f "$timeout_marker" ]; then
        rm -f "$timeout_marker"
        return 124
    fi
    return "$driver_status"
}

get_param() {
    param="$1"
    default="$2"
    asn="$3"

    "${abs_builddir}/test-param-helper" "${param}" "${default}" "${asn}"
}

# Purpose: Remove ASN.1 comments while keeping quoted strings and code intact.
# Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
# Inputs: $1 is ASN.1 text, possibly with several declarations and comments.
# Returns: the text with "--" ... "--" comments dropped; a comment without a
# closing "--" runs to the end of the line. Exceptions: none; the helper is
# built by the suite. Responsible party: asn1c maintainers. History: the old
# "sed 's/--.*//'" dropped everything after a closed comment, hiding the
# declarations that followed it.
# Example: strip_comments 'T ::= INTEGER -- x -- U ::= UTF8String'.
strip_comments() {
    "${abs_builddir}/test-param-helper" --strip-comments "$1"
}

# Purpose: Compile one case, verify round trips/copies, and optionally create seeds/fuzz.
# Source: asn1c randomized harness. Version/date: 2026-12-07.
# Inputs: $1 is ASN.1 text; $2 is its diagnostic location; $3 is the space-
# or newline-separated list of declared type names; $4 is the optional
# comma-separated PDUS= expectation. Corpus/fuzzer policy and compiler
# settings come from the validated harness environment.
# Returns: zero on success; 1-5 on generation, compilation, codec, or fuzz failure.
# Exceptions: none; tool errors propagate. Runs in the temporary case directory.
# Responsible party: asn1c maintainers. History: corpus generation became opt-in
# for non-fuzz runs; multi-PDU selection and the PDUS= assertion were added.
# Example: compile_and_test 'T ::= BOOLEAN' 'Boolean case' T ''.
compile_and_test() {
    asn="$1"
    where="$2"
    names="$3"
    pdus="$4"

    # Candidate PDU selection comes before the mode flag so the corpus
    # producer and the fuzz consumer name the same PDUs.
    pdu_args=""
    for name in ${names}; do
        pdu_args="${pdu_args} -p ${name}"
    done
    if [ -n "${pdus}" ]; then
        pdu_args="${pdu_args} -E ${pdus}"
    fi

    if [ "x$CC" = "x" ]; then CCSTR=""; else CCSTR="CC=${CC} "; fi
    reproduce_make="cd \"${RNDTEMP}\" && ${CCSTR}CFLAGS=\"${CFLAGS}\" ${MAKE}"

    env > .test-environment
    set > .test-set

    make_clean_before_test

    asn_compile "$asn" "$where"
    if [ $? -ne 0 ]; then
        echo "Cannot compile ASN.1 $asn"
        return 1
    fi

    rm -f random-test-driver.o
    rm -f random-test-driver
    rm -f pdu_collection.o pdu_collection.d
    CFLAGS="${CFLAGS}" Make
    if [ $? -ne 0 ] ; then
        echo "Cannot compile C for $asn in ${RNDTEMP}"
        return 2
    fi

    # Maximum size of the random data
    rmax=`get_param RMAX 128 "$asn"`
    if [ "0${rmax}" -lt 1 ]; then rmax=128; fi

    # Very large values exercise length boundaries with fewer repetitions.
    # The default 100 iterations can multiply into hours across eight codecs.
    iterations=100
    if [ "$rmax" -ge 16384 ]; then iterations=8; fi

    echo "Checking random data encode-decode (${iterations} iterations, ${RANDOM_TEST_TIMEOUT}s limit)"
    round_trip_check_cmd="${ASAN_ENV_FLAGS} ./random-test-driver -s ${rmax} -n ${iterations} ${encodings}${pdu_args} -c"
    echo "(${reproduce_make} && ${round_trip_check_cmd})" > .test-reproduce
    if run_bounded_driver "$RANDOM_TEST_TIMEOUT" "$round_trip_check_cmd"; then
        echo "Random test OK"
    else
        { echo "RETRY:"; cat .test-reproduce ; }
        return 3
    fi

    echo "Checking random data copy (${iterations} iterations, ${RANDOM_TEST_TIMEOUT}s limit)"
    copy_check_cmd="${ASAN_ENV_FLAGS} ./random-test-driver -s ${rmax} -n ${iterations} ${encodings}${pdu_args} -y"
    echo "(${reproduce_make} && ${copy_check_cmd})" > .test-reproduce
    if run_bounded_driver "$RANDOM_TEST_TIMEOUT" "$copy_check_cmd"; then
        echo "Copy test OK"
    else
        { echo "RETRY:"; cat .test-reproduce ; }
        return 3
    fi

    # Preserve round-trip and copy coverage above, but avoid unused corpora.
    if [ "${generate_corpus}" = 0 ]; then
        echo "Skipping corpus generation (no fuzzer or explicit corpus check)"
        return 0
    fi

    echo "Generating new random data"
    rm -rf random-data
    cmd="${ASAN_ENV_FLAGS} UBSAN_OPTIONS=print_stacktrace=1"
    cmd="${cmd} ./random-test-driver -s ${rmax} -n ${iterations} ${encodings}${pdu_args} -g random-data"
    echo "(${reproduce_make} && ${cmd})" > .test-reproduce
    if run_bounded_driver "$RANDOM_TEST_TIMEOUT" "$cmd" ; then
        echo "Random data generated OK"
    else
        { echo "RETRY:"; cat .test-reproduce ; }
        return 4
    fi

    # Explicit local corpus checks exercise generation without timed fuzzing.
    if [ "${fuzz_enabled}" = 0 ]; then
        return 0
    fi

    # Do a LibFuzzer based testing
    fuzz_cmd="${FUZZ_ASAN_ENV_FLAGS} UBSAN_OPTIONS=print_stacktrace=1"
    fuzz_cmd="${fuzz_cmd} ./random-test-driver"
    fuzz_cmd="${fuzz_cmd} -timeout=3 -max_total_time=${FUZZ_TIME} -max_len=${rmax}"

    have_fuzz_targets=0
    if grep "^fuzz:" Makefile >/dev/null ; then
        echo "Fuzzer target already defined"
        have_fuzz_targets=1
    else
        case "${FUZZ_MAX_CORPUS_BYTES}" in
            ''|*[!0-9]*)
                echo "FUZZ_MAX_CORPUS_BYTES must be numeric"
                return 4
                ;;
        esac

        selected_corpora=""
        fuzz_data_dir="random-data"
        if [ "${FUZZ_MAX_CORPUS_BYTES}" != "0" ]; then
            fuzz_data_dir=".tmp.fuzz-data"
            rm -rf "${fuzz_data_dir}"
            mkdir -p "${fuzz_data_dir}"
        fi

        if [ "x${FUZZ_TARGETS}" = "x" ] || [ "x${FUZZ_TARGETS}" = "xall" ]; then
            for corpus in random-data/*; do
                test -d "$corpus" || continue
                selected_corpora="${selected_corpora} `basename "$corpus"`"
            done
        else
            selected_corpora="${FUZZ_TARGETS}"
        fi

        fuzz_targets=""
        for corpus_name in ${selected_corpora}; do
            test -d "random-data/${corpus_name}" || continue

            if [ "${FUZZ_MAX_CORPUS_BYTES}" != "0" ]; then
                copied=0
                mkdir -p "${fuzz_data_dir}/${corpus_name}"
                for seed in random-data/${corpus_name}/*; do
                    test -f "$seed" || continue
                    seed_size=`wc -c < "$seed" | tr -d '[:space:]'`
                    if [ "${seed_size}" -le "${FUZZ_MAX_CORPUS_BYTES}" ]; then
                        cp -p "$seed" "${fuzz_data_dir}/${corpus_name}/"
                        copied=`expr ${copied} + 1`
                    fi
                done
                if [ "${copied}" = "0" ]; then
                    echo "No ${corpus_name} fuzzer corpus files under ${FUZZ_MAX_CORPUS_BYTES} bytes, skipping"
                    continue
                fi
            fi

            if [ -d "${fuzz_data_dir}/${corpus_name}" ]; then
                fuzz_targets="${fuzz_targets} fuzz-${corpus_name}"
            fi
        done

        if [ "x${fuzz_targets}" = "x" ]; then
            echo "No requested fuzzer corpus found, skipping fuzzing"
        else
            echo "Fuzzer corpora:${fuzz_targets}"
            pdu_csv=""
            for name in ${names}; do
                if [ -z "${pdu_csv}" ]; then
                    pdu_csv="${name}"
                else
                    pdu_csv="${pdu_csv},${name}"
                fi
            done
            {
            echo "fuzz:${fuzz_targets}"
            echo "fuzz-%: ${fuzz_data_dir}/% random-test-driver"
            echo "	ASN1_DATA_DIR=\$< ASN1_PDU=\"${pdu_csv}\" ${fuzz_cmd} \$<"
            } >> Makefile
            have_fuzz_targets=1
        fi
    fi

    # If LIBFUZZER_CFLAGS are properly defined, do the fuzz test as well
    if echo "${LIBFUZZER_CFLAGS}" | grep -i "[a-z]" > /dev/null; then
        if [ "${have_fuzz_targets}" != "1" ]; then
            echo "No fuzzer corpus selected, skipping fuzzing"
            return 0
        fi

        echo "Recompiling for fuzzing..."
        rm -f random-test-driver.o
        rm -f random-test-driver
        reproduce_make="cd \"${RNDTEMP}\" && ${CCSTR}CFLAGS=\"${LIBFUZZER_CFLAGS} ${CFLAGS}\" ${MAKE}"
        echo "(${reproduce_make})" > .test-reproduce
        CFLAGS="${LIBFUZZER_CFLAGS} ${CFLAGS}" Make
        if [ $? -ne 0 ]; then
            echo "Recompile failed"
            return 4
        fi

        echo "Fuzzing will take a multiple of ${FUZZ_TIME} seconds..."
        echo "(${reproduce_make} fuzz)" > .test-reproduce
        CFLAGS="${LIBFUZZER_CFLAGS} ${CFLAGS}" Make fuzz
        if [ $? -ne 0 ]; then
            { echo "RETRY:"; cat .test-reproduce ; }
            return 5
        fi
    fi

    return 0
}

asn1c_invoke() {
    tmpfile="$1"
    asn="$2"
    where="$3"
    shift 3

    {
    echo "Test DEFINITIONS ::= BEGIN $asn"
    echo "-- ${where}"
    echo "END"
    } > ${tmpfile}
    echo "${abs_top_builddir}/asn1c/asn1c -S ${abs_top_srcdir}/skeletons"
    if "${abs_top_builddir}/asn1c/asn1c" -S "${abs_top_srcdir}/skeletons" \
        ${asn1c_flags} $@ ${tmpfile}
    then
        echo "ASN.1 compiled OK"
    else
        return 1
    fi
}

# Purpose: Write the PDU collection asn1c omits for a single "-pdu=Type".
# Source: multi-PDU randomized coverage. Version/date: 2026-12-09.
# Inputs: none; reads the -pdu=NAME[,NAME...] flag from asn1c_flags.
# Returns: zero after writing pdu_collection.c; non-zero when no usable
# -pdu= name was given. Exceptions: none; generation errors are returned.
# Responsible party: asn1c maintainers. History: with exactly one -pdu= type
# asn1c does not emit pdu_collection.c, but the driver now links it as a
# program source, so the harness supplies the same zero-terminated array.
# Example: --asn1c -pdu=T produces "&asn_DEF_T".
generate_pdu_collection() {
    pdu_spec=""
    for flag in ${asn1c_flags}; do
        case "${flag}" in
            -pdu=*) pdu_spec="${flag#-pdu=}" ;;
        esac
    done

    case "${pdu_spec}" in
        ""|all|auto)
            echo "asn1c did not generate pdu_collection.c" >&2
            return 1
            ;;
    esac

    {
        echo '#include <asn_application.h>'
        for name in `printf '%s' "${pdu_spec}" | tr ',' ' '`; do
            cname=`printf '%s' "${name}" | tr '-' '_'`
            echo "extern asn_TYPE_descriptor_t asn_DEF_${cname};"
        done
        printf 'asn_TYPE_descriptor_t *asn_pdu_collection[] = {'
        for name in `printf '%s' "${pdu_spec}" | tr ',' ' '`; do
            cname=`printf '%s' "${name}" | tr '-' '_'`
            printf ' &asn_DEF_%s,' "${cname}"
        done
        printf ' 0 };\n'
    } > pdu_collection.c
}

# Purpose: Generate the per-case ASN.1 project and its randomized-test Makefile.
# Original source: The asn1c randomized test driver.
# Version: 2026-12-07, multi-PDU driver with the generated PDU collection.
# Parameters:
#   $1 - ASN.1 declaration text, possibly declaring several types.
#   $2 - Human-readable bundle location used in generated diagnostics.
# Returns: Zero after generating the project; non-zero when generation or setup fails.
# Exceptions: None; filesystem and compiler failures are returned to the caller.
# Author: asn1c maintainers.
# History: Updated on 2026-07-17 to keep case-specific flags off shared codec objects.
#   Updated to compile pdu_collection.c as a program source instead of hard-coding T.
#   Updated 2026-12-09 to synthesize the collection that -pdu=Type omits.
# Example: asn_compile "T ::= INTEGER (0..10)" "in integer bundle line 1".
asn_compile() {
    asn="$1"
    where="$2"

    test ! -f Makefile.am   # Protection from accidental clobbering

    # Single-PDU mode does not rewrite the collection, so drop any stale copy
    # before asn1c runs and regenerate it below only when it is still absent.
    rm -f pdu_collection.c
    asn1c_invoke "test.asn1" "$asn" "$where" "-flink-skeletons"
    if [ $? != 0 ]; then
        return 1
    fi

    if [ ! -f pdu_collection.c ]; then
        generate_pdu_collection || return 1
    fi

    rm -f converter-example.c
    case "${srcdir}" in
        /*) random_driver="${srcdir}/random-test-driver.c" ;;
        *) random_driver="../${srcdir}/random-test-driver.c" ;;
    esac
    if [ ! -f "${random_driver}" ]; then
        echo "Cannot find ${random_driver}"
        return 1
    fi
    ln -sf "${random_driver}" random-test-driver.c || cp "${random_driver}" .
    {
    # Keep case-specific text out of shared codec compile commands so ccache
    # can reuse sanitizer-instrumented skeleton objects across bundle cases.
    echo "ASN_PROGRAM = random-test-driver"
    echo "ASN_PROGRAM_SRCS = random-test-driver.c pdu_collection.c"
    echo
    echo "include converter-example.mk"
    echo
    echo "${success_marker}: ${abs_top_builddir}/asn1c/asn1c \$(ASN_PROGRAM_SRCS) \\"
    echo "    \$(ASN_MODULE_SRCS) \$(ASN_MODULE_HDRS)"
    echo "	@rm -f \$@"
    echo "	@echo Previous try did not go correctly. To reproduce:"
    echo "	@cat .test-reproduce"
    echo "	@exit 1"
    echo
    } > Makefile
    echo "converter-example.mk -> Makefile"
}

# Make up to four different passes:
#  CFLAGS: | asn1c_flags:
#   -m64   | -fnative-types
#   -m32   | -fnative-types
#   -m64   | -fwide-types
#   -m32   | -fwide-types
# *) Of course, -m64 and -fnative-types are just implied.
# Purpose: Run a case/bundle callback in the existing compiler and word-size modes.
# Source: asn1c randomized harness. Version/date: 2026-10-12.
# Inputs: $1 is the callback function; remaining arguments are passed to it.
# Returns: callback failure status where propagated; final failure counters also
# determine the script status. Exceptions: none; tool failures are reported.
# Responsible party: asn1c maintainers. History: auto mode skips non-fuzz m32 corpora.
# Example: test_drive verify_asn_types_in_file bundles/00-NULL-bundle.txt.
test_drive() {
    func="$1"
    shift

    if [ "x${asn1c_flags}" = "x" ] ; then
        # Test for native types and wide types
        asn1c_flags=" " test_drive "${func}" "$@"
        asn1c_flags="-fnative-types" test_drive "${func}" "$@"
        return 0
    fi

    # Can't reuse object code.
    rm -rf ${RNDTEMP}

    echo "MODE: default"
    # Default (likely 64-bit) mode
    ${func} "$@"

    # 32-bit mode, if available
    if echo "${CFLAGS_M32}" | grep -i '[a-z]' > /dev/null ; then
        echo "MODE: 32-bit"

        # Can't reuse object code between modes.
        rm -rf ${RNDTEMP}

        # -m32 doesn't support fuzzing (no such library), so we remove fuzzer.
        # -m32 doesn't support leak sanitizing (it hangs), so we remove
        # ASAN_ENV_FLAGS which enable leak check in runtime.
        # The non-fuzz 32-bit pass only generates corpora when explicitly asked.
        corpus_m32=0  # state variable: effective seed policy for the 32-bit pass.
        if [ "${GENERATE_CORPUS:-auto}" = yes ]; then corpus_m32=1; fi
        CFLAGS="${CFLAGS} ${CFLAGS_M32}" CFLAGS_M32="" \
        LIBFUZZER_CFLAGS="" ASAN_ENV_FLAGS="" fuzz_enabled=0 \
        generate_corpus="${corpus_m32}" \
            ${func} "$@"
    fi
}

# The historical "<driver> -- <bundle>" form is detected from the argument
# text. ASN.1 text passed with -t may itself contain a " -- " comment, so a
# direct -t invocation must never be mistaken for that wrapper form.
wrapper_form=1
for arg in "$@"; do
    if [ "x${arg}" = "x-t" ]; then
        wrapper_form=0
        break
    fi
done
if [ "${wrapper_form}" = 1 ] && echo "$*" | grep ' -- ' > /dev/null; then
    TEST_DRIVER=`echo "$*"  | sed -e 's/ -- .*/ -- /g'`
    args=`echo "$*"  | sed -e 's/.* //g'`
    set "${args}"
else
    TEST_DRIVER=""
fi

# Command line parsing
while :; do
    case "$1" in
        -h) usage ;;
        --asn1c) asn1c_flags="${asn1c_flags} $2"; shift 2; continue ;;
        --bundle)
            shift

            # Look for the transcript in bundles/NN-*-bundle.log.
            set -x

            base=`basename "$1" | sed -e 's/.txt$//'`
            RNDTEMP=".tmp.${base}"

            if Make -C "${RNDTEMP}" "${success_marker}" >/dev/null 2>&1 ; then
                echo "Test succeeded before. Not rechecking."
                tests_succeeded=1
                break
            fi

            test_drive verify_asn_types_in_file "$@"

            touch "${RNDTEMP}/${success_marker}"

            break
            ;;
        --dirty)
            need_clean_before_bundle=0
            need_clean_before_test=0
            shift
            continue
            ;;
        -e) encodings="${encodings} -e $2"; shift 2; continue;;
        -j)
            case "${2:-}" in
                ''|*[!0-9]*) echo "-j requires a positive integer" >&2; exit 1 ;;
            esac
            case "$2" in
                *[1-9]*) ;;
                *) echo "-j requires a positive integer" >&2; exit 1 ;;
            esac
            parallelism="$2"; shift 2; continue;;
        -t)
            test_drive verify_asn_type "full" "$2" "(command line)" || exit 1 ;;
        "")
            for bundle in `ls -1 ${srcdir}/bundles/*.txt | sort -nr`; do
                test_drive verify_asn_types_in_file "$bundle"
            done
        ;;
        *)
            exec ${TEST_DRIVER} $0 --bundle "$@"
        ;;
    esac
    break
done

if [ "$tests_succeeded" != "0" ] && [ "$tests_failed" = "0" ]; then
    echo "OK $tests_succeeded tests"
else
    echo "FAILED $tests_failed tests, OK $tests_succeeded tests"
    exit 1
fi
