#!/bin/sh
# usage: scripts/build.sh <compiler> <output> [preset=<name>] [flags]
# env: HPWNR_BUILD=executable|static|shared, AR, MBEDTLS_DIR, ROOTS, FLAGS, LDGC, EXTRA_SRC, VERBOSE=1
[ $# -ge 2 ] || { echo "usage: scripts/build.sh <compiler> <output> [preset=<name>] [flags]" >&2; exit 2; }
CC=$1; OUT=$2; shift 2
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$DIR")
. "$DIR/options.sh"
case ${HPWNR_BUILD:-executable} in
	executable) ;;
	static) set -- -DHPWNR_EXPORT -DHPWNR_STATIC -Dmain=hpwnr_main "$@" ;;
	shared) set -- -DHPWNR_EXPORT -Dmain=hpwnr_main -fvisibility=hidden "$@" ;;
	*) echo "error: HPWNR_BUILD must be executable, static or shared" >&2; exit 2 ;;
esac
MB=${MBEDTLS_DIR:-$ROOT/third_party/mbedtls}
if command -v cygpath >/dev/null 2>&1; then MB=$(cygpath -u "$MB"); fi
command -v "${CC%% *}" >/dev/null 2>&1 || { echo "error: the compiler '${CC%% *}' was not found" >&2; exit 1; }
SRCS=$(sh "$DIR/sources.sh" "$CC" "preset=$HPWNR_PRESET" "$@") || exit 1
[ -n "$EXTRA_SRC" ] && SRCS=$(printf '%s\n%s\n' "$SRCS" "$EXTRA_SRC")   # one more file to compile, for tests
NSRC=$(printf '%s\n' "$SRCS" | grep -c .)
NMB=$(printf '%s\n' "$SRCS" | awk -v p="$MB/" 'index($0, p) == 1 { n++ } END { print n + 0 }')
if [ "$NMB" -gt 0 ]; then   # builds without mbedtls (converters only) need nothing downloaded
	MBEDTLS_DIR=$MB sh "$DIR/vendor.sh" || { echo "error: no Mbed TLS, the build stopped" >&2; exit 1; }
fi
export MBEDTLS_DIR=$MB
SW=$(printf '%s\n' "$@" | grep '^-DHPWNR_' | tr '\n' ' ')
# the defaults depend on the system, the preprocessor says which: ELF gets the hardening flags, Windows and macOS the ones they know
SYS=$(printf '#ifdef _WIN32\nwindows\n#elif defined(__APPLE__)\nmac\n#elif defined(__wasi__)\nwasi\n#elif defined(__EMSCRIPTEN__)\nwasm\n#elif defined(__ELF__)\nelf\n#endif\n' | $CC -E -x c - 2>/dev/null | grep -E '^(windows|mac|wasi|wasm|elf)$')
BASE="-Os -ffunction-sections -fdata-sections"
case $SYS in
	windows) DEFFL="$BASE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"; DEFLD="-Wl,--gc-sections -s" ;;
	mac) DEFFL="$BASE -fno-unwind-tables -fno-asynchronous-unwind-tables -fstack-protector-strong"; DEFLD="-Wl,-dead_strip -s" ;;
	wasi|wasm) DEFFL="$BASE"; DEFLD="-Wl,--gc-sections" ;;
	*) DEFFL="$BASE -fno-unwind-tables -fno-asynchronous-unwind-tables -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE"
		DEFLD="-Wl,--gc-sections -s -pie -Wl,-z,relro,-z,now" ;;
esac
if [ "${HPWNR_BUILD:-executable}" = shared ]; then
	case $SYS in
		mac) set -- -dynamiclib -fPIC "$@" ;;
		windows) set -- -shared "-Wl,--out-implib,$OUT.a" "$@" ;;
		*) set -- -shared -fPIC "$@" ;;
	esac
fi
case " $* " in *" -shared "*) DEFFL=$(echo "$DEFFL" | sed 's/ -fPIE//'); DEFLD=$(echo "$DEFLD" | sed 's/ -pie//') ;; esac   # a library is not a PIE program
TH=   # the bridge uses threads; Windows needs no flag for them
case $SRCS in *threads.c*) [ "$SYS" = windows ] || TH=-pthread ;; esac
SYSLIB= # Mbed TLS' certificate reader refers to inet_pton even without the TLS stack
case $SYS in
	windows) SYSLIB="-lws2_32 -ladvapi32 -lshell32 -lcrypt32" ;;
	elf) SYSLIB="-lm" ;; # Linux and Android keep ceil/floor in libm
esac
# the files and the include folders go into the arguments, one to a line, so that a path may hold spaces
if [ "$NMB" -gt 0 ]; then
	set -- "-I$MB/include" "-I$MB/library" \
		"-I$MB/tf-psa-crypto/include" "-I$MB/tf-psa-crypto/drivers/builtin/include" \
		"-I$MB/tf-psa-crypto/drivers/builtin/src" "-I$MB/tf-psa-crypto/core" \
		"-I$MB/tf-psa-crypto/dispatch" \
		"-I$MB/tf-psa-crypto/drivers/pqcp/include" \
		"-I$MB/tf-psa-crypto/platform" "-I$MB/tf-psa-crypto/utilities" "-I$MB/tf-psa-crypto/extras" "$@"
fi
set -- "-DHPWNR_CFG_PRESET=$HPWNR_PRESET_ID" "$@"
if [ "${HPWNR_BUILD:-executable}" = static ]; then
	# Static archives may be linked into PIE applications or shared libraries.
	DEFFL=$(echo "$DEFFL" | sed 's/ -fPIE//')
	[ "$SYS" = windows ] || DEFFL="$DEFFL -fPIC"
	# Compile separately: -static would still produce an executable, not an archive.
	AR=${AR:-ar}
	command -v "${AR%% *}" >/dev/null 2>&1 || { echo "error: archiver not found" >&2; exit 1; }
	TMP=$(mktemp -d) || exit 1
	trap 'rm -rf "$TMP"' EXIT HUP INT TERM
	printf '%s\n' "$SRCS" > "$TMP/sources"
	i=0
	echo "build: static $OUT, compiler $CC, $NSRC source files"
	while IFS= read -r src; do
		[ -n "$src" ] || continue
		i=$((i + 1))
		$CC ${FLAGS:-$DEFFL} -DMBEDTLS_CONFIG_FILE='"hpwnr_config.h"' \
			-DTF_PSA_CRYPTO_CONFIG_FILE='"hpwnr_crypto_config.h"' -DROOTS_HEADER="\"${ROOTS:-roots_trim.h}\"" \
			-I"$ROOT/src" -I"$ROOT/src/core" -I"$ROOT/src/cli" -I"$ROOT/src/format" -I"$ROOT/src/net" \
			-I"$ROOT/src/crypto" -I"$ROOT/src/convert" -I"$ROOT/src/data" $TH "$@" -c "$src" -o "$TMP/obj-$i.o" || exit 1
	done < "$TMP/sources"
	$AR rcs "$TMP/libhpwnr.a" "$TMP"/*.o || exit 1
	mkdir -p "$(dirname "$OUT")" && mv "$TMP/libhpwnr.a" "$OUT" || exit 1
	echo "build: done, $OUT is $(wc -c < "$OUT" | tr -d ' ') bytes"
	exit 0
fi
NL='
'
OLDIFS=$IFS; IFS=$NL; set -f
set -- $SRCS "$@"
set +f; IFS=$OLDIFS
echo "build: $OUT, compiler $CC, $((NSRC - NMB)) files of hpwnr and $NMB of Mbed TLS"
echo "build: preset $HPWNR_PRESET, switches ${SW:-none}"
echo "build: compiling, the messages of the compiler follow"
START=$(date +%s)
[ -n "$VERBOSE" ] && set -x
$CC ${FLAGS:-$DEFFL} \
	-DMBEDTLS_CONFIG_FILE='"hpwnr_config.h"' -DTF_PSA_CRYPTO_CONFIG_FILE='"hpwnr_crypto_config.h"' -DROOTS_HEADER="\"${ROOTS:-roots_trim.h}\"" \
	-I"$ROOT/src" -I"$ROOT/src/core" -I"$ROOT/src/cli" -I"$ROOT/src/format" -I"$ROOT/src/net" -I"$ROOT/src/crypto" -I"$ROOT/src/convert" -I"$ROOT/src/data" $TH "$@" ${LDGC:-$DEFLD} $SYSLIB -o "$OUT"
RC=$?
set +x
if [ $RC -ne 0 ]; then echo "error: the build failed, the compiler returned $RC" >&2; exit $RC; fi
echo "build: done, $OUT is $(wc -c < "$OUT" | tr -d ' ') bytes, $(( $(date +%s) - START )) s"
