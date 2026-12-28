#!/bin/sh
# usage: sources.sh [compiler [flags]]: prints the files to compile, the ones of src that the build needs and the used mbedtls ones.
# With a compiler the -DHPWNR_NO_* switches are read with its preprocessor; without one every file is printed.
cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)
MB=${MBEDTLS_DIR:-$ROOT/third_party/mbedtls}
if command -v cygpath >/dev/null 2>&1; then MB=$(cygpath -u "$MB"); fi
CC=$1; [ $# -gt 0 ] && shift
. "$ROOT/scripts/options.sh"
set -- "-DHPWNR_CFG_PRESET=$HPWNR_PRESET_ID" "$@"
FEAT=
if [ -n "$CC" ]; then
	# a wrong flag must stop the build, else it would silently become the full build
	FEAT=$(printf '#include "hpwnr_features.h"\n' | $CC $FLAGS -E -dM -x c -I"$ROOT/src/core" "$@" - 2>&1) ||
		{ printf '%s\n' "$FEAT" >&2; echo "error: the compiler '$CC' could not read the build switches" >&2; exit 1; }
	FEAT=$(printf '%s\n' "$FEAT" | grep '^#define HPWNR_')
fi

on() { printf '%s\n' "$FEAT" | grep -q "^#define HPWNR_$1 "; }
off() { on "NO_$1"; }                          # false when the preprocessor gave nothing
use() { [ -z "$FEAT" ] || on "CFG_USE_$1"; }   # true when the preprocessor gave nothing

for f in "$ROOT"/src/*/*.c; do
	case ${f##*/} in
		http.c|fetch.c|url.c|domain.c) off NET && continue ;;
		idna.c) off NET && on CFG_NO_CONVERT && continue ;;
		bridge.c|threads.c) off BRIDGE && continue ;;
		subkeys.c|keys_nn.c) on CFG_NO_KEYNN && continue ;;
		convert.c) on CFG_NO_CONVERT && continue ;;
		cv_yaml.c) off MIHOMO && continue ;;
		cv_*.c|xray_*.c) on CFG_NO_CONVERT && continue ;;
		convert_mh.c|mihomo.c|mh_*.c) off MIHOMO && continue ;;
		convert_sb.c|singbox.c|sb_*.c) off SINGBOX && continue ;;
		convert_uri.c) off URI && continue ;;
		json.c) use JSON || continue ;;
		happ.c|keys_happ.c) off CRYPT1_4 && continue ;;
		base64.c) off BASE64 && continue ;;
		crypt5.c|keys_crypt5.c) off CRYPT5 && continue ;;
		v2raytun.c) off V2RAYTUN && continue ;;
		incy.c) off INCY && continue ;;
		rsakey.c) use RSA || continue ;;
		lib.c) [ -z "$FEAT" ] || on EXPORT || continue ;;   # the library calls, only in a library build
	esac
	echo "$f"
done

on JNI && echo "$ROOT/android/jni.c"           # the Android layer, only with -DHPWNR_JNI

# a line of mbedtls_sources.txt names the groups a file belongs to
tr -d '\r' < scripts/mbedtls_sources.txt | while read -r groups file; do
	# Normalize CRLF before splitting fields so CR cannot alter group matching.
	case $groups in ''|'#'*) continue ;; esac
	for g in $(echo "$groups" | tr ',' ' '); do
		case $g in
			base) use MBEDTLS && ok=1 || ok= ;;
			net) off NET && ok= || ok=1 ;;
			bridge) off BRIDGE && ok= || ok=1 ;;
			cert) use CERT && ok=1 || ok= ;;
			*) use "$(echo "$g" | tr a-z A-Z)" && ok=1 || ok= ;;
		esac
		[ -n "$ok" ] && { echo "$MB/$file"; break; }
	done
done
exit 0
