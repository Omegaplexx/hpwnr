#!/bin/sh
# usage: scripts/build_all.sh [platform ...]: builds into ./dist; env: OPTS (extra flags), TAG (added to file names)
# Needs zig; windows-x64 and windows-x86 need MinGW-w64 (MINGW_X64, MINGW_X86) instead.
# android-aar (named explicitly, not in the full set) needs the Android NDK (ANDROID_NDK_HOME) and a JDK instead.
DIR=$(cd "$(dirname "$0")" && pwd)
cd "$DIR/.." || exit 1
HAVEZIG=0; command -v zig >/dev/null 2>&1 && HAVEZIG=1
sh "$DIR/vendor.sh" || exit 1
mkdir -p dist
WANT=" $* "
OK=0; BAD=0
SUF=; [ -n "$TAG" ] && SUF=-$TAG

# one <name> <zig target> [extra link flags]
one() {
	name=$1; triple=$2; shift 2
	[ "$WANT" = "  " ] || case "$WANT" in *" $name "*) ;; *) return ;; esac
	ext=; gc="-Wl,--gc-sections -s"; fl="-Os -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables"
	case $triple in
		*windows*) ext=.exe; fl="-Os -ffunction-sections -fdata-sections" ;;   # 64-bit Windows needs unwind tables
		*macos*) gc="-Wl,-dead_strip -s" ;;
		*freebsd*) fl="$fl -D__BSD_VISIBLE=1" ;;
		wasm32*) ext=.wasm; fl="$fl -DHPWNR_NO_NET" ;;   # WASI has no sockets, so no fetch
	esac
	echo "== $name"
	[ $HAVEZIG = 1 ] || { echo "FAILED: $name, zig is not in PATH (see README.md)"; BAD=$((BAD + 1)); return; }
	if FLAGS=$fl LDGC=$gc sh "$DIR/build.sh" "zig cc -target $triple -Wno-uninitialized-const-pointer" "dist/hpwnr-$name$SUF$ext" "$@" $OPTS && [ -s "dist/hpwnr-$name$SUF$ext" ]; then OK=$((OK + 1)); else echo "FAILED: $name"; BAD=$((BAD + 1)); fi
}

# mingw <name> <compiler> <flags>: zig links the new C runtime (ucrt), which Windows 7 and 8.1 only have after an update;
# MinGW-w64 links msvcrt.dll, which every Windows has
mingw() {
	name=$1; cc=$2; fl=$3
	[ "$WANT" = "  " ] || case "$WANT" in *" $name "*) ;; *) return ;; esac
	echo "== $name"
	command -v "$cc" >/dev/null 2>&1 || { echo "FAILED: $name, $cc is not in PATH (MinGW-w64, see README.md)"; BAD=$((BAD + 1)); return; }
	if echo | "$cc" -dM -E -x c - 2>/dev/null | grep -q '^#define _UCRT '; then
		echo "FAILED: $name, $cc uses the ucrt runtime, take a MinGW-w64 with msvcrt (see README.md)"; BAD=$((BAD + 1)); return
	fi
	if FLAGS=$fl LDGC="-Wl,--gc-sections -s -Wl,--dynamicbase -Wl,--nxcompat" sh "$DIR/build.sh" "$cc" "dist/hpwnr-$name$SUF.exe" -static $WIN $OPTS && [ -s "dist/hpwnr-$name$SUF.exe" ]; then OK=$((OK + 1)); else echo "FAILED: $name"; BAD=$((BAD + 1)); fi
}

# aar: the Android library, libhpwnr.so of the four ABIs and the Java class in one AAR (the NDK clang, 24 or higher, and a JDK)
aar() {
	case "$WANT" in *" android-aar "*) ;; *) return ;; esac
	echo "== android-aar"
	SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
	NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$(ls -d "$SDK"/ndk/* 2>/dev/null | tail -1)}}
	TC=$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin 2>/dev/null | head -1)
	[ -n "$TC" ] || { echo "FAILED: android-aar, the Android NDK was not found, set ANDROID_NDK_HOME (see README.md)"; BAD=$((BAD + 1)); return; }
	command -v javac >/dev/null 2>&1 && command -v jar >/dev/null 2>&1 || { echo "FAILED: android-aar, javac and jar (a JDK) are not in PATH"; BAD=$((BAD + 1)); return; }
	T=$(mktemp -d) || return
	mkdir "$T/aar" "$T/cls"
	good=1
	for pair in arm64-v8a:aarch64-linux-android24 armeabi-v7a:armv7a-linux-androideabi24 x86:i686-linux-android24 x86_64:x86_64-linux-android24; do
		mkdir -p "$T/aar/jni/${pair%%:*}"
		sh "$DIR/build.sh" "$TC/${pair#*:}-clang" "$T/aar/jni/${pair%%:*}/libhpwnr.so" -shared -fPIC -fvisibility=hidden -DHPWNR_EXPORT -DHPWNR_JNI -Dmain=hpwnr_main \
			-Wl,-soname,libhpwnr.so -Wl,-z,max-page-size=16384 $OPTS || { good=0; break; }
	done
	if [ $good = 1 ] && javac -Xlint:-options --release 8 -d "$T/cls" android/Hpwnr.java && jar cfM "$T/aar/classes.jar" -C "$T/cls" . &&
		printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="io.github.omegaplexx.hpwnr">\n    <uses-sdk android:minSdkVersion="24"/>\n</manifest>\n' > "$T/aar/AndroidManifest.xml" &&
		: > "$T/aar/R.txt" &&
		printf -- '-keepclasseswithmembernames class io.github.omegaplexx.hpwnr.Hpwnr { native <methods>; }\n-keep interface io.github.omegaplexx.hpwnr.Hpwnr$BridgeListener { *; }\n-keepclassmembers class io.github.omegaplexx.hpwnr.Hpwnr { static void dispatch(...); }\n' > "$T/aar/proguard.txt" &&
		jar cfM "dist/hpwnr-android$SUF.aar" -C "$T/aar" . && [ -s "dist/hpwnr-android$SUF.aar" ]; then OK=$((OK + 1)); else echo "FAILED: android-aar"; BAD=$((BAD + 1)); fi
	rm -rf "$T"
}

WIN="-lws2_32 -ladvapi32 -lshell32 -lcrypt32"
HARD="-fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"
while read -r name triple kind group smoke; do
	case $name in ''|'#'*) continue ;; esac
	case $kind in
		mingw64) mingw "$name" "${MINGW_X64:-x86_64-w64-mingw32-gcc}" "-Os -ffunction-sections -fdata-sections $HARD" ;;
		mingw32) mingw "$name" "${MINGW_X86:-i686-w64-mingw32-gcc}" "-Os -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables $HARD" ;;
		win64) one "$name" "$triple" $WIN ;;
		armv5) one "$name" "$triple" -mcpu=arm926ej_s ;;
		android) ;; # Local Android packaging is handled by aar below.
		*) one "$name" "$triple" ;;
	esac
done < "$DIR/targets.tsv"
aar

echo
echo "build_all: $OK built, $BAD failed${OPTS:+, switches $OPTS}"
ls -l dist
[ "$BAD" -eq 0 ]
