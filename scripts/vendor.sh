#!/bin/sh
# Downloads Mbed TLS into third_party/mbedtls (or MBEDTLS_DIR) unless it is already there.
# MBEDTLS_TARBALL=<file> uses a local copy of the archive instead of downloading it.
VER=4.3.0
SHA256=1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${MBEDTLS_DIR:-$ROOT/third_party/mbedtls}
if command -v cygpath >/dev/null 2>&1; then DEST=$(cygpath -u "$DEST"); fi
die() { echo "error: Mbed TLS: $1" >&2; exit 1; }
if [ -f "$DEST/include/mbedtls/version.h" ]; then
	[ -f "$DEST/tf-psa-crypto/include/psa/crypto.h" ] || die "$DEST is missing the bundled TF-PSA-Crypto sources"
	echo "Mbed TLS: found in $DEST"; exit 0
fi
# nothing that is already there is deleted
if [ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
	die "$DEST exists and is not a complete Mbed TLS folder; set MBEDTLS_DIR to another folder"
fi
TMP=$(mktemp -d) || die "cannot make a temporary folder"
trap 'rm -rf "$TMP"' EXIT
ARCHIVE=${MBEDTLS_TARBALL:-$TMP/mbedtls.tar.bz2}
if command -v cygpath >/dev/null 2>&1; then ARCHIVE=$(cygpath -u "$ARCHIVE"); fi
if [ -z "$MBEDTLS_TARBALL" ]; then
	URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$VER/mbedtls-$VER.tar.bz2
	echo "Mbed TLS $VER: downloading $URL"
	if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$ARCHIVE" "$URL"
	elif command -v wget >/dev/null 2>&1; then wget -q -O "$ARCHIVE" "$URL"
	else die "neither curl nor wget is installed"; fi ||
		die "the download failed, check the internet connection (or download the file yourself and set MBEDTLS_TARBALL=<file>)"
	echo "Mbed TLS $VER: downloaded, $(wc -c < "$ARCHIVE" | tr -d ' ') bytes"
else
	[ -f "$ARCHIVE" ] || die "MBEDTLS_TARBALL points to a missing file: $ARCHIVE"
	echo "Mbed TLS $VER: using the local archive $ARCHIVE"
fi
if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum "$ARCHIVE" | cut -d' ' -f1); else GOT=$(shasum -a 256 "$ARCHIVE" | cut -d' ' -f1); fi
[ "$GOT" = "$SHA256" ] || die "the checksum does not match ($GOT), the file is damaged or not mbedtls-$VER.tar.bz2"
echo "Mbed TLS $VER: SHA-256 is correct"
mkdir "$TMP/x"
tar -xjf "$ARCHIVE" --strip-components=1 -C "$TMP/x" \
	mbedtls-$VER/include mbedtls-$VER/library mbedtls-$VER/LICENSE \
	mbedtls-$VER/tf-psa-crypto/include mbedtls-$VER/tf-psa-crypto/core \
	mbedtls-$VER/tf-psa-crypto/platform mbedtls-$VER/tf-psa-crypto/utilities \
	mbedtls-$VER/tf-psa-crypto/extras mbedtls-$VER/tf-psa-crypto/dispatch \
	mbedtls-$VER/tf-psa-crypto/drivers/builtin mbedtls-$VER/tf-psa-crypto/drivers/pqcp/include \
	mbedtls-$VER/tf-psa-crypto/LICENSE ||
	die "could not unpack the archive (tar with bzip2 is needed)"
[ -d "$DEST" ] && rmdir "$DEST"
mkdir -p "$(dirname "$DEST")" && mv "$TMP/x" "$DEST" || die "could not write to $DEST"
echo "Mbed TLS $VER: ready in $DEST"
