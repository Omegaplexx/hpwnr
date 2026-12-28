#ifndef HPWNR_FEATURES_H
#define HPWNR_FEATURES_H

/* CFG_* symbols are implementation details, never user build switches.
 * scripts/options.sh maps preset names to the internal preset ID. */
#ifndef HPWNR_CFG_PRESET
#define HPWNR_CFG_PRESET 0
#endif
#if HPWNR_CFG_PRESET < 0 || HPWNR_CFG_PRESET > 4
#error "invalid internal preset ID"
#endif

/* full=0, convert=1, keys=2, no-convert=3, no-keys=4 */
#if HPWNR_CFG_PRESET == 1 || HPWNR_CFG_PRESET == 4
#define HPWNR_NO_HAPP 1
#define HPWNR_NO_V2RAYTUN 1
#define HPWNR_NO_INCY 1
#define HPWNR_CFG_NO_KEYNN 1
#endif
#if HPWNR_CFG_PRESET == 1 || HPWNR_CFG_PRESET == 2
#define HPWNR_NO_NET 1
#endif
#if HPWNR_CFG_PRESET == 2 || HPWNR_CFG_PRESET == 3
#define HPWNR_CFG_NO_CONVERT 1
#endif

/* Base64 is required by network input, link ciphers and URI output. */
#ifdef HPWNR_NO_BASE64
#define HPWNR_NO_NET 1
#define HPWNR_NO_URI 1
#define HPWNR_NO_HAPP 1
#define HPWNR_NO_V2RAYTUN 1
#define HPWNR_NO_INCY 1
#endif
#ifdef HPWNR_NO_HAPP
#define HPWNR_NO_CRYPT1_4 1
#define HPWNR_NO_CRYPT5 1
#define HPWNR_CFG_NO_KEYNN 1
#endif
#if defined(HPWNR_NO_CRYPT1_4) && defined(HPWNR_NO_CRYPT5)
#define HPWNR_NO_HAPP 1
#define HPWNR_CFG_NO_KEYNN 1
#endif
#ifdef HPWNR_NO_NET
#define HPWNR_NO_BRIDGE 1
#endif

/* Converter presets disable each output independently. */
#ifdef HPWNR_CFG_NO_CONVERT
#define HPWNR_NO_URI 1
#define HPWNR_NO_SINGBOX 1
#define HPWNR_NO_MIHOMO 1
#endif
#if defined(HPWNR_NO_URI) && defined(HPWNR_NO_SINGBOX) && defined(HPWNR_NO_MIHOMO) && defined(HPWNR_NO_BASE64)
#define HPWNR_CFG_NO_CONVERT 1
#endif

/* Happ's link ciphers and subscription keyNN are tracked separately inside
 * the implementation, but NO_HAPP always disables all three. */
#if defined(HPWNR_NO_CRYPT1_4) && defined(HPWNR_NO_CRYPT5)
#define HPWNR_CFG_NO_HAPP_LINKS 1
#endif
#if defined(HPWNR_CFG_NO_HAPP_LINKS) && defined(HPWNR_NO_V2RAYTUN) && defined(HPWNR_NO_INCY)
#define HPWNR_CFG_NO_KEYS 1
#endif

/* Test tuning macros must never silently alter production builds. */
#if (defined(HPWNR_TEST_CONNECT_MS) || defined(HPWNR_TEST_READ_MS) || \
	defined(HPWNR_TEST_BRIDGE_HEAD_MS) || defined(HPWNR_TEST_BRIDGE_FETCH_MS) || defined(HPWNR_TEST_WIN_PATHS)) && !defined(HPWNR_TESTING)
#error "HPWNR_TEST_* switches require HPWNR_TESTING"
#endif
#if defined(HPWNR_NO_NET) || defined(HPWNR_NO_BRIDGE) || defined(HPWNR_CFG_NO_KEYNN) || defined(HPWNR_CFG_NO_CONVERT) || \
	defined(HPWNR_NO_URI) || defined(HPWNR_NO_SINGBOX) || defined(HPWNR_NO_MIHOMO) || defined(HPWNR_NO_BASE64) || \
	defined(HPWNR_NO_HAPP) || defined(HPWNR_NO_V2RAYTUN) || defined(HPWNR_NO_INCY) || defined(HPWNR_NO_CRYPT1_4) || defined(HPWNR_NO_CRYPT5)
#define HPWNR_CFG_SOME_OFF 1
#endif
#if defined(HPWNR_NO_CRYPT1_4) || defined(HPWNR_NO_CRYPT5) || defined(HPWNR_NO_V2RAYTUN) || defined(HPWNR_NO_INCY)
#define HPWNR_CFG_SOME_LINK_OFF 1
#endif

/* Internal requirements for source selection and Mbed TLS configuration. */
#ifndef HPWNR_CFG_NO_CONVERT
#define HPWNR_CFG_USE_CONVERT 1
#if HPWNR_CFG_PRESET != 1
#define HPWNR_CFG_USE_CERT 1
#endif
#endif
#if !defined(HPWNR_NO_CRYPT1_4) || !defined(HPWNR_NO_CRYPT5) || !defined(HPWNR_NO_V2RAYTUN) || !defined(HPWNR_NO_NET)
#define HPWNR_CFG_USE_RSA 1
#endif
#if !defined(HPWNR_NO_CRYPT5) || !defined(HPWNR_NO_NET)
#define HPWNR_CFG_USE_CHACHA 1
#endif
#if !defined(HPWNR_CFG_NO_KEYNN) || !defined(HPWNR_NO_INCY) || !defined(HPWNR_NO_NET)
#define HPWNR_CFG_USE_GCM 1
#endif
#if !defined(HPWNR_NO_INCY) || !defined(HPWNR_NO_NET)
#define HPWNR_CFG_USE_SHA256 1
#endif
#if !defined(HPWNR_CFG_NO_CONVERT) || !defined(HPWNR_NO_INCY)
#define HPWNR_CFG_USE_JSON 1
#endif
#if defined(HPWNR_CFG_USE_RSA) || defined(HPWNR_CFG_USE_CHACHA) || defined(HPWNR_CFG_USE_GCM) || defined(HPWNR_CFG_USE_SHA256) || defined(HPWNR_CFG_USE_CERT)
#define HPWNR_CFG_USE_MBEDTLS 1
#endif

#endif
