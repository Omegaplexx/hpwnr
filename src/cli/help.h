static const char help_txt[] =
"hpwnr v2.0\n"
"\n"
"Tool to decrypt links, fetch subscriptions, and convert proxy profiles.\n"
"\n"
"Full documentation:\n"
"https://github.com/Omegaplexx/hpwnr\n"
"\n"
#ifdef HPWNR_CFG_SOME_OFF
"\n"
"Left out of this build:\n"
#ifdef HPWNR_NO_NET
"  fetch, hwid, ua, header, bridge\n"
#else
#ifdef HPWNR_NO_BRIDGE
"  bridge\n"
#endif
#endif
#ifdef HPWNR_CFG_NO_KEYS
"  happ, crypt5, crypt5old, crypt4, crypt3, crypt2, crypt, keyNN, decrypt\n"
#else
#if defined(HPWNR_CFG_NO_HAPP_LINKS) || defined(HPWNR_NO_CRYPT5) || defined(HPWNR_NO_CRYPT1_4) || defined(HPWNR_CFG_NO_KEYNN)
"  "
#ifdef HPWNR_CFG_NO_HAPP_LINKS
"happ"
#define HPWNR_LEFT_HAPP 1
#endif
#ifdef HPWNR_NO_CRYPT5
#ifdef HPWNR_LEFT_HAPP
", "
#endif
"crypt5, crypt5old"
#define HPWNR_LEFT_HAPP 1
#endif
#ifdef HPWNR_NO_CRYPT1_4
#ifdef HPWNR_LEFT_HAPP
", "
#endif
"crypt4, crypt3, crypt2, crypt"
#define HPWNR_LEFT_HAPP 1
#endif
#ifdef HPWNR_CFG_NO_KEYNN
#ifdef HPWNR_LEFT_HAPP
", "
#endif
"keyNN, decrypt"
#endif
"\n"
#undef HPWNR_LEFT_HAPP
#endif
#endif
#ifdef HPWNR_NO_V2RAYTUN
"  v2raytun, crypt3, crypt4, key3\n"
#endif
#ifdef HPWNR_NO_INCY
"  incy\n"
#endif
#if defined(HPWNR_CFG_NO_CONVERT) || defined(HPWNR_NO_BASE64) || defined(HPWNR_NO_URI) || defined(HPWNR_NO_SINGBOX) || defined(HPWNR_NO_MIHOMO)
"  "
#ifdef HPWNR_CFG_NO_CONVERT
"b64, uri, sb, mh"
#else
#ifdef HPWNR_NO_BASE64
"b64"
#define HPWNR_LEFT_CONVERT 1
#endif
#ifdef HPWNR_NO_URI
#ifdef HPWNR_LEFT_CONVERT
", "
#endif
"uri"
#define HPWNR_LEFT_CONVERT 1
#endif
#ifdef HPWNR_NO_SINGBOX
#ifdef HPWNR_LEFT_CONVERT
", "
#endif
"sb"
#define HPWNR_LEFT_CONVERT 1
#endif
#ifdef HPWNR_NO_MIHOMO
#ifdef HPWNR_LEFT_CONVERT
", "
#endif
"mh"
#endif
#undef HPWNR_LEFT_CONVERT
#endif
"\n"
#endif
"\n"
#endif
#if !defined(HPWNR_CFG_NO_KEYS) || !defined(HPWNR_NO_V2RAYTUN) || !defined(HPWNR_NO_INCY)
"\n"
"── Decrypt ──\n"
#if !defined(HPWNR_CFG_NO_KEYS) && !defined(HPWNR_CFG_NO_HAPP_LINKS)
#ifndef HPWNR_NO_CRYPT5
"  hpwnr happ://crypt5/...\n"
#endif
"  hpwnr happ://add/...\n"
"  hpwnr happ://import/...\n"
#endif
#ifndef HPWNR_NO_V2RAYTUN
"  hpwnr v2raytun://crypt/...\n"
"  hpwnr v2raytun://import/...\n"
#endif
#ifndef HPWNR_NO_INCY
"  hpwnr incy://crypt1/...\n"
"  hpwnr incy://add/...\n"
"  hpwnr incy://import/...\n"
#endif
#endif
#ifndef HPWNR_NO_NET
"\n"
"── Fetch ──\n"
"  hpwnr https://example.com/sub fetch\n"
#if !defined(HPWNR_CFG_NO_KEYS) && !defined(HPWNR_CFG_NO_HAPP_LINKS) && !defined(HPWNR_NO_CRYPT5)
"  hpwnr happ://crypt5/... fetch\n"
#endif
"  hpwnr https://example.com/sub full\n"
#ifndef HPWNR_CFG_NO_CONVERT
#if !defined(HPWNR_NO_SINGBOX)
"  hpwnr https://example.com/sub sb\n"
#elif !defined(HPWNR_NO_MIHOMO)
"  hpwnr https://example.com/sub mh\n"
#elif !defined(HPWNR_NO_URI)
"  hpwnr https://example.com/sub uri\n"
#elif !defined(HPWNR_NO_BASE64)
"  hpwnr https://example.com/sub b64\n"
#endif
#if !defined(HPWNR_NO_MIHOMO) && !defined(HPWNR_NO_URI) && !defined(HPWNR_NO_BASE64)
"  hpwnr https://example.com/sub mh uri b64\n"
#endif
#endif
"  hpwnr https://example.com/sub hwid 123abc ua incy\n"
"  hpwnr https://example.com/sub header X-Device-Model \"Pixel 8\" header X-Ver-OS 15\n"
#endif
#ifndef HPWNR_CFG_NO_CONVERT
"\n"
"── Convert ──\n"
#if !defined(HPWNR_NO_SINGBOX) && !defined(HPWNR_NO_URI)
"  hpwnr xray_sub.txt sb uri\n"
#endif
#ifndef HPWNR_NO_BASE64
"  hpwnr xray_sub.txt b64\n"
#endif
#if !defined(HPWNR_CFG_NO_KEYNN)
"  hpwnr xray_sub_b64.txt decrypt\n"
#endif
#if !defined(HPWNR_NO_SINGBOX)
"  hpwnr sb < xray_sub.txt\n"
#elif !defined(HPWNR_NO_MIHOMO)
"  hpwnr mh < xray_sub.txt\n"
#elif !defined(HPWNR_NO_URI)
"  hpwnr uri < xray_sub.txt\n"
#elif !defined(HPWNR_NO_BASE64)
"  hpwnr b64 < xray_sub.txt\n"
#endif
#endif
#if !defined(HPWNR_NO_NET) || !defined(HPWNR_CFG_NO_CONVERT) || !defined(HPWNR_CFG_NO_KEYNN)
"\n"
"── Output ──\n"
"  hpwnr <input> stdout\n"
"  hpwnr <input> output file.txt\n"
"  hpwnr <input> stdout output file.txt\n"
#endif
#if !defined(HPWNR_NO_NET) && !defined(HPWNR_NO_BRIDGE)
"\n"
"── Bridge ──\n"
"  hpwnr bridge\n"
"  hpwnr bridge lan 8080\n"
"  hpwnr bridge 0\n"
"  hpwnr https://example.com/sub hwid 123abc ua v2raytun bridgelink\n"
#if !defined(HPWNR_CFG_NO_KEYS) && !defined(HPWNR_CFG_NO_HAPP_LINKS) && !defined(HPWNR_NO_CRYPT5) && !defined(HPWNR_CFG_NO_CONVERT) && !defined(HPWNR_NO_SINGBOX) && !defined(HPWNR_NO_BASE64)
"  hpwnr happ://crypt5/... hwid 123abc sb b64 header device \"Pixel 5\" bridgelink 8080\n"
#elif !defined(HPWNR_CFG_NO_CONVERT) && !defined(HPWNR_NO_SINGBOX) && !defined(HPWNR_NO_BASE64)
"  hpwnr https://example.com/sub hwid 123abc sb b64 header device \"Pixel 5\" bridgelink 8080\n"
#endif
#endif
;
