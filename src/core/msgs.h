#ifndef HPWNR_MSGS_H
#define HPWNR_MSGS_H

/* Every text the program prints is here once (the converters keep their own); tests/rules.py checks the tests and the README
	against this file and that no other file of src holds such a text */

/* what a line starts with */
#define MSG_PREFIX_WARNING "warning: "
#define MSG_PREFIX_ERROR "error: "
#define MSG_PREFIX_KEY "decrypted with: "
#define MSG_PREFIX_SAVED "saved to: "
#define MSG_PREFIX_NAME "name: "

/* the rules for the words */
#define MSG_CONFLICT "'%s' and '%s' cannot be used together"
#define MSG_TWICE "'%s' is given twice, ignored"
#define MSG_UNKNOWN "'%s' is not a known argument"
#define MSG_NO_EFFECT "'%s' has no effect with '%s', ignored"
#define MSG_NEEDS_VALUE "'%s' needs a value"
#define MSG_NEEDS_PAIR "'%s' needs a name and a value"
#define MSG_NOT_INCLUDED "'%s' is not included in this build"
#define MSG_HELP_NOT_IN_BUILD "help text is not included in this build"
#define MSG_NEEDS_WORD "'%s' needs '%s'"
#define MSG_INVALID_BRIDGE_HOST "invalid bridge host '%s'"

/* words that are in the wrong place or have nothing to work on */
#define MSG_ALONE "'%s' works only on its own, ignored"
#define MSG_FIRST_ARG "'%s' works only as the first argument, ignored"
#define MSG_NO_EFFECT_WITHOUT "'%s' has no effect without '%s', ignored"
#define MSG_NO_EFFECT_NEEDS "'%s' has no effect without %s, ignored"
#define MSG_NOT_V2_SCHEME "'%s' is not a v2RayTun scheme, ignored"
#define MSG_NOT_V2_SCHEME_DEFAULT "'%s' is not a v2RayTun scheme, default is used ('crypt3')"
#define MSG_PORT_IGNORED "'%s' is not a port (use a number from 1 to 65535)"
#define DECRYPT_USE "it opens answers encrypted with keyNN from a file, text or stdin"
#define MSG_DECRYPT_URL "'decrypt' does not work with links (" DECRYPT_USE "; use 'fetch' to download it)"
#define MSG_DECRYPT_LINK "'decrypt' has no effect with a link (" DECRYPT_USE "), ignored"
#ifdef HPWNR_CFG_NO_CONVERT
#define MSG_SUBKEY_TAIL " or 'decrypt'"
#else
#define MSG_SUBKEY_TAIL ", 'decrypt' or a convert word"
#endif
#ifdef HPWNR_NO_NET
#define MSG_SUBKEY_NEEDS "a file" MSG_SUBKEY_TAIL
#else
#define MSG_SUBKEY_NEEDS "a link, a file, 'fetch', 'hwid', 'ua'" MSG_SUBKEY_TAIL
#endif

/* input, output and commands */
#define MSG_NO_TEXT "no text provided"
#define MSG_NO_OPERATION "no operation specified"
#define MSG_NO_URL_OR_LINK "no URL or encrypted link provided"
#define MSG_BRIDGELINK_NEEDS_URL "a bridge link needs an http(s) address or a link that holds one"
#define MSG_NOT_CONVERTED "nothing has been converted"
#define MSG_ANSWER_EMPTY "the answer is empty"
#define MSG_FILE_AS_TEXT "no operation specified for the file, passed as text"
#define MSG_DECODED_B64 "decoded from Base64"
#define MSG_DECRYPT_TRYING "could not decrypt with %s, trying others"
#define MSG_DECRYPT_WITH "could not decrypt with %s"
#define MSG_DECRYPT "could not decrypt"
#define MSG_ANSWER_NOT_DECRYPTED "could not decrypt the answer with %s (wrong key or damaged answer), passed as received"
#define MSG_WRITE_FILE "could not write file: %s"
#define MSG_READ_FILE "could not read file: %s"
#define MSG_READ_STDIN "could not read stdin"
#define MSG_STDIN_NOT_UTF8 "stdin is not UTF-8 text"
#define MSG_OS_ERROR "%s (os error %d)"
#define MSG_BAD_LINK "unsupported or invalid link"
#define MSG_ENCRYPTION_FAILED "encryption failed"
#define MSG_NO_RANDOM "encryption failed: no random numbers"
#define MSG_V2_TOO_BIG "v2raytun plaintext %lu bytes exceeds max %lu"
#define MSG_OOM_LINE "error: out of memory\n"

/* the program itself */
#define MSG_INTRO "A subscription link decryptor and proxy profile converter.%s"
#define MSG_HELP_HINT " Use -h for help."
#define MSG_DOUBLE_CLICK "This is a command-line tool. Run it from a terminal (cmd or PowerShell), not by double-clicking.\n"
#define MSG_PRESS_ENTER "Press Enter to exit..."
#define MSG_LIB_BRIDGE_RUN "the bridge is not run with hpwnr_run, use hpwnr_bridge_start"
#define MSG_LIB_OUTPUT_LIMIT "library output exceeds the configured size limit"

/* the bridge */
#define MSG_TOO_MANY_H "too many h, 16 at most"
#define MSG_BRIDGE_PORT "'%s' is not a port, use a number from 1 to 65535, or 0 to let the system choose one"
#define MSG_BRIDGE_PORT_NUM "'%u' is not a port"
#define MSG_BRIDGE_RUNNING "the bridge is already running"
#define MSG_BRIDGE_THREAD "could not start a thread"
#define MSG_BRIDGE_LISTEN "could not listen on port %s: %s (-0x%04x)"
#define MSG_BRIDGE_SOCKET_FAILED "the listening socket failed"
#define MSG_BRIDGE_PORT_BUSY "the port is busy or not allowed"
#define MSG_BRIDGE_NO_SOCKET "no socket"
#define MSG_BRIDGE_NETWORK "network error"
#define MSG_BRIDGE_BUSY "the bridge is busy, try again in a moment"
#define MSG_BRIDGE_OWN_ADDRESS "the bridge cannot fetch its own address"
#define MSG_BRIDGE_BAD_HOST "the Host header must be an IP address, localhost or a local name"
#define MSG_BRIDGE_MISSING_URL "missing url, use http://127.0.0.1:%s/url=<encoded link>&hwid=<id>&ua=<user agent>"
#define MSG_BRIDGE_PROVIDER_STATUS "the provider answered with status %d"
#define MSG_BRIDGE_OOM "out of memory"
#define MSG_LISTEN_LAN "Listening on 0.0.0.0:%s (the whole network):\n127.0.0.1:%s\n"
#define MSG_LISTEN_LAN_WARN "Anyone on the network can send requests through this bridge.\n"
#define MSG_LISTEN_LOCAL "Listening on 127.0.0.1:%s (this computer only, 'hpwnr bridge lan' opens it to the network)\n"
#define MSG_CTRL_C "Ctrl+C to stop.\n"
#define MSG_STOPPED "\nStopped\n"

/* fetching */
#define MSG_HTTP_ERROR "http error: %s"
#define MSG_INVALID_URL "invalid url '%s'%s"
#define MSG_CANCELLED "cancelled"
#define MSG_TIMEOUT_TOTAL "timed out, the request took longer than %u s"
#define MSG_TIMEOUT_IDLE "timed out, no answer for %d s"
#define MSG_RESOLVE "could not resolve '%s'"
#define MSG_LAN_REFUSED "a bridge open to the network does not fetch addresses of this computer"
#define MSG_CONNECT "connect failed (%s)"
#define MSG_NO_ADDRESS "no address"
#define MSG_CERT_FILE_READ "could not read the file SSL_CERT_FILE names (%s)"
#define MSG_CERT_FILE_EMPTY "no certificate in the file SSL_CERT_FILE names (%s)"
#define MSG_CERT_EXPIRED "the certificate has expired or is not valid yet, check the date of this computer"
#define MSG_CERT_UNTRUSTED "the certificate is not trusted (SSL_CERT_FILE can add its issuer)"
#define MSG_CERT_NAME "the certificate is for another name"
#define MSG_CERT_REVOKED "the certificate is revoked"
#define MSG_CERT_REFUSED "the certificate was not accepted"
#define MSG_TLS_ERROR "tls handshake failed%s"
#define MSG_PROXY_SCHEME "the proxy in %s is not supported, use http:// or socks5://"
#define MSG_PROXY_ADDRESS "the proxy address in %s is not valid, use http://host:port or socks5://host:port"
#define MSG_PROXY_WRITE "could not write to the proxy"
#define MSG_PROXY_CLOSED "the proxy closed the connection"
#define MSG_PROXY_HEADER_LONG "the proxy sent a header that is too long"
#define MSG_PROXY_NOT_HTTP "the proxy did not answer like an http proxy"
#define MSG_PROXY_AUTH_HTTP "the proxy needs a user name and password (407), write them in its address: http://user:password@host:port"
#define MSG_PROXY_LOGIN_LONG "the user name or password of the proxy is too long"
#define MSG_PROXY_NOT_SOCKS "the proxy did not answer like a socks5 proxy"
#define MSG_PROXY_AUTH_SOCKS "the proxy needs a user name and password, write them in its address: socks5://user:password@host:port"
#define MSG_PROXY_LOGIN_REJECTED "the proxy rejected the user name or password"
#define MSG_PROXY_HOST_LONG "the host name is too long for the proxy"
#define MSG_PROXY_REFUSED "the proxy refused the connection: %s"
#define MSG_PROXY_REACH "could not reach the proxy %s:%s (%s)"
#define MSG_HEADER_FIELD_LONG "header field longer than %d bytes"
#define MSG_HEADER_LINE_END "header field did not end with a newline"
#define MSG_RESPONSE_EOF "unexpected end of the response"
#define MSG_BODY_CLOSED "response body closed before all bytes were read"
#define MSG_BODY_LARGE "response too large, the limit is %u MB"
#define MSG_BAD_CHUNKS "bad response: the chunks cannot be decoded"
#define MSG_BAD_STATUS "bad status: %s"
#define MSG_BAD_HEADERS_MANY "bad response: more than 100 header fields"
#define MSG_WRITE_FAILED "write failed"
#define MSG_REDIRECTS "too many redirects (the limit is 5)"
#define MSG_REDIRECT_ADDRESS "bad redirect address: %s"
#define MSG_REDIRECT_DOWNGRADE "redirect from https to http refused"
#define MSG_CONTENT_ENCODING "unsupported Content-Encoding: %s"

/* headers */
#define MSG_HEADER_VALUE "bad header: '%s: %s' is not valid"
#define MSG_HEADER_NAME "bad header: '%s' is not a valid name"
#define MSG_HEADER_FORBIDDEN "the header '%s' cannot be set"

#endif
