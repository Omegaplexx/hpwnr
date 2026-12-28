#ifndef HPWNR_XRAY_H
#define HPWNR_XRAY_H
#include "hpwnr.h"

#ifndef HPWNR_CFG_NO_CONVERT

/* Shared Xray reading layer, a port of com.happwner.convert's XrayJson/XrayStream/XrayConditions/
	XrayHysteria/XrayDnsAddress and of com.happwner.text's codec helpers. Behaviour and the wording of
	every note match the Kotlin original; the mapping is named in each file's header comment. */

/* ---------- small containers ---------- */

struct StrList { char **v; size_t n, cap; };
void sl_add(struct StrList *l, const char *s);
char *sl_join(const struct StrList *l, const char *sep);
struct IntList { int *v; size_t n, cap; };
void il_add(struct IntList *l, int x);

/* The reasons a conversion leaves something out or changes it, in order, each one line. */
struct XNotes { char **v; size_t n, cap; };
void xn_add(struct XNotes *n, const char *text);
void xn_addf(struct XNotes *n, const char *f, ...);
void xn_add_all(struct XNotes *dst, const struct XNotes *src);
/* keeps the first of each repeated text, in place */
void xn_distinct(struct XNotes *n);

/* ---------- text helpers (com.happwner.text.TextCodec) ---------- */

/* what Xray tolerates and strict JSON does not: comments and a comma before a closer, outside strings */
char *cv_strip_json_comments(const char *data);
/* the text a configuration is read from, as withoutComments decides it */
char *cv_without_comments(const char *text);
#define XRAY_JSON_MAX_DEPTH 256
int cv_json_depth_exceeds(const char *text, int limit);
/* why a text that starts like JSON does not read as one (heap), or NULL when it does */
char *cv_json_problem(const char *text);
int cv_is_whole_json(const char *text);

struct CvHostPort { char *host; int has_port, port; };
struct CvHostPort cv_split_host_port(const char *raw);
/* 1..65535, -1 when the text is no such port */
int cv_parse_port(const char *text);
int cv_parse_inet4(const char *text);
int cv_parse_inet6(const char *text);
int cv_is_ip_literal(const char *text);
/* two spellings of one address compare equal through this form; NULL when the text is no address */
char *cv_canonical_ip(const char *text);
char *cv_strip_brackets(const char *host);

/* the first value that is not blank, trimmed; the argument list ends with NULL */
char *cv_firstn(int n, ...);

/* strict base64, as Go tells the padded and raw encodings apart; NULL when invalid */
unsigned char *cv_b64_decode(const char *input, int url_safe, int padded, size_t *outn);
unsigned char *cv_b64_decode_any(const char *text, size_t *outn);
unsigned char *cv_b64_decode_raw_url(const char *text, size_t *outn);
/* standard padded base64; self-contained, so a HPWNR_NO_BASE64 build still converts */
char *cv_b64_encode_std(const unsigned char *d, size_t n);
char *cv_to_hex(const unsigned char *d, size_t n);
unsigned char *cv_from_hex(const char *text, size_t *outn);

enum { CV_B64_STD = 0, CV_B64_URL = 1, CV_B64_EITHER = 2, CV_B64_NONE = -1 };
int cv_b64_alphabet(const char *text, int allow_ws);
/* the alphabet flag of the wrapper, or CV_B64_NONE when the text is not base64 at all */
int cv_b64_flag(const char *text);
int cv_has_binary_controls(const char *text, size_t n);
char *cv_pad_b64(const char *text);

/* ---------- the base64 wrapper of a whole body (SubscriptionConverter's Base64Result) ---------- */

struct CvB64 {
	char *decoded;
	int url_safe, had_newlines, had_crlf, had_padding, had_trailing_newline, had_trailing_crlf;
};
/* accepts only base64 of text that looks like configs or links; the first non-# line decides */
int cv_b64_unwrap(const char *input, struct CvB64 *out);
char *cv_b64_encode_like(const char *text, const struct CvB64 *wrap);
char *cv_b64_encode_plain(const char *text);

/* ---------- lenient JSON accessors (XrayJson.kt) ---------- */

Json *xj_opt(const Json *o, const char *key);          /* NULL for a missing field and for JSON null */
Json *xj_obj(const Json *o, const char *key);
Json *xj_arr(const Json *o, const char *key);
const char *xj_scalar(const Json *v);                  /* a scalar as text, "" for containers and null */
char *xj_str(const Json *o, const char *key);          /* trimmed, numbers and booleans accepted */
char *xj_str_raw(const Json *o, const char *key);      /* untrimmed, for passwords and auth strings */
/* the first key holding a non-empty string; the key list ends with NULL */
char *xj_str_of(const Json *o, ...);
char *xj_str_raw_of(const Json *o, ...);
int xj_int(const Json *o, const char *key);            /* a whole number only: a fraction reads as 0 */
int64_t xj_long(const Json *o, const char *key);
int xj_bool(const Json *o, const char *key);
int xj_has(const Json *o, const char *key);
int xj_binds_local_address(const Json *o);
int xj_asks_keepalive(const Json *o);
struct StrList xj_str_list(const Json *o, const char *key);
struct JVec xj_obj_list(const Json *o, const char *key);
const char *xj_protocol(const Json *o);                /* lowercased, as Xray matches it */
int xj_truthy(const Json *v);

char *xj_unusable_server(const char *proto, const char *address, int port);
char *xj_missing_credential(const char *proto, const char *credential);

/* the EDNS client subnet as Xray masks it, /24 or /96; NULL for anything but an address */
char *xj_client_subnet(const char *raw);
/* one of WireGuard's reserved bytes: a whole number 0..255, -1 otherwise */
int xj_reserved_byte(const Json *v);
char *xj_reserved_note(const Json *v);
#define WG_RESERVED_BYTES 3
/* NULL when any byte is refused; a bad byte is named through notes */
unsigned char *xj_parse_reserved(const Json *raw, size_t *outn, struct XNotes *notes);

struct StrList xj_expected_ips(const Json *o);
int xj_asks_first_alone(const Json *dns);
char *xj_first_server(const Json *dns);
char *xj_first_server_note(const char *raw);
extern const char XJ_FINAL_QUERY_FILTER_REASON[];
char *xj_first_alone_filter_reason(int first);
char *xj_unreadable_client_ip(const char *field, const char *raw);
extern const char XJ_MISSING_HYSTERIA2_PASSWORD_REFUSAL[];
extern const char XJ_MISSING_SS_METHOD_REFUSAL[];
extern const char XJ_UNUSED_VLESS_SEED[];
extern const char XJ_WIREGUARD_ASSUMED_ADDRESS[];

char *xj_chain_tag(const Json *outbound);
char *xj_chain_conflict_note(const Json *outbound);
/* why Xray never connects an outbound through its chain, or NULL */
char *xj_dead_chain_reason(const Json *outbound, const struct JVec *outbounds);

struct CredentialedServer { char *address; int port; char *username, *password; int has_user; };
int xj_credentialed_server(const Json *settings, struct CredentialedServer *out);

char *xj_dns_outbound_note(const Json *outbound);

/* the outbound as Xray reads it, before any reader here sees it; a copy when anything changes */
Json *xj_as_read(const Json *outbound);
int xj_core_shaped(const Json *outbound);
/* Shared input validation: a foreign-core block no Xray reader translates. */
char *xj_core_block_of(const Json *outbound);
char *xj_ignored_server_list_note(const Json *outbound);
/* one outbound per server it names; a single-server outbound comes back as xj_as_read gave it */
struct JVec xj_expand_endpoints(const Json *original);

const char *xj_domain_strategy(const char *name);      /* the sing-box spelling, NULL when unknown */
char *xj_domain_strategy_name(const char *name);
int xj_routing_resolves(const char *domain_strategy);
char *xj_balancer_note(const Json *balancer, const char *core, const char *group);

struct XProbe { char *url; int interval, has_interval; };
struct XProbe xj_probe(const Json *config);

const char *xj_vmess_security(const Json *holder);
char *xj_vmess_security_note(const Json *holder);
char *xj_vmess_alterid_note(const Json *holder);

/* settings.servers, or the settings themselves in the flat form; address_keys ends with NULL */
struct JVec xj_servers(const Json *settings, ...);
struct JVec xj_ss_servers(const Json *outbound);
Json *xj_with_outbounds(const Json *config);

struct XEndpoint { char *address; int port; Json *user; };
struct XEndpoints { struct XEndpoint *v; size_t n, cap; };
struct XEndpoints xj_endpoints(const Json *settings);

/* ---------- names (XrayNames.kt) ---------- */

char *xj_labelled_name(const char *label, const char *tag, int single_proxy);
char *xj_config_label(const Json *cfg);
int xj_non_proxy(const char *proto);
int xj_proxy_count(const Json *outbounds);
char *xj_address_name(const char *proto, const char *host, int port);
char *xj_meaningful_tag(const char *tag);

struct UniqueNames { char **name; int *count; size_t n, cap; };
char *un_take(struct UniqueNames *u, const char *candidate);
void un_reserve(struct UniqueNames *u, const char *name);

/* ---------- streamSettings (XrayStream.kt) ---------- */

struct XRange { int from, to, set; };
char *xr_render(const struct XRange *r);
char *xr_render_nonzero(const struct XRange *r);
struct XRange xj_range(const Json *o, const char *key);
int xr_parse(const char *text, struct XRange *out);    /* 0 when the text is no range */
char *xj_port_list(const Json *o, const char *key);

struct XHeaders { char **name, **value; size_t n, cap; };
struct XHeaders xj_headers(const Json *o, const char *key);
struct XHeaderLists { char **name; struct StrList *value; size_t n, cap; };
struct XHeaderLists xj_header_lists(const Json *o, const char *key);

char *xs_normalize_flow(const char *raw);
char *xs_flow_refusal(const char *flow, const char *encryption, const Json *stream);
char *xs_encryption_refusal(const char *raw);
char *xs_canonical_ss_method(const char *method);
char *xs_unknown_ss_method_refusal(const char *method);
const char *xs_ss_cipher(const char *method);          /* mihomo's spelling, "" when it has none */

extern const char *const XS_SS_METHODS_OK;             /* "|"-joined, for in_list */
extern const char *const XS_PROTOCOLS_PROXY;
extern const char *const XS_PROTOCOLS_AUX;

char *xs_stream_method(const Json *stream);
extern const char *const XS_OWN_TRANSPORTS;            /* "|"-joined: xdrive */
char *xs_transport_refusal(const Json *outbound);
const char *xs_own_transport_of(const Json *outbound);
char *xs_own_transport_refusal(const char *network);
extern const char XS_MASQUE_OUTBOUND_REFUSAL[];
extern const char XS_REALITY_SING_BOX_NOTE[];
extern const char XS_REALITY_MIHOMO_NOTE[];
extern const char *const XS_REALITY_KEYLESS_FINGERPRINTS;
char *xs_reality_chrome_note(const char *name, const char *core, const char *profile);

int xs_custom_authority_index(const Json *stream);     /* -1 when there is none */
struct StrList xs_inline_authorities(const Json *stream);
int xs_is_inline_authority(const Json *cert);
char *xs_own_authority_pin(const Json *tls, const char *sent);
int xs_authority_passes(const Json *tls, const char *sent, const char *name);
char *xs_name_to_verify(const Json *tls, const char *sent);
int xs_same_host(const char *name, const char *other);
int xs_same_name_sent(const char *name, const char *other);
char *xs_verify_name_sent_note(const char *name, const char *sent, const char *why);
char *xs_verify_names_dropped_note(const char *where);

char *xs_security_refusal(const Json *stream);
char *xs_normalize_query_strategy(const char *raw);
const char *xs_network(const Json *stream);            /* "" never returned: "tcp" by default */
const char *xs_security(const Json *stream);           /* "" never returned: "none" by default */
extern const char XS_QUIC_OWN_SNI[];
extern const char *const XS_DEFAULT_ALPN;              /* "h2|http/1.1" */
extern const char XS_MISPLACED_DOWNLOAD_SETTINGS[];
extern const char XS_MISPLACED_DIALER_PROXY[];
struct StrList xs_older_config_leniencies(const Json *outbound);

extern const char *const XS_GO_TLS_FINGERPRINTS;
const char *xs_utls_family(const char *fingerprint);   /* NULL when no family fits */
char *xs_quic_fingerprint_dropped(const char *fingerprint);
char *xs_quic_protocol_fingerprint_note(const Json *tls);

Json *xs_tls(const Json *stream);
Json *xs_tcp(const Json *stream);
Json *xs_ws(const Json *stream);
Json *xs_grpc(const Json *stream);

struct GrpcPath { char *service, *stream; int custom; };
struct GrpcPath xs_grpc_path(const char *service_name);
char *xs_grpc_wire_path(const struct GrpcPath *path);

Json *xs_xhttp(const Json *stream);                    /* under either spelling, "extra" applied */
Json *xs_resolve_xhttp_extra(const Json *cfg);

Json *xs_udp_mask(const Json *stream, const char *type);
Json *xs_tcp_mask(const Json *stream, const char *type);
Json *xs_quic_params(const Json *stream);

struct UdpHop { char *remote_ports, *interval; struct StrList notes; };
int xs_udp_hop_mask(const Json *stream, struct UdpHop *out);   /* 0 when no udphop mask */

struct KcpMask {
	char *seed, *header_type, *domain;
	int stated, blank_seed, in_finalmask, several_legacy;
	char *unlike, *refusal;
};
struct KcpMask xs_kcp_mask(const Json *stream);

struct StrList xs_finalmask_features(const Json *outbound, int tls_fragment);
char *xs_mask_refusal(const Json *outbound, int carried_whole);
char *xs_finalmask_refusal(const Json *outbound);

char *xs_reality_sni(const Json *reality);
char *xs_reality_short_id(const Json *reality);
char *xs_reality_public_key(const Json *reality);
struct StrList xs_verify_peer_cert_names(const Json *tls);

struct XWsPath { char *path; int early_data, has_early_data; };
struct XWsPath xs_parse_ws_path(const Json *path);
char *xs_header_host(const Json *settings);            /* NULL when no Host header */

struct Sip003 { char **key, **value; size_t n, cap; };
int xs_sip003_options(const char *text, struct Sip003 *out);     /* 0 where readers refuse the text */
const char *sip_get(const struct Sip003 *o, const char *key);
int sip_has(const struct Sip003 *o, const char *key);
void sip_set(struct Sip003 *o, const char *key, const char *value);
void sip_remove(struct Sip003 *o, const char *key);
char *sip_render(const char *name, const struct Sip003 *o);      /* the SIP003 spelling */

struct ServerPlugin {
	int present;                    /* a usable plugin of the server's own */
	char *name;                     /* "obfs-local" or "v2ray-plugin" */
	struct Sip003 options;
	int insecure;
	char *refusal;
	struct StrList notes;
};
struct ServerPlugin xs_server_plugin_of(const Json *server);
char *xs_displaced_transport_note(const struct ServerPlugin *own, int transport_tls);
void xs_plugin_own_defaults(struct ServerPlugin *p);
void xs_plugin_for_link(struct ServerPlugin *p);
int xs_plugin_mux_on(const struct ServerPlugin *p);
void xs_plugin_fill_host(struct ServerPlugin *p, const char *address);
char *xs_plugin_insecure_lost(const struct ServerPlugin *p);

struct TransportForm { struct ServerPlugin plugin; int has_plugin; char *refusal; };
struct TransportForm xs_transport_form_of(const char *proto, const Json *stream);

char *xs_address_string(const char *written);          /* net.Address.String(), as Xray writes it */
char *xs_uri_host(const char *written);                 /* ASCII URI host, bracketed for IPv6 */
int xs_private_address(const char *written);

/* ---------- routing conditions and value shapes (XrayConditions.kt) ---------- */

enum XNameKind { XN_EXACT, XN_SUFFIX, XN_KEYWORD, XN_PATTERN, XN_GEOSITE, XN_EXTERNAL, XN_UNUSABLE };
struct XName { int kind; char *value; };
struct XName xc_name(const char *raw);

enum XAddrKind { XA_CIDR, XA_COUNTRY, XA_NOT_COUNTRY, XA_PRIVATE, XA_NOT_PRIVATE, XA_EXTERNAL, XA_UNUSABLE };
struct XAddress { int kind; char *value; };
struct XAddress xc_address(const char *raw);

struct PortRanges { int *lo, *hi; size_t n, cap; };
struct RulePorts { struct IntList singles; struct PortRanges ranges; struct StrList dropped; };
struct RulePorts xc_rule_ports(const Json *value);

char *xc_normalized_cidr(const char *raw);             /* NULL when it is no routing address */
int xc_usable_regex(const char *raw);

int xc_usable_short_id(const char *v);
int xc_usable_reality_key(const char *v);
char *xc_pem_text(const Json *value);                  /* NULL for anything but text or lines */
int xc_readable_certificate(const Json *value);
/* the SHA-256 of the server's own certificate in hex, or NULL for any other CA */
char *xc_own_certificate_pin(const char *pem, const struct StrList *hosts);
extern const char XC_ISSUE_CERTIFICATE_NOTE[];
/* a client certificate and its key as a core loads them, proved by a signature */
int xc_client_key_pair(const char *certificate_pem, const char *key_pem);

unsigned char *xc_wireguard_key_bytes(const char *v, size_t *outn);
char *xc_canonical_wireguard_key(const char *v);
char *xc_wg_key_refusal(const Json *settings);
char *xc_wg_refusal(const Json *settings);
char *xc_wg_peer_trouble(const Json *settings);
char *xc_wg_peer_problem(const Json *peer);
struct JVec xc_wg_usable_peers(const Json *settings);
struct StrList xc_wg_dropped_peer_notes(const Json *settings);

int xc_fake_ip_pool_bits(const char *pool, int ipv6);  /* -1 when no core reads it */
char *xc_fake_ip_pool_dropped_note(const char *pool);
char *xc_wg_interface_prefix(const Json *entry);
char *xc_wg_address_dropped_note(const Json *entry);
int xc_usable_uuid(const char *v);
int xc_usable_2022_key(const char *method, const char *key);
char *xc_ss2022_key_refusal(const char *method, const char *key);
int xc_condition_stated(const char *field, const Json *value);
int xc_webhook_stated(const Json *rule);

/* ---------- DNS server addresses (XrayDnsAddress.kt) ---------- */

enum XDnsKind { XD_REMOTE, XD_DHCP, XD_LOCAL, XD_FAKEDNS, XD_NONE };
struct XDnsAddr {
	int kind;
	char *scheme;      /* https, h3, tls, quic, tcp or udp */
	char *host;
	int port, has_port;
	int direct;        /* Xray's "+local" suffix */
	char *path;        /* the query path of an HTTPS or HTTP/3 resolver */
	char *iface;       /* dhcp://auto is "" */
};
struct XDnsAddr xd_parse(const char *raw);
char *xd_dropped_reason(const char *raw);

/* ---------- Hysteria, Hysteria2 and TUIC (XrayHysteria.kt) ---------- */

struct HysteriaParams {
	char *password, *up, *down, *ports, *hop_interval;
	char *obfs, *obfs_password;
	int obfs_min_size, obfs_max_size;
	char *bbr_profile;
	int64_t init_stream_window, max_stream_window, init_connection_window, max_connection_window;
};
void xh_params_from_stream(struct HysteriaParams *p, struct XNotes *notes, const Json *stream);
char *xh_windows_dropped_note(const struct HysteriaParams *p, const char *holder);

struct HysteriaEndpoint {
	char *address; int port;
	char *ports, *password, *up, *down, *hop_interval;
};
struct HysteriaEndpoints { struct HysteriaEndpoint *v; size_t n, cap; };
struct HysteriaEndpoints xh_endpoints(const Json *settings, const Json *stream);
void xh_bandwidth(const Json *settings, char **up, char **down);
char *xh_mbps_string(int value);
char *xh_obfs_refusal(const char *mode, const char *password);
void xh_parsed_obfs_anywhere(const Json *settings, char **mode, char **password);
void xh_parsed_obfs(const Json *settings, char **mode, char **password);

struct HopInterval { char *low, *high; };
struct HopInterval xh_hop_interval(const char *raw);
#define MIN_HOP_INTERVAL 5
struct HopInterval xh_dialable_hop_interval(const char *raw, char **note);
char *xh_hop_interval_of(const Json *settings);
int xh_duration_seconds(const char *raw);              /* -1 when not a duration */

struct HysteriaTls { char *sni; int insecure; struct StrList alpn; char *pin, *ech; };
struct HysteriaTls xh_tls(const Json *settings, const Json *stream);
struct HysteriaTls xh_tuic_tls(const Json *outbound, const Json *stream);

char *xh_tuic_setting(const Json *server, const Json *settings, ...);
int xh_tuic_flag(const Json *server, const Json *settings, const char *const *names);
extern const char *const XH_TUIC_ZERO_RTT_NAMES[];
extern const char *const XH_TUIC_DISABLE_SNI_NAMES[];
int xh_tuic_heartbeat_ms(const Json *server, const Json *settings);
int xh_tuic_number(const Json *server, const Json *settings, const char *name);

struct HopPorts { struct PortRanges ranges; struct StrList dropped, colons; };
struct HopPorts xh_hop_ports(const char *ports);
char *xh_hop_ports_joined(const struct HopPorts *p);
struct StrList xh_hop_ports_notes(const struct HopPorts *p);
int xh_first_port_of_range(const char *ports);         /* -1 when none */
int xh_is_hysteria2(const Json *settings, const Json *stream);
char *xh_hysteria_v1_uri_refusal(const Json *settings, const Json *stream);

int xh_mbps_number(const char *raw, int version);      /* -1 when not a rate */
int64_t xh_bits_per_second(const char *raw, int version);   /* -1 when not a rate */
int64_t xh_xray_bits_per_second(const char *raw);      /* -1 when Xray refuses it */
char *xh_core_rate_string(const char *raw, int version);    /* NULL when not a rate */
char *xh_tuic_uuid_refusal(const char *uuid);
struct StrList xh_brutal_rate_notes(const Json *stream);

/* ---------- Xray key canonicalization (XrayKeys.kt) ---------- */

void xk_canonicalize(Json *root);

/* ---------- YAML emitter (MihomoYaml.kt) ---------- */

enum { Y_STR, Y_INT, Y_BOOL, Y_MAP, Y_SEQ, Y_FLOW, Y_COMMENTED };
struct YVal;
struct YMapEnt { char *key; struct YVal *val; };
struct YMap { struct YMapEnt *v; size_t n, cap; };
struct YSeq { struct YVal **v; size_t n, cap; };
struct YVal {
	int t;
	char *s;
	int64_t i;
	struct YMap *map;
	struct YSeq *seq;
	char *comment;         /* Y_COMMENTED: the comment above a sequence item */
	struct YVal *inner;
};
struct YVal *y_str(const char *s);
struct YVal *y_int(int64_t v);
struct YVal *y_bool(int b);
struct YVal *y_map(void);
struct YVal *y_seq(int flow);
struct YVal *y_commented(const char *comment, struct YVal *value);
/* NULL and empty containers are ignored; an existing key is overwritten in place */
void ym_set(struct YVal *map, const char *key, struct YVal *value);
void ym_set_string(struct YVal *map, const char *key, const char *value);
void ym_set_range(struct YVal *map, const char *key, const char *rendered);
void ym_set_int(struct YVal *map, const char *key, int64_t value);   /* 0 is left out, as omitempty */
void ym_set_bool_true(struct YVal *map, const char *key, int value);
struct YVal *ym_get(const struct YVal *map, const char *key);
int ym_has(const struct YVal *map, const char *key);
void ys_push(struct YVal *seq, struct YVal *value);
char *yaml_encode(const struct YVal *value);
char *yaml_quote_string(const char *text);
char *yaml_quote_scalar(const char *text, int flow);
struct YVal *y_flow_seq_of(const struct StrList *items);   /* blank items dropped */

#endif /* HPWNR_CFG_NO_CONVERT */
#endif
