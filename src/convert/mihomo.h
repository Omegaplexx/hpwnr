#ifndef HPWNR_MIHOMO_H
#define HPWNR_MIHOMO_H
#include "xray.h"

#ifndef HPWNR_NO_MIHOMO

#define MIHOMO_SELECT_GROUP "PROXY"
#define MIHOMO_AUTO_GROUP "AUTO"
#define MIHOMO_PLAINTEXT_REFUSAL "the source has no TLS layer, and mihomo always uses TLS for this protocol, so a node written here would connect to nothing"
#define MIHOMO_KCP_UNSTATED_NOTE "the node names no mKCP mask, and mihomo masks it as Xray did before 26.1.31: an Xray server from 26.1.31 on answers mihomo only under the original mask (mkcp-original, or mkcp-legacy with no value), and one that names no mask sends mKCP unmasked"
#define MIHOMO_KCP_LEGACY_ORDER_NOTE "the node's mkcp-legacy masks are read as Xray wraps them from 26.6.22, the last outermost; a 26.6.1 server wraps them the other way, the header inside, and does not answer mihomo"

struct MhTagNames;
struct YVec { struct YVal **v; size_t n, cap; };
void yv_push(struct YVec *items, struct YVal *value);
void yv_remove(struct YVec *items, struct YVal *value);

struct MhDiagnostic { char *source, *message; int fatal; };
struct MhDiagnostics { struct MhDiagnostic *v; size_t n, cap; };
struct MhGroup {
	char *name, *type, *strategy, *note;
	struct StrList members;
};
struct MhGroups { struct MhGroup *v; size_t n, cap; };
struct MhChain { struct YVal *proxy; char *tag, *source; };
struct MhChains { struct MhChain *v; size_t n, cap; };

struct MhConversion {
	struct YVec proxies;
	struct MhGroups groups;
	struct StrList routing_rules;
	struct YVal *dns_block, *hosts_block, *sniffer_block;
	struct StrList trusted_certificates;
	struct MhDiagnostics diagnostics;
	int converted, skipped;
	struct UniqueNames names;
	struct StrList balanced;
	struct MhChains chains;
	char *src, *refusal;
	int config_count, routing_source_reported;
	struct StrList conflicts;
};

struct MhResult {
	int status;
	char *yaml;
	int converted, skipped;
	struct XNotes notes;
};

/* Releases yaml and notes returned by mh_convert_ex. Safe for a zeroed result. */
void mh_result_free(struct MhResult *result);

void mh_init(struct MhConversion *c);
void mh_place(struct MhConversion *c, int config_index, const char *path);
void mh_warn(struct MhConversion *c, const char *message);
void mh_warnf(struct MhConversion *c, const char *format, ...);
void mh_skip(struct MhConversion *c, const char *message);
void mh_fail(struct MhConversion *c, const char *message);
void mh_failf(struct MhConversion *c, const char *format, ...);
void mh_diag_truncate(struct MhConversion *c, size_t size);
void mh_render_notes(struct MhConversion *c, struct XNotes *notes);
int mh_has(const struct StrList *items, const char *text);
void mh_add_unique(struct StrList *items, const char *text);
char *mh_trim(const char *text);
char *mh_lower(const char *text);
char *mh_upper(const char *text);
size_t *mh_name_order(size_t n, char *const *names);
struct JVec mh_list(const Json *value);
struct YVal *mh_flow(const struct StrList *items);
struct YVal *mh_strings(const struct StrList *items, int flow);
char *mh_sanitize_name(const char *raw);
char *mh_name(struct MhConversion *c, const char *preferred, const char *tag,
	const char *proto, const char *host, int port);
struct YVal *mh_base(struct MhConversion *c, const char *name, const char *type,
	const char *server, int port);
void mh_udp(struct YVal *proxy);
void mh_apply_dialer(struct MhConversion *c, struct YVal *proxy, const Json *outbound);
void mh_apply_mux(struct MhConversion *c, struct YVal *proxy, const Json *outbound, const char *proto);
void mh_resolve_chains(struct MhConversion *c, struct YVec *proxies,
	const struct MhTagNames *tags, const struct MhTagNames *freedoms);

struct MhTagName { char *tag; struct StrList names; Json *outbound; };
struct MhTagNames { struct MhTagName *v; size_t n, cap; };
struct MhTagName *mh_tag(struct MhTagNames *tags, const char *name, int create);
void mh_tag_add(struct MhTagNames *tags, const char *tag, const char *name);

void mh_vless(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_vmess(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_trojan(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_shadowsocks(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_socks(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_http(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_wireguard(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_hysteria2(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_hysteria(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);
void mh_tuic(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out);

struct MhTlsTarget { const char *sni_key; int explicit_tls; };
extern const struct MhTlsTarget MH_TLS_V2RAY, MH_TLS_TROJAN;
void mh_apply_tls(struct MhConversion *c, struct YVal *proxy, const Json *stream,
	const struct MhTlsTarget *target);
void mh_apply_transport(struct MhConversion *c, struct YVal *proxy, const Json *stream, const char *proto);
void mh_apply_proxy_tls(struct MhConversion *c, struct YVal *proxy, const Json *tls,
	const Json *stream, const char *kind, size_t said_from);
void mh_apply_cert_pin_value(struct MhConversion *c, struct YVal *proxy, const char *raw, const char *field);
void mh_apply_ech_value(struct MhConversion *c, struct YVal *proxy, const char *raw, const char *field);
void mh_apply_ech(struct MhConversion *c, struct YVal *proxy, const Json *tls);
void mh_apply_name_cert_verify(struct MhConversion *c, struct YVal *proxy, const Json *tls);
void mh_apply_client_fingerprint(struct MhConversion *c, struct YVal *proxy, const char *raw);
char *mh_pin(const char *raw);
char *mh_kcp_refusal(const struct KcpMask *mask);
struct YVal *mh_xhttp_options(struct MhConversion *c, const Json *cfg);
void mh_split_early_data(const char *path, char **bare, int *early);

struct MhHealthCheck { const char *url; int interval; };
struct YVal *mh_build_document(struct MhConversion *c, struct MhHealthCheck health);

typedef const char *(*MhTarget)(void *context, const char *tag);
void mh_routing_rules(struct MhConversion *c, const Json *routing, MhTarget target,
	void *context, struct StrList *out);
struct YVal *mh_sniffer(struct MhConversion *c, const Json *config);
struct YVal *mh_dns(struct MhConversion *c, const Json *config);
struct YVal *mh_hosts(struct MhConversion *c, const Json *config);

int mh_convert_ex(const char *input, size_t n, struct MhResult *out);

#ifndef HPWNR_NO_MIHOMO
enum { MH_OK = 0, MH_NOT_XRAY = 1, MH_UNSUPPORTED = 2 };
int mh_convert(const char *input, size_t n, char **yaml);
int mh_classify(const char *input, size_t n);
#endif

#endif
#endif
