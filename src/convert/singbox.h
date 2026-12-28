#ifndef HPWNR_SINGBOX_H
#define HPWNR_SINGBOX_H
#include "xray.h"

#ifndef HPWNR_NO_SINGBOX

enum { SB_AS_WRITTEN = 3 };

struct SbMap { char **key, **value; size_t n, cap; };
const char *sbm_get(const struct SbMap *m, const char *key);
void sbm_set(struct SbMap *m, const char *key, const char *value);

int sb_has(const struct StrList *items, const char *text);
void sb_add(struct StrList *items, const char *text);
void sb_add_unique(struct StrList *items, const char *text);
char *sb_lower(const char *text);
char *sb_trimmed(const char *text);
char *sb_value_text(const Json *value);
struct JVec sb_list(const Json *value);
struct StrList sb_string_list(const Json *value);
Json *sb_str_array(const struct StrList *items);
Json *sb_int_array(const struct IntList *items);
Json *sb_obj_array(const struct JVec *items);
char *sb_duration(const Json *value);
char *sb_unique_tag(const char *base, const struct StrList *used);
Json *sb_direct(void);
void sb_drop_empty_direct_detours(Json *config);
char *sb_canonical_json(const Json *value);
int sb_json_same(const Json *one, const Json *other);
void sb_jv_remove(struct JVec *items, size_t at);
void sb_jv_append(struct JVec *to, const struct JVec *from);

struct SbResult {
	int status;
	Json *config;
	struct XNotes notes;
};
struct SbOutbounds {
	int status;
	struct JVec outbounds;
	struct XNotes notes;
};
struct SbOutbound {
	Json *outbound;
	const char *kind;
	struct XNotes notes;
};

int sb_convert_ex(const char *input, size_t n, const char *name_fallback, struct SbResult *out);
int sb_convert_outbounds_ex(const char *input, size_t n, const char *name_fallback, struct SbOutbounds *out);
Json *sb_convert_document(const Json *config, const char *name_fallback, struct XNotes *notes);
Json *sb_merge_ex(Json *const *configs, size_t n, struct XNotes *notes);

char *sb_unsupported_reason(const Json *outbound);
struct SbOutbound sb_build_outbound(const Json *outbound, const char *dns_resolver_tag);
char *sb_blackhole_note(const Json *outbound, size_t index);
void sb_apply_tls_fragment(Json *outbound, const Json *fragment, int *applied);
const char *sb_tls_fragment_note(void);
const char *sb_tls_unpinned_note(void);
int sb_sends_over_udp(const Json *outbound);
int sb_usable_host(const char *address);
Json *sb_hysteria2(const Json *outbound, struct XNotes *notes);
Json *sb_hysteria1(const Json *outbound, struct XNotes *notes);
Json *sb_tuic(const Json *outbound, struct XNotes *notes);
Json *sb_build_tls(const Json *stream, const char *address, struct XNotes *notes);
Json *sb_build_transport(const Json *stream, struct XNotes *notes);
void sb_keep_xray_host(const Json *stream, const Json *tls, Json *transport, const char *address);
char *sb_grpc_path_refusal(const Json *stream);
void sb_apply_certificates(const Json *tls_settings, Json *tls, struct XNotes *notes);
void sb_apply_verify_name(const Json *tls_settings, Json *tls, const char *sent,
	const char *address, int insecure, struct XNotes *notes);

struct SbInbound {
	Json *inbound;
	int sniff_enabled, sniff_resolves;
	char *refusal;
	struct XNotes notes;
};
struct SbInbound sb_build_inbound(const Json *inbound);
struct SbRules { struct JVec rules; int *origin; size_t n, cap; };
struct SbRules sb_build_route_rules(const Json *routing, const struct SbMap *balancers,
	const struct SbMap *special_remap, const struct StrList *special_drop,
	struct StrList *rule_sets, struct XNotes *notes);
int sb_matches_address(const Json *rule);
const char *sb_query_strategy(const char *raw);
Json *sb_build_dns(const Json *dns, const Json *fakedns, const char *dns_detour,
	struct StrList *rule_sets, struct XNotes *notes);

#endif
#endif
