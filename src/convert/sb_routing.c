#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

const char *sb_query_strategy(const char *raw)
{
	char *name = xs_normalize_query_strategy(raw);
	if (!*name) return NULL;
	if (!strcmp(name, "UseIPv4")) return "ipv4_only";
	if (!strcmp(name, "UseIPv6")) return "ipv6_only";
	return "prefer_ipv4";
}

static int listen_port(const Json *raw)
{
	int64_t port;
	if (!raw) return 0;
	if (raw->t == J_ARR) return raw->len ? listen_port(raw->v[0]) : 0;
	if (raw->t == J_NUM) {
		if (raw->n != (double)(int64_t)raw->n || raw->n < 1 || raw->n > 65535) return 0;
		return (int)raw->n;
	}
	if (raw->t == J_STR) {
		char *text = sb_trimmed(raw->s);
		size_t i, n = strlen(text);
		if (!n || n > 5 || !parse_i64(text, &port) || port < 1 || port > 65535) return 0;
		for (i = 0; i < n; i++) if (text[i] < '0' || text[i] > '9') return 0;
		return (int)port;
	}
	return 0;
}

static char *listen_address(const Json *inbound, const char *fallback, struct XNotes *notes)
{
	Json *raw = xj_opt(inbound, "listen");
	char *text;
	if (!raw) return xdup(fallback);
	text = sb_trimmed(sb_value_text(raw));
	if (*text == '[' && text[strlen(text) - 1] == ']') text = cv_strip_brackets(text);
	if (!*text) return xdup(fallback);
	if (cv_is_ip_literal(text)) return text;
	xn_addf(notes, "inbound listen \"%s\" is no address sing-box can listen on, so %s was used", sb_value_text(raw), fallback);
	return xdup(fallback);
}

struct SbInbound sb_build_inbound(const Json *inbound)
{
	struct SbInbound result = {0};
	const char *proto = xj_protocol(inbound);
	Json *sniffing = xj_obj(inbound, "sniffing"), *override, *settings, *outbound;
	int port, has_override;
	if (!sniffing) sniffing = j_obj();
	override = xj_arr(sniffing, "destOverride");
	has_override = override && override->len;
	result.sniff_enabled = xj_bool(sniffing, "enabled");
	result.sniff_resolves = result.sniff_enabled && has_override && !xj_bool(sniffing, "routeOnly");
	if (result.sniff_enabled) {
		struct StrList excluded;
		if (xj_bool(sniffing, "metadataOnly"))
			xn_add(&result.notes, "sniffing.metadataOnly reads only the connection's own metadata, which sing-box has no field for, so it was dropped");
		excluded = xj_str_list(sniffing, "domainsExcluded");
		if (excluded.n) xn_addf(&result.notes, "sniffing.domainsExcluded keeps %zu name(s) out of sniffing, which sing-box has no field for, so they were dropped", excluded.n);
		excluded = xj_str_list(sniffing, "ipsExcluded");
		if (excluded.n) xn_addf(&result.notes, "sniffing.ipsExcluded keeps %zu address(es) out of sniffing, which sing-box has no field for, so they were dropped", excluded.n);
	}
	port = listen_port(xj_opt(inbound, "port"));
	if (!strcmp(proto, "dokodemo-door")) {
		char *network;
		settings = xj_obj(inbound, "settings"); if (!settings) settings = j_obj();
		outbound = j_obj();
		j_set(outbound, "type", j_str("direct")); j_set(outbound, "tag", j_str(j_opt_str(inbound, "tag", "direct-in")));
		j_set(outbound, "listen", j_str(listen_address(inbound, "0.0.0.0", &result.notes)));
		j_set(outbound, "listen_port", port ? j_int(port) : j_null());
		network = xj_str(settings, "network"); if (!*network) network = xdup("tcp");
		if (!strcmp(network, "tcp") || !strcmp(network, "udp")) j_set(outbound, "network", j_str(network));
		if (xj_truthy(xj_opt(settings, "address"))) j_set(outbound, "override_address", j_str(xj_str(settings, "address")));
		port = listen_port(xj_opt(settings, "port")); if (port) j_set(outbound, "override_port", j_int(port));
		result.inbound = outbound; return result;
	}
	if (in_list(proto, "vmess|vless|trojan|shadowsocks")) {
		result.refusal = fmt("a %s inbound listens for other clients, which this converts nothing for, so it was dropped", proto); return result;
	}
	if (!in_list(proto, "socks|http|mixed")) {
		result.refusal = fmt("the %s inbound has no form here, which carries socks, http and mixed, so it was dropped", *proto ? proto : "unnamed"); return result;
	}
	if (!port) {
		result.refusal = fmt("the %s inbound names no single port to listen on, which is the only form sing-box takes, so it was dropped", proto); return result;
	}
	outbound = j_obj();
	j_set(outbound, "type", j_str(proto)); j_set(outbound, "tag", j_str(j_opt_str(inbound, "tag", proto)));
	j_set(outbound, "listen", j_str(listen_address(inbound, "127.0.0.1", &result.notes))); j_set(outbound, "listen_port", j_int(port));
	settings = xj_obj(inbound, "settings");
	if (settings) {
		int accounts_named = xj_opt(settings, "accounts") != NULL;
		Json *accounts = xj_arr(settings, accounts_named ? "accounts" : "users");
		if (accounts && accounts->len) {
			Json *users = j_arr();
			size_t i;
			for (i = 0; i < accounts->len; i++) {
				Json *account = j_arr_obj(accounts, i), *user;
				if (!account) continue;
				user = j_obj(); j_set(user, "username", j_str(j_opt_str(account, "user", "")));
				j_set(user, "password", j_str(j_opt_str(account, "pass", ""))); j_push(users, user);
			}
			j_set(outbound, "users", users);
		}
	}
	result.inbound = outbound;
	return result;
}

struct DomainSplit { struct StrList full, suffix, keyword, regex, geosite; };
struct IpSplit {
	struct StrList cidr, geoip, geoip_not;
	int is_private, not_private;
};

static struct DomainSplit split_domains(const struct JVec *domains, struct StrList *dropped)
{
	struct DomainSplit out = {0};
	size_t i;
	for (i = 0; domains && i < domains->n; i++) {
		struct XName name;
		if (domains->v[i]->t != J_STR) continue;
		name = xc_name(domains->v[i]->s);
		if (name.kind == XN_EXACT) sl_add(&out.full, name.value);
		else if (name.kind == XN_SUFFIX) sl_add(&out.suffix, name.value);
		else if (name.kind == XN_KEYWORD) sl_add(&out.keyword, name.value);
		else if (name.kind == XN_PATTERN) sl_add(&out.regex, name.value);
		else if (name.kind == XN_GEOSITE) sl_add(&out.geosite, name.value);
		else if (name.kind == XN_EXTERNAL || *sb_trimmed(domains->v[i]->s)) sl_add(dropped, domains->v[i]->s);
	}
	return out;
}

static struct IpSplit split_ips(const struct JVec *ips, struct StrList *dropped)
{
	struct IpSplit out = {0};
	size_t i;
	for (i = 0; ips && i < ips->n; i++) {
		struct XAddress address;
		if (ips->v[i]->t != J_STR) continue;
		address = xc_address(ips->v[i]->s);
		if (address.kind == XA_CIDR) sl_add(&out.cidr, address.value);
		else if (address.kind == XA_COUNTRY) sl_add(&out.geoip, address.value);
		else if (address.kind == XA_NOT_COUNTRY) sl_add(&out.geoip_not, address.value);
		else if (address.kind == XA_PRIVATE) out.is_private = 1;
		else if (address.kind == XA_NOT_PRIVATE) out.not_private = 1;
		else if (address.kind == XA_EXTERNAL || *sb_trimmed(ips->v[i]->s)) sl_add(dropped, ips->v[i]->s);
	}
	return out;
}

static char *country_set(const char *code, struct StrList *sets)
{
	char *tag = fmt("geoip-%s", sb_lower(code));
	sb_add_unique(sets, tag);
	return tag;
}

static void add_rule_sets(Json *rule, const struct StrList *tags)
{
	struct StrList existing = {0, 0, 0};
	Json *old = xj_arr(rule, "rule_set");
	size_t i;
	for (i = 0; old && i < old->len; i++) sl_add(&existing, j_arr_str(old, i));
	for (i = 0; i < tags->n; i++) sb_add_unique(&existing, tags->v[i]);
	j_set(rule, "rule_set", sb_str_array(&existing));
}

static void apply_domains(Json *rule, const struct DomainSplit *split, struct StrList *sets)
{
	struct StrList tags = {0, 0, 0};
	size_t i;
	if (split->full.n) j_set(rule, "domain", sb_str_array(&split->full));
	if (split->suffix.n) j_set(rule, "domain_suffix", sb_str_array(&split->suffix));
	if (split->keyword.n) j_set(rule, "domain_keyword", sb_str_array(&split->keyword));
	if (split->regex.n) j_set(rule, "domain_regex", sb_str_array(&split->regex));
	for (i = 0; i < split->geosite.n; i++) {
		char *tag = fmt("geosite-%s", sb_lower(split->geosite.v[i]));
		sb_add_unique(sets, tag); sb_add_unique(&tags, tag);
	}
	if (tags.n) add_rule_sets(rule, &tags);
}

struct Deferred {
	struct StrList inverted, source, inverted_source;
	int not_private, not_private_source;
};

static int deferred_size(const struct Deferred *d)
{
	return (int)(d->inverted.n + d->source.n + d->inverted_source.n + d->not_private + d->not_private_source);
}
static int deferred_source(const struct Deferred *d)
{
	return d->source.n || d->inverted_source.n || d->not_private_source;
}

static Json *known_addresses(Json *inverted)
{
	Json *out = j_obj(), *rules = j_arr(), *addresses = j_obj(), *all = j_arr();
	j_push(all, j_str("0.0.0.0/0")); j_push(all, j_str("::/0"));
	j_set(addresses, "ip_cidr", all); j_push(rules, addresses); j_push(rules, inverted);
	j_set(out, "type", j_str("logical")); j_set(out, "mode", j_str("and")); j_set(out, "rules", rules);
	return out;
}

static Json *source_part(Json *source, const struct Deferred *d)
{
	Json *alts = j_arr();
	size_t i;
	if (source->len) j_push(alts, source);
	if (d->not_private_source) {
		Json *part = j_obj(); j_set(part, "source_ip_is_private", j_bool(1)); j_set(part, "invert", j_bool(1)); j_push(alts, part);
	}
	if (d->source.n) {
		Json *part = j_obj(); j_set(part, "rule_set", sb_str_array(&d->source));
		j_set(part, "rule_set_ip_cidr_match_source", j_bool(1)); j_push(alts, part);
	}
	for (i = 0; i < d->inverted_source.n; i++) {
		Json *part = j_obj(), *one = j_arr();
		j_push(one, j_str(d->inverted_source.v[i])); j_set(part, "rule_set", one);
		j_set(part, "rule_set_ip_cidr_match_source", j_bool(1)); j_set(part, "invert", j_bool(1)); j_push(alts, part);
	}
	if (alts->len == 1) return alts->v[0];
	{
		Json *out = j_obj(); j_set(out, "type", j_str("logical")); j_set(out, "mode", j_str("or")); j_set(out, "rules", alts); return out;
	}
}

static Json *regroup(Json *rule, const struct Deferred *d)
{
	Json *domain = j_obj(), *ip = j_obj(), *source = j_obj(), *other = j_obj(), *outbound = NULL, *action = NULL;
	size_t i;
	int has_domain, has_ip;
	for (i = 0; i < rule->len; i++) {
		const char *key = rule->k[i];
		Json *value = rule->v[i];
		if (!strcmp(key, "outbound")) outbound = value;
		else if (!strcmp(key, "action")) action = value;
		else if (in_list(key, "domain|domain_suffix|domain_keyword|domain_regex")) j_set(domain, key, j_clone(value));
		else if (in_list(key, "ip_cidr|ip_is_private")) j_set(ip, key, j_clone(value));
		else if (in_list(key, "source_ip_cidr|source_ip_is_private") && deferred_source(d)) j_set(source, key, j_clone(value));
		else if (!strcmp(key, "rule_set")) {
			struct StrList geosite = {0, 0, 0}, geoip = {0, 0, 0};
			size_t k;
			for (k = 0; value->t == J_ARR && k < value->len; k++) {
				const char *tag = j_arr_str(value, k);
				sl_add(!strncmp(tag, "geoip-", 6) ? &geoip : &geosite, tag);
			}
			if (geosite.n) j_set(domain, "rule_set", sb_str_array(&geosite));
			if (geoip.n) j_set(ip, "rule_set", sb_str_array(&geoip));
		} else j_set(other, key, j_clone(value));
	}
	has_domain = domain->len > 0;
	has_ip = ip->len > 0 || d->inverted.n || d->not_private;
	if (!(has_domain && has_ip) && !d->inverted.n && !d->not_private && !deferred_source(d)) return rule;
	{
		Json *ip_part = NULL, *parts = j_arr(), *out;
		if (has_ip) {
			if (!d->inverted.n && !d->not_private) ip_part = ip;
			else {
				Json *alts = j_arr();
				if (ip->len) j_push(alts, ip);
				if (d->not_private) {
					Json *part = j_obj(); j_set(part, "ip_is_private", j_bool(1)); j_set(part, "invert", j_bool(1));
					j_push(alts, known_addresses(part));
				}
				for (i = 0; i < d->inverted.n; i++) {
					Json *part = j_obj(), *one = j_arr(); j_push(one, j_str(d->inverted.v[i]));
					j_set(part, "rule_set", one); j_set(part, "invert", j_bool(1)); j_push(alts, known_addresses(part));
				}
				if (alts->len == 1) ip_part = alts->v[0];
				else { ip_part = j_obj(); j_set(ip_part, "type", j_str("logical")); j_set(ip_part, "mode", j_str("or")); j_set(ip_part, "rules", alts); }
			}
		}
		if (has_domain) j_push(parts, domain);
		if (ip_part) j_push(parts, ip_part);
		if (deferred_source(d)) j_push(parts, source_part(source, d));
		if (other->len) j_push(parts, other);
		if (parts->len == 1) {
			out = parts->v[0];
			if (outbound) j_set(out, "outbound", j_clone(outbound));
			if (action) j_set(out, "action", j_clone(action));
			return out;
		}
		out = j_obj(); j_set(out, "type", j_str("logical")); j_set(out, "mode", j_str("and")); j_set(out, "rules", parts);
		if (outbound) j_set(out, "outbound", j_clone(outbound));
		if (action) j_set(out, "action", j_clone(action));
		return out;
	}
}

static int rule_condition(const char *key)
{
	return in_list(key, "domain|ip|port|sourcePort|network|source|user|inboundTag|protocol|attrs|process|domains|sourceIP|vlessRoute|localIP|localPort");
}

struct Shape { size_t length, rule_sets; int deferred; };
static struct Shape shape_of(const Json *rule, const struct Deferred *d)
{
	Json *sets = xj_arr(rule, "rule_set");
	return (struct Shape){rule->len, sets ? sets->len : 0, deferred_size(d)};
}
static int same_shape(struct Shape a, struct Shape b)
{
	return a.length == b.length && a.rule_sets == b.rule_sets && a.deferred == b.deferred;
}

static void put_ports(Json *rule, const Json *raw, const char *source_key, const char *single_key,
	const char *range_key, struct XNotes *notes)
{
	struct RulePorts ports = xc_rule_ports(raw);
	struct StrList ranges = {0, 0, 0};
	size_t i;
	for (i = 0; i < ports.dropped.n; i++)
		xn_addf(notes, "routing %s \"%s\" is not a port or a port range, so it was dropped", source_key, ports.dropped.v[i]);
	if (ports.singles.n) j_set(rule, single_key, sb_int_array(&ports.singles));
	for (i = 0; i < ports.ranges.n; i++) sl_add(&ranges, fmt("%d:%d", ports.ranges.lo[i], ports.ranges.hi[i]));
	if (ranges.n) j_set(rule, range_key, sb_str_array(&ranges));
}

static void drop_unreadable(size_t index, const struct StrList *dropped, int domains, struct XNotes *notes)
{
	if (!dropped->n) return;
	xn_addf(notes, "routing.rules[%zu]: %s is not %s the core can read%s and was dropped from the rule", index,
		sl_join(dropped, ", "), domains ? "a name condition" : "an address", domains ? "" : " (or names an Xray data file)");
}

static int apply_conditions(const Json *xray, size_t index, Json *rule, struct StrList *sets,
	struct Deferred *deferred, struct XNotes *notes)
{
	int lost = 0;
	size_t k;
#define BEFORE() struct Shape before = shape_of(rule, deferred)
#define STATED(field) do { if (same_shape(before, shape_of(rule, deferred))) { lost = 1; \
	xn_addf(notes, "routing.rules[%zu]: narrows by %s with nothing the core can express, so the rule was dropped rather than applied to traffic it was not meant for", index, field); } } while (0)
	if (j_has(xray, "inboundTag")) {
		BEFORE(); struct StrList values = sb_string_list(xj_opt(xray, "inboundTag"));
		if (values.n) j_set(rule, "inbound", sb_str_array(&values)); STATED("inboundTag");
	}
	if (j_has(xray, "protocol")) {
		BEFORE(); struct StrList values = sb_string_list(xj_opt(xray, "protocol"));
		if (values.n) j_set(rule, "protocol", sb_str_array(&values)); STATED("protocol");
	}
	if (j_has(xray, "network")) {
		BEFORE(); struct StrList values = {0, 0, 0}, valid = {0, 0, 0};
		Json *raw = xj_opt(xray, "network");
		if (raw && raw->t == J_STR) {
			char *copy = xdup(raw->s), *part, *save = NULL;
			for (part = strtok_r(copy, ",", &save); part; part = strtok_r(NULL, ",", &save)) sl_add(&values, part);
		} else values = sb_string_list(raw);
		for (k = 0; k < values.n; k++) {
			char *network = sb_trimmed(values.v[k]); if (in_list(network, "tcp|udp")) sl_add(&valid, network);
		}
		if (valid.n) j_set(rule, "network", sb_str_array(&valid)); STATED("network");
	}
	if (j_has(xray, "port")) { BEFORE(); put_ports(rule, xj_opt(xray, "port"), "port", "port", "port_range", notes); STATED("port"); }
	if (j_has(xray, "sourcePort")) { BEFORE(); put_ports(rule, xj_opt(xray, "sourcePort"), "sourcePort", "source_port", "source_port_range", notes); STATED("sourcePort"); }
	{
		const char *source_key = !xj_opt(xray, "sourceIP") ? "source" : "sourceIP";
		if (j_has(xray, source_key)) {
			BEFORE(); struct StrList dropped = {0, 0, 0};
			struct IpSplit split = split_ips(&(struct JVec){0}, &dropped);
			struct JVec raw = sb_list(xj_opt(xray, source_key));
			split = split_ips(&raw, &dropped);
			drop_unreadable(index, &dropped, 0, notes);
			if (split.cidr.n) j_set(rule, "source_ip_cidr", sb_str_array(&split.cidr));
			if (split.is_private) j_set(rule, "source_ip_is_private", j_bool(1));
			deferred->not_private_source |= split.not_private;
			for (k = 0; k < split.geoip.n; k++) sl_add(&deferred->source, country_set(split.geoip.v[k], sets));
			for (k = 0; k < split.geoip_not.n; k++) sl_add(&deferred->inverted_source, country_set(split.geoip_not.v[k], sets));
			STATED(source_key);
		}
	}
	if (j_has(xray, "domain") || xc_condition_stated("domains", xj_opt(xray, "domains"))) {
		BEFORE(); struct StrList dropped = {0, 0, 0};
		struct JVec first = sb_list(xj_opt(xray, "domain")), second = sb_list(xj_opt(xray, "domains"));
		struct DomainSplit split;
		sb_jv_append(&first, &second); split = split_domains(&first, &dropped);
		drop_unreadable(index, &dropped, 1, notes); apply_domains(rule, &split, sets); STATED("domain");
	}
	if (j_has(xray, "ip")) {
		BEFORE(); struct StrList dropped = {0, 0, 0};
		struct JVec raw = sb_list(xj_opt(xray, "ip"));
		struct IpSplit split = split_ips(&raw, &dropped);
		drop_unreadable(index, &dropped, 0, notes);
		if (split.cidr.n) j_set(rule, "ip_cidr", sb_str_array(&split.cidr));
		if (split.is_private) j_set(rule, "ip_is_private", j_bool(1));
		deferred->not_private |= split.not_private;
		for (k = 0; k < split.geoip.n; k++) {
			struct StrList one = {0, 0, 0}; sl_add(&one, country_set(split.geoip.v[k], sets)); add_rule_sets(rule, &one);
		}
		for (k = 0; k < split.geoip_not.n; k++) sl_add(&deferred->inverted, country_set(split.geoip_not.v[k], sets));
		STATED("ip");
	}
	if (j_has(xray, "attrs")) {
		lost = 1; xn_addf(notes, "routing.rules[%zu]: the attrs condition has no sing-box equivalent, so the rule was dropped rather than applied to traffic it was not meant for", index);
	}
	{
		static const char *const fields[] = {"vlessRoute", "localIP", "localPort"};
		for (k = 0; k < 3; k++) if (xc_condition_stated(fields[k], xj_opt(xray, fields[k]))) {
			lost = 1; xn_addf(notes, "routing.rules[%zu]: the %s condition has no sing-box equivalent, so the rule was dropped rather than applied to traffic it was not meant for", index, fields[k]);
		}
	}
	if (xc_webhook_stated(xray)) xn_addf(notes, "routing.rules[%zu]: its webhook has no sing-box equivalent and was dropped", index);
	if (j_has(xray, "user")) {
		BEFORE(); struct StrList values = sb_string_list(xj_opt(xray, "user"));
		if (values.n) j_set(rule, "auth_user", sb_str_array(&values)); STATED("user");
	}
	if (xc_condition_stated("process", xj_opt(xray, "process"))) {
		BEFORE(); struct StrList values = sb_string_list(xj_opt(xray, "process"));
		if (values.n) j_set(rule, "process_name", sb_str_array(&values)); STATED("process");
	}
#undef BEFORE
#undef STATED
	return lost;
}

static Json *rule_target(const Json *xray, const struct SbMap *balancers, const struct SbMap *remap,
	const struct StrList *drop)
{
	Json *rule = j_obj();
	const char *tag, *mapped;
	if (!*j_opt_str(xray, "outboundTag", "") && j_has(xray, "balancerTag")) {
		tag = j_opt_str(xray, "balancerTag", ""); if (sb_has(drop, tag)) return NULL;
		mapped = sbm_get(balancers, tag); j_set(rule, "outbound", j_str(mapped ? mapped : tag)); return rule;
	}
	if (j_has(xray, "outboundTag")) {
		tag = j_opt_str(xray, "outboundTag", ""); if (sb_has(drop, tag)) return NULL;
		mapped = sbm_get(remap, tag); j_set(rule, mapped ? "action" : "outbound", j_str(mapped ? mapped : tag)); return rule;
	}
	return NULL;
}

static void rules_push(struct SbRules *out, Json *rule, int origin)
{
	if (out->n == out->cap) {
		out->cap = out->cap ? out->cap * 2 : 8;
		out->rules.v = xrealloc(out->rules.v, out->cap * sizeof *out->rules.v);
		out->origin = xrealloc(out->origin, out->cap * sizeof *out->origin);
	}
	out->rules.v[out->n] = rule; out->origin[out->n] = origin; out->n++; out->rules.n = out->n;
}

struct SbRules sb_build_route_rules(const Json *routing, const struct SbMap *balancers,
	const struct SbMap *special_remap, const struct StrList *special_drop,
	struct StrList *rule_sets, struct XNotes *notes)
{
	struct SbRules out = {0};
	Json *rules = xj_arr(routing, "rules");
	size_t i, k;
	for (i = 0; rules && i < rules->len; i++) {
		Json *xray = j_arr_obj(rules, i), *rule;
		struct Deferred deferred = {0};
		const char *type;
		int lost, named = 0, conditions = 0;
		if (!xray) continue;
		type = j_opt_str(xray, "type", ""); if (*type && strcmp(type, "field")) continue;
		rule = rule_target(xray, balancers, special_remap, special_drop); if (!rule) continue;
		lost = apply_conditions(xray, i, rule, rule_sets, &deferred, notes);
		for (k = 0; k < xray->len; k++) if (rule_condition(xray->k[k])) { named = 1; break; }
		for (k = 0; k < rule->len; k++) if (!in_list(rule->k[k], "outbound|action|invert|server|strategy")) conditions++;
		conditions += deferred_size(&deferred);
		if (lost || (named && !conditions)) {
			if (!lost) xn_addf(notes, "routing.rules[%zu]: nothing in its condition could be said in sing-box's terms, so the rule was dropped rather than applied to everything", i);
			continue;
		}
		rules_push(&out, regroup(rule, &deferred), (int)i);
	}
	out.rules.cap = out.cap;
	return out;
}

int sb_matches_address(const Json *rule)
{
	Json *sets, *nested;
	size_t i;
	if (j_has(rule, "ip_cidr") || j_has(rule, "ip_is_private")) return 1;
	sets = xj_arr(rule, "rule_set");
	for (i = 0; sets && i < sets->len; i++) if (!strncmp(j_arr_str(sets, i), "geoip-", 6)) return 1;
	nested = xj_arr(rule, "rules");
	for (i = 0; nested && i < nested->len; i++) {
		Json *one = j_arr_obj(nested, i); if (one && sb_matches_address(one)) return 1;
	}
	return 0;
}

#endif
