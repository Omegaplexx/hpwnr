#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static char *domain_fragment(const char *entry)
{
	struct XName name = xc_name(entry);
	if (name.kind == XN_EXACT) return fmt("DOMAIN,%s", name.value);
	if (name.kind == XN_SUFFIX) return fmt("DOMAIN-SUFFIX,%s", name.value);
	if (name.kind == XN_KEYWORD) return fmt("DOMAIN-KEYWORD,%s", name.value);
	if (name.kind == XN_GEOSITE) return fmt("GEOSITE,%s", name.value);
	if (name.kind != XN_PATTERN) return NULL;
	{
		const char *pattern = name.value;
		struct Buf out = {0};
		size_t i = 0, n = strlen(pattern);
		while (i < n) {
			if (i + 1 < n && pattern[i] == '\\' && pattern[i + 1] == 'Q') {
				size_t end = i + 2;
				const char *mark = strstr(pattern + i + 2, "\\E");
				if (mark) end = (size_t)(mark - pattern); else end = n;
				while (i + 2 < end) {
					unsigned char c = (unsigned char)pattern[i + 2];
					if (c < 128 && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) bputc(&out, '\\');
					bputc(&out, (char)c); i++;
				}
				i = end < n ? end + 2 : n;
			} else if (i + 1 < n && pattern[i] == '\\' && pattern[i + 1] == 'C') return NULL;
			else if (pattern[i] == '\\' && i + 1 < n) { bput(&out, pattern + i, 2); i += 2; }
			else if (i + 4 <= n && !strncmp(pattern + i, "(?P<", 4)) { bputs(&out, "(?<"); i += 4; }
			else bputc(&out, pattern[i++]);
		}
		return fmt("DOMAIN-REGEX,%s", out.p ? out.p : "");
	}
}
static char *known_addresses(const char *negation, const char *suffix)
{
	if (!*suffix) return xdup(negation);
	return fmt("AND,((OR,((IP-CIDR,0.0.0.0/0%s),(IP-CIDR6,::/0%s))),(%s))", suffix, suffix, negation);
}
static char *ip_fragment(const char *entry, int no_resolve)
{
	struct XAddress address = xc_address(entry);
	const char *suffix = no_resolve ? ",no-resolve" : "";
	if (address.kind == XA_CIDR) return fmt("IP-CIDR,%s%s", address.value, suffix);
	if (address.kind == XA_COUNTRY) return fmt("GEOIP,%s%s", address.value, suffix);
	if (address.kind == XA_NOT_COUNTRY) return known_addresses(fmt("NOT,((GEOIP,%s%s))", address.value, suffix), suffix);
	if (address.kind == XA_PRIVATE) return fmt("GEOIP,private%s", suffix);
	if (address.kind == XA_NOT_PRIVATE) return known_addresses(fmt("NOT,((GEOIP,private%s))", suffix), suffix);
	return NULL;
}
static char *source_fragment(const char *entry)
{
	struct XAddress address = xc_address(entry);
	if (address.kind == XA_CIDR) return fmt("SRC-IP-CIDR,%s", address.value);
	if (address.kind == XA_COUNTRY) return fmt("SRC-GEOIP,%s", address.value);
	if (address.kind == XA_NOT_COUNTRY) return fmt("NOT,((SRC-GEOIP,%s))", address.value);
	if (address.kind == XA_PRIVATE) return xdup("SRC-GEOIP,private");
	if (address.kind == XA_NOT_PRIVATE) return xdup("NOT,((SRC-GEOIP,private))");
	return NULL;
}
static char *any_of(struct StrList *fragments)
{
	struct Buf out = {0};
	size_t i;
	if (!fragments->n) return NULL;
	if (fragments->n == 1) return xdup(fragments->v[0]);
	bputs(&out, "OR,(");
	for (i = 0; i < fragments->n; i++) { if (i) bputc(&out, ','); bputc(&out, '('); bputs(&out, fragments->v[i]); bputc(&out, ')'); }
	bputc(&out, ')'); return out.p;
}
static char *port_list(struct MhConversion *c, const Json *value, const char *key)
{
	struct RulePorts ports = xc_rule_ports(value);
	struct StrList out = {0};
	size_t i;
	for (i = 0; i < ports.dropped.n; i++) mh_warnf(c, "%s \"%s\" is not a port or a port range, so it was dropped", key, ports.dropped.v[i]);
	for (i = 0; i < ports.singles.n; i++) sl_add(&out, fmt("%d", ports.singles.v[i]));
	for (i = 0; i < ports.ranges.n; i++) sl_add(&out, fmt("%d-%d", ports.ranges.lo[i], ports.ranges.hi[i]));
	return sl_join(&out, "/");
}
static char *rule_line(struct MhConversion *c, struct StrList *groups, const char *target,
	int everything, size_t index)
{
	struct Buf out = {0};
	size_t i;
	if (!groups->n) {
		if (everything) return fmt("MATCH,%s", target);
		mh_warnf(c, "routing.rules[%zu] had no condition mihomo can express and was dropped", index); return NULL;
	}
	if (groups->n == 1) {
		char *group = groups->v[0];
		size_t n = strlen(group);
		int suffix = n >= 11 && !strcmp(group + n - 11, ",no-resolve");
		if (suffix && strncmp(group, "OR,", 3) && strncmp(group, "NOT,", 4))
			return fmt("%.*s,%s,no-resolve", (int)(n - 11), group, target);
		return fmt("%s,%s", group, target);
	}
	bputs(&out, "AND,(");
	for (i = 0; i < groups->n; i++) { if (i) bputc(&out, ','); bputc(&out, '('); bputs(&out, groups->v[i]); bputc(&out, ')'); }
	bputs(&out, "),"); bputs(&out, target); return out.p;
}
void mh_routing_rules(struct MhConversion *c, const Json *routing, MhTarget target,
	void *context, struct StrList *out)
{
	struct JVec rules = xj_obj_list(routing, "rules");
	int no_resolve = !xj_routing_resolves(xj_str(routing, "domainStrategy"));
	size_t index;
	for (index = 0; index < rules.n; index++) {
		Json *rule = rules.v[index];
		char *type = xj_str(rule, "type"), *tag, *destination;
		struct StrList groups = {0};
		int lost = 0, everything = 1, whole = 0;
		static const char *const named[] = {"domains", "sourceIP", "process", "vlessRoute", "localIP", "localPort", NULL};
		static const char *const extra[] = {"process", "vlessRoute", "localIP", "localPort", NULL};
		size_t i;
#define CONDITION(field, fragment) do { \
		char *one_ = (fragment); everything = 0; \
		if (one_) sl_add(&groups, one_); \
		else { whole = 1; mh_warnf(c, "routing.rules[%zu] narrows by %s with nothing mihomo can express, so the rule was dropped rather than applied to traffic it was not meant for", index, field); } \
	} while (0)
		if (*type && strcmp(type, "field")) continue;
		tag = xj_str(rule, "outboundTag"); if (!*tag) tag = xj_str(rule, "balancerTag");
		destination = (char *)target(context, tag);
		if (!destination) {
			mh_warnf(c, "routing.rules[%zu] points at \"%s\", which produced no proxy here; the rule was dropped", index, tag); continue;
		}
		if (j_has(rule, "domain") || xc_condition_stated("domains", xj_opt(rule, "domains"))) {
			struct StrList entries = xj_str_list(rule, "domain"), more = xj_str_list(rule, "domains"), fragments = {0};
			for (i = 0; i < more.n; i++) sl_add(&entries, more.v[i]);
			for (i = 0; i < entries.n; i++) { char *f = domain_fragment(entries.v[i]); if (f) sl_add(&fragments, f); else lost = 1; }
			CONDITION("domain", any_of(&fragments));
		}
		if (j_has(rule, "ip")) {
			struct StrList entries = xj_str_list(rule, "ip"), fragments = {0};
			for (i = 0; i < entries.n; i++) { char *f = ip_fragment(entries.v[i], no_resolve); if (f) sl_add(&fragments, f); else lost = 1; }
			CONDITION("ip", any_of(&fragments));
		}
		if (j_has(rule, "port")) {
			char *ports = port_list(c, xj_opt(rule, "port"), "port"); CONDITION("port", *ports ? fmt("DST-PORT,%s", ports) : NULL);
		}
		if (j_has(rule, "sourcePort")) {
			char *ports = port_list(c, xj_opt(rule, "sourcePort"), "sourcePort"); CONDITION("sourcePort", *ports ? fmt("SRC-PORT,%s", ports) : NULL);
		}
		{
			const char *source_key = xj_opt(rule, "sourceIP") ? "sourceIP" : "source";
			if (j_has(rule, source_key)) {
				struct StrList entries = xj_str_list(rule, source_key), fragments = {0};
				for (i = 0; i < entries.n; i++) { char *f = source_fragment(entries.v[i]); if (f) sl_add(&fragments, f); else lost = 1; }
				CONDITION(source_key, any_of(&fragments));
			}
		}
		if (j_has(rule, "network")) {
			struct StrList nets = {0};
			char *raw = xj_str(rule, "network"), *part, *save = NULL;
			for (part = strtok_r(raw, ",", &save); part; part = strtok_r(NULL, ",", &save)) {
				char *net = mh_trim(part); if (in_list(net, "tcp|udp")) mh_add_unique(&nets, net);
			}
			if (nets.n == 1) CONDITION("network", fmt("NETWORK,%s", nets.v[0]));
			else if (nets.n != 2) CONDITION("network", NULL);
		}
		if (j_has(rule, "user")) {
			struct StrList entries = xj_str_list(rule, "user"), fragments = {0};
			for (i = 0; i < entries.n; i++) if (*entries.v[i]) sl_add(&fragments, fmt("IN-USER,%s", entries.v[i]));
			CONDITION("user", any_of(&fragments));
		}
		if (j_has(rule, "inboundTag")) {
			struct StrList entries = xj_str_list(rule, "inboundTag"), fragments = {0};
			for (i = 0; i < entries.n; i++) if (*entries.v[i]) sl_add(&fragments, fmt("IN-NAME,%s", entries.v[i]));
			CONDITION("inboundTag", any_of(&fragments));
		}
		if (j_has(rule, "protocol")) {
			whole = 1; mh_warnf(c, "routing.rules[%zu] matches on protocol, which mihomo has no rule for, so the rule was dropped rather than applied to traffic it was not meant for", index);
		}
		if (j_has(rule, "attrs")) {
			whole = 1; mh_warnf(c, "routing.rules[%zu] narrows by attrs, which mihomo has no rule for, so the rule was dropped rather than applied to traffic it was not meant for", index);
		}
		if (!j_has(rule, "network")) for (i = 0; named[i]; i++) if (j_has(rule, named[i])) { everything = 0; break; }
		for (i = 0; extra[i]; i++) if (xc_condition_stated(extra[i], xj_opt(rule, extra[i]))) {
			whole = 1; mh_warnf(c, "routing.rules[%zu] narrows by %s, which is not carried into mihomo, so the rule was dropped rather than applied to traffic it was not meant for", index, extra[i]);
		}
		if (xc_webhook_stated(rule)) mh_warnf(c, "routing.rules[%zu] has a webhook, which mihomo has no equivalent for", index);
		if (lost) mh_warnf(c, "routing.rules[%zu] holds an entry mihomo cannot use - an Xray data file, or a value it would refuse - and that entry was dropped from the rule, which now matches the rest of what it listed", index);
		if (!whole) { char *line = rule_line(c, &groups, destination, everything, index); if (line) sl_add(out, line); }
#undef CONDITION
	}
}

static char *skipped_name(const char *entry, int *bare)
{
	struct XName name = xc_name(entry);
	*bare = name.kind == XN_KEYWORD;
	if (name.kind == XN_EXACT) return xdup(name.value);
	if (name.kind == XN_SUFFIX) return fmt("+.%s", name.value);
	if (name.kind == XN_GEOSITE) return fmt("geosite:%s", name.value);
	if (name.kind == XN_KEYWORD && strncmp(mh_trim(entry), "keyword:", 8)) return xdup(name.value);
	return NULL;
}
static char *skipped_address(const char *entry)
{
	struct XAddress address = xc_address(entry);
	if (address.kind == XA_CIDR) return xdup(address.value);
	if (address.kind == XA_COUNTRY) return fmt("geoip:%s", address.value);
	if (address.kind == XA_PRIVATE) return xdup("geoip:private");
	return NULL;
}
struct YVal *mh_sniffer(struct MhConversion *c, const Json *config)
{
	struct JVec inbounds = xj_obj_list(config, "inbounds");
	struct StrList protocols = {0}, names = {0}, addresses = {0}, unskippable = {0}, narrowed = {0};
	int asked = 0, override = 0;
	size_t i, j;
	for (i = 0; i < inbounds.n; i++) {
		Json *sniffing = xj_obj(inbounds.v[i], "sniffing");
		struct StrList entries;
		if (!xj_bool(sniffing, "enabled")) continue;
		asked = 1; entries = xj_str_list(sniffing, "destOverride");
		for (j = 0; j < entries.n; j++) {
			char *name = mh_lower(entries.v[j]);
			if (in_list(name, "http|tls|quic")) mh_add_unique(&protocols, mh_upper(name));
			else if (strcmp(name, "fakedns")) mh_warnf(c, "sniffing.destOverride \"%s\" is not a protocol mihomo sniffs, so it was dropped", entries.v[j]);
		}
		if (!xj_bool(sniffing, "routeOnly")) override = 1;
		if (xj_bool(sniffing, "metadataOnly")) mh_warn(c, "sniffing.metadataOnly reads only the connection's own metadata, which mihomo has no field for, so it was dropped");
		entries = xj_str_list(sniffing, "domainsExcluded");
		for (j = 0; j < entries.n; j++) {
			int bare = 0; char *skipped = skipped_name(entries.v[j], &bare);
			if (skipped) mh_add_unique(&names, skipped); else mh_add_unique(&unskippable, entries.v[j]);
			if (skipped && bare) mh_add_unique(&narrowed, entries.v[j]);
		}
		entries = xj_str_list(sniffing, "ipsExcluded");
		for (j = 0; j < entries.n; j++) {
			char *skipped = skipped_address(entries.v[j]);
			if (skipped) mh_add_unique(&addresses, skipped); else mh_add_unique(&unskippable, entries.v[j]);
		}
	}
	if (!asked || !protocols.n) return NULL;
	{
		struct YVal *block = y_map(), *sniff = y_map();
		ym_set(block, "enable", y_bool(1)); ym_set(block, "override-destination", y_bool(override));
		for (i = 0; i < protocols.n; i++) {
			struct YVal *item = y_map(), *ports = y_seq(1); ys_push(ports, y_str("1-65535")); ym_set(item, "ports", ports); ym_set(sniff, protocols.v[i], item);
		}
		ym_set(block, "sniff", sniff);
		if (names.n) ym_set(block, "skip-domain", mh_flow(&names));
		if (addresses.n) ym_set(block, "skip-dst-address", mh_flow(&addresses));
		if (narrowed.n) {
			struct StrList quoted = {0}; for (i = 0; i < narrowed.n; i++) sl_add(&quoted, fmt("\"%s\"", narrowed.v[i]));
			mh_warnf(c, "sniffing excludes %s wherever Xray finds it inside a name; mihomo skips the name alone", sl_join(&quoted, ", "));
		}
		if (unskippable.n) {
			struct StrList quoted = {0}; for (i = 0; i < unskippable.n; i++) sl_add(&quoted, fmt("\"%s\"", unskippable.v[i]));
			mh_warnf(c, "sniffing excludes %s, which mihomo's sniffer has no form for, so %s dropped", sl_join(&quoted, ", "), unskippable.n == 1 ? "it was" : "they were");
		}
		return block;
	}
}

static int direct_resolver(const char *address) { struct XDnsAddr parsed = xd_parse(address); return parsed.kind == XD_REMOTE && parsed.direct; }
static char *with_ecs(const char *server, const char *subnet)
{
	if (!subnet || !strcmp(server, "system") || !strncmp(server, "dhcp://", 7)) return xdup(server);
	return fmt("%s%secs=%s&ecs-override=true", server, strchr(server, '#') ? "&" : "#", subnet);
}
static char *dns_server(struct MhConversion *c, const char *address, int beside)
{
	struct XDnsAddr parsed = xd_parse(address);
	char *host, *authority, *path;
	int port = parsed.has_port ? parsed.port : beside > 0 ? beside : 0;
	if (parsed.kind == XD_LOCAL) return xdup("system");
	if (parsed.kind == XD_FAKEDNS) return NULL;
	if (parsed.kind == XD_NONE) { mh_warn(c, xd_dropped_reason(address)); return NULL; }
	if (parsed.kind == XD_DHCP) return fmt("dhcp://%s", *parsed.iface ? parsed.iface : "auto");
	if (strchr(parsed.host, ':') && (port || strcmp(parsed.scheme, "udp"))) host = fmt("[%s]", parsed.host); else host = parsed.host;
	authority = port ? fmt("%s:%d", host, port) : xdup(host);
	path = *parsed.path ? fmt("/%s", parsed.path) : xdup("");
	if (!strcmp(parsed.scheme, "h3")) {
		mh_warnf(c, "dns server \"%s\" uses HTTP/3, which mihomo does not take; it was written as https", address);
		return fmt("https://%s%s", authority, path);
	}
	if (!strcmp(parsed.scheme, "udp")) return authority;
	return fmt("%s://%s%s", parsed.scheme, authority, path);
}
static char *policy_key(const char *entry)
{
	char *text = mh_trim(entry);
	if (!*text) return NULL;
	if (!strncmp(text, "full:", 5)) return xdup(text + 5);
	if (!strncmp(text, "domain:", 7))
		return text[7] == '.' ? xdup(text + 7) : fmt("+.%s", text + 7);
	if (!strncmp(text, "geosite:", 8)) return xdup(text);
	if (!strncmp(text, "regexp:", 7) || !strncmp(text, "ext:", 4) || !strncmp(text, "keyword:", 8)) return NULL;
	return fmt("+.%s", text);
}
struct MhPolicy { char *key; struct StrList servers; };
struct MhCandidate { int skip, direct, narrowed; char *server; };
struct MhNameservers {
	struct MhConversion *c;
	int first_alone, fakedns;
	char *global_subnet, *first_server;
	struct StrList plain, direct, plain_address;
	char **plain_country;
	int *plain_final;
	struct MhCandidate *candidates; size_t ncandidates, ccandidates;
	struct MhPolicy *policy; size_t npolicy, cpolicy;
};
static void plain_add(struct MhNameservers *n, const char *server, const char *country, const char *address, int final)
{
	sl_add(&n->plain, server); sl_add(&n->plain_address, address);
	n->plain_country = xrealloc(n->plain_country, n->plain.n * sizeof *n->plain_country);
	n->plain_final = xrealloc(n->plain_final, n->plain.n * sizeof *n->plain_final);
	n->plain_country[n->plain.n - 1] = country ? xdup(country) : NULL;
	n->plain_final[n->plain.n - 1] = final;
}
static void candidate_add(struct MhNameservers *n, int skip, int direct, int narrowed, const char *server)
{
	struct MhCandidate *item;
	if (n->ncandidates == n->ccandidates) {
		n->ccandidates = n->ccandidates ? n->ccandidates * 2 : 8;
		n->candidates = xrealloc(n->candidates, n->ccandidates * sizeof *n->candidates);
	}
	item = &n->candidates[n->ncandidates++]; item->skip = skip; item->direct = direct; item->narrowed = narrowed; item->server = xdup(server);
}
static void policy_add(struct MhNameservers *n, const char *key, const char *server)
{
	size_t i;
	for (i = 0; i < n->npolicy; i++) if (!strcmp(n->policy[i].key, key)) { sl_add(&n->policy[i].servers, server); return; }
	if (n->npolicy == n->cpolicy) {
		n->cpolicy = n->cpolicy ? n->cpolicy * 2 : 8; n->policy = xrealloc(n->policy, n->cpolicy * sizeof *n->policy);
	}
	memset(&n->policy[n->npolicy], 0, sizeof *n->policy); n->policy[n->npolicy].key = xdup(key);
	sl_add(&n->policy[n->npolicy].servers, server); n->npolicy++;
}
static char *answer_country(const Json *server)
{
	struct StrList unexpected = xj_str_list(server, "unexpectedIPs"), expected = xj_expected_ips(server), codes = {0};
	size_t i;
	if (unexpected.n || !expected.n) return NULL;
	for (i = 0; i < expected.n; i++) {
		struct XAddress address = xc_address(expected.v[i]);
		if (address.kind != XA_COUNTRY) return NULL;
		mh_add_unique(&codes, address.value);
	}
	return codes.n == 1 ? xdup(codes.v[0]) : NULL;
}
static void filter_note(struct MhNameservers *n, const char *address, const char *why)
{
	if (why) mh_warnf(n->c, "dns server \"%s\": the answer filter (expectIPs/unexpectedIPs) was dropped - %s", address, why);
}
static void read_nameservers(struct MhNameservers *n, const Json *servers)
{
	size_t i;
	if (!servers || servers->t != J_ARR) return;
	for (i = 0; i < servers->len; i++) {
		Json *value = servers->v[i];
		if (value->t == J_STR) {
			char *raw = value->s, *server, *with;
			int direct;
			if (!strcmp(mh_trim(raw), "fakedns")) { n->fakedns = 1; continue; }
			server = dns_server(n->c, raw, 0); if (!server) continue;
			with = with_ecs(server, n->global_subnet); if (i == 0) n->first_server = with;
			direct = direct_resolver(raw);
			if (direct) sl_add(&n->direct, with); else plain_add(n, with, "", mh_trim(raw), 0);
			candidate_add(n, 0, direct, 0, with); continue;
		}
		if (value->t == J_OBJ) {
			char *address = xj_str(value, "address"), *own_raw = xj_str(value, "clientIp"), *own_subnet = NULL;
			char *server, *with, *country = NULL;
			struct StrList domains;
			int direct, skip, filtered, final;
			const char *why = NULL;
			if (!strcmp(address, "fakedns")) { n->fakedns = 1; continue; }
			if (*own_raw) {
				own_subnet = xj_client_subnet(own_raw);
				if (!own_subnet) mh_warn(n->c, xj_unreadable_client_ip(fmt("dns.servers[%zu].clientIP", i), own_raw));
			}
			server = dns_server(n->c, address, xj_int(value, "port")); if (!server) continue;
			with = with_ecs(server, own_subnet ? own_subnet : n->global_subnet); if (i == 0) n->first_server = with;
			domains = xj_str_list(value, "domains"); skip = xj_bool(value, "skipFallback"); direct = direct_resolver(address);
			candidate_add(n, skip, direct, domains.n != 0, with);
			filtered = xj_expected_ips(value).n || xj_str_list(value, "unexpectedIPs").n;
			final = xj_bool(value, "finalQuery");
			if (filtered && !n->first_alone && !final) country = answer_country(value);
			else if (filtered) country = NULL;
			else country = xdup("");
			if (!domains.n) {
				if (!skip) { if (direct) sl_add(&n->direct, with); else plain_add(n, with, country, address, final); }
			} else {
				size_t j;
				for (j = 0; j < domains.n; j++) {
					char *key = policy_key(domains.v[j]);
					if (key) policy_add(n, key, with);
					else mh_warnf(n->c, "dns domain \"%s\" has no nameserver-policy form in mihomo and was dropped", domains.v[j]);
				}
			}
			if (filtered) {
				if (n->first_alone) why = xj_first_alone_filter_reason(i == 0);
				else if (final) why = XJ_FINAL_QUERY_FILTER_REASON;
				else if (!country) why = "only one country carries - fallback-filter takes a single geoip-code";
				else if (domains.n) why = "mihomo filters answers only between nameserver and fallback";
				else if (skip || direct) why = "the server is outside Xray's fallback order";
			}
			filter_note(n, address, why);
		}
	}
}
static int candidate_less(const struct MhCandidate *a, const struct MhCandidate *b)
{
	if (a->skip != b->skip) return a->skip < b->skip;
	if (a->direct != b->direct) return a->direct < b->direct;
	return a->narrowed < b->narrowed;
}
static void write_nameservers(struct MhNameservers *n, struct YVal *map, const Json *dns)
{
	size_t lead = 0, stop, i;
	const char *code = n->plain_country && n->plain.n ? n->plain_country[0] : NULL;
	struct StrList fallback = {0}, nameserver = {0};
	if (!n->plain.n) {
		struct MhCandidate *best = NULL;
		for (i = 0; i < n->ncandidates; i++) if (!best || candidate_less(&n->candidates[i], best)) best = &n->candidates[i];
		sl_add(&n->plain, best ? best->server : "system");
	}
	if (code && *code) while (lead < n->plain.n && n->plain_country[lead] && !strcmp(n->plain_country[lead], code)) lead++;
	stop = n->plain.n;
	for (i = lead; i < n->plain.n; i++) if (n->plain_final && n->plain_final[i]) { stop = i + 1; break; }
	if (lead > 0 && lead < n->plain.n) for (i = lead; i < stop; i++) sl_add(&fallback, n->plain.v[i]);
	for (i = 0; n->plain_country && i < n->plain.n; i++) {
		const char *country = n->plain_country[i], *why = NULL;
		if (!country || !*country || (i < lead && fallback.n)) continue;
		if (i < lead) why = "no server comes after it for mihomo to fall back to";
		else if (lead < n->plain.n && n->plain_country[lead] && !*n->plain_country[lead]) why = "a server Xray asks before it answers every name, so it never decides";
		else why = "mihomo's fallback-filter takes only the country leading Xray's order";
		filter_note(n, n->plain_address.v[i], why);
	}
	if (n->first_alone && !n->first_server) mh_warn(n->c, xj_first_server_note(xj_first_server(dns)));
	if (n->first_alone && n->first_server) n->direct.n = 0;
	if (n->first_alone && n->first_server) sl_add(&nameserver, n->first_server);
	else if (!fallback.n) for (i = 0; i < n->plain.n; i++) sl_add(&nameserver, n->plain.v[i]);
	else for (i = 0; i < lead; i++) sl_add(&nameserver, n->plain.v[i]);
	ym_set(map, "nameserver", mh_flow(&nameserver));
	if (fallback.n) {
		struct YVal *filter = y_map();
		ym_set(map, "fallback", mh_flow(&fallback)); ym_set(filter, "geoip", y_bool(1)); ym_set(filter, "geoip-code", y_str(mh_upper(code)));
		ym_set(map, "fallback-filter", filter);
	}
	if (n->direct.n) ym_set(map, "direct-nameserver", mh_flow(&n->direct));
	if (n->npolicy) {
		struct YVal *policy = y_map();
		for (i = 0; i < n->npolicy; i++) ym_set(policy, n->policy[i].key, mh_flow(&n->policy[i].servers));
		ym_set(map, "nameserver-policy", policy);
	}
}
static int fake_range(const char *pool, int ipv6)
{
	int bits = xc_fake_ip_pool_bits(pool, ipv6); return bits >= 0 && bits <= (ipv6 ? 128 : 32) - 3;
}
struct YVal *mh_dns(struct MhConversion *c, const Json *config)
{
	Json *dns = xj_obj(config, "dns"), *fake_cfg;
	struct MhNameservers n;
	struct YVal *map;
	char *global_raw, *query;
	if (!dns) return NULL;
	memset(&n, 0, sizeof n); n.c = c; n.first_alone = xj_asks_first_alone(dns);
	global_raw = xj_str(dns, "clientIp");
	if (*global_raw) {
		n.global_subnet = xj_client_subnet(global_raw);
		if (!n.global_subnet) mh_warn(c, xj_unreadable_client_ip("dns.clientIp", global_raw));
	}
	read_nameservers(&n, xj_opt(dns, "servers")); map = y_map(); ym_set(map, "enable", y_bool(1));
	query = xdup(xs_normalize_query_strategy(xj_str(dns, "queryStrategy")));
	ym_set(map, "ipv6", y_bool(strcmp(query, "UseIPv4") != 0));
	if (xj_has(dns, "disableCache")) mh_warn(c, "dns disableCache has no mihomo equivalent and was dropped; mihomo caches answers");
	fake_cfg = xj_opt(config, "fakedns");
	if (n.fakedns || fake_cfg) {
		struct JVec list = mh_list(fake_cfg);
		struct StrList pools = {0};
		size_t i;
		ym_set(map, "enhanced-mode", y_str("fake-ip"));
		for (i = 0; i < list.n; i++) if (list.v[i]->t == J_OBJ) sl_add(&pools, xj_str(list.v[i], "ipPool"));
		for (i = 0; i < pools.n; i++) if (!fake_range(pools.v[i], 0) && !fake_range(pools.v[i], 1)) mh_warn(c, xc_fake_ip_pool_dropped_note(pools.v[i]));
		{
			char *v4 = NULL, *v6 = NULL;
			for (i = 0; i < pools.n; i++) { if (!v4 && fake_range(pools.v[i], 0)) v4 = pools.v[i]; if (!v6 && fake_range(pools.v[i], 1)) v6 = pools.v[i]; }
			ym_set(map, "fake-ip-range", y_str(v4 ? v4 : "198.18.0.1/16")); ym_set_string(map, "fake-ip-range6", v6);
		}
	} else ym_set(map, "enhanced-mode", y_str("redir-host"));
	write_nameservers(&n, map, dns); return map;
}
static int host_address(const char *value) { return cv_is_ip_literal(value) && value[strlen(value) - 1] != '%'; }
static int host_name(const char *value)
{
	char *text = xdup(value), *start = text;
	size_t n = strlen(text);
	while (*start == '.') start++;
	n = strlen(start); while (n && start[n - 1] == '.') start[--n] = 0;
	return strchr(start, '.') != NULL;
}
struct YVal *mh_hosts(struct MhConversion *c, const Json *config)
{
	Json *hosts = xj_obj(xj_obj(config, "dns"), "hosts");
	struct YVal *map;
	size_t i, j;
	int any = 0;
	if (!hosts) return NULL;
	map = y_map();
	for (i = 0; i < hosts->len; i++) {
		const char *key = hosts->k[i];
		char *mapped = NULL;
		struct StrList vals = {0}, kept = {0};
		int single;
		if (!strncmp(key, "domain:", 7)) mapped = key[7] == '.' ? xdup(key + 7) : fmt("+.%s", key + 7);
		else if (!strncmp(key, "full:", 5)) mapped = xdup(key + 5);
		else if (!strncmp(key, "keyword:", 8) || !strncmp(key, "regexp:", 7) || !strncmp(key, "geosite:", 8) || !strncmp(key, "ext:", 4)) {
			mh_warnf(c, "dns.hosts entry \"%s\" has no hosts form in mihomo and was dropped", key); continue;
		} else mapped = xdup(key);
		if (hosts->v[i]->t == J_STR) sl_add(&vals, hosts->v[i]->s);
		else if (hosts->v[i]->t == J_ARR) {
			for (j = 0; j < hosts->v[i]->len; j++) if (hosts->v[i]->v[j]->t == J_STR) sl_add(&vals, hosts->v[i]->v[j]->s);
		} else continue;
		single = vals.n <= 1;
		for (j = 0; j < vals.n; j++) if (host_address(vals.v[j]) || (single && host_name(vals.v[j]))) sl_add(&kept, vals.v[j]);
		if (kept.n < vals.n) {
			if (single) mh_warnf(c, "dns.hosts entry \"%s\" maps to \"%s\", which is neither an address nor a name mihomo takes, so it was dropped", key, vals.v[0]);
			else mh_warnf(c, "dns.hosts entry \"%s\" maps to a name among its addresses, which a mihomo hosts list has no form for, so that part was dropped", key);
		}
		if (kept.n == 1) ym_set(map, mapped, y_str(kept.v[0]));
		else if (kept.n) ym_set(map, mapped, mh_flow(&kept));
		any = 1;
	}
	return any ? map : NULL;
}

#endif
