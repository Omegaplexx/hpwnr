#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <math.h>
#include "xray.h"

/* XrayHysteria.kt: Hysteria, Hysteria2 and TUIC readers. */
char *xh_mbps_string(int value) { return value <= 0 ? xdup("") : fmt("%lld bps", (long long)value * 1000000LL); }
static int64_t i64_mul_wrap(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }
static int64_t i64_add_wrap(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }
static int i64_to_i32_wrap(int64_t value);

int64_t xh_xray_bits_per_second(const char *raw)
{
	char *text = lower(trim(raw ? raw : "")), *end, *unit;
	double number, result;
	int64_t scale;
	if (!*text) return -1;
	strtod(text, &end);
	if (end == text) return -1;
	/* toDoubleOrNull requires the whole numeric prefix to be a valid decimal, not strtod's prefix. */
	{
		char *p = text; int digits = 0, dots = 0;
		while (*p && (isdig((unsigned char)*p) || *p == '.')) { if (*p == '.') dots++; else digits++; p++; }
		if (p != end || !digits || dots > 1) return -1;
	}
	number = strtod(text, NULL);
	unit = trim(end);
	if (!*unit || !strcmp(unit,"b") || !strcmp(unit,"bps")) scale = 1;
	else if (!strcmp(unit,"k") || !strcmp(unit,"kb") || !strcmp(unit,"kbps")) scale = 1LL << 10;
	else if (!strcmp(unit,"m") || !strcmp(unit,"mb") || !strcmp(unit,"mbps")) scale = 1LL << 20;
	else if (!strcmp(unit,"g") || !strcmp(unit,"gb") || !strcmp(unit,"gbps")) scale = 1LL << 30;
	else if (!strcmp(unit,"t") || !strcmp(unit,"tb") || !strcmp(unit,"tbps")) scale = 1LL << 40;
	else return -1;
	result = number * (double)scale;
	/* JVM Double.toLong saturates instead of invoking C's out-of-range conversion UB. */
	if (isnan(result)) return 0;
	if (result >= 9223372036854775807.0) return INT64_MAX;
	if (result <= -9223372036854775808.0) return INT64_MIN;
	return (int64_t)result;
}
static char *xray_rate(const char *raw)
{
	int64_t b = xh_xray_bits_per_second(raw);
	if (b < 0) return xdup(raw);
	return b <= 0 ? xdup("") : fmt("%lld bps", (long long)b);
}
static char *xray_brutal_rate(const char *raw)
{
	int64_t b = xh_xray_bits_per_second(raw);
	if (b < 0 || b / 8 < 65536) return xdup("");
	return fmt("%lld bps", (long long)b);
}
char *xh_windows_dropped_note(const struct HysteriaParams *p, const char *holder)
{
	if (p->init_stream_window <= 0 && p->max_stream_window <= 0 &&
		p->init_connection_window <= 0 && p->max_connection_window <= 0) return NULL;
	return fmt("finalmask.quicParams receive windows have no field in %s, so they were dropped", holder);
}
void xh_params_from_stream(struct HysteriaParams *p, struct XNotes *notes, const Json *stream)
{
	struct UdpHop hop;
	Json *quic, *hy, *mask, *settings;
	if (!stream) return;
	if (xs_udp_hop_mask(stream, &hop)) {
		size_t i;
		if (*hop.remote_ports) {
			if (!p->ports || !*p->ports) p->ports = hop.remote_ports;
			if (!p->hop_interval || !*p->hop_interval) p->hop_interval = hop.interval;
		}
		for (i = 0; i < hop.notes.n; i++) xn_add(notes, hop.notes.v[i]);
	}
	quic = xs_quic_params(stream);
	if (quic) {
		Json *h = xj_obj(quic, "udpHop");
		char *congestion;
		if (!p->up || !*p->up) p->up = xray_brutal_rate(xj_str(quic,"brutalUp"));
		if (!p->down || !*p->down) p->down = xray_brutal_rate(xj_str(quic,"brutalDown"));
		if (!p->bbr_profile || !*p->bbr_profile) p->bbr_profile = xj_str(quic,"bbrProfile");
		if (h) {
			if (!p->ports || !*p->ports) p->ports = xj_port_list(h,"ports");
			if (!p->hop_interval || !*p->hop_interval) p->hop_interval = xj_str(h,"interval");
		}
		p->init_stream_window = xj_long(quic,"initStreamReceiveWindow");
		p->max_stream_window = xj_long(quic,"maxStreamReceiveWindow");
		p->init_connection_window = xj_long(quic,"initConnectionReceiveWindow");
		p->max_connection_window = xj_long(quic,"maxConnectionReceiveWindow");
		congestion = xj_str(quic,"congestion");
		if (*lower(congestion) && strcasecmp(congestion,"bbr") && strcasecmp(congestion,"brutal"))
			xn_addf(notes,"quicParams.congestion \"%s\" has no field in either core or the link; both cores use Brutal when a rate is set and BBR otherwise",congestion);
	}
	hy = xj_obj(stream,"hysteriaSettings");
	if (hy) {
		Json *h;
		if (!p->password || !*p->password) p->password = xj_str_raw(hy,"auth");
		if (!p->up || !*p->up) p->up = cv_firstn(4,xray_rate(xj_str(hy,"up")),xh_mbps_string(xj_int(hy,"upMbps")),xh_mbps_string(xj_int(hy,"up_mbps")),NULL);
		if (!p->down || !*p->down) p->down = cv_firstn(4,xray_rate(xj_str(hy,"down")),xh_mbps_string(xj_int(hy,"downMbps")),xh_mbps_string(xj_int(hy,"down_mbps")),NULL);
		h = xj_obj(hy,"udpHop");
		if (h) {
			if (!p->ports || !*p->ports) p->ports = xj_port_list(h,"ports");
			if (!p->hop_interval || !*p->hop_interval) p->hop_interval = xj_str(h,"interval");
		}
		if (xj_int(hy,"udpIdleTimeout")) xn_add(notes,"hysteriaSettings.udpIdleTimeout has no field in either core or the link, so it was dropped");
	}
	mask = xs_udp_mask(stream,"salamander");
	if (mask && (!p->obfs || !*p->obfs)) {
		struct XRange packet;
		settings = xj_obj(mask,"settings");
		if (!p->obfs_password || !*p->obfs_password) p->obfs_password = xj_str_raw(settings,"password");
		packet = xj_range(settings,"packetSize");
		if (packet.set && packet.to > 0) {
			p->obfs = xdup("gecko"); p->obfs_min_size = packet.from; p->obfs_max_size = packet.to;
		} else p->obfs = xdup("salamander");
	}
}

void xh_bandwidth(const Json *settings, char **up, char **down)
{
	Json *bandwidth = xj_obj(settings,"bandwidth");
	*up = xj_str(settings,"up"); *down = xj_str(settings,"down");
	if (bandwidth) {
		if (!**up) *up = xj_str(bandwidth,"up");
		if (!**down) *down = xj_str(bandwidth,"down");
	}
	if (!**up) *up = cv_firstn(3,xh_mbps_string(xj_int(settings,"upMbps")),xh_mbps_string(xj_int(settings,"up_mbps")),NULL);
	if (!**down) *down = cv_firstn(3,xh_mbps_string(xj_int(settings,"downMbps")),xh_mbps_string(xj_int(settings,"down_mbps")),NULL);
}
char *xh_hop_interval_of(const Json *settings)
{
	char *s;
	if (!settings) return xdup("");
	s = xj_str(settings,"hopInterval"); return *s ? s : xj_str(settings,"hop_interval");
}
static void push_hysteria(struct HysteriaEndpoints *out, const Json *server,
	const char *password, const char *up, const char *down)
{
	struct HysteriaEndpoint e;
	memset(&e,0,sizeof e);
	e.address = cv_firstn(3,xj_str(server,"address"),xj_str(server,"server"),NULL);
	e.port = xj_int(server,"port"); e.ports = xj_str(server,"ports");
	e.hop_interval = xh_hop_interval_of(server);
	e.password = cv_firstn(5,xj_str_raw(server,"password"),xj_str_raw(server,"auth"),xj_str_raw(server,"auth_str"),password,NULL);
	e.up = cv_firstn(5,xj_str(server,"up"),xh_mbps_string(xj_int(server,"upMbps")),xh_mbps_string(xj_int(server,"up_mbps")),up,NULL);
	e.down = cv_firstn(5,xj_str(server,"down"),xh_mbps_string(xj_int(server,"downMbps")),xh_mbps_string(xj_int(server,"down_mbps")),down,NULL);
	VPUSH(out,e);
}
struct HysteriaEndpoints xh_endpoints(const Json *settings, const Json *stream)
{
	struct HysteriaEndpoints out = {0,0,0};
	struct JVec servers = xj_obj_list(settings,"servers");
	char *password = cv_firstn(5,xj_str_raw(settings,"password"),xj_str_raw(settings,"auth"),xj_str_raw(settings,"auth_str"),xj_str_raw(settings,"authStr"),NULL);
	char *up, *down;
	size_t i;
	xh_bandwidth(settings,&up,&down);
	for (i=0;i<servers.n;i++) push_hysteria(&out,servers.v[i],password,up,down);
	if (!out.n) {
		push_hysteria(&out,settings,password,up,down);
		if (!out.v[0].port) {
			struct CvHostPort hp = cv_split_host_port(out.v[0].address);
			if (hp.has_port && hp.port >= 1 && hp.port <= 65535) { out.v[0].address = hp.host; out.v[0].port = hp.port; }
		}
	}
	if (stream) {
		struct HysteriaParams p; struct XNotes ignored = {0,0,0};
		memset(&p,0,sizeof p); xh_params_from_stream(&p,&ignored,stream);
		for (i=0;i<out.n;i++) {
			if (!*out.v[i].ports) out.v[i].ports = p.ports ? p.ports : xdup("");
			if (!*out.v[i].password) out.v[i].password = p.password ? p.password : xdup("");
			if (!*out.v[i].up) out.v[i].up = p.up ? p.up : xdup("");
			if (!*out.v[i].down) out.v[i].down = p.down ? p.down : xdup("");
			if (!*out.v[i].hop_interval) out.v[i].hop_interval = p.hop_interval ? p.hop_interval : xdup("");
		}
	}
	return out;
}

void xh_parsed_obfs(const Json *settings, char **mode, char **password)
{
	Json *obfs;
	*password = cv_firstn(3,xj_str(settings,"obfsPassword"),xj_str(settings,"obfs-password"),NULL);
	*mode = xdup(""); obfs = xj_opt(settings,"obfs");
	if (!obfs) return;
	if (obfs->t == J_OBJ) {
		Json *salamander = xj_obj(obfs,"salamander");
		*mode = xj_str(obfs,"type");
		if (salamander && *xj_str_raw(salamander,"password")) *password = xj_str_raw(salamander,"password");
		else if (*xj_str_raw(obfs,"password")) *password = xj_str_raw(obfs,"password");
	} else *mode = trim(xj_scalar(obfs));
}
void xh_parsed_obfs_anywhere(const Json *settings, char **mode, char **password)
{
	struct JVec servers;
	xh_parsed_obfs(settings,mode,password);
	if (**mode || **password) return;
	servers = xj_obj_list(settings,"servers");
	if (servers.n) xh_parsed_obfs(servers.v[0],mode,password);
}
char *xh_obfs_refusal(const char *mode, const char *password)
{
	char *type = lower(mode);
	if ((strcmp(type,"salamander") && strcmp(type,"gecko")) || *password) return NULL;
	return fmt("hysteria2 obfuscation \"%s\" names no password, which neither core loads - mihomo refuses the whole file over it - and no server runs, so the node never worked",type);
}

int xh_duration_seconds(const char *raw)
{
	char *text = lower(trim(raw ? raw : "")), *end;
	double number, seconds;
	size_t n = strlen(text), i;
	int digits = n != 0;
	if (!n) return -1;
	for (i=0;i<n;i++) if (!isdig((unsigned char)text[i])) digits = 0;
	if (digits) {
		int64_t v; if (!parse_i64(text,&v) || v < 0 || v > INT32_MAX) return -1; return (int)v;
	}
	number = strtod(text,&end);
	if (end == text || number < 0 || !isfinite(number)) return -1;
	/* exactly one non-negative decimal, then ms, s, m or h */
	{
		char *p=text; int dot=0;
		while (p<end) { if (*p=='.') { if (++dot>1) return -1; } else if (!isdig((unsigned char)*p)) return -1; p++; }
	}
	if (!strcmp(end,"ms")) seconds=number/1000;
	else if (!strcmp(end,"s")) seconds=number;
	else if (!strcmp(end,"m")) seconds=number*60;
	else if (!strcmp(end,"h")) seconds=number*3600;
	else return -1;
	seconds=ceil(seconds); if (seconds<1)seconds=1; if (seconds>INT32_MAX)return INT32_MAX;
	return (int)seconds;
}
struct HopInterval xh_hop_interval(const char *raw)
{
	struct HopInterval h={xdup(""),xdup("")};
	char *text=trim(raw?raw:""),*dash;
	int seconds, nonzero=0;
	size_t i;
	if(!*text)return h;
	seconds=xh_duration_seconds(text);
	if(seconds>=0){for(i=0;text[i];i++)if(text[i]>='1'&&text[i]<='9')nonzero=1;h.low=xdup(nonzero?fmt("%d",seconds):"0");return h;}
	dash=strchr(text,'-');if(!dash||dash==text||!dash[1])return h;
	{
		char *a=trim(xdupn(text,(size_t)(dash-text))),*b=trim(dash+1);
		int64_t av,bv;
		if(!parse_i64(a,&av)||!parse_i64(b,&bv)||av<0||bv<0||av>INT32_MAX||bv>INT32_MAX||strchr(b,'-'))return h;
		for(i=0;a[i];i++)if(!isdig((unsigned char)a[i]))return h;
		for(i=0;b[i];i++)if(!isdig((unsigned char)b[i]))return h;
		h.low=xdup(a);h.high=xdup(b);
	}
	return h;
}
struct HopInterval xh_dialable_hop_interval(const char *raw, char **note)
{
	struct HopInterval h=xh_hop_interval(raw),out={xdup(""),xdup("")};
	int64_t low,high=0;
	*note=NULL;
	if(!parse_i64(h.low,&low)){
		out=h;return out;
	}
	if(h.high&&*h.high)parse_i64(h.high,&high);
	if(low==0&&high==0){out.low=xdup("0");return out;}
	if(low>=MIN_HOP_INTERVAL)return h;
	out.low=fmt("%d",MIN_HOP_INTERVAL);
	if(high>MIN_HOP_INTERVAL)out.high=xdup(h.high);
	*note=fmt("the hop interval \"%s\" is under %d seconds, which sing-box will not dial with and Xray refuses; it hops from %d",trim(raw),MIN_HOP_INTERVAL,MIN_HOP_INTERVAL);
	return out;
}

char *xh_tuic_setting(const Json *server, const Json *settings, ...)
{
	va_list ap; const char *name, *names[64]; size_t n=0,i;
	va_start(ap,settings);
	while(n<64&&(name=va_arg(ap,const char *))!=NULL)names[n++]=name;
	va_end(ap);
	if(server)for(i=0;i<n;i++){char *v=xj_str(server,names[i]);if(*v)return v;}
	for(i=0;i<n;i++){char *v=xj_str(settings,names[i]);if(*v)return v;}
	return xdup("");
}
int xh_tuic_flag(const Json *server, const Json *settings, const char *const *names)
{
	size_t i;
	for(i=0;names[i];i++)if((server&&xj_bool(server,names[i]))||xj_bool(settings,names[i]))return 1;
	return 0;
}
const char *const XH_TUIC_ZERO_RTT_NAMES[]={"reduce_rtt","reduceRtt","zero_rtt_handshake","zeroRttHandshake","zeroRTTHandshake",NULL};
const char *const XH_TUIC_DISABLE_SNI_NAMES[]={"disable_sni","disableSni","disableSNI",NULL};
int xh_tuic_number(const Json *server, const Json *settings, const char *name)
{
	int beside=server?xj_int(server,name):0;return beside?beside:xj_int(settings,name);
}
int xh_tuic_heartbeat_ms(const Json *server, const Json *settings)
{
	int ms=xh_tuic_number(server,settings,"heartbeat_interval");
	static const char *const names[]={"heartbeatInterval","heartbeat",NULL};
	size_t i;
	if(ms>0)return ms;
	for(i=0;names[i];i++){
		char *text=xh_tuic_setting(server,settings,names[i],NULL);int64_t n;int seconds;
		if(!*text)continue;seconds=xh_duration_seconds(text);if(seconds>=0)return i64_to_i32_wrap((int64_t)seconds*1000);
		if(parse_i64(text,&n)&&n>0&&n<=INT32_MAX)return(int)n;
	}
	return 0;
}
struct HysteriaTls xh_tls(const Json *settings, const Json *stream)
{
	struct HysteriaTls h;Json *tls=xj_obj(settings,"tls"),*ts=xs_tls(stream);
	memset(&h,0,sizeof h);h.sni=xdup("");h.pin=xdup("");h.ech=xdup("");
	if(tls){
		h.sni=cv_firstn(4,xj_str(tls,"sni"),xj_str(tls,"serverName"),xj_str(tls,"server_name"),NULL);
		h.insecure=xj_bool(tls,"insecure");h.alpn=xj_str_list(tls,"alpn");
		h.pin=xj_str_of(tls,"pinSHA256","pinnedPeerCertSha256",NULL);h.ech=xj_str(tls,"ech");
	}
	if(!*h.sni)h.sni=xj_str(settings,"sni");if(xj_bool(settings,"insecure"))h.insecure=1;
	if(!h.alpn.n)h.alpn=xj_str_list(settings,"alpn");
	if(ts){
		if(!*h.sni)h.sni=xj_str(ts,"serverName");if(xj_bool(ts,"allowInsecure"))h.insecure=1;
		if(!h.alpn.n)h.alpn=xj_str_list(ts,"alpn");
		if(!*h.pin){struct StrList pins=xj_str_list(ts,"pinnedPeerCertSha256");h.pin=sl_join(&pins,",");}
		if(!*h.ech)h.ech=xj_str(ts,"echConfigList");
	}
	return h;
}
struct HysteriaTls xh_tuic_tls(const Json *outbound, const Json *stream)
{
	Json *settings=xj_obj(outbound,"settings");struct HysteriaTls written,beside,out;
	if(!settings)return xh_tls(outbound,stream);
	written=xh_tls(settings,stream);if(!xj_obj(outbound,"tls"))return written;
	beside=xh_tls(outbound,NULL);out=written;
	if(!*out.sni)out.sni=beside.sni;out.insecure|=beside.insecure;
	if(!out.alpn.n)out.alpn=beside.alpn;if(!*out.pin)out.pin=beside.pin;if(!*out.ech)out.ech=beside.ech;
	return out;
}

struct HopPorts xh_hop_ports(const char *ports)
{
	struct HopPorts out;char *copy=xdup(ports?ports:""),*p=copy;
	memset(&out,0,sizeof out);
	for(;;){
		char *comma=strchr(p,','),*part,*split,*bounds[3];int n=0,lo,hi;char *cur;
		if(comma)*comma=0;part=trim(p);split=xdup(part);cur=split;
		if(*part){
			while(n<3){bounds[n++]=cur;{char *dash=strpbrk(cur,"-:");if(!dash)break;*dash=0;cur=dash+1;}}
			if(strpbrk(cur,"-:"))n=3;
			lo=cv_parse_port(bounds[0]);hi=cv_parse_port(bounds[n-1]);
			if(n<=2&&lo>0&&hi>0&&lo<=hi){
				size_t rc=out.ranges.cap,lc=out.ranges.cap;
				out.ranges.lo=vec_room(out.ranges.lo,out.ranges.n,&rc,sizeof*out.ranges.lo);
				out.ranges.hi=vec_room(out.ranges.hi,out.ranges.n,&lc,sizeof*out.ranges.hi);
				out.ranges.cap=rc;out.ranges.lo[out.ranges.n]=lo;out.ranges.hi[out.ranges.n]=hi;out.ranges.n++;
				if(strchr(part,':'))sl_add(&out.colons,part);
			}else sl_add(&out.dropped,part);
		}
		if(!comma)break;p=comma+1;
	}
	return out;
}
char *xh_hop_ports_joined(const struct HopPorts *p)
{
	struct StrList l={0,0,0};size_t i;
	for(i=0;i<p->ranges.n;i++)sl_add(&l,p->ranges.lo[i]==p->ranges.hi[i]?fmt("%d",p->ranges.lo[i]):fmt("%d-%d",p->ranges.lo[i],p->ranges.hi[i]));
	return sl_join(&l,",");
}
struct StrList xh_hop_ports_notes(const struct HopPorts *p)
{
	struct StrList notes={0,0,0};
	if(p->dropped.n)sl_add(&notes,fmt("port hopping \"%s\" names no port range a core can dial (1-65535, low to high), so it was dropped",sl_join(&p->dropped,",")));
	if(p->colons.n)sl_add(&notes,fmt("port hopping \"%s\" is written with a colon, which Xray 26 refuses; it was read as a dash, as sing-box writes it",sl_join(&p->colons,",")));
	return notes;
}
int xh_first_port_of_range(const char *ports){struct HopPorts p=xh_hop_ports(ports);return p.ranges.n?p.ranges.lo[0]:-1;}
int xh_is_hysteria2(const Json *settings, const Json *stream)
{
	int stated=xj_int(settings,"version");if(!stated)stated=xj_int(xj_obj(stream,"hysteriaSettings"),"version");
	return stated?stated==2:stream&&!strcmp(xs_network(stream),"hysteria");
}
char *xh_hysteria_v1_uri_refusal(const Json *settings, const Json *stream)
{
	struct HysteriaEndpoints endpoints = xh_endpoints(settings, stream);
	size_t i;
	for (i = 0; i < endpoints.n; i++) {
		int up = xh_mbps_number(endpoints.v[i].up, 1);
		int down = xh_mbps_number(endpoints.v[i].down, 1);
		const char *bad;
		if (up > 0 && down > 0) continue;
		bad = up <= 0 ? endpoints.v[i].up : endpoints.v[i].down;
		if (!*bad) return xdup("hysteria v1 needs both up and down rates");
		if (xh_bits_per_second(bad, 1) < 0)
			return fmt("hysteria v1 needs both up and down rates, and \"%s\" is not a rate Hysteria reads", bad);
		return xdup("the hysteria link needs both rates in upmbps/downmbps, and the node names no whole rate, so it has no link form");
	}
	return NULL;
}

static int64_t bits_per_second(const char *raw, int version, int *valid)
{
	char *text=trim(raw?raw:""),*unit;size_t digits=0;int64_t number,scale;int bytes;
	*valid=0;if(!*text)return-1;while(isdig((unsigned char)text[digits]))digits++;if(!digits)return-1;
	if(!parse_i64(xdupn(text,digits),&number))return-1;unit=trim(text+digits);
	{
		char *l=lower(unit);
		if(!*l){*valid=1;return i64_mul_wrap(number,1000000);}
		if(!strcmp(l,"b")||!strcmp(l,"bps"))scale=1;
		else if(!strcmp(l,"k")||!strcmp(l,"kb")||!strcmp(l,"kbps"))scale=1000;
		else if(!strcmp(l,"m")||!strcmp(l,"mb")||!strcmp(l,"mbps"))scale=1000000;
		else if(!strcmp(l,"g")||!strcmp(l,"gb")||!strcmp(l,"gbps"))scale=1000000000LL;
		else if(!strcmp(l,"t")||!strcmp(l,"tb")||!strcmp(l,"tbps"))scale=1000000000000LL;
		else return-1;
	}
	*valid=1;bytes=version==1&&strchr(unit,'B');return i64_mul_wrap(i64_mul_wrap(number,scale),bytes?8:1);
}
int64_t xh_bits_per_second(const char *raw, int version)
{
	int valid;return bits_per_second(raw,version,&valid);
}
static int i64_to_i32_wrap(int64_t value)
{
	uint32_t low=(uint32_t)(uint64_t)value;
	return low<=INT32_MAX?(int)low:-1-(int)(UINT32_MAX-low);
}
int xh_mbps_number(const char *raw, int version)
{
	int64_t bps=xh_bits_per_second(raw,version),nearest;if(bps<=0)return-1;
	if(version==1)return bps%1000000? -1:i64_to_i32_wrap(bps/1000000);
	nearest=i64_add_wrap(bps,500000)/1000000;return nearest>0?i64_to_i32_wrap(nearest):-1;
}
static int core_rate_v1(const char *s)
{
	size_t i=0;if(!isdig((unsigned char)s[i]))return 0;while(isdig((unsigned char)s[i]))i++;
	if(s[i]==' ')i++;if(strchr("KMGT",s[i]))i++;
	if(s[i]!='b'&&s[i]!='B')return 0;return!strcmp(s+i+1,"ps");
}
char *xh_core_rate_string(const char *raw, int version)
{
	char *text=trim(raw?raw:"");int64_t bps;size_t i;int valid;
	static const int64_t scales[]={1000000000000LL,1000000000LL,1000000LL,1000LL};
	static const char *const names[]={"Tbps","Gbps","Mbps","Kbps"};
	if(!*text)return xdup("");if(version==1&&core_rate_v1(text))return text;
	bps=bits_per_second(text,version,&valid);if(!valid)return NULL;if(bps<=0)return xdup("");
	for(i=0;i<4;i++)if(bps%scales[i]==0)return fmt("%lld %s",(long long)(bps/scales[i]),names[i]);
	return fmt("%lld bps",(long long)bps);
}
struct StrList xh_brutal_rate_notes(const Json *stream)
{
	struct StrList notes={0,0,0};Json *q=xs_quic_params(stream);size_t i;
	static const char *const fields[]={"brutalUp","brutalDown"};
	if(!q)return notes;
	for(i=0;i<2;i++){
		char *raw=xj_str(q,fields[i]);int64_t bits=xh_xray_bits_per_second(raw);const char *why;
		if(!*raw||bits==0||*xray_brutal_rate(raw))continue;
		why=bits<0?"is not a rate Xray reads":"is under the 65536 bytes a second Xray asks of it";
		sl_add(&notes,fmt("finalmask.quicParams.%s \"%s\" %s - Xray refuses the configuration over it - so it was dropped and the core paces itself",fields[i],raw,why));
	}
	return notes;
}
char *xh_tuic_uuid_refusal(const char *uuid)
{
	if(!*uuid||xc_usable_uuid(uuid))return NULL;
	return fmt("the tuic uuid \"%s\" is not shaped like a UUID; sing-box refuses the whole document over it, and the server would not know the client, so the node was dropped",uuid);
}
#endif
