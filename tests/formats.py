"""Public converter output checked with independent parsers: python3 formats.py BINARY.

Requires PyYAML. Tests meaning and cross-references, not whitespace or key order.
Core compatibility (sing-box/Mihomo versions) is a separate integration concern.
"""
import base64
import json
import os
import sys
import urllib.parse

import yaml

from common import Checks, run

BIN = os.path.abspath(sys.argv[1])
ok = Checks("formats")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
NAMES = ["yes", "123", "a: b", "apostrophe's # node", "Привет 😀"]


def source(name):
	return json.dumps({"remarks": name, "outbounds": [{
		"tag": "proxy", "protocol": "vless",
		"settings": {"vnext": [{"address": "a.example.com", "port": 443,
			"users": [{"id": UUID, "encryption": "none"}]}]},
		"streamSettings": {"network": "ws", "security": "tls",
			"tlsSettings": {"serverName": "front.example.com"},
			"wsSettings": {"path": "/ws?ed=0", "headers": {"Host": "cdn.example.com"}}}
	}]}).encode()


def convert(data, *words):
	rc, out, err = run(BIN, list(words), inp=data)
	if rc or not out:
		raise AssertionError("conversion failed: %r: %r" % (words, err))
	return out


def singbox(data, name):
	doc = json.loads(data)
	nodes = [n for n in doc["outbounds"] if n.get("type") == "vless"]
	ok(len(nodes) == 1, "sing-box emits one VLESS node")
	n = nodes[0]
	ok(n["server"] == "a.example.com" and n["server_port"] == 443 and n["uuid"] == UUID, "sing-box endpoint and identity")
	ok(n["tls"]["enabled"] is True and n["tls"]["server_name"] == "front.example.com", "sing-box TLS stays on the node")
	ok(n["transport"]["type"] == "ws" and n["transport"]["headers"]["Host"] == "cdn.example.com", "sing-box transport stays on the node")
	tags = {n["tag"] for n in doc["outbounds"]}
	ok(len(tags) == len(doc["outbounds"]), "sing-box tags are unique")
	for item in doc["outbounds"]:
		for target in item.get("outbounds", []):
			ok(target in tags, "sing-box group reference resolves", target)


def mihomo(data, name):
	doc = yaml.safe_load(data)
	nodes = doc["proxies"]
	ok(len(nodes) == 1, "Mihomo emits one node")
	n = nodes[0]
	ok(n["type"] == "vless" and n["server"] == "a.example.com" and n["port"] == 443 and n["uuid"] == UUID, "Mihomo endpoint and identity")
	ok(isinstance(n["name"], str) and n["name"] == name, "YAML preserves display name and scalar type", n["name"])
	ok(n["tls"] is True and n["servername"] == "front.example.com", "Mihomo TLS stays on the node")
	ok(n["network"] == "ws" and n["ws-opts"]["headers"]["Host"] == "cdn.example.com", "Mihomo transport nesting")
	names = [p["name"] for p in nodes] + [g["name"] for g in doc["proxy-groups"]]
	ok(len(names) == len(set(names)), "Mihomo proxy/group names are unique")
	for g in doc["proxy-groups"]:
		for target in g.get("proxies", []):
			ok(target in names or target in ("DIRECT", "REJECT"), "Mihomo group reference resolves", target)


for name in NAMES:
	data = source(name)
	for word, parse in (("sb", singbox), ("mh", mihomo)):
		plain = convert(data, word)
		parse(plain, name)
		wrapped = convert(data, word, "b64")
		decoded = base64.b64decode(wrapped.strip(), validate=True)
		ok(decoded == (plain.rstrip(b"\n") if word == "sb" else plain), "Base64 preserves the complete " + word + " document")
	u = urllib.parse.urlsplit(convert(data, "uri").decode().strip())
	q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
	ok(u.scheme == "vless" and u.hostname == "a.example.com" and u.port == 443 and u.username == UUID, "URI endpoint and identity")
	ok(q["security"] == ["tls"] and q["sni"] == ["front.example.com"] and q["type"] == ["ws"] and q["host"] == ["cdn.example.com"], "URI TLS and transport values")
	ok(urllib.parse.unquote(u.fragment) == name, "URI preserves the display name")

# Multiplicity matters: checking a substring cannot tell one node from two.
first, second = (json.loads(source(n)) for n in ("first", "second"))
second["outbounds"][0]["settings"]["vnext"][0]["address"] = "b.example.com"
combined = json.dumps([first, second]).encode()
sb = json.loads(convert(combined, "sb"))
mh = yaml.safe_load(convert(combined, "mh"))
ok({n["server"] for n in sb["outbounds"] if n.get("type") == "vless"} == {"a.example.com", "b.example.com"}
	and len([n for n in sb["outbounds"] if n.get("type") == "vless"]) == 2, "sing-box preserves both input nodes")
ok([n["name"] for n in mh["proxies"]] == ["first", "second"] and
	{n["server"] for n in mh["proxies"]} == {"a.example.com", "b.example.com"}, "Mihomo preserves multiplicity, order and names")
links = convert(combined, "uri").decode().splitlines()
ok(len(links) == 2 and [urllib.parse.urlsplit(u).hostname for u in links] == ["a.example.com", "b.example.com"], "URI output preserves both nodes in order")

ok.finish()
