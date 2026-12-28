#!/usr/bin/env python3
# the bridge: python3 bridgetest.py ../hpwnr [random requests] [seed]; needs cryptography (pip install cryptography)
import base64
import os
import random
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from common import Checks, Prov, Srv, BIG, XRAY, free_port, run, seen

CBIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hpwnr"))
FUZZ = int(sys.argv[2]) if len(sys.argv) > 2 else 300
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
ok = Checks("bridge")


def run_cli(args, cwd=None, inp=None):
	return run(CBIN, args, cwd, inp)


def talk(port, data, pieces=1, gap=0.0, timeout=20.0):
	"""sends data (in pieces), reads until the server closes; returns everything received"""
	s = socket.create_connection(("127.0.0.1", port), timeout)
	s.settimeout(timeout)
	try:
		n = max(1, len(data) // pieces)
		for i in range(0, len(data), n):
			s.sendall(data[i:i + n])
			if gap:
				time.sleep(gap)
		buf = b""
		while True:
			try:
				d = s.recv(65536)
			except (socket.timeout, ConnectionError):
				break
			if not d:
				break
			buf += d
		return buf
	except (BrokenPipeError, ConnectionError):
		return b""
	finally:
		s.close()


def parse(resp):
	if not resp:
		return None
	head, _, body = resp.partition(b"\r\n\r\n")
	lines = head.split(b"\r\n")
	m = re.match(rb"HTTP/\d\.\d (\d+)", lines[0])
	if not m:
		return (0, {}, resp)
	hd = {}
	for l in lines[1:]:
		k, _, v = l.partition(b":")
		hd[k.strip().lower()] = v.strip()
	return (int(m.group(1)), hd, body)


def req(target, method="GET", version="HTTP/1.1", extra=b""):
	return ("%s %s %s\r\nHost: x\r\n" % (method, target, version)).encode("utf-8") + extra + b"\r\n"


def q(s):
	return urllib.parse.quote(s, safe="")


def ask(target, **kw):
	return parse(talk(PORT_B, req(target, **kw)))


def bridge_env():
	"""BRIDGE_ASAN=<options> gives the bridge its own AddressSanitizer options (leak checking), the command line runs keep ASAN_OPTIONS"""
	e = dict(os.environ)
	if "BRIDGE_ASAN" in e:
		e["ASAN_OPTIONS"] = e["BRIDGE_ASAN"]
	return e



# ---- the bridge ----

def bridge_tests():
	P = "http://127.0.0.1:%d" % PORT_P
	# the forms of the address, all with the same three values
	link = q(P + "/echo")
	forms = [
		"/url=%s&hwid=abc123&ua=Happ%%2F4.9.0" % link,
		"/?url=%s&hwid=abc123&ua=Happ%%2F4.9.0" % link,
		"/bridge?url=%s&hwid=abc123&ua=Happ%%2F4.9.0" % link,
		"/ua=Happ%%2F4.9.0&hwid=abc123&url=%s" % link,
		"/url=%s&ua=Happ%%2F4.9.0&hwid=abc123" % link.lower().replace("%3a", "%3A"),
		"/url=%s&x-hwid=abc123&user-agent=Happ%%2F4.9.0" % link,
		"/url=%s&ua=Happ%%2f4.9.0&hwid=abc123" % link,
		"/url=%s&hwid=abc123&ua=Happ/4.9.0" % link,
	]
	for t in forms:
		r = ask(t)
		ok(r and r[0] == 200 and r[2] == b"ua=Happ/4.9.0\nhwid=abc123\nquery=\n", "form " + t, r)
	r = ask("/url=" + link + "&hwid=abc123&ua=Happ%2F4.9.0")
	ok(r and r[1].get(b"content-type", b"").startswith(b"text/plain") and r[1].get(b"connection") == b"close", "answer headers", r and r[1])
	# defaults, aliases and encodings of the values
	# empty hwid, ua or f are errors, like on the command line (they mean "no value")
	for qs in ("hwid=", "ua=", "f=", "hwid=&ua=", "hwld=1", "other=1"):
		r = ask("/url=%s&%s" % (link, qs))
		ok(r and r[0] == 400, "empty or unknown '%s' refuses the request" % qs, r)
	cases = [
		("/url=%s" % link, "ua=Happ/4.13.0\nhwid=-\nquery=\n"),
		("/url=%s&ua=Happ%%2F4.13.0&hwid=1" % link, "ua=Happ/4.13.0\nhwid=1\nquery=\n"),
		("/url=%s&ua=INCY%%2F4.0.3&hwid=1" % link, "ua=INCY/4.0.3\nhwid=1\nquery=\n"),
		("/url=%s&ua=v2raytun%%2F5.27.84" % link, "ua=v2raytun/5.27.84\nhwid=-\nquery=\n"),
		("/url=%s&ua=happ" % link, "ua=happ\nhwid=-\nquery=\n"),
		("/url=%s&ua=My+App%%2F1.0+(Linux%%3B+Android)" % link, "ua=My App/1.0 (Linux; Android)\nhwid=-\nquery=\n"),
		("/url=%s&ua=My%%20App" % link, "ua=My App\nhwid=-\nquery=\n"),
		("/url=%s&ua=a%%2Bb" % link, "ua=a+b\nhwid=-\nquery=\n"),
		("/url=%s&hwid=%%D0%%B0%%D0%%B1" % link, None),
		("/url=%s%%3Fa%%3D1%%26b%%3D2%%2Bx&hwid=h" % link, "ua=Happ/4.13.0\nhwid=h\nquery=a=1&b=2+x\n"),
		("/url=" + P + "/echo?a=1&hwid=h&ua=U", "ua=U\nhwid=h\nquery=a=1\n"),
		("/?url=" + link + "%3Fp%3D1&hwid=h", "ua=Happ/4.13.0\nhwid=h\nquery=p=1\n"),
		("/url=%s&url=%s" % (link, link), "ua=Happ/4.13.0\nhwid=-\nquery=\n"),
		("/url=%s&hwid=%%00x" % link, "ua=Happ/4.13.0\nhwid=%00x\nquery=\n"),
	]
	for t, want in cases:
		r = ask(t)
		if want is None:
			ok(r and r[0] == 400 and b"bad header" in r[2], "value " + t, r)
		else:
			ok(r and r[0] == 200 and r[2].decode("utf-8", "replace") == want, "value " + t, r and r[2])
	# the same request through the command line gets the same headers
	for hw, ua in (("0123456789abcdef", "Happ/4.9.0"), ("x y", "u"), ("h", "Happ/4.13.0")):
		n0 = len(seen)
		r = ask("/url=%s&hwid=%s&ua=%s" % (link, q(hw), q(ua)))
		n1 = len(seen)
		args = [P + "/echo", "fetch"] + (["hwid", hw] if hw else []) + (["ua", ua] if ua else [])
		rc, out, err = run_cli(args)
		ok(len(seen) == n1 + 1 and seen[n0][1].get("User-Agent") == seen[n1][1].get("User-Agent")
			and seen[n0][1].get("X-HWID") == seen[n1][1].get("X-HWID"), "same headers as fetch %r %r" % (hw, ua), (seen[n0:], seen[n1:]))
		ok(r and r[2] == out, "same body as fetch %r %r" % (hw, ua), (r and r[2], out))
	# a key in the link: the answer is decrypted
	r = ask("/url=%s&hwid=h" % q(P + "/enc?key=key05"))
	ok(r and r[0] == 200 and r[2] == b"secret of key05\n" and b"encrypt-tag" not in r[1], "decrypt key05", r)
	r = ask("/url=%s" % q(P + "/enc?key=key99"))
	ok(r and r[0] == 200 and r[2] == b"no key\n", "unknown key", r)
	# what the provider sends back
	r = ask("/url=%s" % q(P + "/plain"))
	ok(r and r[0] == 200 and r[2] == b"hello bridge\n", "plain", r)
	r = ask("/url=%s" % q(P + "/empty"))
	ok(r and r[0] == 200 and r[2] == b"", "empty body", r)
	r = ask("/url=%s" % q(P + "/redir"))
	ok(r and r[0] == 200 and r[2] == b"hello bridge\n", "redirect", r)
	r = ask("/url=%s" % q(P + "/big"))
	ok(r and r[0] == 200 and r[2] == BIG, "big body", r and len(r[2]))
	for code in (401, 404, 429, 500, 503):
		r = ask("/url=%s" % q(P + "/code/%d" % code))
		ok(r and r[0] == code and r[2] == b"status %d\n" % code, "status %d is passed on" % code, r)
	for code in (201, 204, 299):
		r = ask("/url=%s" % q(P + "/code/%d" % code))
		ok(r and r[0] == 200, "status %d becomes 200" % code, r)
	for code in (300, 304):
		r = ask("/url=%s" % q(P + "/code/%d" % code))
		ok(r and r[0] == 502 and b"the provider answered with status %d" % code in r[2], "status %d is a bad answer" % code, r)
	# f is the format of the answer; the same text as the converter words give
	for path, words in (("/xray", ("sb", "uri", "uri sb")), ("/uris", ("uri", "uri sb")), ("/biguris", ("uri",))):
		for w in words:
			f = {"sb": "sb", "uri": "uri", "uri sb": "sb_uri"}[w]
			rc, out, err = run_cli([P + path, "stdout"] + w.split())
			for form in (f, f.upper(), q(f)):
				r = ask("/url=%s&f=%s" % (q(P + path), form))
				ok(rc == 0 and r and r[0] == 200 and r[2].rstrip(b"\n") == out.rstrip(b"\n") and len(r[2]) > 20, "f=%s %s" % (form, path), (rc, r and r[2][:80]))
	r = ask("/url=%s&f=sb_uri" % q(P + "/xray"))
	ok(r and r[0] == 200, "f=sb_uri", r and r[0])
	for form in ("raw", "RAW"):
		n0 = len(seen)
		r = ask("/url=%s&f=%s" % (q(P + "/plain"), form))
		ok(r and r[0] == 200 and r[2] == b"hello bridge\n" and len(seen) == n0 + 1,
			"unknown format %r is ignored" % form, r)
	r = ask("/url=%s&f=" % q(P + "/plain"))
	ok(r and r[0] == 400 and b"'f' needs a value" in r[2], "empty f is an error", r)
	r = ask("/url=%s&hwid=h&ua=U&f=uri" % q(P + "/uris"))
	ok(r and r[0] == 200 and r[2].startswith(b"vless://") and seen[-1][1].get("X-HWID") == "h" and seen[-1][1].get("User-Agent") == "U",
		"f with hwid and ua", r and r[2][:60])
	n0 = len(seen)
	unknown_formats = ("zip", "JSON", "sb,uri", "sb+", "+", "b64+", "sb+b64", "sb b64", "b64+sb", "raw+sb", "raw_b64", "sb+uri", "sb_uri_uri", "sb_b64_b64", "a%0Ab")
	for form in unknown_formats:
		r = ask("/url=%s&f=%s" % (q(P + "/xray"), q(form) if "%" not in form else form))
		ok(r and r[0] == 200, "unknown f=%s is ignored" % form, r)
	ok(len(seen) == n0 + len(unknown_formats), "unknown formats reach the provider without conversion")
	# the b64 forms of the eight names; the same as the converter words
	for form, words in (("b64", ["b64"]), ("sb_b64", ["sb", "b64"]), ("uri_b64", ["uri", "b64"]),
						("sb_uri_b64", ["sb", "uri", "b64"]), ("SB_B64", ["sb", "b64"])):
		rc, out, err = run_cli([P + "/xray", "stdout"] + words)
		r = ask("/url=%s&f=%s" % (q(P + "/xray"), form if "%" in form else q(form)))
		ok(rc == 0 and r and r[0] == 200 and r[2].rstrip(b"\n") == out.rstrip(b"\n") and len(r[2]) > 20, "f=%s is %s" % (form, "+".join(words)), (rc, r and r[2][:60]))
	# b64 wraps the answer, and it decodes to the answer without it
	for path, f, words in (("/plain", "b64", ["b64"]), ("/uris", "uri_b64", ["uri", "b64"])):
		rc, out, err = run_cli([P + path, "stdout"] + words)
		r = ask("/url=%s&f=%s" % (q(P + path), f))
		ok(rc == 0 and r and r[0] == 200 and r[2].rstrip(b"\n") == out.rstrip(b"\n") and len(r[2]) > 10, "f=%s %s" % (f, path), (rc, r and r[2][:60]))
	r = ask("/url=%s&f=b64" % q(P + "/plain"))
	ok(r and base64.b64decode(r[2]) == b"hello bridge\n", "f=b64 decodes to the answer", r)
	r = ask("/url=%s&f=sb_b64" % q(P + "/plain"))
	ok(r and r[0] == 502 and b"nothing has been converted" in r[2], "f=sb_b64 of a text that cannot be converted", r)
	r = ask("/url=%s&f=b64" % q(P + "/code/404"))
	ok(r and r[0] == 404 and r[2] == b"status 404\n", "f=b64 passes a status on", r)
	# h=name:value adds a header to the request; it can be repeated
	r = ask("/url=%s&h=%s&h=%s" % (q(P + "/echo"), q("device:Pixel 5"), q("X-Two: b")))
	hd = {k.lower(): v for k, v in seen[-1][1].items()}
	ok(r and r[0] == 200 and hd.get("device") == "Pixel 5" and hd.get("x-two") == "b", "h adds headers", (r and r[0], hd))
	r = ask("/url=%s&h=%s&ua=U&hwid=7" % (q(P + "/echo"), q("Accept:text/x")))
	hd = {k.lower(): v for k, v in seen[-1][1].items()}
	ok(r and r[0] == 200 and hd.get("accept") == "text/x" and hd.get("user-agent") == "U" and hd.get("x-hwid") == "7", "h replaces a built-in header", hd)
	n0 = len(seen)
	for h in ("novalue", ":x", ""):
		r = ask("/url=%s&h=%s" % (q(P + "/echo"), q(h)))
		ok(r and r[0] == 400 and b"'h' needs a name and a value" in r[2], "h=%r is refused" % h, r)
	r = ask("/url=%s%s" % (q(P + "/echo"), "".join("&h=a%d:b" % i for i in range(17))))
	ok(r and r[0] == 400 and b"too many h" in r[2], "17 h are too many", r)
	for hs, text in ((["bad name:x"], b"bad header"), (["Connection:keep-alive"], b"the header 'Connection' cannot be set"), (["Content-Length:5"], b"the header 'Content-Length' cannot be set"),
					(["transfer-encoding:chunked"], b"the header 'transfer-encoding' cannot be set"), (["X-A:1", "x-a:2"], b"'h=X-A:1' and 'h=x-a:2' cannot be used together")):
		r = ask("/url=%s%s" % (q(P + "/echo"), "".join("&h=" + q(h) for h in hs)))
		ok(r and r[0] == 400 and text in r[2], "h=%r is refused" % hs, r)
	for qs, text in (("&hwid=1&x-hwid=2", b"'hwid=1' and 'x-hwid=2' cannot be used together"), ("&ua=a&ua=b", b"'ua=a' and 'ua=b' cannot be used together"),
						("&f=b64&f=sb", b"'f=b64' and 'f=sb' cannot be used together"), ("&url=" + q(P + "/plain"), b"cannot be used together"),
						("&h=" + q("X-HWID:1") + "&hwid=2", b"'hwid 2' and 'header X-HWID 1' cannot be used together"),
						("&h=" + q("user-agent:u") + "&user-agent=2", b"'ua 2' and 'header user-agent u' cannot be used together")):
		r = ask("/url=%s%s" % (q(P + "/echo"), qs))
		ok(r and r[0] == 400 and text in r[2], "refused: " + qs, r)
	ok(len(seen) == n0, "bad h never reaches the provider")
	# a name the bridge does not know and empty hwid, ua or f stop the request with 400 (same as the command line)
	r = ask("/url=%s&hwld=1" % q(P + "/plain"))
	ok(r and r[0] == 400 and b"'hwld' is not a known argument" in r[2], "an unknown parameter refuses the request", r)
	r = ask("/url=%s&hwid=" % q(P + "/echo"))
	ok(r and r[0] == 400 and b"'hwid' needs a value" in r[2], "an empty hwid refuses the request", r)
	# the same value again is no conflict
	r = ask("/url=%s&ua=a&user-agent=a&hwid=1&hwid=1&f=b64&f=B64&h=%s&h=%s" % (q(P + "/echo"), q("X-A:1"), q("x-a: 1")))
	hd = {k.lower(): v for k, v in seen[-1][1].items()}
	ok(r and r[0] == 200 and hd.get("user-agent") == "a" and hd.get("x-hwid") == "1" and hd.get("x-a") == "1", "the same value twice is accepted", r and r[:2])
	# the address of bridgelink works as it is: hwid, ua, headers and the format
	rc, out, err = run_cli([P + "/uris", "hwid", "h1", "ua", "U2", "header", "device", "Pixel 5", "uri", "b64", "bridgelink", str(PORT_B)])
	lk = out.decode().strip()
	ok(rc == 0 and lk.startswith("http://127.0.0.1:%d/url=" % PORT_B) and "&h=device%3APixel%205&f=uri_b64" in lk, "bridgelink with port, header and format", (rc, lk, err))
	r = ask(lk[len("http://127.0.0.1:%d" % PORT_B):])
	hd = {k.lower(): v for k, v in seen[-1][1].items()}
	ok(r and r[0] == 200 and base64.b64decode(r[2]).startswith(b"vless://") and hd.get("device") == "Pixel 5" and hd.get("x-hwid") == "h1"
		and hd.get("user-agent") == "U2", "the bridgelink address is served as it says", (r and r[:1], hd))
	for path in ("/plain", "/uris"):
		r = ask("/url=%s&f=sb" % q(P + path))
		ok(r and r[0] == 502 and b"nothing has been converted" in r[2], "f=sb of %s has nothing to convert" % path, r)
	r = ask("/url=%s&f=sb" % q(P + "/empty"))
	ok(r and r[0] == 502, "f=sb of an empty answer", r)
	for code in (404, 500):
		r = ask("/url=%s&f=sb" % q(P + "/code/%d" % code))
		ok(r and r[0] == code and r[2] == b"status %d\n" % code, "f=sb passes status %d on" % code, r)
	r = ask("/url=%s&f=sb" % q(P + "/xray"))
	ok(r and r[0] == 200 and r[2][:1] == b"{" and r[1].get(b"content-length") == str(len(r[2])).encode(), "f=sb answer", r and r[2][:40])
	base = ask("/url=%s&f=uri" % q(P + "/biguris"))
	ok(base and base[0] == 200 and base[2].count(b"vless://") == 300, "f=uri of 300 links", base and base[0])
	xr = ask("/url=%s&f=sb" % q(P + "/xray"))
	res = [None] * 24
	jobs = [("/biguris", "uri"), ("/xray", "sb")]
	th = [threading.Thread(target=lambda i=i: res.__setitem__(i, ask("/url=%s&f=%s" % (q(P + jobs[i % 2][0]), jobs[i % 2][1])))) for i in range(24)]
	[t.start() for t in th]
	[t.join() for t in th]
	ok(all(r and r[0] == 200 for r in res) and all(r[2] == base[2] for r in res[0::2]) and all(r[2] == xr[2] for r in res[1::2]),
		"24 conversions at once", [r and r[0] for r in res])
	# errors of the request itself
	t0 = len(seen)
	for t, want in [("/", 400), ("/?", 400), ("/url=", 400), ("/url=&hwid=1", 400), ("/hwid=1&ua=2", 400), ("/URL=" + link, 400),
					("/url=" + q("ftp://127.0.0.1/x"), 400), ("/url=" + q("127.0.0.1:%d/plain" % PORT_P), 400),
					("/url=" + q("file:///etc/passwd"), 400), ("/url=" + q("happ://add/x"), 400),
					("/url=" + q("http://127.0.0.1:%d/plain" % PORT_B), 400), ("/url=" + q("http://localhost:%d/" % PORT_B), 400),
					("/url=" + q("http://[::1]:%d/" % PORT_B), 400)]:
		r = ask(t)
		ok(r and r[0] == want and len(r[2]) > 10, "request error " + t, r)
	ok(len(seen) == t0, "request errors never reach the provider")
	r = ask("/url=" + q("http://127.0.0.1:1/x"))
	ok(r and r[0] == 502 and b"http error" in r[2], "connection refused", r)
	r = ask("/url=" + q("http://no-such-host.invalid/x"))
	ok(r and r[0] == 502, "unknown host", r)
	r = ask("/url=" + q("http://127.0.0.1:99999/x"))
	ok(r and r[0] == 400 and b"invalid url" in r[2], "bad port", r)
	r = ask("/url=" + q(P + "/loop"))
	ok(r and r[0] == 502 and b"too many redirects" in r[2], "redirect loop", r)
	n0 = len(seen)
	for hw in ("a%0d%0aX-Evil%3a1", "a%0aX-Evil%3a1", "%01", "%7f"):
		r = ask("/url=%s&hwid=%s" % (link, hw))
		ok(r and r[0] == 400 and b"bad header" in r[2], "bad hwid " + hw, r)
		r = ask("/url=%s&ua=%s" % (link, hw))
		ok(r and r[0] == 400 and b"bad header" in r[2], "bad ua " + hw, r)
	ok(len(seen) == n0, "bad header values never reach the provider")
	# the HTTP side
	st = [("POST", "HTTP/1.1", 501), ("HEAD", "HTTP/1.1", 501), ("PUT", "HTTP/1.1", 501), ("get", "HTTP/1.1", 501), ("GET", "HTTP/2.0", 505),
			("GET", "HTTP/3", 400), ("GET", "HTTP/x.y", 400), ("GET", "HTTP/1.0", 200), ("GET", "HTTP/0.9", 200), ("GET", "HTTP/1.9", 200)]
	for m, v, want in st:
		r = ask("/url=%s" % q(P + "/plain"), method=m, version=v)
		ok(r and r[0] == want, "%s %s" % (m, v), r and r[0])
	for raw, want in [(b"GET\r\n\r\n", 400), (b"\r\n\r\n", 400), (b"GET /a b HTTP/1.1\r\n\r\n", 400), (b"GET /a\x00b HTTP/1.1\r\n\r\n", 400),
						(b"GET  /url=" + q(P + "/plain").encode() + b"   HTTP/1.1  \r\n\r\n", 200),
						(b"GET /url=" + q(P + "/plain").encode() + b" HTTP/1.1\n\n", 200),
						(b"GET /url=" + q(P + "/plain").encode() + b" HTTP/1.1\r\nBad header line\r\n\r\n", 200)]:
		r = parse(talk(PORT_B, raw))
		ok(r and r[0] == want, "line %r" % raw[:60], r and r[0])
	r = parse(talk(PORT_B, req("/url=%s" % q(P + "/plain")), pieces=7, gap=0.02))
	ok(r and r[0] == 200 and r[2] == b"hello bridge\n", "request in pieces", r)
	r = ask("/url=" + q(P + "/plain"), extra=b"X-L: " + b"a" * 20000 + b"\r\n")
	ok(r and r[0] == 431, "head over 16 KiB", r and r[0])
	r = parse(talk(PORT_B, b"GET /" + b"a" * 20000))
	ok(r and r[0] == 414, "target over 16 KiB", r and r[0])
	# parallel clients, clients that leave
	for _ in range(20):
		s = socket.create_connection(("127.0.0.1", PORT_B))
		s.sendall(req("/url=" + q(P + "/big")))
		s.close()  # leaves before the answer
		s = socket.create_connection(("127.0.0.1", PORT_B))
		s.sendall(b"GET /url=")
		s.close()
		s = socket.create_connection(("127.0.0.1", PORT_B))
		s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
		s.sendall(req("/url=" + q(P + "/big")))
		s.close()  # reset instead of a normal close
	r = ask("/url=" + q(P + "/plain"))
	ok(r and r[0] == 200, "alive after early closes", r)
	# Both upstream handlers must arrive before either can answer. This detects
	# serial request handling without a throughput threshold tied to CI load.
	barrier = threading.Barrier(2, timeout=10)
	class ParallelProvider(Prov):
		def do_GET(self):
			try:
				barrier.wait()
				self.reply(200, b"parallel\n")
			except threading.BrokenBarrierError:
				self.reply(500, b"requests were serialized\n")
	parallel = Srv(("127.0.0.1", 0), ParallelProvider)
	threading.Thread(target=parallel.serve_forever, daemon=True).start()
	res = [None, None]
	held = socket.create_connection(("127.0.0.1", PORT_B))
	def simultaneous(i):
		res[i] = ask("/url=" + q("http://127.0.0.1:%d/" % parallel.server_port))
	th = [threading.Thread(target=simultaneous, args=(i,)) for i in range(2)]
	try:
		for t in th: t.start()
		for t in th: t.join(25)
		ok(all(not t.is_alive() for t in th) and all(r and r[0] == 200 and r[2] == b"parallel\n" for r in res),
			"upstream requests overlap while a silent client waits", res)
	finally:
		held.close()
		parallel.shutdown(); parallel.server_close()
	# Optional load smoke; correctness above does not depend on machine speed.
	if os.environ.get("HPWNR_TEST_STRESS"):
		res = [None] * 100
		def slow(i): res[i] = ask("/url=%s&hwid=s%d" % (q(P + "/slow"), i))
		th = [threading.Thread(target=slow, args=(i,)) for i in range(100)]
		for t in th: t.start()
		for t in th: t.join(25)
		ok(all(not t.is_alive() for t in th) and all(r and r[0] == 200 and r[2] == b"slow\n" for r in res), "100-client stress smoke", res[:3])
	r = ask("/url=" + q(P + "/plain"))
	ok(r and r[0] == 200, "alive after the silent clients left", r)
	# a Host that is not an address or a local name is refused (DNS rebinding), a request without Host passes
	for host, want in (("x", 200), ("localhost:8166", 200), ("127.0.0.1:%d" % PORT_B, 200), ("[::1]:8166", 200), ("192.168.1.5", 200),
						("myphone.local", 200), ("MyPhone.LOCAL:80", 200), ("evil.example.com", 403), ("evil.example.com:8166", 403),
						("127.0.0.1.evil.com", 403), ("", 403)):
		r = parse(talk(PORT_B, ("GET /url=%s HTTP/1.1\r\nHost: %s\r\n\r\n" % (q(P + "/plain"), host)).encode()))
		ok(r and r[0] == want, "Host %r" % host, r and r[0])
	r = parse(talk(PORT_B, ("GET /url=%s HTTP/1.0\r\n\r\n" % q(P + "/plain")).encode()))
	ok(r and r[0] == 200, "no Host header", r and r[0])
	# a client that sends the request head too slowly is let go with 408
	s = socket.create_connection(("127.0.0.1", PORT_B))
	s.sendall(b"GET /url=")
	s.settimeout(25)
	try:
		r = parse(s.recv(4096))
	except socket.timeout:
		r = None
	s.close()
	ok(r and r[0] == 408, "slow request head gets 408", r)
	# random targets must never break it
	rnd = random.Random(SEED)
	parts = ["/", "url", "=", "&", "?", "hwid", "ua", "%", "%2", "%00", "%0d%0a", "+", "#", ";", "x", "..", "http", "%3A", "%2F", "%25", P, "127.0.0.1",
				q(P + "/plain"), q(P + "/echo"), "happ", "key01", "[", "]", "\\", "\"", "<", ">", "{", "}", "|", "^", "`", "~", "@", "!", "$", "'", "(", ")", ",", "*"]
	bad = []
	for _ in range(FUZZ):
		t = "".join(rnd.choice(parts) for _ in range(rnd.randint(1, 12)))
		if rnd.random() < 0.7:
			t = "/url=" + q(P + "/echo") + "&" + t
		r = parse(talk(PORT_B, b"GET /" + t.encode("utf-8", "ignore").replace(b" ", b"%20").replace(b"\r", b"").replace(b"\n", b"") + b" HTTP/1.1\r\n\r\n"))
		if not (r and r[0] in (200, 400, 502, 404)):
			bad.append((t, r and r[0]))
	ok(not bad, "%d random requests get an answer" % FUZZ, bad[:5])
	r = ask("/url=" + q(P + "/plain"))
	ok(r and r[0] == 200 and r[2] == b"hello bridge\n", "alive after the fuzz", r)


# ---- lan ----

def lan_address():
	"""the address of this machine in the network, None if there is none"""
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	try:
		s.connect(("8.8.8.8", 80))
		a = s.getsockname()[0]
		return None if a.startswith("127.") else a
	except OSError:
		return None
	finally:
		s.close()


def start_bridge(words, **env):
	out = tempfile.NamedTemporaryFile("w+b", prefix="bridge_", delete=False)
	proc = subprocess.Popen([CBIN] + words, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT, env=dict(bridge_env(), **env))
	return proc, out


def stop_bridge(proc, out):
	if proc.stdin:
		try:
			proc.stdin.write(b"stop\n")
			proc.stdin.flush()
			proc.stdin.close()
		except (BrokenPipeError, OSError):
			pass
	try:
		proc.wait(5)
	except subprocess.TimeoutExpired:
		proc.kill()
	return open(out.name, "rb").read().decode("utf-8", "replace")


def can_connect(addr, port):
	try:
		socket.create_connection((addr, port), 1.0).close()
		return True
	except OSError:
		return False


def lan_tests():
	P = "http://127.0.0.1:%d" % PORT_P
	me = lan_address()
	me_srv = None
	if me:
		pp = free_port()
		me_srv = Srv(("0.0.0.0", pp), Prov)
		threading.Thread(target=me_srv.serve_forever, daemon=True).start()
	# the word lan opens the bridge, with bridge or server in front and the port on either side
	for words in (["bridge", "lan"], ["server", "lan"], ["bridge", "lan", "{p}"], ["bridge", "{p}", "lan"], ["bridge", "{p}", "--LAN"]):
		port = free_port()
		proc, out = start_bridge([w.replace("{p}", str(port)) for w in words])
		if "{p}" not in " ".join(words):
			port = 8166
		for _ in range(100):
			if can_connect("127.0.0.1", port):
				break
			time.sleep(0.05)
		r = parse(talk(port, req("/url=" + q(P + "/plain"))))
		ok(r and r[0] == 400 and b"does not fetch addresses of this computer" in r[2] and b"http error" not in r[2], "lan refuses this computer " + " ".join(words), r)
		if me_srv:
			r = parse(talk(port, req("/url=" + q("http://%s:%d/plain" % (me, pp)))))
			ok(r and r[0] == 200 and r[2] == b"hello bridge\n", "lan answers " + " ".join(words), r)
		if me:
			ok(can_connect(me, port), "lan is open to the network " + " ".join(words))
		log = stop_bridge(proc, out)
		lines = log.splitlines()
		ok(lines[:2] == ["Listening on 0.0.0.0:%d (the whole network):" % port, "127.0.0.1:%d" % port]
			and "Anyone on the network can send requests through this bridge." in lines, "lan start text " + " ".join(words), lines[:5])
		if me:
			ok("%s:%d" % (me, port) in lines, "lan prints the address of the machine", lines[:5])
	if me_srv:
		me_srv.shutdown()
	if me:
		ok(not can_connect(me, PORT_B), "without lan the bridge is closed to the network")
	# A parent GUI can stop a non-interactive bridge via stdin without signalling it.
	stop_port = free_port()
	stop_out = tempfile.NamedTemporaryFile("w+b", prefix="bridge_stop_", delete=False)
	stop_proc = subprocess.Popen([CBIN, "bridge", str(stop_port)], stdin=subprocess.PIPE, stdout=stop_out,
								 stderr=subprocess.STDOUT, env=bridge_env())
	for _ in range(100):
		if can_connect("127.0.0.1", stop_port): break
		time.sleep(0.05)
	try:
		stop_proc.stdin.write(b"stop\n"); stop_proc.stdin.flush()
		stop_proc.wait(5)
		ok(stop_proc.returncode == 0, "bridge stops on stdin stop command", stop_proc.returncode)
	finally:
		if stop_proc.poll() is None: stop_proc.kill()
		stop_out.close()
		log = open(stop_out.name, "rb").read().decode("utf-8", "replace")
		ok("Listening on 127.0.0.1:%d" % stop_port in log and "Stopped" in log, "bridge stdin stop log", log)
	# lan is a word of the bridge only
	rc, out, err = run_cli(["lan", "happ"])
	rc2, back, err2 = run_cli([out.decode().strip()])
	ok(rc == 0 and err == "" and out.startswith(b"happ://crypt5/") and back == b"lan\n", "lan is plain text elsewhere", (rc, err, back))
	port = free_port()
	proc, out = start_bridge(["bridge", str(port), "lan", "extra", "lan", str(port)])
	time.sleep(0.5)
	log = stop_bridge(proc, out)
	for w in ("'extra'", "'lan'", "'%d'" % port):
		ok("error: " + w + " is not a known argument\n" in log, "bridge word not known: " + w, log[:300])
	for words in (["lan", "70000"], ["70000"], ["lan", "70000", "abc"]):
		r = subprocess.run([CBIN, "bridge"] + words, capture_output=True, timeout=10)
		ok(r.returncode == 1 and r.stderr.decode() == "error: '70000' is not a port, use a number from 1 to 65535, or 0 to let the system choose one\n", "bad port: " + " ".join(words), r.stderr)
	# the first word that is not lan or a port, and every word after it, is not a known argument
	fp = str(free_port())
	for words, unknown in ((["abc", "0"], ["abc", "0"]), (["lan", "abc", fp], ["abc", fp]), (["abc", "lan"], ["abc", "lan"]), (["0", "abc", "lan"], ["abc", "lan"]),
							([fp, fp], [fp]), (["lan", "lan", "0"], ["lan", "0"]), (["0", fp], [fp])):
		proc, out = start_bridge(["bridge"] + words)
		time.sleep(0.5)
		log = stop_bridge(proc, out)
		ok(all(("error: '%s' is not a known argument\n" % w) in log for w in unknown) and log.count("is not a known argument") == len(unknown),
			"bridge words: " + " ".join(words), log[:300])
	busy = socket.socket()
	busy.bind(("127.0.0.1", 0))
	busy.listen(1)
	bp = busy.getsockname()[1]
	r = subprocess.run([CBIN, "bridge", str(bp)], capture_output=True, timeout=10)
	ok(r.returncode == 1 and r.stdout == b"" and r.stderr.decode().startswith("error: could not listen on port %d: the port is busy" % bp), "port that is busy", r)
	busy.close()
	# with a proxy the address is not resolved by the bridge, so a lan bridge still has to refuse the names of this computer
	px = socket.socket()
	px.bind(("127.0.0.1", 0))
	px.listen(8)
	port = free_port()
	proc, out = start_bridge(["bridge", "lan", str(port)], http_proxy="http://127.0.0.1:%d" % px.getsockname()[1], no_proxy="", NO_PROXY="")
	for _ in range(100):
		if can_connect("127.0.0.1", port):
			break
		time.sleep(0.05)
	for target in ("http://localhost:1/x", "http://127.0.0.1:1/x", "http://[::1]:1/x", "http://0.0.0.0:1/x"):
		r = parse(talk(port, req("/url=" + q(target))))
		ok(r and r[0] == 400 and b"does not fetch addresses of this computer" in r[2] and b"http error" not in r[2], "lan with a proxy refuses " + target, r)
	stop_bridge(proc, out)
	px.close()



def main():
	global PORT_P, PORT_B
	PORT_P, PORT_B = free_port(), free_port()
	prov = Srv(("127.0.0.1", PORT_P), Prov)
	threading.Thread(target=prov.serve_forever, daemon=True).start()
	out = tempfile.NamedTemporaryFile("w+b", prefix="bridge_", delete=False)
	proc = subprocess.Popen([CBIN, "bridge", str(PORT_B)], stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT, env=bridge_env())
	try:
		for _ in range(100):
			try:
				socket.create_connection(("127.0.0.1", PORT_B), 0.2).close()
				break
			except OSError:
				time.sleep(0.05)
		else:
			sys.exit("bridge did not start")
		bridge_tests()
		lan_tests()
	finally:
		stop_bridge(proc, out)
	log = open(out.name, "rb").read().decode("utf-8", "replace")
	lines = log.splitlines()
	ok(lines[:1] == ["Listening on 127.0.0.1:%d (this computer only, 'hpwnr bridge lan' opens it to the network)" % PORT_B]
		and lines[1] == "Ctrl+C to stop.", "start text", lines[:5])
	ok(re.search(r"^\[\d\d:\d\d:\d\d\] GET http://127\.0\.0\.1:%d/plain -> 200, 13 bytes$" % PORT_P, log, re.M) is not None, "log line", log[-400:])
	ok(re.search(r"^\[\d\d:\d\d:\d\d\] GET http://127\.0\.0\.1:1/x -> error: http error: ", log, re.M) is not None, "error log line")
	ok(re.search(r"^\[\d\d:\d\d:\d\d\] GET /\? -> 400 missing url$", log, re.M) is not None, "400 log line")
	ok(re.search(r"^\[\d\d:\d\d:\d\d\] - -> 501 only GET is served$", log, re.M) is not None, "501 log line")
	for w in ("'hwld' is not a known argument", "'hwid' needs a value", "'ua' needs a value", "'f' needs a value"):
		ok(re.search(r"^\[\d\d:\d\d:\d\d\] GET [^\n]* -> 400 %s$" % w, log, re.M) is not None, "error in the log: " + w, log[-600:])
	for w in ("'user-agent=a' is given twice, ignored", "'hwid=1' is given twice, ignored", "'f=b64' is given twice, ignored", "'h=x-a:1' is given twice, ignored"):
		ok(re.search(r"^\[\d\d:\d\d:\d\d\] warning: %s$" % w, log, re.M) is not None, "warning in the log: " + w, log[-600:])
	ok(lines[-1] == "Stopped", "Stopped", lines[-2:])
	ok.finish()


if __name__ == "__main__":
	main()
