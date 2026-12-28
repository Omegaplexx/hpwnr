#!/usr/bin/env python3
# the command line: python3 clitest.py ../hpwnr [../hpwnr-nonet [../hpwnr_pw]]
# the 2nd binary has no network, the 3rd uses HPWNR_TESTING/HPWNR_TEST_WIN_PATHS; needs cryptography
import base64
import os
import subprocess
import sys
import tempfile
import urllib.parse

from common import BIGURIS, Checks, XRAY, encrypt_ref, run, seen, start_provider

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hpwnr"))
NOFETCH = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else None
WINPATH = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else None
ok = Checks("cli")

URI_TEXT = b"vless://00000000-0000-0000-0000-000000000000@h.example.com:443?security=tls&type=tcp#n1\nvmess://eyJ2IjoiMiJ9\ntrojan://pw@t.example.com:443#n2"
WARN_NOT = "warning: nothing has been converted"
NO_OPERATION = "error: no operation specified\n"
NOEFFECT = "'%s' has no effect without a link, a file, 'fetch', 'hwid', 'ua', 'decrypt' or a convert word, ignored"


def run_cli(args, cwd=None, inp=None):
	return run(BIN, args, cwd, inp)


def put(d, name, data):
	open(os.path.join(d, name), "wb").write(data)


def get(d, name):
	p = os.path.join(d, name)
	return open(p, "rb").read() if os.path.exists(p) else None


# ---- ua, header, hwid, stdout, full ----

def header_tests():
	URL = "http://127.0.0.1:%d" % PORT_P
	work = tempfile.mkdtemp(prefix="hdr_")

	def go(args, binary=None):
		del seen[:]
		rc, out, err = run(binary or BIN, args, work)
		return rc, out.decode("utf-8", "replace"), err

	def lines(i=0):
		return ["%s: %s" % kv for kv in seen[i][2]] if len(seen) > i else []

	def count(name, i=0):
		return sum(1 for l in lines(i) if l.lower().startswith(name.lower() + ":"))

	def clean():
		for f in os.listdir(work):
			os.remove(os.path.join(work, f))

	# a header is sent, and it alone makes the command fetch
	rc, out, err = go([URL + "/head", "header", "X-Foo", "bar"])
	ok(rc == 0 and "X-Foo: bar" in lines() and "X-Foo: bar" in out and err == "", "header is sent, no warning", (rc, err, seen))
	# the value is the next argument whatever it is
	rc, out, err = go([URL + "/head", "header", "X-Foo", "fetch"])
	ok(rc == 0 and "X-Foo: fetch" in lines(), "a command word after a header name is its value", (rc, err, seen))
	# the header words keep their order after the built-in ones
	rc, out, err = go([URL + "/head", "header", "X-A", "1", "header", "X-B", "2", "header", "X-C", "4"])
	names = [l.split(":")[0] for l in lines()]
	ok(all(names.count(n) == 1 for n in ("Host", "Accept", "Connection", "User-Agent", "X-A", "X-B", "X-C"))
		and all(n + ": " + v in lines() for n, v in (("X-A", "1"), ("X-B", "2"), ("X-C", "4")))
		and rc == 0 and err == "", "custom headers and built-ins are sent once with correct values", (err, lines()))
	# a name given again with another value is an error, whatever the case; nothing is sent
	rc, out, err = go([URL + "/head", "header", "X-A", "1", "header", "X-B", "2", "header", "x-a", "3"])
	ok(rc == 1 and out == "" and err == "error: 'header X-A 1' and 'header x-a 3' cannot be used together\n" and not seen, "a header name with two values", (rc, err))
	# the same header again is a warning, and it is sent once
	rc, out, err = go([URL + "/head", "header", "X-A", "1", "header", "x-a", "1"])
	ok(rc == 0 and err == "warning: 'header x-a 1' is given twice, ignored\n" and count("X-A") == 1, "the same header twice", (rc, err, lines()))
	# a header named like a built-in one replaces it
	rc, out, err = go([URL + "/head", "header", "user-agent", "U2", "header", "X-HWID", "H2", "header", "Accept", "text/plain", "header", "Host", "other.test"])
	ok(count("User-Agent") == 1 and "User-Agent: U2" in lines() and count("X-HWID") == 1 and "X-HWID: H2" in lines()
		and count("Accept") == 1 and "Accept: text/plain" in lines() and count("Host") == 1 and "Host: other.test" in lines(), "built-in headers replaced", lines())
	# hwid and ua are these headers: both ways of setting one is an error, and so is a repeat; nothing is sent
	for words, text in ((["hwid", "H1", "header", "x-hwid", "H2"], "'hwid H1' and 'header x-hwid H2' cannot be used together"),
						(["header", "User-Agent", "U", "ua", "happ"], "'ua happ' and 'header User-Agent U' cannot be used together"),
						(["x-hwid", "1", "hwid", "2"], "'x-hwid 1' and 'hwid 2' cannot be used together"), (["ua", "a", "user-agent", "b"], "'ua a' and 'user-agent b' cannot be used together"),
						(["hwid", "bad\nvalue"], "bad header: 'X-HWID: bad\\x0avalue' is not valid"), (["ua", "caf\u00e9"], "bad header: 'User-Agent: caf\u00e9' is not valid")):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 1 and out == "" and err == "error: %s\n" % text and not seen, "hwid or ua error: %s" % " ".join(words), (rc, err))
	# values are trimmed, an empty value is sent
	rc, out, err = go([URL + "/head", "header", "X-P", "  padded  ", "header", "X-E", ""])
	ok("X-P: padded" in lines() and "X-E: " in lines(), "trim and empty", (rc, err, lines()))
	# Connection cannot be set: an error, nothing is sent, the link is not encrypted
	for words, name in ((["fetch", "header", "Connection", "keep-alive"], "Connection"), (["header", "CONNECTION", "close"], "CONNECTION")):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 1 and out == "" and err == "error: the header '%s' cannot be set\n" % name and not seen, "connection %s" % words, (rc, err))
	# a request has no body, so Content-Length and Transfer-Encoding cannot be set either
	for words, name in ((["header", "Content-Length", "5"], "Content-Length"), (["fetch", "header", "transfer-encoding", "chunked"], "transfer-encoding")):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 1 and out == "" and err == "error: the header '%s' cannot be set\n" % name and not seen, "framing header " + name, (rc, err))
	# bad names and values are errors, nothing is sent
	for args, text in ((["header", "a b", "c"], "bad header: 'a b' is not a valid name"), (["header", "", "c"], "bad header: '' is not a valid name"),
						(["header", "X-A", "line\nbreak"], "bad header: 'X-A: line\\x0abreak' is not valid"), (["header", "X-A", "caf\u00e9"], "bad header")):
		rc, out, err = go([URL + "/head"] + args)
		ok(rc == 1 and text in err and not seen, "bad header %r" % args, (rc, err))
	for args in (["header"], ["header", "X-Foo"]):
		rc, out, err = go([URL + "/head", "fetch"] + args)
		ok(rc == 1 and err == "error: 'header' needs a name and a value\n" and out == "" and not seen, "short header %s" % args, (rc, err))
	rc, out, err = go(["decrypt", "header", "X-Foo", "bar", "abc"])
	ok(rc == 1 and err == "error: 'decrypt' and 'header X-Foo bar' cannot be used together\n" and not seen, "a header with another mode word is an error", (rc, err))
	rc, out, err = go([URL + "/head", "ua", "a", "user-agent", "a", "hwid", "1", "x-hwid", "1"])
	ok(rc == 0 and err == "warning: 'user-agent a' is given twice, ignored\nwarning: 'x-hwid 1' is given twice, ignored\n" and "User-Agent: a" in lines() and count("X-HWID") == 1, "the same hwid and ua twice", (rc, err))
	# a word that only encrypts a link has no effect next to a header, hwid or ua, in any order: the request is made
	for words, text in ((["incy", "header", "X-Foo", "bar"], "'incy' has no effect with 'header X-Foo bar', ignored"),
						(["header", "X-Foo", "bar", "incy"], "'incy' has no effect with 'header X-Foo bar', ignored"),
						(["v2", "hwid", "7"], "'v2' has no effect with 'hwid 7', ignored"), (["crypt3", "ua", "u"], "'crypt3' has no effect with 'ua u', ignored"),
						(["v2", "crypt4", "ua", "u"], "'v2' has no effect with 'ua u', ignored")):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 0 and err.startswith("warning: " + text + "\n") and count("Connection") == 1 and not out.startswith(("incy://", "happ://", "v2raytun://")), "no effect next to a header: %s" % " ".join(words), (rc, err, out[:40]))
	# the same with a convert word, and with two words that only encrypt: the order does not matter
	for words in (["incy", "sb", "fetch"], ["fetch", "sb", "incy"], ["sb", "incy", "fetch"]):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 0 and err.startswith("warning: 'incy' has no effect with 'fetch', ignored\n") and "error" not in err, "incy next to fetch and sb: %s" % " ".join(words), (rc, err))
	for words in (["incy", "v2", "fetch"], ["fetch", "v2", "incy"], ["v2", "fetch", "incy"]):
		rc, out, err = go([URL + "/head"] + words)
		ok(rc == 0 and "warning: 'incy' has no effect with 'fetch', ignored\n" in err and "warning: 'v2' has no effect with 'fetch', ignored\n" in err and "error" not in err,
			"incy and v2 next to fetch: %s" % " ".join(words), (rc, err))
	# a conflict names the two words that contradict, not one that merely came before
	for words, pair in ((["sb", "hwid", "x", "decrypt"], "'hwid x' and 'decrypt'"), (["decrypt", "sb", "hwid", "x"], "'decrypt' and 'hwid x'")):
		rc, out, err = go(["abc"] + words)
		ok(rc == 1 and err.startswith("error: " + pair + " cannot be used together\n") and "'sb'" not in err, "conflict names the right words: %s" % " ".join(words), (rc, err))
	# Authorization and Host stay on the first host after a redirect; other headers go along
	rc, out, err = go([URL + "/hop", "header", "Authorization", "Bearer t", "header", "Host", "first.test", "header", "X-Foo", "bar"])
	ok(len(seen) == 2, "two hops", seen)
	if len(seen) == 2:
		ok("Authorization: Bearer t" in lines(0) and "Host: first.test" in lines(0), "first hop keeps both", lines(0))
		ok(count("Authorization", 1) == 0 and "Host: localhost:%d" % PORT_P in lines(1) and "X-Foo: bar" in lines(1), "second hop drops them, keeps the rest", lines(1))
	# user-agent aliases and the default
	for ua, want in (("happ", "Happ/4.13.0"), ("HAPP", "Happ/4.13.0"), ("incy", "INCY/4.0.3"), ("default", "default"), ("system", "system"),
						("v2", "v2raytun/5.27.84"), ("v2raytun", "v2raytun/5.27.84"), ("Other/1", "Other/1")):
		go([URL + "/head", "ua", ua])
		ok("User-Agent: " + want in lines(), "ua alias " + ua, lines())
	go([URL + "/head", "fetch"])
	ok("User-Agent: Happ/4.13.0" in lines(), "default user-agent", lines())

	# a long answer goes to a file unless stdout is given, a short one is printed as it came
	rc, out, err = go([URL + "/big", "fetch"])
	ok(rc == 0 and len(out) < 2000 and any(f.startswith("hpwnresp_") for f in os.listdir(work)), "big to file", (rc, len(out), err))
	clean()
	for words in (["fetch", "stdout"], ["stdout", "fetch"]):
		rc, out, err = go([URL + "/big"] + words)
		ok(rc == 0 and len(out) > 20000 and not os.listdir(work), "big with stdout " + " ".join(words), (rc, len(out), os.listdir(work)))
	rc, out, err = go([URL + "/head", "fetch"])
	ok(rc == 0 and out.startswith("GET /head") and err == "", "the answer is printed as it came", (rc, out[:30], err))
	# stdout alone does not fetch; on a file nothing is saved
	with open(os.path.join(work, "cfg.json"), "wb") as f:
		f.write(XRAY)
	rc, out, err = go(["cfg.json", "uri"])
	ok(rc == 0 and "saved to: cfg_uri.txt" in err and os.path.exists(os.path.join(work, "cfg_uri.txt")), "file convert saves", (rc, err))
	os.remove(os.path.join(work, "cfg_uri.txt"))
	rc, out, err = go(["cfg.json", "uri", "stdout"])
	ok(rc == 0 and out.startswith("vless://") and err == "" and not seen and not os.path.exists(os.path.join(work, "cfg_uri.txt")), "file convert with stdout", (rc, out, err))
	for word in ("mh", "mihomo"):
		rc, out, err = go(["cfg.json", word, "stdout"])
		ok(rc == 0 and "proxies:" in out and err == "", "file convert with " + word, (rc, out[:100], err))
	rc, out, err = go(["hello", "stdout"])
	ok(rc == 1 and out == "" and err == NO_OPERATION and not seen, "stdout is not an operation", (rc, err))

	# full: the status line and the headers of the last response, an empty line, then what the command prints without it
	rc, out, err = go([URL + "/plain", "full"])
	ok(rc == 0 and err == "" and out.startswith("HTTP/1.1 200 OK\n") and "\nContent-Length: 13\n" in out and out.endswith("\n\nhello bridge\n") and "\r" not in out,
		"full: the head, an empty line, the answer", (rc, out[:80], err))
	rc, out, err = go([URL + "/redir", "full"])
	ok(rc == 0 and out.startswith("HTTP/1.1 200 OK\n") and "302" not in out and "Location" not in out, "full shows the last response only", (rc, out[:60]))
	rc, out, err = go([URL + "/plain", "full", "b64"])
	ok(rc == 0 and out.startswith("HTTP/1.1 200 OK\n") and out.split("\n\n", 1)[1] == base64.b64encode(b"hello bridge\n").decode() + "\n", "full with b64 wraps the answer only", (rc, out[:60]))
	rc, out, err = go([URL + "/code/404", "full"])
	ok(rc == 1 and out.startswith("HTTP/1.1 404 Not Found\n") and out.endswith("\n\nstatus 404\n") and err == "error: http error: 404 Not Found\n", "full shows an error response too", (rc, out, err))
	rc, out, err = go([URL + "/code/404", "fetch"])
	ok(rc == 1 and out == "" and err == "error: http error: 404 Not Found\n", "an error response is not shown without full", (rc, out, err))
	rc, out, err = go([URL + "/big", "full"])
	name = "hpwnresp_127_0_0_1_full.txt"
	ok(rc == 0 and "saved to: " + name in err and open(os.path.join(work, name), "rb").read().startswith(b"HTTP/1.1 200 OK\n"), "a long full answer is saved with _full in the name", (rc, err))
	clean()

	# a build without fetch refuses the words, and a refused word still takes its value
	if NOFETCH:
		rc, out, err = go(["header", "X-A", "b", "hello"], NOFETCH)
		ok(rc != 0 and "'header' is not included in this build" in err and "error:" not in err, "no fetch: header", (rc, err))
		rc, out, err = go(["header", "X-A", "fetch", URL + "/head"], NOFETCH)
		ok(err == "'header' is not included in this build\n", "no fetch: the value of header is not read as a word", err)


# ---- words: keyNN, clashes, misuse, words with no value ----

def words_tests():
	P = "http://127.0.0.1:%d" % PORT_P
	tmp = tempfile.mkdtemp(prefix="words_")
	put(tmp, "links.txt", URI_TEXT)
	# failed requests say nothing about a key
	rc, out, err = run_cli(["http://127.0.0.1:1/x", "fetch", "key11"])
	ok(rc == 1 and "encrypted with" not in err and out == b"", "failed request", (rc, out, err))
	# warnings
	for words, text in [(["hello", "key02"], NOEFFECT % "key02"),
						(["key90"], NOEFFECT % "key90"),
						(["incy", "hello", "key02"], "'key02' has no effect with 'incy', ignored"),
						(["v2", "hello", "key02"], "'key02' is not a v2RayTun scheme, default is used ('crypt3')"),
						(["hello", "key3"], "'key3' has no effect without 'v2', ignored"),
						(["incy", "hello", "--KEY3"], "'--KEY3' has no effect with 'incy', ignored"),
						(["hello", "key02", "v2"], "'key02' is not a v2RayTun scheme, default is used ('crypt3')"),
						(["v2", "hello", "crypt4", "key02"], "'key02' is not a v2RayTun scheme, ignored"),
						([P + "/plain", "incy", "key02"], "'key02' has no effect with 'incy', ignored"),
						(["nosuchfile.txt", "key02"], NOEFFECT % "key02"),
						(["crypt4", "hello", "key02"], "'key02' has no effect with 'crypt4', ignored"),
						([P + "/plain", "fetch", "key02", "key03"], "'key02' and 'key03' cannot be used together")]:
		rc, out, err = run_cli(words)
		ok(text in err, "warning " + " ".join(words), err[:200])
	# a convert word next to one URL means fetch, so the key applies
	for words in (["key02", "sb"], ["uri", "key02"], ["b64", "key02"]):
		rc, out, err = run_cli([P + "/plain"] + words)
		ok(rc == 0 and out.strip() and "no effect" not in err, "url and " + " ".join(words), (rc, err))
	for w in ("hwid", "ua"):
		rc, out, err = run_cli([P + "/plain", w, "x", "key12"])
		ok("warning" not in err and out == run_cli([P + "/plain", "fetch", "key12"])[1], w + " alone is enough", err)
	# words that are not keys stay what they were
	for w in ("key00", "key91", "key1", "key100", "keyab", "key3", "key 01"):
		rc, out, err = run_cli([P + "/plain", "fetch", w])
		ok("encrypted with" not in err and (w in err or rc == 0), "not a key: " + w, (rc, out[:40], err[:100]))
	rc, out, err = run_cli(["key91"])
	ok(rc == 1 and out == b"" and err == NO_OPERATION, "key91 does not select an operation", (rc, out, err))
	rc, out, err = run_cli(["decrypt", "key03", "hello"])
	ok(rc == 1 and err.strip() == "error: could not decrypt with key03", "decrypt is a word", (rc, out, err))
	rc, out, err = run_cli(["v2", "key3", "hello"])
	ok(rc == 0 and out.startswith(b"v2raytun://crypt/") and "warning" not in err, "key3 stays the v2RayTun word", (rc, out[:30], err))
	# help
	rc, out, err = run_cli(["-h"])
	h = out.decode()
	ok("Full documentation:" in h and "bridge" in h and "decrypt" in h and "decrypted with" not in h and err == "", "concise help goes to stdout", err)
	# words that clash
	for words, text in ((["fetch", "decrypt"], "'fetch' and 'decrypt'"), (["decrypt", "fetch"], "'decrypt' and 'fetch'"),
						(["decrypt", "incy"], "'decrypt' and 'incy'"), (["incy", "decrypt"], "'incy' and 'decrypt'"),
						(["decrypt", "hwid", "x"], "'decrypt' and 'hwid x'"), (["hwid", "x", "decrypt"], "'hwid x' and 'decrypt'"),
						(["v2", "decrypt"], "'v2' and 'decrypt'"), (["crypt3", "decrypt"], "'decrypt' and 'crypt3'"),
						(["incy", "v2"], "'incy' and 'v2'"), (["crypt3", "crypt4"], "'crypt3' and 'crypt4'"), (["v2", "crypt5"], "'v2' and 'crypt5'"),
						(["incy", "b64"], "'incy' and 'b64'"), (["key03", "key04"], "'key03' and 'key04'")):
		rc, out, err = run_cli(words + ["abc"], cwd=tmp)
		ok(rc == 1 and err.startswith("error: %s cannot be used together\n" % text) and out == b"", "clash " + " ".join(words), (rc, err[:200]))
	# the same word again is a warning, aliases count as the same; the order of v2 and its key does not matter
	for words, text in ((["incy", "incy"], "'incy'"), (["crypt5", "crypt5"], "'crypt5'"), (["sb", "sing-box"], "'sing-box'"), (["happ", "happ"], "'happ'"),
						(["v2", "v2raytun"], "'v2raytun'")):
		rc, out, err = run_cli(words + ["abc"], cwd=tmp)
		ok(rc == 0 and err.startswith("warning: %s is given twice, ignored\n" % text), "repeat " + " ".join(words), (rc, err[:200]))
	r1 = run_cli(["v2", "crypt4", "abc"], cwd=tmp)
	r2 = run_cli(["crypt4", "v2", "abc"], cwd=tmp)
	ok(r1[0] == r2[0] == 0 and r1[1].startswith(b"v2raytun://crypt/") and r2[1].startswith(b"v2raytun://crypt/") and r1[2] == r2[2] == "", "v2 and its key in any order", (r1[2], r2[2]))
	rc, out, err = run_cli([P + "/plain", "decrypt"], cwd=tmp)
	ok(rc == 1 and "does not work with links" in err and out == b"", "a URL is not decrypted", (rc, err))
	rc, out, err = run_cli([P + "/plain", "sb", "decrypt"], cwd=tmp)
	ok(rc == 1 and "does not work with links" in err, "a URL with sb decrypt", (rc, err))
	# key in the URL is the provider's key, key03 on the line is ours
	rc, out, err = run_cli([P + "/enc?key=key05", "fetch"], cwd=tmp)
	ok(err == "" and out == b"secret of key05\n", "provider key in the URL", (rc, out, err))
	put(tmp, "f.txt", URI_TEXT)
	before = sorted(os.listdir(tmp))
	rc, out, err = run_cli(["links.txt", "sb", "key19"], cwd=tmp)
	ok(rc == 0 and err == WARN_NOT + "\nsaved to: links_key19.txt\n" and get(tmp, "links_key19.txt") == encrypt_ref(19, get(tmp, "links.txt")),
		"the key still counts when the convert word did nothing", (rc, err))
	os.remove(os.path.join(tmp, "links_key19.txt"))
	os.mkdir(os.path.join(tmp, "adir"))
	rc, out, err = run_cli(["adir", "key20"], cwd=tmp)
	ok(NOEFFECT % "key20" in err, "a folder is not a file", err)
	# the same key twice, two keys
	rc, out, err = run_cli(["f.txt", "key21", "key22"], cwd=tmp)
	ok(rc == 1 and err == "error: 'key21' and 'key22' cannot be used together\n" and get(tmp, "f_key21.txt") is None and get(tmp, "f_key22.txt") is None, "two keys on a file", (rc, err))
	# misuse of words that exist
	rc, out, err = run_cli(["-v", "-h"])
	ok("warning: '-v' works only on its own, ignored\n" in err and "warning: '-h' works only on its own, ignored\n" in err and rc == 1, "-v -h", (rc, err))
	rc, out, err = run_cli(["abcdef", "happ", "server"])
	ok(err.startswith("warning: 'server' works only as the first argument, ignored\n") and out.startswith(b"happ://crypt5/"), "server not first", (rc, err))
	rc, out, err = run_cli(["abcdef", "--Bridge"])
	ok(err.startswith("warning: '--Bridge' works only as the first argument, ignored\n"), "bridge not first", (rc, err))
	rc, out, err = run_cli(["abcdef", "help"])
	ok(err.startswith("warning: 'help' works only on its own, ignored\n"), "help not alone", (rc, err))
	# -- is not special: it is text like any other word
	rc, out, err = run_cli(["--", "crypt5"])
	ok(rc == 0 and err == "" and out.startswith(b"happ://crypt5/"), "-- is text", (rc, err))
	# a lone mode word has nothing to work on: an error and no hint
	for w, msg in (("crypt5", "no text provided"), ("fetch", "no URL or encrypted link provided"), ("key03", "no text provided"),
					("incy", "no text provided"), ("v2", "no text provided"), ("crypt3", "no text provided")):
		rc, out, err = run_cli([w], inp=b"")
		ok(rc == 1 and out == b"" and err.endswith("error: " + msg + "\n") and err.count("\n") <= 2 and "Usage" not in err, "lone word " + w, (rc, err))
	rc, out, err = run_cli(["decrypt"], inp=b"")
	ok(rc == 1 and err == "error: no text provided\n", "empty piped input to decrypt", (rc, err))
	# decrypt opens keyNN answers, not links: a warning, the word is ignored and the link is decrypted as usual
	DLW = "warning: 'decrypt' has no effect with a link (it opens answers encrypted with keyNN from a file, text or stdin), ignored\n"
	for words in (["abcdef", "crypt5"], ["abcdef", "crypt4"], ["abcdef", "crypt3"], ["abcdef", "v2"], ["abcdef", "incy"]):
		rc, link, err = run_cli(words)
		link = link.decode().strip()
		rc1, plain, err1 = run_cli([link])
		for order in ([link, "decrypt"], ["decrypt", link]):
			rc2, out2, err2 = run_cli(order)
			ok(rc2 == rc1 and out2 == plain and err2.startswith(DLW) and err2[len(DLW):] == err1, "decrypt with a link: " + " ".join(words), (rc2, err2, err1))
	rc, out, err = run_cli(["happ://crypt5/@@@@", "incy"])
	ok(rc == 1 and out == b"" and err.startswith("error:"), "bad encrypted link with a format word", (rc, err))
	rc, out, err = run_cli(["happ://crypt5/@@@@"])
	ok(rc == 1 and out == b"" and err.startswith("error:"), "bad encrypted link alone", (rc, err))
	rc, out, err = run_cli(["v2raytun://crypt/" + base64.urlsafe_b64encode(bytes(512)).decode()])
	ok(rc == 1 and out == b"" and err == "error: unsupported or invalid link\n", "v2 link that no key opens", (rc, err))
	rc, out, err = run_cli(["happ://add/https%3A%2F%2Fexample.com%2Fsub", "decrypt"])
	ok(rc == 0 and err == DLW and out == b"https://example.com/sub\n", "decrypt with a wrapped link", (rc, err, out))
	rc, out, err = run_cli(["https://example.com/sub", "decrypt"])
	ok(rc == 1 and err.startswith("error: 'decrypt' does not work with links (it opens answers encrypted with keyNN from a file, text or stdin; use 'fetch'"), "decrypt with a URL is an error", err)
	# a link is never the value of hwid, ua or the name of header: the word without its value is an error
	for words, w in ((["hwid"], "hwid"), (["ua"], "ua"), (["header"], "header")):
		need = "'header' needs a name and a value" if w == "header" else "'%s' needs a value" % w
		for cmd in (words + ["http://127.0.0.1:1/x"], ["http://127.0.0.1:1/x"] + words):
			rc, out, err = run_cli(cmd)
			ok(rc == 1 and err == "error: " + need + "\n" and out == b"", "link and a word with no value " + " ".join(cmd), (rc, err, out[:30]))
	rc, out, err = run_cli(["hwid", "http://127.0.0.1:1/x", "ua", "happ"])
	ok(rc == 1 and err == "error: 'hwid' needs a value\n", "hwid with no value stops the command", (rc, err))
	for cmd, need in ((["http://127.0.0.1:1/x", "incy", "name"], "'name' needs a value"), (["http://127.0.0.1:1/x", "fetch", "output"], "'output' needs a value")):
		rc, out, err = run_cli(cmd)
		ok(rc == 1 and err == "error: " + need + "\n" and out == b"", "no value: " + " ".join(cmd[1:]), (rc, err))
	for cmd in (["http://127.0.0.1:1/x", "bridgelink", "fetch"], ["fetch", "http://127.0.0.1:1/x", "bridgelink"]):
		rc, out, err = run_cli(cmd)
		ok(rc == 0 and err == "warning: 'fetch' has no effect with 'bridgelink', ignored\n" and out.startswith(b"http://127.0.0.1:8166/url="), "bridgelink fetch " + cmd[1], (rc, err))
	rc, out, err = run_cli(["https://example.com/sub", "bridgehost", "192.168.1.20", "bridgelink", "8166", "stdout"])
	ok(rc == 0 and out.startswith(b"http://192.168.1.20:8166/url=") and not err, "bridgelink bridgehost", (rc, out, err))
	rc, out, err = run_cli(["https://example.com/sub", "bridgehost", "bad/path", "bridgelink", "stdout"])
	ok(rc == 1 and not out and err == "error: invalid bridge host 'bad/path'\n", "bridgelink rejects an unsafe host", (rc, out, err))
	rc, out, err = run_cli(["https://example.com/sub", "bridgehost", "192.168.1.20", "stdout"])
	ok(rc == 1 and not out and err == "error: 'bridgehost' needs 'bridgelink'\n", "bridgehost requires bridgelink", (rc, out, err))
	# bridgelink again: the same port is a repeat, another port a contradiction
	for words, want_rc, want_err, want_port in ((["bridgelink", "8080", "bridgelink", "8080"], 0, "warning: 'bridgelink 8080' is given twice, ignored\n", "8080"),
													(["bridgelink", "bridgelink"], 0, "warning: 'bridgelink' is given twice, ignored\n", "8166"),
													(["bridgelink", "8080", "bridgelink"], 0, "warning: 'bridgelink' is given twice, ignored\n", "8080"),
													(["bridgelink", "8080", "bridgelink", "9090"], 1, "error: 'bridgelink 8080' and 'bridgelink 9090' cannot be used together\n", None)):
		rc, out, err = run_cli(["https://example.com/sub"] + words)
		ok(rc == want_rc and err == want_err and (want_port is None or out.startswith(b"http://127.0.0.1:%s/url=" % want_port.encode())), "bridgelink twice: " + " ".join(words), (rc, err, out[:40]))


# ---- decrypt: keys, names, Base64, files saved with full ----

def decrypt_tests():
	tmp = tempfile.mkdtemp(prefix="dectest_")
	# every key: what keyNN writes is what an independent AES-GCM gives, and it opens by the name in the file and by trying all keys
	bad = {"encrypt": [], "named": [], "tried": []}
	put(tmp, "k.txt", URI_TEXT)
	for i in range(1, 91):
		nm = "key%02d" % i
		rc, out, err = run_cli(["k.txt", nm], cwd=tmp)
		enc = get(tmp, "k_%s.txt" % nm)
		if rc or enc != encrypt_ref(i, URI_TEXT):
			bad["encrypt"].append(nm)
		rc, out, err = run_cli(["k_%s.txt" % nm, "decrypt"], cwd=tmp)
		if rc or get(tmp, "k.txt") != URI_TEXT or err != "decrypted with: %s\nsaved to: k.txt\n" % nm:
			bad["named"].append(nm)
		os.remove(os.path.join(tmp, "k_%s.txt" % nm))
		put(tmp, "plain_enc.txt", encrypt_ref(i, URI_TEXT))
		rc, out, err = run_cli(["plain_enc.txt", "decrypt"], cwd=tmp)
		if rc or get(tmp, "plain_enc_decrypted.txt") != URI_TEXT or err != "decrypted with: %s\nsaved to: plain_enc_decrypted.txt\n" % nm:
			bad["tried"].append(nm)
		os.remove(os.path.join(tmp, "plain_enc_decrypted.txt"))
	for what in bad:
		ok(not bad[what], "all 90 keys: " + what, bad[what][:5])
	put(tmp, "hpwnresp_t_key05.txt", encrypt_ref(5, URI_TEXT))
	rc, out, err = run_cli(["hpwnresp_t_key05.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and out == b"" and get(tmp, "hpwnresp_t.txt") == URI_TEXT and err == "decrypted with: key05\nsaved to: hpwnresp_t.txt\n", "a saved answer is decrypted to its name", (rc, err[:100]))
	# JSON inside, with the convert words; the same as converting the plain file
	put(tmp, "x.json", XRAY)
	want = {}
	for w in ("sb", "uri", "b64"):
		run_cli(["x.json"] + w.split("+"), cwd=tmp)
		want[w] = get(tmp, "x_%s%s" % (w, ".txt" if "uri" in w else ".json"))
	ok(want["sb"] and want["sb"].startswith(b"{") and want["uri"].startswith(b"vless://"), "plain conversions exist", want)
	put(tmp, "hpwnresp_domain_key12.txt", encrypt_ref(12, XRAY))
	for w in ("sb", "uri", "b64"):
		words = w.split("+")
		for order in (["decrypt"] + words, words + ["decrypt"]):
			name = "hpwnresp_domain_%s%s" % (w, ".txt" if "uri" in w or w == "b64" else ".json")
			rc, out, err = run_cli(["hpwnresp_domain_key12.txt"] + order, cwd=tmp)
			ok(rc == 0 and get(tmp, name) == want[w] and err == "decrypted with: key12\nsaved to: %s\n" % name, "decrypt " + w + " " + order[0], (rc, err[:100]))
			if get(tmp, name) is not None:
				os.remove(os.path.join(tmp, name))
	rc, out, err = run_cli(["hpwnresp_domain_key12.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "hpwnresp_domain.txt") == XRAY, "decrypt a saved answer", (rc, err))
	# names: a mode in the name stays, a new one replaces it, no extension, a folder
	put(tmp, "hpwnresp_x_sb_key03.txt", encrypt_ref(3, URI_TEXT))
	rc, out, err = run_cli(["hpwnresp_x_sb_key03.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "hpwnresp_x_sb.txt") == URI_TEXT, "mode stays", err)
	put(tmp, "hpwnresp_y_sb_key03.txt", encrypt_ref(3, XRAY))
	rc, out, err = run_cli(["hpwnresp_y_sb_key03.txt", "decrypt", "uri"], cwd=tmp)
	ok(rc == 0 and get(tmp, "hpwnresp_y_uri.txt") and "nothing" not in err, "mode replaced", err)
	# a file saved with full: the head stays, only the body is encrypted, decrypted or converted
	for nl in (b"\n", b"\r\n"):
		head = b"HTTP/1.1 200 OK" + nl + b"Profile-Title: My sub" + nl + nl
		put(tmp, "hpwnresp_f_full.txt", head + URI_TEXT)
		rc, out, err = run_cli(["hpwnresp_f_full.txt", "key05"], cwd=tmp)
		ok(rc == 0 and get(tmp, "hpwnresp_f_full_key05.txt") == head + encrypt_ref(5, URI_TEXT), "full file: the body is encrypted", (rc, err))
		os.remove(os.path.join(tmp, "hpwnresp_f_full.txt"))
		rc, out, err = run_cli(["hpwnresp_f_full_key05.txt", "decrypt"], cwd=tmp)
		ok(rc == 0 and get(tmp, "hpwnresp_f_full.txt") == head + URI_TEXT, "full file: the body is decrypted", (rc, err))
		rc, out, err = run_cli(["decrypt"], inp=get(tmp, "hpwnresp_f_full_key05.txt"))
		ok(rc == 0 and out == head + URI_TEXT + b"\n", "full file: decrypt from stdin", (rc, out[:60], err))
		rc, out, err = run_cli(["hpwnresp_f_full.txt", "b64"], cwd=tmp)
		ok(rc == 0 and get(tmp, "hpwnresp_f_full_b64.txt") == head + base64.b64encode(URI_TEXT), "full file: the body is converted", (rc, err))
		put(tmp, "hpwnresp_f_full_sb_key05.txt", head + encrypt_ref(5, XRAY))
		rc, out, err = run_cli(["hpwnresp_f_full_sb_key05.txt", "decrypt", "uri", "b64"], cwd=tmp)
		ok(rc == 0 and (get(tmp, "hpwnresp_f_full_uri_b64.txt") or b"").startswith(head) and "nothing" not in err, "full file: the format of the name is replaced after full", (rc, err))
	put(tmp, "nohead.txt", b"HTTP/1.1 200 OK\nno empty line\n" + URI_TEXT)
	rc, out, err = run_cli(["nohead.txt", "key05"], cwd=tmp)
	ok(rc == 0 and get(tmp, "nohead_key05.txt") == encrypt_ref(5, get(tmp, "nohead.txt")), "a text that only starts like a head is encrypted whole", (rc, err))
	put(tmp, "bare_key03", encrypt_ref(3, URI_TEXT))
	rc, out, err = run_cli(["bare_key03", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "bare") == URI_TEXT, "no extension", err)
	os.mkdir(os.path.join(tmp, "sub_key99"))
	put(os.path.join(tmp, "sub_key99"), "a_key03.txt", encrypt_ref(3, URI_TEXT))
	rc, out, err = run_cli([os.path.join("sub_key99", "a_key03.txt"), "decrypt"], cwd=tmp)
	ok(rc == 0 and get(os.path.join(tmp, "sub_key99"), "a.txt") == URI_TEXT, "folder name is not a key", err)
	# keys that are not names: _key00, _key91, key03 without the underscore
	for nm in ("k_key00.txt", "k_key91.txt", "kkey03.txt", "k_key3.txt"):
		put(tmp, nm, encrypt_ref(3, URI_TEXT))
		rc, out, err = run_cli([nm, "decrypt"], cwd=tmp)
		ok(rc == 0 and "decrypted with: key03" in err and "_decrypted" in err, "not a key in the name: " + nm, (rc, err))
	# an explicit key wins over the name, and a wrong one fails
	put(tmp, "e_key03.txt", encrypt_ref(4, URI_TEXT))
	rc, out, err = run_cli(["e_key03.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "e.txt") == URI_TEXT and err == "warning: could not decrypt with key03, trying others\ndecrypted with: key04\nsaved to: e.txt\n", "the key in the name is a hint", (rc, err))
	rc, out, err = run_cli(["e_key03.txt", "decrypt", "key04"], cwd=tmp)
	ok(rc == 0 and get(tmp, "e.txt") == URI_TEXT and err == "saved to: e.txt\n", "explicit key wins", (rc, err))
	rc, out, err = run_cli(["e_key03.txt", "key05", "decrypt"], cwd=tmp)
	ok(rc == 1 and err == "error: could not decrypt with key05\n", "explicit wrong key is the only one tried", (rc, err))
	# nothing to decrypt
	put(tmp, "g1_key03.txt", b"")
	put(tmp, "g2_key03.txt", b"just words, no base64 here")
	put(tmp, "g3_key03.txt", XRAY)
	put(tmp, "g4_key03.txt", base64.b64encode(os.urandom(100)))
	put(tmp, "g5_key03.txt", base64.b64encode(URI_TEXT))
	put(tmp, "g6_key03.txt", b"\xff\xfe\x00binary")
	for i in range(1, 7):
		for extra in ([], ["key07"]):
			rc, out, err = run_cli(["g%d_key03.txt" % i, "decrypt"] + extra, cwd=tmp)
			if i == 1: want_err = "error: no text provided\n"
			elif i in (2, 3, 6): want_err = "error: could not decrypt with key07\n" if extra else "error: could not decrypt\n"
			elif extra: want_err = "error: could not decrypt with key07\n"
			else: want_err = ("warning: could not decrypt with key03, trying others\n"
								"error: could not decrypt\n")
			ok(rc == 1 and out == b"" and err == want_err and get(tmp, "g%d.txt" % i) is None, "not decryptable g%d %s" % (i, extra), (rc, out, err))
	# text and stdin
	ct = encrypt_ref(33, URI_TEXT)
	rc, out, err = run_cli([ct.decode(), "decrypt"], cwd=tmp)
	ok(rc == 0 and out == URI_TEXT + b"\n" and err == "decrypted with: key33\n", "text argument", (rc, out[:40], err))
	rc, out, err = run_cli(["decrypt", "key33"], cwd=tmp, inp=ct + b"\n")
	ok(rc == 0 and out == URI_TEXT + b"\n" and err == "", "stdin", (rc, out[:40], err))
	rc, out, err = run_cli(["decrypt"], cwd=tmp, inp=b"nothing")
	ok(rc == 1 and out == b"" and err == "error: could not decrypt\n", "stdin garbage", (rc, out, err))
	# Base64: the _b64 label decodes it, without a label Base64 text is tried before the keys
	b64 = base64.b64encode
	put(tmp, "a_b64.txt", b64(URI_TEXT))
	rc, out, err = run_cli(["a_b64.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and out == b"" and get(tmp, "a.txt") == URI_TEXT and err == "decoded from Base64\nsaved to: a.txt\n", "_b64 file is decoded", (rc, err))
	put(tmp, "s_sb_b64.txt", b64(XRAY))
	rc, out, err = run_cli(["s_sb_b64.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "s_sb.txt") == XRAY, "only _b64 is removed from the name", (rc, err))
	put(tmp, "k_uri_b64_key05.txt", encrypt_ref(5, b64(URI_TEXT)))
	rc, out, err = run_cli(["k_uri_b64_key05.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "k_uri.txt") == URI_TEXT and err == "decrypted with: key05\nsaved to: k_uri.txt\n", "key, then Base64", (rc, err))
	put(tmp, "k2_b64_key05.txt", encrypt_ref(6, b64(URI_TEXT)))
	rc, out, err = run_cli(["k2_b64_key05.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "k2.txt") == URI_TEXT and "decrypted with: key06" in err, "key, then Base64: the name is a hint", (rc, err))
	put(tmp, "a2_b64.txt", b64(XRAY))
	rc, out, err = run_cli(["a2_b64.txt", "decrypt", "uri"], cwd=tmp)
	ok(rc == 0 and get(tmp, "a2_uri.txt") and get(tmp, "a2_uri_b64.txt") is None, "the mode replaces the _b64 label", (rc, err))
	put(tmp, "n.txt", b64(URI_TEXT))
	rc, out, err = run_cli(["n.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "n_decrypted.txt") == URI_TEXT and err == "decoded from Base64\nsaved to: n_decrypted.txt\n", "no label: Base64 first", (rc, err))
	put(tmp, "m.txt", encrypt_ref(8, URI_TEXT))
	rc, out, err = run_cli(["m.txt", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "m_decrypted.txt") == URI_TEXT and err == "decrypted with: key08\nsaved to: m_decrypted.txt\n", "no label: then the keys", (rc, err))
	rc, out, err = run_cli(["n.txt", "decrypt", "key05"], cwd=tmp)
	ok(rc == 1 and err == "error: could not decrypt with key05\n", "an explicit key skips Base64", (rc, err))
	put(tmp, "bad_b64.txt", b"just words, no base64 here")
	rc, out, err = run_cli(["bad_b64.txt", "decrypt"], cwd=tmp)
	ok(rc == 1 and err == "error: could not decrypt\n" and get(tmp, "bad.txt") is None, "_b64 file that is not Base64", (rc, err))
	rc, out, err = run_cli(["decrypt"], cwd=tmp, inp=b64(b"hello there") + b"\n")
	ok(rc == 0 and out == b"hello there\n" and err == "decoded from Base64\n", "stdin Base64", (rc, out, err))
	for nl in (b"\n", b"\r\n"):
		head = b"HTTP/1.1 200 OK" + nl + b"Profile-Title: My sub" + nl + nl
		put(tmp, "hpwnresp_h_full_b64.txt", head + b64(URI_TEXT))
		rc, out, err = run_cli(["hpwnresp_h_full_b64.txt", "decrypt"], cwd=tmp)
		ok(rc == 0 and get(tmp, "hpwnresp_h_full.txt") == head + URI_TEXT, "full file: the body is decoded, the head stays", (rc, err))
		put(tmp, "hpwnresp_h_full_b64_key09.txt", head + encrypt_ref(9, b64(URI_TEXT)))
		rc, out, err = run_cli(["hpwnresp_h_full_b64_key09.txt", "decrypt"], cwd=tmp)
		ok(rc == 0 and get(tmp, "hpwnresp_h_full.txt") == head + URI_TEXT, "full file: key and Base64", (rc, err))
	# an encrypted file is not touched by a convert word alone
	before = sorted(os.listdir(tmp))
	for w in ("sb", "uri", "sb uri", "link"):
		rc, out, err = run_cli(["hpwnresp_domain_key12.txt"] + w.split(), cwd=tmp)
		ok(rc == 0 and err == WARN_NOT + "\n" and out == b"", "no auto decrypt " + w, (rc, out[:40], err))
	ok(sorted(os.listdir(tmp)) == before, "no copy of an encrypted file")


# ---- the result of a conversion, the names of the files ----

def convert_tests():
	P = "http://127.0.0.1:%d" % PORT_P
	tmp = tempfile.mkdtemp(prefix="convtest_")
	# Explicit Happ selection, in any order; a bare URL must not fetch or encrypt.
	before = sorted(os.listdir(tmp))
	del seen[:]
	for args in ([P + "/plain"], [P + "/plain", "stdout"], [P + "/plain", "output", "unused.txt"]):
		rc, out, err = run_cli(args, cwd=tmp)
		ok(rc == 1 and out == b"" and err == NO_OPERATION and not seen and sorted(os.listdir(tmp)) == before,
		   "no operation means no encryption, network or file: " + " ".join(args), (rc, err))
	for words in (["happ"], ["crypt5"], ["happ", "crypt5"], ["crypt5", "happ"]):
		for args in ([P + "/plain"] + words, words + [P + "/plain"]):
			rc, encrypted, err = run_cli(args, cwd=tmp)
			back_rc, plain, _ = run_cli([encrypted.decode().strip()], cwd=tmp) if encrypted else (1, b"", "")
			ok(rc == 0 and err == "" and encrypted.startswith(b"happ://crypt5/") and back_rc == 0 and plain.rstrip(b"\n") == (P + "/plain").encode() and not seen,
				"explicit crypt5 roundtrip: " + " ".join(words), (rc, err))
	# every failed conversion warns
	put(tmp, "words.txt", b"hello there\n")
	put(tmp, "links.txt", URI_TEXT)
	put(tmp, "blank.txt", b"  \n\n")
	for name, w, text in (("words.txt", "sb", WARN_NOT), ("links.txt", "sb", WARN_NOT)):
		before = sorted(os.listdir(tmp))
		rc, out, err = run_cli([name, w], cwd=tmp)
		ok(rc == 0 and err == text + "\n" and sorted(os.listdir(tmp)) == before, "failed conversion %s %s" % (name, w), (rc, err, set(os.listdir(tmp)) - set(before)))
	# no text at all is one error for every word: empty stdin, a blank file
	for w in ("b64", "sb", "decrypt", "uri"):
		for inp in (b"", b" \n\n"):
			rc, out, err = run_cli([w], cwd=tmp, inp=inp)
			ok(rc == 1 and out == b"" and err == "error: no text provided\n", "no text on stdin: %s %r" % (w, inp), (rc, out, err))
		rc, out, err = run_cli(["blank.txt", w], cwd=tmp)
		ok(rc == 1 and out == b"" and err == "error: no text provided\n" and not any("blank_" in f for f in os.listdir(tmp)), "no text in a blank file: " + w, (rc, err))
	put(tmp, "good.json", XRAY)
	rc, out, err = run_cli(["good.json", "uri"], cwd=tmp)
	ok(rc == 0 and err == "saved to: good_uri.txt\n" and get(tmp, "good_uri.txt").startswith(b"vless://"), "a good conversion has no warning", err)
	# input that already has the format is not a conversion
	for w in (["uri"], ["sb", "uri"]):
		before = sorted(os.listdir(tmp))
		rc, out, err = run_cli(["links.txt"] + w, cwd=tmp)
		ok(rc == 0 and err == WARN_NOT + "\n" and sorted(os.listdir(tmp)) == before, "links already: " + " ".join(w), (rc, err))
	# a result is either converted or "nothing has been converted": JSON with no links in it is not a conversion to uri
	put(tmp, "x.json", XRAY)
	rc, SB, err = run_cli(["x.json", "sb", "stdout"], cwd=tmp)
	put(tmp, "sbcfg.json", SB)
	before = sorted(os.listdir(tmp))
	rc, out, err = run_cli(["sbcfg.json", "sb"], cwd=tmp)
	ok(rc == 0 and err == WARN_NOT + "\n" and sorted(os.listdir(tmp)) == before, "sing-box JSON already: sb", (rc, err))
	put(tmp, "other.json", b'{"a": 1}')
	for name in ("sbcfg.json", "other.json"):
		for w in (["uri"], ["sb", "uri"]):
			before = sorted(os.listdir(tmp))
			rc, out, err = run_cli([name] + w, cwd=tmp)
			ok(rc == 0 and err == WARN_NOT + "\n" and sorted(os.listdir(tmp)) == before, "no links in %s %s" % (name, " ".join(w)), (rc, err))
	put(tmp, "emptyout.json", b'{"outbounds": []}')
	put(tmp, "mix.txt", b"hello\n" + XRAY + b"\nworld\n")
	for name in ("other.json", "emptyout.json"):
		rc, out, err = run_cli([name, "sb"], cwd=tmp)
		ok(rc == 0 and err == WARN_NOT + "\n", "no outbounds in " + name + " sb", (rc, err))
	rc, out, err = run_cli(["mix.txt", "uri"], cwd=tmp)
	ok(rc == 0 and err == "saved to: mix_uri.txt\n", "one link is enough for a conversion", (rc, err))
	# the extension follows the format: sb is JSON, mh is YAML, uri and sb_uri are text, the others keep theirs
	for src, w, name in (("x.json", ["uri"], "x_uri.txt"), ("links.txt", ["sb"], None), ("x.json", ["sb", "uri"], "x_sb_uri.txt"), ("x.json", ["mh"], "x_mh.yaml"), ("x.json", ["mihomo"], "x_mh.yaml"), ("x.json", ["mh", "b64"], "x_mh_b64.json"), ("x.json", ["sb"], "x_sb.json"),
							("x.json", ["b64"], "x_b64.json"), ("x.json", ["sb", "b64"], "x_sb_b64.json"), ("x.json", ["uri", "b64"], "x_uri_b64.json"),
							("links.txt", ["b64"], "links_b64.txt"), ("noext", ["sb"], "noext_sb.json"), ("noext", ["uri"], "noext_uri.txt")):
		if src == "noext":
			put(tmp, "noext", XRAY)
		rc, out, err = run_cli([src] + w, cwd=tmp)
		if name:
			ok(rc == 0 and err == "saved to: %s\n" % name and get(tmp, name), "name of %s %s" % (src, " ".join(w)), (rc, err))
	put(tmp, "x_mh.yaml", XRAY)
	rc, out, err = run_cli(["x_mh.yaml", "mh"], cwd=tmp)
	ok(rc == 0 and err == "saved to: x_mh.yaml\n", "Mihomo keeps short suffix", (rc, err))
	rc, out, err = run_cli(["x.json", "sb", "key05"], cwd=tmp)
	ok(rc == 0 and err == "saved to: x_sb_key05.json\n", "extension with a key", (rc, err))
	put(tmp, "xt.txt", XRAY)
	rc, out, err = run_cli(["xt.txt", "sb", "key05"], cwd=tmp)
	ok(rc == 0 and err == "saved to: xt_sb_key05.txt\n", "an encrypted file keeps its extension", (rc, err))
	put(tmp, "d_sb_key05.json", encrypt_ref(5, XRAY))
	rc, out, err = run_cli(["d_sb_key05.json", "decrypt", "uri"], cwd=tmp)
	ok(rc == 0 and get(tmp, "d_uri.txt") and err == "decrypted with: key05\nsaved to: d_uri.txt\n", "decrypt with a format changes the extension", (rc, err))
	rc, out, err = run_cli(["d_sb_key05.json", "decrypt"], cwd=tmp)
	ok(rc == 0 and get(tmp, "d_sb.json") == XRAY, "decrypt alone keeps the extension", (rc, err))
	# b64 wraps any text; with another format it wraps the result, and when that fails the text stays as it was
	rc, out, err = run_cli(["words.txt", "b64"], cwd=tmp)
	ok(rc == 0 and err == "saved to: words_b64.txt\n" and get(tmp, "words_b64.txt") == base64.b64encode(b"hello there\n"), "b64 of a file", (rc, err))
	put(tmp, "xb.json", XRAY)
	rc, out, err = run_cli(["xb.json", "uri", "b64"], cwd=tmp)
	ok(rc == 0 and err == "saved to: xb_uri_b64.json\n" and base64.b64decode(get(tmp, "xb_uri_b64.json")).startswith(b"vless://"), "uri b64 of a file", (rc, err))
	rc, out, err = run_cli(["links.txt", "uri", "b64"], cwd=tmp)
	ok(rc == 0 and err == WARN_NOT + "\nsaved to: links_b64.txt\n", "uri b64 of links: uri is dropped, b64 stays", (rc, err))
	rc, out, err = run_cli(["b64", "sb"], cwd=tmp, inp=b"hello\n")
	ok(rc == 0 and out == base64.b64encode(b"hello\n") + b"\n" and err == WARN_NOT + "\n", "sb that fails, b64 still wraps the text", (rc, out, err))
	rc, out, err = run_cli(["words.txt", "sb", "b64"], cwd=tmp)
	ok(rc == 0 and err == WARN_NOT + "\nsaved to: words_b64.txt\n" and get(tmp, "words_b64.txt") == base64.b64encode(b"hello there\n"), "sb b64 of a file: the failed sb is dropped, b64 stays", (rc, err))
	rc, out, err = run_cli(["sb"], cwd=tmp, inp=b"hello\n")
	ok(rc == 0 and out == b"hello\n" and err == WARN_NOT + "\n", "stdin that cannot be converted is printed with the warning", (rc, out, err))
	rc, out, err = run_cli(["hello world", "sb"], cwd=tmp)
	ok(rc == 0 and out == b"" and err == WARN_NOT + "\n", "text that cannot be converted", (rc, out, err))
	rc, out, err = run_cli(["text", "mh"], cwd=tmp)
	ok(rc == 0 and out == b"" and err == WARN_NOT + "\n", "unconverted text is not echoed", (rc, out, err))
	rc, out, err = run_cli([P + "/plain", "fetch"], cwd=tmp)
	ok(rc == 0 and out == b"hello bridge\n" and err == "", "fetch is raw by default, no warning", (rc, out, err))
	rc, out, err = run_cli([P + "/plain", "fetch", "sb"], cwd=tmp)
	ok(rc == 0 and out == b"hello bridge\n" and err == WARN_NOT + "\n", "fetch of a non-profile with sb warns, prints the answer", (rc, out, err))
	rc, out, err = run_cli([P + "/plain", "fetch", "sb", "b64"], cwd=tmp)
	ok(rc == 0 and out == base64.b64encode(b"hello bridge\n") + b"\n" and err == WARN_NOT + "\n", "fetch sb b64 of a non-profile: the answer in b64, with the warning", (rc, out, err))
	# a long answer, saved with the mode and the key in its name, then decrypted back
	for words, tail in ((["fetch", "key21"], "_key21"), (["key22", "fetch"], "_key22"), (["fetch", "b64", "key23"], "_b64_key23"),
							(["sb", "key24"], "_key24"), (["uri", "fetch", "key25"], "_uri_key25"), (["fetch", "sb", "uri", "key26"], "_sb_uri_key26")):
		d = tempfile.mkdtemp(prefix="long_")
		rc, out, err = run_cli([P + ("/bigb64" if "uri" in words else "/biguris")] + words, cwd=d)
		f = os.listdir(d)
		ok(rc == 0 and len(f) == 1 and f[0].startswith("hpwnresp_") and f[0].endswith(tail + ".txt"), "long name " + " ".join(words), (rc, f, err[:150]))
		if len(f) != 1:
			continue
		key = tail[-5:]
		rc, out, err = run_cli([f[0], "decrypt"], cwd=d)
		base = f[0][:-len(key) - 5]
		if "b64" in words: base = base[:-4]  # the key and then the Base64 are removed
		g = sorted(set(os.listdir(d)) - set(f))
		ok(rc == 0 and g == [base + ".txt"] and "decrypted with: " + key in err, "long decrypt " + " ".join(words), (rc, g, err[:150]))
		if g:
			ok(get(d, g[0]).rstrip(b"\n") == BIGURIS.rstrip(b"\n"), "long round trip " + " ".join(words))
	# the labels of the name are always full, the format, b64, the key, whatever the order of the words
	for words in (["full", "uri", "b64", "key27"], ["key27", "b64", "uri", "full"], ["b64", "key27", "full", "uri"]):
		d = tempfile.mkdtemp(prefix="long_")
		rc, out, err = run_cli([P + "/bigb64", "fetch"] + words, cwd=d)
		ok(rc == 0 and os.listdir(d) == ["hpwnresp_127_0_0_1_full_uri_b64_key27.txt"], "name order " + " ".join(words), (rc, os.listdir(d), err[:150]))


# ---- what the input may look like: links in several forms, files from Windows editors ----

def input_tests():
	tmp = tempfile.mkdtemp(prefix="input_")
	sub = "https://example.com/sub"
	enc = "https%3A%2F%2Fexample.com%2Fsub"
	b64 = base64.b64encode(sub.encode()).decode()
	# a wrapped address opens to the address, in any case, with spaces around, as a Base64 text or as a text with %
	for link in ("happ://add/" + sub, "happ://add/" + enc, "happ://add/" + b64, "HAPP://ADD/" + sub, "  happ://add/" + sub + "  ",
					"v2raytun://import/" + sub, "v2raytun://import/" + b64, "incy://add/" + sub, "incy://add/" + b64, "incy://import/" + enc):
		rc, out, err = run_cli([link])
		ok(rc == 0 and out == (sub + "\n").encode() and err == "", "wrapped link " + link.strip(), (rc, out, err))
	rc, out, err = run_cli(["happ://add/" + sub + "?x=1&y=2"])
	ok(rc == 0 and out == (sub + "?x=1&y=2\n").encode(), "the query of a wrapped address stays", (rc, out))
	# a deep link inside the address of a page is found, a text around it makes the whole text a text
	for link in ("https://x.test/open?link=happ%3A%2F%2Fadd%2F" + enc, "https://x.test/open?link=" + urllib.parse.quote("happ://add/" + sub, safe=""),
					"https://x.test/p?u=v2raytun://import/" + sub + "&z=1", "https://x.test/p?u=incy://add/" + b64):
		rc, out, err = run_cli([link])
		ok(rc == 0 and out == (sub + "\n").encode(), "deep link in " + link[:40], (rc, out, err))
	rc, out, err = run_cli(["see happ://add/" + sub + " and more", "happ"])
	ok(rc == 0 and out.startswith(b"happ://crypt5/"), "a link inside a sentence is text", (rc, out[:30]))
	for link in ("happ://add/", "incy://add/", "happ://add/aHR0cHM6Ly"):
		rc, out, err = run_cli([link])
		ok(rc in (0, 1) and out.count(b"\n") <= 1 and err.count("\n") <= 1, "an empty or cut wrapper does not break: " + link, (rc, out, err))
	# what used to pass without a word: a mistyped option, an empty text; a file name with no word is text, said once
	for w in ("--foo", "-x"):
		rc, out, err = run_cli([w])
		ok(rc == 1 and out == b"" and err == "error: '%s' is not a known argument\n" % w, "a mistyped option is no text: " + w, (rc, err))
	rc, out, err = run_cli(["--foo", "hello", "b64"])
	ok(rc == 1 and out == b"" and err == "error: '--foo' is not a known argument\n", "a mistyped option next to a text", (rc, out, err))
	for args in ([""], [" ", "b64"], ["", "decrypt"]):
		rc, out, err = run_cli(args)
		ok(rc == 1 and out == b"" and err == "error: no text provided\n", "an empty text: %r" % args, (rc, out, err))
	put(tmp, "there.txt", b"x\n")
	rc, out, err = run_cli(["nofile.txt", "b64"], cwd=tmp)
	ok(rc == 0 and out == base64.b64encode(b"nofile.txt") + b"\n" and err == "", "a missing file is text, silently", (rc, out, err))
	rc, out, err = run_cli(["nofile.txt", "decrypt"], cwd=tmp)
	ok(rc == 1 and err == "error: could not decrypt\n", "a missing file with decrypt", (rc, err))
	rc, out, err = run_cli(["there.txt"], cwd=tmp)
	ok(rc == 1 and out == b"" and err == NO_OPERATION, "a file without an operation is not encrypted", (rc, err))
	rc, out, err = run_cli(["there.txt", "happ"], cwd=tmp)
	ok(rc == 0 and out.startswith(b"happ://crypt5/") and err == "warning: no operation specified for the file, passed as text\n", "explicit happ treats a file name as text", (rc, err))
	# two links or files are two things to work on: another one is an error, the same one again a warning; plain words stay warnings
	put(tmp, "there2.txt", b"y\n")
	for words, text in ((["https://a.example/x", "https://b.example/y"], "'https://a.example/x' and 'https://b.example/y'"),
						(["there.txt", "https://a.example/x"], "'https://a.example/x' and 'there.txt'"), (["there.txt", "there2.txt"], "'there.txt' and 'there2.txt'")):
		rc, out, err = run_cli(words, cwd=tmp)
		ok(rc == 1 and out == b"" and err == "error: %s cannot be used together\n" % text, "two inputs: " + " ".join(words), (rc, err))
	rc, out, err = run_cli(["https://a.example/x", "https://a.example/x", "happ"])
	ok(rc == 0 and err == "warning: 'https://a.example/x' is given twice, ignored\n" and out.startswith(b"happ://crypt5/"), "the same link twice", (rc, err))
	rc, out, err = run_cli(["see", "happ://add/123", "now"])
	ok(rc == 1 and out == b"" and err == "error: 'see' is not a known argument\nerror: 'now' is not a known argument\n", "plain words next to a link", (rc, out, err))
	rc, out, err = run_cli(["hello", "there.txt", "b64"], cwd=tmp)
	ok(rc == 1 and out == b"" and "'hello' is not a known argument" in err, "a file beats a plain word", (rc, err))
	rc, out, err = run_cli(["abc", "hwid", "x"])
	ok(rc == 1 and err == "error: invalid url 'abc'\n", "hwid with no address", (rc, err))
	# 'word' alone and 'word ""' both leave no value and are errors
	for words, w in ((["hwid", ""], "hwid"), (["ua", " "], "ua"), (["output", ""], "output"), (["name", ""], "name")):
		rc, out, err = run_cli(["hello"] + words)
		ok(rc == 1 and out == b"" and err == "error: '%s' needs a value\n" % w, "an empty value: " + w, (rc, err))
	# the key of a decrypt comes before the conversion warning
	put(tmp, "ord_key03.txt", encrypt_ref(3, URI_TEXT))
	rc, out, err = run_cli(["ord_key03.txt", "decrypt", "sb"], cwd=tmp)
	ok(rc == 0 and err == "decrypted with: key03\n" + WARN_NOT + "\nsaved to: ord.txt\n", "the key is reported before the conversion warning", (rc, err))
	# PowerShell and Notepad write BOMs and UTF-16: the text is read as UTF-8 (b64 shows what was read)
	text = "h\u00e9llo \U0001F600\n"
	want = text.encode()
	files = {"u16le.txt": b"\xff\xfe" + text.encode("utf-16-le"), "u16be.txt": b"\xfe\xff" + text.encode("utf-16-be"), "u8bom.txt": b"\xef\xbb\xbf" + want,
				"odd.txt": b"\xff\xfe" + text.encode("utf-16-le") + b"A", "lone.txt": b"\xff\xfea\x00\x00\xd8b\x00", "bad8.txt": b"a\xffb\xc3(c\xed\xa0\x80d\n"}
	wants = {"u16le.txt": want, "u16be.txt": want, "u8bom.txt": want, "odd.txt": want, "lone.txt": b"a\xef\xbf\xbdb", "bad8.txt": files["bad8.txt"]}
	for name, data in files.items():
		put(tmp, name, data)
		rc, out, err = run_cli([name, "b64", "stdout"], cwd=tmp)
		ok(rc == 0 and base64.b64decode(out) == wants[name], "file " + name, (rc, out, err))
	rc, out, err = run_cli(["b64"], inp=files["u16le.txt"])
	ok(rc == 0 and base64.b64decode(out) == want, "UTF-16 on stdin", (rc, out, err))
	rc, out, err = run_cli(["b64"], inp=files["u8bom.txt"])
	ok(rc == 0 and base64.b64decode(out) == want, "UTF-8 BOM on stdin", (rc, out, err))


# ---- a terminal as stdin is never waited on ----

def terminal_tests():
	import pty
	for words in (["decrypt"], ["sb"], ["uri"], ["b64"], ["decrypt", "sb"], ["key03", "decrypt"]):
		m, s = pty.openpty()
		try:
			r = subprocess.run([BIN] + words, stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
			e = r.stderr.decode("utf-8", "replace")
			ok(r.returncode == 1 and r.stdout == b"" and e == "error: no text provided\n", "terminal input: " + " ".join(words), (r.returncode, e))
		except subprocess.TimeoutExpired:
			ok(False, "terminal input waits: " + " ".join(words))
		finally:
			os.close(m)
			os.close(s)
	for words, text in ((["crypt5"], "no text provided"), (["fetch"], "no URL or encrypted link provided")):
		m, s = pty.openpty()
		r = subprocess.run([BIN] + words, stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
		ok(r.returncode == 1 and r.stderr.decode().startswith("error: " + text), "terminal and " + words[0], r.stderr)
		os.close(m)
		os.close(s)
	# text, files and pipes still work with a terminal on stdin
	m, s = pty.openpty()
	r = subprocess.run([BIN, "hello", "happ"], stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
	ok(r.returncode == 0 and r.stdout.startswith(b"happ://crypt5/"), "text with a terminal", r.stderr)
	os.close(m)
	os.close(s)


# ---- names of files with Windows paths: needs HPWNR_TESTING/HPWNR_TEST_WIN_PATHS ----

# (path, words, name in "saved to", what the file holds: plain or key03)
WIN_CASES = [
	("C:\\Users\\me\\sub.txt", ["sb"], "C:\\Users\\me\\sub_sb.json", "plain"),
	("C:/Users/me/sub.txt", ["sb"], "C:/Users/me\\sub_sb.json", "plain"),
	("C:sub.txt", ["sb"], "C:sub_sb.json", "plain"),
	("C:\\sub.txt", ["sb"], "C:\\sub_sb.json", "plain"),
	("C:/sub.txt", ["sb"], "C:/sub_sb.json", "plain"),
	("\\\\server\\share\\sub.txt", ["sb"], "\\\\server\\share\\sub_sb.json", "plain"),
	("\\\\server\\share\\d\\sub.txt", ["sb"], "\\\\server\\share\\d\\sub_sb.json", "plain"),
	("\\sub.txt", ["sb"], "\\sub_sb.json", "plain"),
	(".\\sub.txt", ["sb"], ".\\sub_sb.json", "plain"),
	("./sub.txt", ["sb"], ".\\sub_sb.json", "plain"),
	("C:\\dir\\.\\sub.txt", ["sb"], "C:\\dir\\sub_sb.json", "plain"),
	("C:\\dir\\\\sub.txt", ["sb"], "C:\\dir\\sub_sb.json", "plain"),
	("C:\\dir/\\sub.txt", ["sb"], "C:\\dir\\sub_sb.json", "plain"),
	("C:\\x\\sub_sb.txt", ["sb"], "C:\\x\\sub_sb.json", "plain"),
	("C:\\x\\sub_b64.txt", ["sb"], "C:\\x\\sub_sb.json", "plain"),
	("C:\\x\\sub_sb_uri.txt", ["uri"], "C:\\x\\sub_uri.txt", "plain"),
	("C:\\x\\sub_sb_uri.txt", ["sb", "uri"], "C:\\x\\sub_sb_uri.txt", "plain"),
	("C:\\x\\sub", ["sb"], "C:\\x\\sub_sb.json", "plain"),
	("C:\\x\\.hidden", ["sb"], "C:\\x\\.hidden_sb.json", "plain"),
	("C:\\x\\a.b.c", ["uri"], "C:\\x\\a.b_uri.txt", "plain"),
	("C:\\x\\a.b.c", ["b64"], "C:\\x\\a.b_b64.c", "plain"),
	("C:\\x\\a.b.c", ["sb", "uri"], "C:\\x\\a.b_sb_uri.txt", "plain"),
	("sub.txt", ["sb"], "sub_sb.json", "plain"),
	("a\\sub.txt", ["sb"], "a\\sub_sb.json", "plain"),
	("a/b\\sub.txt", ["sb"], "a/b\\sub_sb.json", "plain"),
	("a\\.\\sub.txt", ["sb"], "a\\sub_sb.json", "plain"),
	("\\\\?\\C:\\x\\sub.txt", ["sb"], "\\\\?\\C:\\x\\sub_sb.json", "plain"),
	("c:\\x\\sub.txt", ["sb"], "c:\\x\\sub_sb.json", "plain"),
	("1:\\sub.txt", ["sb"], "1:\\sub_sb.json", "plain"),
	# a key next to a file: the name gets the key at the end, after the mode word if there is one
	("C:\\Users\\Plex\\Desktop\\hpwnresp_shadowmere.txt", ["key90"], "C:\\Users\\Plex\\Desktop\\hpwnresp_shadowmere_key90.txt", "plain"),
	("C:/x/a.txt", ["key03"], "C:/x\\a_key03.txt", "plain"),
	("a\\b.txt", ["sb", "key03"], "a\\b_sb_key03.txt", "plain"),
	("C:\\x\\n", ["key03"], "C:\\x\\n_key03", "plain"),
	("C:\\x\\n_key03.txt", ["key05"], "C:\\x\\n_key03_key05.txt", "plain"),
	("\\\\server\\share\\n.txt", ["key03"], "\\\\server\\share\\n_key03.txt", "plain"),
	("C:n.txt", ["key03", "uri"], "C:n_uri_key03.txt", "plain"),
	("C:\\x_key03\\n.txt", ["key05"], "C:\\x_key03\\n_key05.txt", "plain"),
	# decrypt: the key leaves the name, a mode word sets the mode, no key means _decrypted
	("C:\\x\\hpwnresp_a_key03.txt", ["decrypt"], "C:\\x\\hpwnresp_a.txt", "key03"),
	("C:/x/hpwnresp_a_key03.txt", ["decrypt"], "C:/x\\hpwnresp_a.txt", "key03"),
	("C:\\x\\hpwnresp_a_sb_key03.txt", ["decrypt"], "C:\\x\\hpwnresp_a_sb.txt", "key03"),
	("C:\\x\\hpwnresp_a_sb_key03.txt", ["decrypt", "uri"], "C:\\x\\hpwnresp_a_uri.txt", "key03"),
	("C:\\x\\n.txt", ["decrypt"], "C:\\x\\n_decrypted.txt", "key03"),
	("C:\\x_key03\\n_key03", ["decrypt"], "C:\\x_key03\\n", "key03"),
	("a\\b_key03.txt", ["sb", "decrypt"], "a\\b_sb.json", "key03"),
	("\\\\server\\share\\b_key03.txt", ["decrypt"], "\\\\server\\share\\b.txt", "key03"),
	("C:b_key03.txt", ["decrypt"], "C:b.txt", "key03"),
]


def winpath_tests():
	for path, words, want, kind in WIN_CASES:
		d = tempfile.mkdtemp(prefix="wp")
		parent = os.path.dirname(path)   # a path with forward slashes must exist as real folders on this host
		if parent:
			os.makedirs(os.path.join(d, parent), exist_ok=True)
		with open(os.path.join(d, path), "wb") as f:
			f.write(XRAY if kind == "plain" else encrypt_ref(3, XRAY))
		rc, out, err = run(WINPATH, [path] + words, d)
		saved = [l for l in err.splitlines() if l.startswith("saved to: ")]
		ok(saved == ["saved to: " + want], "windows path %r %s" % (path, " ".join(words)), err)


def main():
	global PORT_P
	PORT_P, _ = start_provider()
	version = open(os.path.join(os.path.dirname(__file__), "..", "src", "core", "version.h"), encoding="utf-8").read().split('"')[1]
	for alias in ("v", "version"):
		rc, out, err = run_cli([alias])
		ok(rc == 0 and out == (version + "\n").encode() and err == "", "version " + alias + " prints only the number", (rc, out, err))
	header_tests()
	words_tests()
	decrypt_tests()
	convert_tests()
	input_tests()
	if os.name == "posix" and ".exe" not in BIN:
		terminal_tests()
	# HPWNR_TEST_WIN_PATHS tests virtual Windows paths on a POSIX host. On native
	# Windows those paths are real absolute paths, so they cannot be rooted
	# under the temporary test directory and the simulation is invalid.
	if WINPATH and os.name == "posix":
		winpath_tests()
	ok.finish()


if __name__ == "__main__":
	main()
