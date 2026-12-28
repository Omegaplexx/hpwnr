"""Shared by the test scripts: counting checks, running the tool, a local provider, the keyNN keys."""
import base64
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
IV = b"k" * 12


class Checks:
	def __init__(self, name):
		self.name, self.n, self.bad = name, 0, []

	def __call__(self, cond, what, detail=""):
		self.n += 1
		if not cond:
			self.bad.append(what)
			print("FAIL:", what, str(detail)[:300])

	def finish(self):
		print("%s: %d checks, %d failures" % (self.name, self.n, len(self.bad)))
		sys.exit(1 if self.bad else 0)


def run(binary, args, cwd=None, inp=None, timeout=60, env=None):
	"""(exit code, stdout bytes, stderr text); stdin is empty unless inp is given"""
	r = subprocess.run([binary] + args, cwd=cwd, env=env, capture_output=True, timeout=timeout,
						**({"input": inp} if inp is not None else {"stdin": subprocess.DEVNULL}))
	return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")


def free_port():
	s = socket.socket()
	s.bind(("127.0.0.1", 0))
	p = s.getsockname()[1]
	s.close()
	return p


_keys = []


def keys():
	"""the 90 keys of keyNN, read from the source on first use"""
	if _keys:
		return _keys
	text = open(os.path.join(HERE, "..", "src", "crypto", "keys_nn.c"), encoding="utf-8").read()
	body = text[text.index("aeskeys[90][17]"):]
	lits = re.findall(r'^\s+"((?:[^"\\]|\\.)*)",$', body, re.M)
	ks = [re.sub(r"\\(.)", r"\1", s).encode("latin-1") for s in lits]
	assert len(ks) == 90 and all(len(k) == 16 for k in ks), (len(ks), [len(k) for k in ks][:5])
	for i, k in enumerate(ks):
		assert k.startswith(b"key%02d:" % (i + 1)), k
	_keys.extend(ks)
	return _keys


def encrypt_ref(i, text):
	"""what keyNN gives: AES-GCM without the tag, in Base64"""
	from cryptography.hazmat.primitives.ciphers.aead import AESGCM
	return base64.b64encode(AESGCM(keys()[i - 1]).encrypt(IV, text, None)[:-16])


# ---- the provider: a local server the tool fetches from ----

seen = []  # (path, headers as a dict, headers in the order they came) of every request
BIG = b"".join(b"line %07d %s\n" % (i, b"x" * 40) for i in range(60000))
BIGURIS = b"".join(b"vless://00000000-0000-0000-0000-%012d@h%d.example.com:443?security=tls&type=tcp#n%d\n" % (i, i, i) for i in range(300))
XRAY = (b'{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"h.example.com","port":443,'
		b'"users":[{"id":"00000000-0000-0000-0000-000000000000","encryption":"none"}]}]},'
		b'"streamSettings":{"network":"tcp","security":"tls"}}]}')
URIS = b"vless://00000000-0000-0000-0000-000000000000@h.example.com:443?security=tls&type=tcp#n1\n"


class Prov(BaseHTTPRequestHandler):
	protocol_version = "HTTP/1.1"

	def log_message(self, *a):
		pass

	def reply(self, code, body, extra=()):
		self.send_response(code)
		self.send_header("Content-Length", str(len(body)))
		for k, v in extra:
			self.send_header(k, v)
		self.end_headers()
		self.wfile.write(body)

	def do_GET(self):
		seen.append((self.path, dict(self.headers), list(self.headers.items())))
		u = urllib.parse.urlsplit(self.path)
		q = urllib.parse.parse_qs(u.query)
		p = u.path
		if p == "/plain":
			self.reply(200, b"hello bridge\n")
		elif p == "/echo":
			h = self.headers
			self.reply(200, ("ua=%s\nhwid=%s\nquery=%s\n" % (h.get("User-Agent"), h.get("X-HWID", "-"), u.query)).encode())
		elif p == "/head":
			self.reply(200, (self.requestline + "\r\n" + "".join("%s: %s\r\n" % kv for kv in self.headers.items())).encode())
		elif p == "/enc":
			name = q.get("key", [""])[0]
			if name.startswith("key") and name[3:].isdigit() and 1 <= int(name[3:]) <= 90:
				from cryptography.hazmat.primitives.ciphers.aead import AESGCM
				ct = AESGCM(keys()[int(name[3:]) - 1]).encrypt(IV, ("secret of %s\n" % name).encode(), None)
				self.reply(200, base64.b64encode(ct[:-16]), [("Encrypt-Tag", base64.b64encode(ct[-16:]).decode())])
			else:
				self.reply(200, b"no key\n")
		elif p.startswith("/code/"):
			self.reply(int(p[6:]), ("status %s\n" % p[6:]).encode())
		elif p == "/redir":
			self.reply(302, b"", [("Location", "/plain")])
		elif p == "/hop":   # to another host name, the way a provider moves a client
			self.reply(302, b"", [("Location", "http://localhost:%d/head" % self.server.server_address[1])])
		elif p == "/loop":
			self.reply(302, b"", [("Location", "/loop")])
		elif p == "/big":
			self.reply(200, BIG)
		elif p == "/empty":
			self.reply(200, b"")
		elif p == "/slow":
			time.sleep(1.0)
			self.reply(200, b"slow\n")
		elif p == "/xray":
			self.reply(200, XRAY)
		elif p == "/biguris":
			self.reply(200, BIGURIS)
		elif p == "/bigb64":
			self.reply(200, base64.b64encode(BIGURIS))
		elif p == "/uris":
			self.reply(200, URIS)
		else:
			self.reply(404, b"not here\n")


class Srv(ThreadingHTTPServer):
	daemon_threads = True
	request_queue_size = 256
	allow_reuse_address = True


def start_provider(host="127.0.0.1"):
	srv = Srv((host, 0), Prov)
	threading.Thread(target=srv.serve_forever, daemon=True).start()
	return srv.server_address[1], srv
