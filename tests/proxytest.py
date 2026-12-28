# proxy (http and socks5), NO_PROXY, host names, bridge port 0, the output word and writing files: python3 proxytest.py ../hpwnr needs the openssl tool
import base64
import os
import queue
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.request

from common import Checks

BIN = os.path.abspath(sys.argv[1])
WINE = bool(os.environ.get("PROXYTEST_WINE"))  # BIN is a Windows exe started with Wine: paths get a Z: drive, Unix-only checks are left out
NATIVE_WINDOWS = os.name == "nt" or BIN.lower().endswith(".exe")
TMP = tempfile.mkdtemp()


ok = Checks("proxytest")


def wp(path):
	if WINE:
		return "Z:" + path.replace("/", "\\")
	# MSYS Python reports POSIX paths such as /c/tmp, while a native Windows
	# executable reports the same path as C:/tmp.  Normalize the argument so
	# diagnostics and the test's expected path use the same spelling.
	if NATIVE_WINDOWS and len(path) > 2 and path[0] == "/" and path[2] == "/":
		return path[1].upper() + ":" + path[2:]
	if NATIVE_WINDOWS and path.startswith("/"):
		# When this test is run by MSYS Python, /tmp is the MSYS runtime's
		# temp directory rather than the native Windows temp directory.  Ask
		# MSYS for the native spelling so it matches hpwnr's diagnostics.
		try:
			native = subprocess.check_output(["cygpath", "-w", path], text=True).strip()
			return native.replace("\\", "/")
		except (OSError, subprocess.CalledProcessError):
			pass
	return path


def listen():
	s = socket.socket()
	s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	s.bind(("127.0.0.1", 0))
	s.listen(50)
	return s


def serve(s, fn):
	def loop():
		while True:
			try:
				c, _ = s.accept()
			except OSError:
				return
			threading.Thread(target=fn, args=(c,), daemon=True).start()
	threading.Thread(target=loop, daemon=True).start()


def read_head(c):
	d = b""
	while b"\r\n\r\n" not in d:
		k = c.recv(4096)
		if not k:
			break
		d += k
	return d.decode("latin-1")


def web(c, ctx=None):
	try:
		if ctx:
			c = ctx.wrap_socket(c, server_side=True)
		h = read_head(c)
		host = [l for l in h.split("\r\n") if l.lower().startswith("host:")]
		body = b"tls ok\n" if ctx else b"plain ok\n"
		if h.split(" ")[1] == "/big":
			body = b"x" * 20000
		c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
		seen_host.append(host[0] if host else "")
		c.close()
	except Exception:
		pass


seen_host = []
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", TMP + "/k.pem", "-out", TMP + "/c.pem", "-days", "2",
				"-subj", "/CN=example.test", "-addext", "subjectAltName=DNS:example.test"], capture_output=True, check=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(TMP + "/c.pem", TMP + "/k.pem")
tls_s, plain_s = listen(), listen()
serve(tls_s, lambda c: web(c, ctx))
serve(plain_s, web)
MAP = {("example.test", 443): tls_s.getsockname()[1], ("example.test", 80): plain_s.getsockname()[1]}


def pipe(a, b):
	try:
		while True:
			r, _, _ = select.select([a, b], [], [], 10)
			if not r:
				return
			for s in r:
				d = s.recv(65536)
				if not d:
					return
				(b if s is a else a).sendall(d)
	except OSError:
		pass
	finally:
		a.close()
		b.close()


class Proxy:
	def __init__(self, kind, auth=None, refuse=False):
		self.kind, self.auth, self.refuse, self.log = kind, auth, refuse, []
		self.s = listen()
		self.port = self.s.getsockname()[1]
		serve(self.s, self.http if kind == "http" else self.socks)

	def http(self, c):
		try:
			h = read_head(c)
			lines = h.split("\r\n")
			hd = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
			self.log.append(lines[0])
			if "proxy-authorization" in hd:
				self.log.append("auth " + hd["proxy-authorization"])
			if self.auth and hd.get("proxy-authorization") != "Basic " + base64.b64encode(self.auth.encode()).decode():
				c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
				return c.close()
			if self.refuse:
				c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
				return c.close()
			parts = lines[0].split()
			if parts[0] == "CONNECT":
				host, port = parts[1].rsplit(":", 1)
				up = socket.create_connection(("127.0.0.1", MAP[(host, int(port))]))
				c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
				pipe(c, up)
			else:
				rest = parts[1].split("://", 1)[1]
				host, _, path = rest.partition("/")
				up = socket.create_connection(("127.0.0.1", MAP.get((host.split(":")[0], 80), plain_s.getsockname()[1])))
				up.sendall(("GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode())
				while True:
					d = up.recv(65536)
					if not d:
						break
					c.sendall(d)
				c.close()
		except Exception as e:
			self.log.append("error %r" % e)

	def socks(self, c):
		try:
			n = c.recv(2)[1]
			methods = c.recv(n)
			if self.auth:
				if 2 not in methods:
					return c.sendall(b"\x05\xff")
				c.sendall(b"\x05\x02")
				c.recv(1)
				u = c.recv(c.recv(1)[0]).decode()
				p = c.recv(c.recv(1)[0]).decode()
				good = u + ":" + p == self.auth
				c.sendall(b"\x01" + (b"\x00" if good else b"\x01"))
				if not good:
					return c.close()
			else:
				c.sendall(b"\x05\x00")
			ver, cmd, rsv, atyp = c.recv(4)
			if atyp == 3:
				host = c.recv(c.recv(1)[0]).decode()
			elif atyp == 1:
				host = socket.inet_ntoa(c.recv(4))
			else:
				host = "ipv6"
				c.recv(16)
			port = int.from_bytes(c.recv(2), "big")
			self.log.append("SOCKS %s:%d atyp %d" % (host, port, atyp))
			if self.refuse:
				c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
				return c.close()
			up = socket.create_connection(("127.0.0.1", MAP.get((host, port), plain_s.getsockname()[1])))
			c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
			pipe(c, up)
		except Exception as e:
			self.log.append("error %r" % e)


def env(**kw):
	e = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and k != "SSL_CERT_FILE"}
	e["SSL_CERT_FILE"] = wp(TMP + "/c.pem")
	e.update(kw)
	return e


def run(args, cwd=None, **kw):
	r = subprocess.run([BIN] + args, env=env(**kw), cwd=cwd, capture_output=True, timeout=60)
	return r.returncode, r.stdout.decode(), r.stderr.decode()


# http proxy, https target
p = Proxy("http")
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % p.port)
ok(rc == 0 and out == "tls ok\n" and p.log[:1] == ["CONNECT example.test:443 HTTP/1.1"], "http proxy, https", (rc, out, err, p.log))
rc, out, err = run(["fetch", "https://example.test/ok"], https_proxy="127.0.0.1:%d" % p.port)
ok(rc == 0 and out == "tls ok\n", "bare host:port, lower case name", (rc, out, err))
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="http://127.0.0.1:%d" % p.port)
ok(rc == 0 and out == "tls ok\n", "ALL_PROXY", (rc, out, err))
# plain http through an http proxy: the whole address goes to the proxy
p.log.clear()
rc, out, err = run(["fetch", "http://example.test/x?y=1"], http_proxy="http://127.0.0.1:%d" % p.port)
ok(rc == 0 and out == "plain ok\n" and p.log[:1] == ["GET http://example.test/x?y=1 HTTP/1.1"] and seen_host[-1] == "Host: example.test", "plain http through proxy", (rc, out, err, p.log))
# host names with non-ASCII letters go out as punycode (the reference is the idna codec of Python)
for name in ("пример.рф", "ПРИМЕР.РФ", "bücher.de", "BÜCHER.de", "日本語.jp", "中文.com", "ΕΛΛΗΝΙΚΑ.gr", "ŁÓDŹ.pl", "ՄԵՐ.հայ", "пример。рф", "пример.рф.", "xn--e1afmkfd.xn--p1ai"):
	p.log.clear()
	rc, out, err = run(["fetch", "http://" + name + "/x"], http_proxy="http://127.0.0.1:%d" % p.port)
	ok(p.log[:1] == ["GET http://%s/x HTTP/1.1" % name.encode("idna").decode()], "punycode of " + name, p.log)
p.log.clear()
rc, out, err = run(["fetch", "http://%D0%BF%D1%80%D0%B8%D0%BC%D0%B5%D1%80.%D1%80%D1%84/x"], http_proxy="http://127.0.0.1:%d" % p.port)
ok(p.log[:1] == ["GET http://xn--e1afmkfd.xn--p1ai/x HTTP/1.1"], "punycode of a percent-encoded host", p.log)
p.log.clear()
rc, out, err = run(["fetch", "http://" + "я" * 60 + ".ru/x"], http_proxy="http://127.0.0.1:%d" % p.port)
ok(rc == 1 and "invalid url" in err and not p.log, "a label over 63 characters is refused", (rc, err, p.log))
# a long answer is saved under the registrable part of the host (the public suffix list decides what that is)
for host, label in (("example.com", "example"), ("www.example.com", "example"), ("a.b.example.co.uk", "example"), ("EXAMPLE.COM", "example"),
					("example.com.au", "example"), ("a.foo.ck", "a"), ("www.ck", "www"), ("xn--e1afmkfd.xn--p1ai", "xn--e1afmkfd"), ("co.uk", "co"),
					("myhost", "myhost"), ("192.0.2.7", "192_0_2_7")):
	d = tempfile.mkdtemp(dir=TMP)
	rc, out, err = run(["fetch", "http://%s/big" % host], cwd=d, http_proxy="http://127.0.0.1:%d" % p.port)
	ok(os.listdir(d) == ["hpwnresp_%s.txt" % label], "name of the answer from " + host, (rc, err, os.listdir(d)))
# login
pa = Proxy("http", "user:pa ss")
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % pa.port)
ok(rc == 1 and "the proxy needs a user name and password (407)" in err and err.startswith("error: http error:"), "proxy login missing", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://user:pa%%20ss@127.0.0.1:%d" % pa.port)
ok(rc == 0 and out == "tls ok\n" and ("auth Basic " + base64.b64encode(b"user:pa ss").decode()) in pa.log, "proxy login", (rc, err, pa.log))
rc, out, err = run(["fetch", "http://example.test/x"], http_proxy="http://user:pa%%20ss@127.0.0.1:%d" % pa.port)
ok(rc == 0 and out == "plain ok\n", "proxy login, plain http", (rc, err, pa.log))
pr = Proxy("http", refuse=True)
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % pr.port)
ok(rc == 1 and "the proxy refused the connection: 403 Forbidden" in err, "proxy refuses", (rc, err))
# socks5
s5 = Proxy("socks")
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="socks5://127.0.0.1:%d" % s5.port)
ok(rc == 0 and out == "tls ok\n" and s5.log[:1] == ["SOCKS example.test:443 atyp 3"], "socks5", (rc, err, s5.log))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="socks5h://127.0.0.1:%d" % s5.port)
ok(rc == 0 and out == "tls ok\n", "socks5h", (rc, err))
for host, atyp in (("192.0.2.7", 1), ("[2001:db8::1]", 4)):   # a literal address goes as an address, not as a name
	s5.log.clear()
	rc, out, err = run(["fetch", "http://%s/x" % host], ALL_PROXY="socks5://127.0.0.1:%d" % s5.port)
	ok(rc == 0 and out == "plain ok\n" and s5.log[:1] == ["SOCKS %s:80 atyp %d" % ("192.0.2.7" if atyp == 1 else "ipv6", atyp)], "socks5 to the address " + host, (rc, err, s5.log))
s5a = Proxy("socks", "me:secret")
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="socks5://me:secret@127.0.0.1:%d" % s5a.port)
ok(rc == 0 and out == "tls ok\n", "socks5 login", (rc, err, s5a.log))
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="socks5://me:wrong@127.0.0.1:%d" % s5a.port)
ok(rc == 1 and "the proxy rejected the user name or password" in err, "socks5 wrong login", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="socks5://127.0.0.1:%d" % s5a.port)
ok(rc == 1 and "the proxy needs a user name and password" in err, "socks5 login missing", (rc, err))
s5r = Proxy("socks", refuse=True)
rc, out, err = run(["fetch", "https://example.test/ok"], ALL_PROXY="socks5://127.0.0.1:%d" % s5r.port)
ok(rc == 1 and "the proxy refused the connection: connection refused" in err, "socks5 refuses", (rc, err))
# a literal address goes as an address
p.log.clear()
rc, out, err = run(["fetch", "http://192.0.2.7/x"], http_proxy="http://127.0.0.1:%d" % p.port)
ok("GET http://192.0.2.7/x HTTP/1.1" in p.log, "plain http, literal address", p.log)
# which variable wins, and what is never proxied
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % p.port, ALL_PROXY="socks5://127.0.0.1:1")
ok(rc == 0 and out == "tls ok\n", "HTTPS_PROXY before ALL_PROXY", (rc, err))
n = len(p.log)
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % p.port, NO_PROXY="foo.com, .example.test")
ok(rc == 1 and "could not resolve 'example.test'" in err and len(p.log) == n, "NO_PROXY", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:%d" % p.port, no_proxy="*")
ok(rc == 1 and "could not resolve" in err and len(p.log) == n, "no_proxy *", (rc, err))
rc, out, err = run(["fetch", "http://127.0.0.1:%d/x" % plain_s.getsockname()[1]], http_proxy="http://127.0.0.1:1", ALL_PROXY="http://127.0.0.1:1")
ok(rc == 0 and out == "plain ok\n", "127.0.0.1 is never proxied", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="ftp://127.0.0.1:1")
ok(rc == 1 and "the proxy in HTTPS_PROXY is not supported" in err, "bad scheme", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://:80")
ok(rc == 1 and "the proxy address in HTTPS_PROXY is not valid" in err, "bad address", (rc, err))
rc, out, err = run(["fetch", "https://example.test/ok"], HTTPS_PROXY="http://127.0.0.1:1")
ok(rc == 1 and "could not reach the proxy 127.0.0.1:1" in err, "proxy down", (rc, err))

# the bridge: port 0, and requests through a proxy
br = subprocess.Popen([BIN, "bridge", "0"], env=env(HTTPS_PROXY="http://127.0.0.1:%d" % p.port), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
ready = queue.Queue()
threading.Thread(target=lambda: ready.put(br.stdout.readline()), daemon=True).start()
try:
	line = ready.get(timeout=10)
except queue.Empty:
	br.kill(); br.wait(timeout=5)
	raise AssertionError("bridge did not report readiness within 10 seconds")
try:
	port = int(line.split("127.0.0.1:")[1].split()[0])
except Exception:
	port = 0
ok(0 < port <= 65535, "bridge port 0 prints a valid assigned port", line)
if port:
	op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
	try:
		r = op.open("http://127.0.0.1:%d/url=https%%3A%%2F%%2Fexample.test%%2Fok" % port, timeout=30)
		ok(r.status == 200 and r.read() == b"tls ok\n", "bridge through proxy")
	except Exception as e:
		ok(False, "bridge through proxy", e)
if os.name == "nt":
	# CTRL+C is not delivered to a child executable the same way on native
	# Windows as it is on POSIX. terminate() is the portable test cleanup.
	br.terminate()
else:
	br.send_signal(signal.SIGINT)
try:
	br.wait(timeout=10)
except subprocess.TimeoutExpired:
	br.kill()
	br.wait(timeout=10)
rc, out, err = run(["bridge", "70000"])
ok(rc == 1 and "or 0 to let the system choose one" in err, "bridge bad port", (rc, err))

# the output word
fu = TMP + "/o1.txt"
f = wp(fu)
rc, out, err = run(["fetch", "http://127.0.0.1:%d/x" % plain_s.getsockname()[1], "output", f])
ok(rc == 0 and out == "" and err == "saved to: %s\n" % f and open(fu).read() == "plain ok\n", "output with fetch", (rc, out, err))
rc, out, err = run(["https://example.com/sub", "crypt4", "output", f])
ok(rc == 0 and out == "" and open(fu).read().startswith("happ://crypt4/"), "output with encryption", (rc, out, err))
rc, out, err = run([open(fu).read().strip(), "output", f])
ok(rc == 0 and open(fu).read() == "https://example.com/sub\n", "output with decryption, the same file", (rc, out, err))
rc, out, err = run(["fetch", "http://127.0.0.1:%d/x" % plain_s.getsockname()[1], "output", f, "stdout"])
ok(rc == 0 and out == "plain ok\n" and open(fu).read() == "plain ok\n" and "saved to: " in err, "output and stdout: both", (rc, out, err))
rc, out, err = run(["https://example.com/sub", "crypt4", "output"])
ok(rc == 1 and err == "error: 'output' needs a value\n" and out == "", "output without a value", (rc, out, err))
rc, out, err = run(["https://example.com/sub", "crypt4", "output", wp(TMP + "/nodir/x.txt")])
ok(rc == 1 and "error: could not write file:" in err, "output to a missing folder", (rc, err))
if not WINE and not NATIVE_WINDOWS:
	rc, out, err = run(["https://example.com/sub", "crypt4", "output", "/dev/null"])
	ok(rc == 0 and out == "", "output to /dev/null", (rc, err))

# Writing replaces the contents and leaves no temporary files after completion.
d = TMP + "/w"
os.mkdir(d)
open(d + "/a.txt", "w").write("old")
rc, out, err = run(["https://example.com/sub", "crypt4", "output", wp(d + "/a.txt")])
ok(rc == 0 and open(d + "/a.txt").read().startswith("happ://") and os.listdir(d) == ["a.txt"], "replaced, no temporary file left", (rc, os.listdir(d)))
rc, out, err = run(["https://example.com/sub", "crypt4", "output", wp(d + "/new.txt")])
ok(rc == 0 and open(d + "/new.txt").read().startswith("happ://") and sorted(os.listdir(d)) == ["a.txt", "new.txt"], "new file, no temporary file left", (rc, os.listdir(d)))
if not WINE and not NATIVE_WINDOWS:
	os.chmod(d + "/a.txt", 0o640)
	rc, out, err = run(["https://example.com/sub", "crypt4", "output", d + "/a.txt"])
	ok(rc == 0 and (os.stat(d + "/a.txt").st_mode & 0o777) == 0o640, "the mode of the file stays", (rc, oct(os.stat(d + "/a.txt").st_mode)))
	os.symlink("a.txt", d + "/link.txt")
	rc, out, err = run(["https://example.com/sub", "crypt4", "output", d + "/link.txt"])
	ok(rc == 0 and os.path.islink(d + "/link.txt") and open(d + "/a.txt").read().startswith("happ://"), "a link stays a link", (rc, err))
	if os.geteuid():   # root writes anywhere
		os.chmod(d, 0o500)
		rc, out, err = run(["https://example.com/sub", "crypt4", "output", d + "/a.txt"])
		os.chmod(d, 0o700)
		ok(rc == 0 and open(d + "/a.txt").read().startswith("happ://") and os.listdir(d).count("a.txt") == 1, "read-only folder: the file is written in place", (rc, err))

ok.finish()
