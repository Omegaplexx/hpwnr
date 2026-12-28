#!/usr/bin/env python3
# what a provider can do to the tool: broken answers, redirects, size limits, TLS certificates
# python3 httptest.py ../hpwnr; needs cryptography (pip install cryptography)
import datetime
import os
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import urllib.parse

from common import Checks, run

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "hpwnr"))
ok = Checks("httptest")
asked = []   # the request lines the server got


def head(status, *fields):
	return ("HTTP/1.1 %s\r\n%s\r\n" % (status, "".join(f + "\r\n" for f in fields))).encode()


def read_request(c):
	data = b""
	while b"\r\n\r\n" not in data:
		d = c.recv(4096)
		if not d:
			return None
		data += d
	return data.split(b"\r\n")[0].decode("latin-1")


def stream_forever(c):
	"""more than the tool takes, until it hangs up"""
	c.sendall(head("200 OK"))
	block = b"x" * 65536
	try:
		for _ in range(2000):   # 128 MB, the limit is 64 MB
			c.sendall(block)
	except OSError:
		pass


def lots(c):
	c.sendall(head("200 OK", "Content-Length: %d" % (80 << 20)))
	c.recv(1)


class Handler(socketserver.BaseRequestHandler):
	def handle(self):
		c = self.request
		c.settimeout(5)
		try:
			line = read_request(c)
			if line is None:
				return
			asked.append(line)
			target = line.split(" ")[1]
			u = urllib.parse.urlsplit(target)
			q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
			r = ROUTES.get(u.path)
			if u.path.endswith("/redir") and "to" in q:   # moves the client to the address in "to"
				c.sendall(head("302 Found", "Location: " + q["to"][0], "Content-Length: 0"))
			elif callable(r):
				r(c)
			elif u.path in ROUTES:
				c.sendall(r)
			else:
				c.sendall(head("200 OK", "Content-Length: 0"))
		except OSError:
			pass
		finally:
			c.close()


def chunked(*parts, tail=b"0\r\n\r\n"):
	return head("200 OK", "Transfer-Encoding: chunked") + b"".join(b"%s\r\n%s\r\n" % (n, d) for n, d in parts) + tail


ROUTES = {
	"/ok": head("200 OK", "Content-Length: 3") + b"abc",
	"/chunks": chunked((b"5", b"hello"), (b"A", b" chunked w"), (b"3;ext=1", b"ith"), (b"4", b" 4 b")),
	"/chunks-upper": chunked((b"A", b"0123456789"), (b"0A", b"abcdefghij")),
	"/chunks-badhex": chunked((b"zz", b"abc")),
	"/chunks-nocrlf": head("200 OK", "Transfer-Encoding: chunked") + b"3\r\nabcXX0\r\n\r\n",
	"/chunks-short": head("200 OK", "Transfer-Encoding: chunked") + b"10\r\nabc",
	"/chunks-huge": head("200 OK", "Transfer-Encoding: chunked") + b"ffffffffffffffffff\r\nabc",
	"/chunks-noend": head("200 OK", "Transfer-Encoding: chunked") + b"3\r\nabc\r\n",
	"/chunks-10": b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
	"/cl-short": head("200 OK", "Content-Length: 10") + b"abc",
	"/cl-long": head("200 OK", "Content-Length: 3") + b"abcdefgh",
	"/cl-bad": head("200 OK", "Content-Length: abc") + b"abc",
	"/cl-huge": lots,
	"/endless": stream_forever,
	"/gzip": head("200 OK", "Content-Encoding: gzip", "Content-Length: 3") + b"abc",
	"/no-content": head("204 No Content"),
	"/empty": b"",
	"/status-short": b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n",
	"/status-icy": b"ICY 200 OK\r\n\r\n",
	"/status-nospace": b"HTTP/1.1\r\n\r\n",
	"/status-version": b"HTTP/1.11 200 OK\r\n\r\n",
	"/status-nonascii": "HTTP/1.1 200 ÖK\r\n\r\n".encode(),
	"/head-long": head("200 OK", "X-A: " + "a" * 102500, "Content-Length: 0"),
	"/head-many": head("200 OK", *["X-%d: v" % i for i in range(101)], "Content-Length: 0"),
	"/head-noend": b"HTTP/1.1 200 OK\r\nX-A: b",
	"/redir-none": head("302 Found", "Content-Length: 0"),
	"/redir-bad": head("302 Found", "Location: http://[::1", "Content-Length: 0"),
	"/see-other": head("303 See Other", "Location: /ok", "Content-Length: 0"),
	"/multiple": head("300 Multiple Choices", "Location: /ok", "Content-Length: 3") + b"abc",
}


def serve():
	class S(socketserver.ThreadingTCPServer):
		daemon_threads = True
		allow_reuse_address = True
		request_queue_size = 64
	srv = S(("127.0.0.1", 0), Handler)
	threading.Thread(target=srv.serve_forever, daemon=True).start()
	return srv.server_address[1]


def fetch(path, *more, port=None):
	del asked[:]
	return run(BIN, ["http://127.0.0.1:%d%s" % (port or PORT, path), "fetch"] + list(more), timeout=60)


def bodies_and_errors():
	# answers that are fine
	rc, out, err = fetch("/ok")
	ok(rc == 0 and out == b"abc\n" and err == "", "plain answer", (rc, out, err))
	rc, out, err = fetch("/chunks")
	ok(rc == 0 and out == b"hello chunked with 4 b\n", "chunked: sizes in hex, an extension, upper case", (rc, out, err))
	rc, out, err = fetch("/chunks-upper")
	ok(rc == 0 and out == b"0123456789abcdefghij\n", "chunked: 0A is ten", (rc, out, err))
	rc, out, err = fetch("/chunks-10")
	ok(rc == 0 and out.startswith(b"3\r\nabc"), "HTTP/1.0 answer is read to the end, not as chunks", (rc, out))
	rc, out, err = fetch("/cl-long")
	ok(rc == 0 and out == b"abc\n", "content length: the rest is not read", (rc, out, err))
	rc, out, err = fetch("/cl-bad")
	ok(rc == 0 and out == b"abc\n", "content length that is not a number: read to the end", (rc, out, err))
	rc, out, err = fetch("/no-content")
	ok(rc == 0 and out == b"" and err == "warning: the answer is empty\n", "204 has no body, an empty answer is said", (rc, out, err))
	rc, out, err = fetch("/see-other")
	ok(rc == 0 and out == b"abc\n" and len(asked) == 2, "303 is followed", (rc, out, asked))
	# answers that are not
	for path, text in (("/chunks-badhex", "bad response: the chunks cannot be decoded"), ("/chunks-nocrlf", "bad response: the chunks cannot be decoded"),
						("/chunks-short", "response body closed before all bytes were read"), ("/chunks-huge", "bad response: the chunks cannot be decoded"),
						("/chunks-noend", "bad response: the chunks cannot be decoded"),
						("/cl-short", "response body closed before all bytes were read"),
						("/cl-huge", "response too large, the limit is 64 MB"), ("/endless", "response too large, the limit is 64 MB"),
						("/gzip", "unsupported Content-Encoding: gzip"), ("/empty", "unexpected end of the response"),
						("/status-short", "bad status: the status code is not 3 digits"), ("/status-icy", "bad status: HTTP version did not start with HTTP/"),
						("/status-nospace", "bad status: the status line has a wrong number of parts"), ("/status-version", "bad status: HTTP version was wrong length"),
						("/status-nonascii", "bad status: the status line is not ASCII"), ("/head-long", "header field longer than 102400 bytes"),
						("/head-many", "bad response: more than 100 header fields"), ("/head-noend", "header field did not end with a newline"),
						("/redir-bad", "bad redirect address: http://[::1")):
		rc, out, err = fetch(path)
		ok(rc == 1 and out == b"" and err == "error: http error: " + text + "\n", "refused: " + path, (rc, out, err))
	rc, out, err = fetch("/redir-none")
	ok(rc == 1 and out == b"" and err.startswith("error: http error: 302"), "302 without Location", (rc, err))
	rc, out, err = fetch("/multiple")
	ok(rc == 1 and err.startswith("error: http error: 300"), "300 is an error", (rc, err))


def redirects():
	"""where a Location leads: the same as the reference rules for resolving an address"""
	base = "/d/e/redir"
	for loc in ("/abs", "rel", "../up", "../../../far", "./here", "?q=1", "#frag", "", "sub/../x", "//127.0.0.1:%d/proto" % PORT,
				"http://127.0.0.1:%d/full?a=b" % PORT, "/a%20b", "/a b", "/x?y=1#z", "/%2e%2e/dots", "/a/./b/../c"):
		# a space and %2e%2e are rewritten the way a browser does it: %20 and a dot segment
		ref = loc.replace(" ", "%20").replace("%2e%2e", "..")
		want = urllib.parse.urlsplit(urllib.parse.urljoin("http://127.0.0.1:%d%s?to=%s" % (PORT, base, urllib.parse.quote(loc, safe="")), ref))
		w = want.path + ("?" + want.query if want.query else "")
		rc, out, err = fetch(base + "?to=" + urllib.parse.quote(loc, safe=""))
		got = asked[1].split(" ")[1] if len(asked) > 1 else None
		ok(got == w, "Location %r leads to %r" % (loc, w), (got, err))


def certificates():
	from cryptography import x509
	from cryptography.hazmat.primitives import hashes, serialization
	from cryptography.hazmat.primitives.asymmetric import ec
	from cryptography.x509.oid import NameOID
	d = tempfile.mkdtemp(prefix="tlstest_")
	now = datetime.datetime.now(datetime.timezone.utc)

	def make(name, dns, start=-1, end=30):
		key = ec.generate_private_key(ec.SECP256R1())
		subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)])
		cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key()).serial_number(x509.random_serial_number())
				.not_valid_before(now + datetime.timedelta(days=start)).not_valid_after(now + datetime.timedelta(days=end))
				.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), False).sign(key, hashes.SHA256()))
		pem = os.path.join(d, name + ".pem")
		with open(pem, "wb") as f:
			f.write(cert.public_bytes(serialization.Encoding.PEM))
		pk = os.path.join(d, name + ".key")
		with open(pk, "wb") as f:
			f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
		return pem, pk

	def tls_server(pem, pk, reply):
		ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
		ctx.load_cert_chain(pem, pk)
		s = socket.socket()
		s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
		s.bind(("127.0.0.1", 0))
		s.listen(8)

		def loop():
			while True:
				try:
					c, _ = s.accept()
					c = ctx.wrap_socket(c, server_side=True)
					read_request(c)
					c.sendall(reply)
					c.close()
				except (OSError, ssl.SSLError):
					pass
		threading.Thread(target=loop, daemon=True).start()
		return s.getsockname()[1]

	good = make("good", "localhost")
	other = make("other", "other.test")
	old = make("old", "localhost", -60, -30)
	future = make("future", "localhost", 10, 40)
	plain_port = serve()
	ok_port = tls_server(*good, head("200 OK", "Content-Length: 4") + b"tls!")
	other_port = tls_server(*other, head("200 OK", "Content-Length: 4") + b"tls!")
	old_port = tls_server(*old, head("200 OK", "Content-Length: 4") + b"tls!")
	future_port = tls_server(*future, head("200 OK", "Content-Length: 4") + b"tls!")
	hop_port = tls_server(*good, head("302 Found", "Location: http://localhost:%d/ok" % plain_port, "Content-Length: 0"))

	def go(port, cert, host="localhost"):
		env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and k != "SSL_CERT_FILE"}
		if cert:
			env["SSL_CERT_FILE"] = cert
		return run(BIN, ["https://%s:%d/" % (host, port), "fetch"], env=env, timeout=60)

	rc, out, err = go(ok_port, good[0])
	ok(rc == 0 and out == b"tls!\n", "a trusted certificate for the name is accepted", (rc, out, err))
	rc, out, err = go(ok_port, None)
	ok(rc == 1 and out == b"" and "the certificate is not trusted" in err, "a certificate nobody trusts is refused", (rc, out, err))
	rc, out, err = go(ok_port, other[0])
	ok(rc == 1 and out == b"" and "the certificate is not trusted" in err, "trusting another certificate does not help", (rc, out, err))
	rc, out, err = go(other_port, other[0])
	ok(rc == 1 and out == b"" and "the certificate is for another name" in err, "a trusted certificate for another name is refused", (rc, out, err))
	rc, out, err = go(old_port, old[0])
	ok(rc == 1 and out == b"" and "the certificate has expired or is not valid yet, check the date of this computer" in err, "an expired certificate is refused", (rc, out, err))
	rc, out, err = go(future_port, future[0])
	ok(rc == 1 and out == b"" and "the certificate has expired or is not valid yet" in err, "a certificate that is not valid yet is refused", (rc, out, err))
	rc, out, err = go(ok_port, good[0], "127.0.0.1")
	ok(rc == 1 and out == b"" and "the certificate is for another name" in err, "an address that is not in the certificate is refused", (rc, out, err))
	rc, out, err = go(hop_port, good[0])
	ok(rc == 1 and out == b"" and "redirect from https to http refused" in err, "https to http redirect is refused", (rc, out, err))
	rc, out, err = go(plain_port, good[0])
	ok(rc == 1 and out == b"" and "tls handshake failed (http port?)" in err, "plain http on an https address", (rc, out, err))


def main():
	global PORT
	PORT = serve()
	bodies_and_errors()
	redirects()
	certificates()
	ok.finish()


if __name__ == "__main__":
	main()
