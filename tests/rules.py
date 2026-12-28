"""Behavioral CLI properties. Usage: python3 rules.py BINARY [scale].

Checks meaningful argument permutations, duplicate options, error side effects,
diagnostic escaping and CLI/bridge parity. No source-text or documentation checks.
Random cases have a fixed seed; failures include the command for reproduction.
"""
import base64
import itertools
import os
import queue
import random
import re
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import XRAY, Checks, URIS

BIN = os.path.abspath(sys.argv[1])
SCALE = float(sys.argv[2]) if len(sys.argv) > 2 else 1
if not 0 < SCALE <= 10:
	sys.exit("scale must be greater than 0 and at most 10")
ENV = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
ok = Checks("rules")
HITS = []


class Provider(BaseHTTPRequestHandler):
	def do_GET(self):
		HITS.append(self.path)
		if self.path.startswith("/links"):
			body = XRAY
		elif self.path.startswith("/echo"):
			body = ("ua=%s\nhwid=%s\ncustom=%s\n" % (
				self.headers.get("User-Agent"), self.headers.get("X-HWID"), self.headers.get("X-A"))).encode()
		else:
			body = b"hello\n"
		self.send_response(200)
		self.send_header("Content-Length", str(len(body)))
		self.end_headers()
		self.wfile.write(body)

	def log_message(self, *args):
		pass


def run(args, inp=b""):
	"""Return status, output, diagnostics and actual file contents, not just names."""
	with tempfile.TemporaryDirectory(prefix="hpwnr_rules_") as d:
		Path(d, "links.txt").write_bytes(URIS)
		Path(d, "x.json").write_bytes(XRAY)
		try:
			r = subprocess.run([BIN] + args, cwd=d, input=inp, capture_output=True, timeout=20, env=ENV)
		except subprocess.TimeoutExpired as e:
			raise AssertionError("command timed out: %r" % args) from e
		files = tuple((p.name, p.read_bytes()) for p in sorted(Path(d).iterdir()) if p.is_file())
		return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace").splitlines(), files


def payload(out):
	# Encrypted links are randomized. Compare the recovered value, not a prefix/length.
	if re.match(rb"(?:happ|incy|v2raytun)://", out):
		r = subprocess.run([BIN, out.decode().strip()], capture_output=True, timeout=20, env=ENV)
		if r.returncode:
			raise AssertionError("cannot open generated link: %r" % r.stderr)
		return r.stdout
	return out


def permutations():
	cases = [
		[("x.json",), ("sb",), ("stdout",)],
		[("x.json",), ("mh",), ("stdout",)],
		[("x.json",), ("uri",), ("b64",), ("stdout",)],
		[("x.json",), ("sb",), ("output", "out.json")],
		[("hello",), ("happ",)],
		[("hello",), ("v2",), ("crypt4",)],
		[("hello",), ("incy",), ("name", "Example")],
		[(P + "/echo",), ("hwid", "h1"), ("ua", "u1"), ("header", "X-A", "a b")],
		[(P + "/links",), ("sb",), ("uri",), ("stdout",)],
		[(P + "/links",), ("mh",), ("b64",), ("bridgelink",)],
	]
	rnd = random.Random(7)
	for units in cases:
		orders = list(itertools.permutations(units))
		orders = [tuple(units), tuple(reversed(units))] + rnd.sample(orders, min(4, len(orders)))
		results = []
		for order in orders:
			args = [a for unit in order for a in unit]
			rc, out, err, files = run(args)
			ok(rc == 0, "valid permutation succeeds", (args, rc, err))
			results.append((payload(out), sorted(err), files))
		ok(all(r == results[0] for r in results), "permutations preserve output and file contents", units)
	# Duplicates must not change data or cause a second request.
	for word in ("fetch", "sb", "uri", "mh", "b64"):
		args = [P + "/links", word, "stdout"]
		a = run(args)
		n = len(HITS)
		b = run(args + [word])
		ok(a[0] == b[0] == 0 and a[1] == b[1] and a[3] == b[3] and len(HITS) == n + 1
			and any("given twice" in l and word in l for l in b[2]), "duplicate preserves operation: " + word, b[:3])


def errors_have_no_effects():
	# Check both orders of a conflict, including valued options as indivisible units.
	for left, right in [(["sb"], ["mh"]), (["fetch"], ["decrypt"]),
			(["hwid", "one"], ["hwid", "two"]), (["ua", "one"], ["ua", "two"]),
			(["header", "X-A", "one"], ["header", "x-a", "two"])]:
		for first, second in ((left, right), (right, left)):
			args = [P + "/echo"] + first + second + ["output", "out.txt"]
			n = len(HITS)
			rc, out, err, files = run(args)
			ok(rc == 1 and not out and len(HITS) == n and files == (("links.txt", URIS), ("x.json", XRAY))
				and any("cannot be used together" in l for l in err), "conflict has no side effects", (args, rc, err))


def random_commands():
	pool = ["incy", "v2", "happ", "crypt4", "sb", "mh", "uri", "b64", "stdout", "fetch", "full",
		"bridgelink", "hwid", "ua", "header", "output", "name", "x.json", "links.txt", "out.txt", "hello", "", "--unknown", "X-A", "one"]
	def one(seed):
		rnd = random.Random(seed)
		mark = "/random%d" % seed
		args = [P + mark] + [rnd.choice(pool) for _ in range(rnd.randint(1, 6))]
		rc, out, err, files = run(args)
		if rc not in (0, 1):
			return args, "abnormal exit", rc
		if rc == 1:
			# The provider never returns an HTTP error: failure here is local validation.
			if out or files != (("links.txt", URIS), ("x.json", XRAY)) or mark in HITS:
				return args, "side effects after rejected command", (out[:100], err)
			if not any(l.startswith("error:") or "not included in this build" in l for l in err):
				return args, "missing failure diagnostic", err
		return None
	with ThreadPoolExecutor(max_workers=4) as ex:
		bad = [r for r in ex.map(one, range(max(1, int(200 * SCALE)))) if r]
	ok(not bad, "seeded malformed commands terminate and reject without side effects", bad[:3])


def escaped_messages():
	for bad in ("a\nb", "a\tb", "a\rb", "a\x1b[31mb"):
		for args in (["fetch", "http://" + bad], [P + "/echo", "header", bad, "1"],
				[P + "/echo", "ua", bad], [P + "/echo", "hwid", bad], ["links.txt", "-" + bad]):
			# HTAB is legal inside a header value; it is not a rejected-input case.
			if "\t" in bad and ("ua" in args or "hwid" in args):
				continue
			n = len(HITS)
			rc, out, err, files = run(args)
			text = "\n".join(err)
			ok(rc == 1 and not out and bool(err) and len(HITS) == n
				and not re.search(r"[\x00-\x09\x0b-\x1f\x7f]", text),
				"rejected control characters are escaped in diagnostics", (args, rc, err))


def bridge_parity():
	# Port 0 avoids the free-port-then-bind race. This deliberately tests the existing CLI contract.
	proc = subprocess.Popen([BIN, "bridge", "0"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
	try:
		ready = queue.Queue()
		threading.Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
		try:
			line = ready.get(timeout=10).decode()
		except queue.Empty as e:
			raise AssertionError("bridge did not report readiness within 10 seconds") from e
		m = re.search(r"127\.0\.0\.1:(\d+)", line)
		if not m:
			raise AssertionError("bridge did not report an address: " + line)
		port = int(m.group(1))
		opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
		def ask(query):
			try:
				with opener.open("http://127.0.0.1:%d/%s" % (port, query), timeout=15) as r:
					return r.status, r.read()
			except urllib.error.HTTPError as e:
				return e.code, e.read()
		for words in ([], ["sb"], ["uri"], ["b64"], ["sb", "uri"], ["mh"], ["mh", "b64"], ["mh", "uri", "b64"]):
			direct = run([P + "/links"] + words + ["fetch", "stdout"])
			linked = run([P + "/links"] + words + ["bridgelink", str(port)])
			url = linked[1].decode().strip()
			ok(linked[0] == 0 and url.startswith("http://"), "bridgelink succeeds", linked[:3])
			if not url.startswith("http://"):
				continue
			code, body = ask(url.split("/", 3)[3])
			ok(direct[0] == 0 and code == 200 and body.rstrip(b"\n") == direct[1].rstrip(b"\n"), "bridge preserves CLI conversion: " + " ".join(words))
			if "b64" in words:
				decoded = base64.b64decode(body, validate=True)
				plain = run([P + "/links"] + [w for w in words if w != "b64"] + ["fetch", "stdout"])
				ok(decoded.rstrip(b"\n") == plain[1].rstrip(b"\n"), "bridge Base64 contains the converted result")
		for f in ("zip", "singbox", "mh+uri"):
			code, body = ask("url=%s&f=%s" % (urllib.parse.quote(P + "/links", safe=""), urllib.parse.quote(f, safe="")))
			ok(code == 200 and body == XRAY, "unknown bridge format preserves source: " + f)
	finally:
		try:
			proc.stdin.write(b"stop\n"); proc.stdin.flush()
			proc.wait(timeout=10)
		except (OSError, subprocess.TimeoutExpired):
			proc.kill(); proc.wait(timeout=5)
		proc.stdin.close(); proc.stdout.close(); proc.stderr.close()


if __name__ == "__main__":
	srv = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
	threading.Thread(target=srv.serve_forever, daemon=True).start()
	P = "http://127.0.0.1:%d" % srv.server_address[1]
	try:
		permutations()
		errors_have_no_effects()
		random_commands()
		escaped_messages()
		bridge_parity()
	finally:
		srv.shutdown(); srv.server_close()
	ok.finish()
