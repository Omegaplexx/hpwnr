"""Idle-timeout behavior: python3 timeouts.py [BINARY [idle_seconds]].

Without a binary, builds with 1.5-second test limits. An explicit binary defaults
to the production 7-second limits; supply its actual limit if it differs.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

from common import Checks

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
check = Checks("timeouts")
ENV = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
build_dir = None
if len(sys.argv) > 1:
	BIN = os.path.abspath(sys.argv[1])
	IDLE = float(sys.argv[2]) if len(sys.argv) > 2 else 7.0
else:
	IDLE = 1.5
	build_dir = tempfile.TemporaryDirectory(prefix="hpwnr_timeouts_")
	BIN = os.path.join(build_dir.name, "hpwnr" + (".exe" if os.name == "nt" else ""))
	subprocess.run(["sh", os.path.join(ROOT, "scripts", "build.sh"), os.environ.get("CC", "gcc"), BIN,
		"-DHPWNR_TESTING", "-DHPWNR_TEST_CONNECT_MS=1500", "-DHPWNR_TEST_READ_MS=1500"], cwd=ROOT, check=True)
if IDLE <= 0:
	sys.exit("idle_seconds must be positive")


def run(url):
	t = time.monotonic()
	r = subprocess.run([BIN, url, "fetch"], capture_output=True, timeout=IDLE * 4 + 15, stdin=subprocess.DEVNULL, env=ENV)
	return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace"), time.monotonic() - t


def read_request(c):
	data = b""
	while b"\r\n\r\n" not in data:
		d = c.recv(4096)
		if not d:
			break
		data += d


def case(handler, scheme="http"):
	"""One bounded local server; no sleeping orphan handlers or open sockets."""
	s = socket.socket()
	s.bind(("127.0.0.1", 0)); s.listen(1); s.settimeout(IDLE * 4 + 15)
	port = s.getsockname()[1]
	done = threading.Event()
	def serve():
		try:
			c, _ = s.accept()
			with c:
				c.settimeout(IDLE * 4 + 15)
				handler(c, done)
		except OSError:
			pass
	t = threading.Thread(target=serve, daemon=True); t.start()
	try:
		return run("%s://127.0.0.1:%d/x" % (scheme, port))
	finally:
		done.set(); s.close(); t.join(IDLE + 2)


def silent(c, done):
	# Also works for TLS: the client sends ClientHello, but gets no response.
	done.wait(IDLE * 4 + 10)


for scheme in ("http", "https"):
	rc, out, err, dt = case(silent, scheme)
	check(rc == 1 and not out and "timed out" in err and IDLE * 0.7 <= dt < IDLE * 3 + 5,
		"silent " + scheme + " peer is bounded by the idle timeout", (rc, err, dt))

for length in (True, False):
	def stall(c, done):
		read_request(c)
		c.sendall(b"HTTP/1.1 200 OK\r\n" + (b"Content-Length: 100\r\n" if length else b"") + b"\r\nabc")
		done.wait(IDLE * 4 + 10)
	rc, out, err, dt = case(stall)
	check(rc == 1 and not out and "timed out" in err and IDLE * 0.7 <= dt < IDLE * 3 + 5,
		"stalled body fails without publishing partial data, length=%s" % length, (rc, out, err, dt))

if os.name == "nt" or BIN.lower().endswith(".exe"):
	print("SKIP: continuous trickle/idle-reset semantics are not yet guaranteed on native Windows")
else:
	def trickle(c, done):
		read_request(c)
		c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
		for _ in range(8):
			c.sendall(b"0123456789")
			if done.wait(IDLE / 3): break
	rc, out, err, dt = case(trickle)
	check(rc == 0 and out == b"0123456789" * 8 + b"\n" and dt > IDLE,
		"progress resets the idle timeout even when total time exceeds it", (rc, out, err, dt))

# A local saturated accept queue is kernel-dependent. Do not report a skipped
# connect-timeout exercise as a passed test.
print("SKIP: a hanging TCP connect needs a controlled packet-drop environment")

# Refusal is different from a peer that accepts and then stalls. The socket
# stays bound but does not listen, preventing another process taking its port.
dead = socket.socket()
dead.bind(("127.0.0.1", 0))
try:
	rc, out, err, dt = run("http://127.0.0.1:%d/x" % dead.getsockname()[1])
	check(rc == 1 and not out and bool(err) and dt < IDLE * 3 + 5,
		"unreachable local listener fails within a bounded time", (rc, out, err, dt))
finally:
	dead.close()
if build_dir:
	build_dir.cleanup()
check.finish()
