#!/usr/bin/env python3
# the build switches: python3 modules.py [variant ...]; builds each variant and checks what it has and what it refuses
import base64
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from common import Checks

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# builds run in ROOT, so a relative path must be fixed first
MB = os.path.abspath(os.environ.get("MBEDTLS_DIR") or os.path.join(ROOT, "third_party", "mbedtls"))
os.environ["MBEDTLS_DIR"] = MB
CC = os.environ.get("CC", "gcc")
check = Checks("modules")
PARTS = ("fetch", "bridge", "keynn", "convert", "uri", "sing-box", "mihomo", "happ", "crypt14", "crypt5", "v2", "incy", "base64")
FORMAT_COMPONENTS = {"sb": "sing-box", "mh": "mihomo", "uri": "uri", "b64": "base64"}


def has_format(components, cli_word):
	"""Base64 codecs can be present even when the b64 conversion command is not."""
	return "convert" in components and FORMAT_COMPONENTS[cli_word] in components


def build(out, flags, env=None):
	r = subprocess.run(["sh", os.path.join(ROOT, "scripts", "build.sh"), CC, out] + flags,
						cwd=ROOT, capture_output=True, text=True, env=env)
	if r.returncode != 0:
		print(r.stdout + r.stderr)
		sys.exit("build failed: " + " ".join(flags))


def run(binary, args, cwd, inp=b""):
	r = subprocess.run([binary] + args, cwd=cwd, input=inp, capture_output=True, timeout=120)
	return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")


def nib(*words):
	return "".join("'%s' is not included in this build\n" % w for w in words)


def caps(*off):
	"""the parts a build has when these are switched off, with the rules of hpwnr_features.h"""
	off = set(off)
	if "base64" in off:
		off |= {"fetch", "keynn", "keys", "uri"}
	if "fetch" in off:
		off.add("bridge")
	if "convert" in off:
		off |= {"uri", "sing-box", "mihomo"}
	if "keys" in off:
		off |= {"happ", "v2", "incy"}
	if "happ" in off:
		off |= {"crypt14", "crypt5", "keynn"}
	if {"crypt14", "crypt5"} <= off:
		off |= {"happ", "keynn"}
	if {"uri", "sing-box", "mihomo", "base64"} <= off:
		off.add("convert")
	return set(PARTS) - off


def D(name):
	return "-DHPWNR_NO_" + name


variants = {
	"full": (["preset=full"], caps()),
	"no_net": ([D("NET")], caps("fetch")),
	"no_bridge": ([D("BRIDGE")], caps("bridge")),
	"no_convert": (["preset=no-convert"], caps("convert")),
	"no_uri": ([D("URI")], caps("uri")),
	"no_singbox": ([D("SINGBOX")], caps("sing-box")),
	"no_mihomo": ([D("MIHOMO")], caps("mihomo")),
	"no_keys": (["preset=no-keys"], caps("keys")),
	"no_happ": ([D("HAPP")], caps("happ")),
	"no_crypt1_4": ([D("CRYPT1_4")], caps("crypt14")),
	"no_crypt5": ([D("CRYPT5")], caps("crypt5")),
	"crypt_none": ([D("CRYPT1_4"), D("CRYPT5")], caps("crypt14", "crypt5")),
	"no_v2raytun": ([D("V2RAYTUN")], caps("v2")),
	"no_incy": ([D("INCY")], caps("incy")),
	"incy_only": ([D("HAPP"), D("V2RAYTUN")], caps("happ", "v2")),
	"no_base64": ([D("BASE64")], caps("base64")),
	"base64_sb_only": ([D("BASE64"), D("MIHOMO")], caps("base64", "mihomo")),
	"base64_mh_only": ([D("BASE64"), D("SINGBOX")], caps("base64", "sing-box")),
	"base64_nothing": ([D("BASE64"), D("SINGBOX"), D("MIHOMO")], caps("base64", "sing-box", "mihomo")),
	"only_convert": (["preset=convert"], caps("fetch", "keys")),
	"only_keys": (["preset=keys"], caps("fetch", "convert")),
	"only_singbox": (["preset=convert", D("MIHOMO"), D("URI")], caps("fetch", "keys", "mihomo", "uri")),
	"only_mihomo": (["preset=convert", D("SINGBOX"), D("URI")], caps("fetch", "keys", "sing-box", "uri")),
	"no_help": ([D("HELP")], caps()),
	"nothing": (["preset=no-convert", D("NET"), D("HAPP"), D("V2RAYTUN"), D("INCY")], caps("fetch", "convert", "keys")),
}
want = sys.argv[1:] or list(variants)
tmp = os.environ.get("HPWNR_TEST_BUILD_DIR") or tempfile.mkdtemp(prefix="hpwnr_modules_")
os.makedirs(tmp, exist_ok=True)
ext = ".exe" if os.name == "nt" else ""
# Removed aggregate switches and internal knobs must not silently build full.
for option in ("-DHPWNR_ONLY_CONVERT", "-DHPWNR_ONLY_KEYS", "-DHPWNR_NO_CONVERT", "-DHPWNR_NO_KEYS",
			   "-DHPWNR_NO_KEYNN", "-DHPWNR_NO_PSL", "-DHPWNR_PATH_WIN", "-DHPWNR_CFG_PRESET=1",
			   "-DHPWNR_CONNECT_MS=1", "-DHPWNR_READ_MS=1", "-DHPWNR_BRIDGE_HEAD_MS=1", "-DHPWNR_BRIDGE_FETCH_MS=1",
			   "preset=unknown"):
	r = subprocess.run(["sh", os.path.join(ROOT, "scripts", "sources.sh"), CC, option], cwd=ROOT, capture_output=True, text=True)
	check(r.returncode != 0 and not r.stdout, "rejects " + option, r.stderr)
for option in ("HPWNR_TEST_WIN_PATHS", "HPWNR_TEST_CONNECT_MS=1", "HPWNR_TEST_READ_MS=1",
			   "HPWNR_TEST_BRIDGE_HEAD_MS=1", "HPWNR_TEST_BRIDGE_FETCH_MS=1"):
	args = ["sh", os.path.join(ROOT, "scripts", "sources.sh"), CC, "-D" + option]
	r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
	check(r.returncode != 0 and "require HPWNR_TESTING" in r.stderr, "test override guarded: " + option, r.stderr)
	r = subprocess.run(args + ["-DHPWNR_TESTING"], cwd=ROOT, capture_output=True, text=True)
	check(r.returncode == 0 and r.stdout, "test override allowed: " + option, r.stderr)
bins = {n: os.path.join(tmp, "hpwnr_" + n + ext) for n in want}
build(bins[want[0]], variants[want[0]][0])   # the first build downloads Mbed TLS, the others wait for it
with ThreadPoolExecutor(max_workers=4) as ex:
	list(ex.map(lambda n: build(bins[n], variants[n][0]), want[1:]))

# preset=convert deliberately omits the optional certificate-validation Mbed TLS
# pieces; convtest checks the fail-closed behavior in that preset.

# a file is compiled once, whatever groups it is in
for name in want:
	r = subprocess.run(["sh", os.path.join(ROOT, "scripts", "sources.sh"), CC] + variants[name][0], cwd=ROOT, capture_output=True, text=True,
						env=dict(os.environ, MBEDTLS_DIR="/mbedtls"))
	files = r.stdout.split()
	check(r.returncode == 0 and files and len(files) == len(set(files)), name + ": no file is listed twice", r.stderr)
	basenames = {os.path.basename(f) for f in files}
	have = variants[name][1]
	check(("mihomo.c" in basenames) == ("mihomo" in have) and
		  ("singbox.c" in basenames) == ("sing-box" in have), name + ": independent converter sources")
	check(("keys_nn.c" in basenames) == ("keynn" in have), name + ": Happ owns keyNN sources")
	for prefix, cap in (("sb_", "sing-box"), ("mh_", "mihomo")):
		check(any(f.startswith(prefix) for f in basenames) == (cap in have), name + ": independent " + prefix + " sources")
	check(("domain.c" in basenames) == ("fetch" in have), name + ": PSL follows networking")
	if name == "only_convert":
						check(not any("/mbedtls/" in f.replace("\\", "/") for f in files), "converter preset has no Mbed TLS")

work = os.path.join(tmp, "w")
os.makedirs(work, exist_ok=True)
LINK = b"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#a\n"
XRAY = (b'{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"t.example.com","port":443,"password":"pw"}]},'
		b'"streamSettings":{"network":"tcp","security":"tls"}}]}')
for name, data in (("f.txt", LINK), ("x.json", XRAY), ("b.txt", base64.b64encode(LINK * 3))):
	with open(os.path.join(work, name), "wb") as f:
		f.write(data)

# links and converted texts from a full build, to feed to the others
ref = os.path.join(tmp, "hpwnr_ref" + ext)
build(ref, [])
LINKS = {}
for tag, args in (("crypt5", ["abcdef", "happ"]), ("crypt2", ["abcdef", "crypt2"]), ("v2", ["abcdef", "v2"]), ("incy", ["abcdef", "incy"])):
	rc, out, err = run(ref, args, work)
	check(rc == 0, "reference link " + tag, err)
	LINKS[tag] = out.decode().strip()
if "no_happ" in want:
	rc, out, err = run(bins["no_happ"], [LINKS["crypt5"]], work)
	check(rc == 1 and not out and err == nib("crypt5"), "encrypted link without Happ is reported as unavailable", (rc, err))
rc, out, err = run(ref, ["https://example.com/sub?a=b", "happ"], work)
check(rc == 0 and out.startswith(b"happ://crypt5/"), "reference encrypted address", err)
ENCURL = out.decode().strip()
CONV = {"b64": base64.b64encode(LINK) + b"\n"}
for w in ("uri", "sb", "mh"):
	rc, out, err = run(ref, ["x.json", w, "stdout"], work)
	check(rc == 0 and out, "reference " + w, err)
	CONV[w] = out

for name in want:
	flags, have = variants[name]
	b = bins[name]
	w = lambda p: p in have
	format_available = lambda cli_word: has_format(have, cli_word)
	rc, out, err = run(b, ["-h"], work)
	h = out.decode() + err
	version = open(os.path.join(ROOT, "src", "core", "version.h"), encoding="utf-8").read().split('"')[1]
	for alias in ("v", "version"):
		vrc, vout, verr = run(b, [alias], work)
		check(vrc == 0 and vout == (version + "\n").encode() and verr == "", name + ": version output")
	if name == "no_help":
		check(rc == 0 and out == b"help text is not included in this build\n" and err == "", name + ": neutral help notice", (rc, out, err))
		for alias in ("h", "help"):
			hrc, hout, herr = run(b, [alias], work)
			check(hrc == 0 and hout == out and herr == "", name + ": help alias " + alias)
		nrc, nout, nerr = run(b, [], work)
		check(nrc == 0 and b"Use -h for help" not in nout + nerr.encode(), name + ": no unavailable help hint")
	else:
		for sect, cap in (("── Fetch", "fetch"), ("── Bridge", "bridge"), ("── Convert", "convert")):
			check((sect in h) == w(cap), name + ": help section " + sect)
		check(("── Decrypt" in h) == any(w(c) for c in ("happ", "v2", "incy")), name + ": help decryption section")
		check(("Left out of this build" in h) == (name != "full"), name + ": omitted-feature list", h[:300])
		examples = [line for line in h.splitlines() if line.startswith("  hpwnr ")]
		for word in FORMAT_COMPONENTS:
			check(not any(word in line.split() for line in examples) or format_available(word), name + ": help examples need " + word)

	# words of parts that are not there stop the command with one error each
	for words, errs, cap in ((["key03"], ["key03"], "keynn"), (["decrypt"], ["decrypt"], "keynn"),
								(["fetch"], ["fetch"], "fetch"), (["hwid", "1"], ["hwid"], "fetch"), (["ua", "x"], ["ua"], "fetch"),
								(["header", "X-A", "b"], ["header"], "fetch"), (["incy"], ["incy"], "incy"),
								(["incy", "name", "N"], ["incy", "name"], "incy"), (["v2"], ["v2"], "v2"),
								(["crypt2"], ["crypt2"], "crypt14"), (["crypt4"], ["crypt4"], "crypt14"), (["crypt5old"], ["crypt5old"], "crypt5"),
								(["b64"], ["b64"], FORMAT_COMPONENTS["b64"]), (["uri"], ["uri"], FORMAT_COMPONENTS["uri"]),
								(["sb"], ["sb"], FORMAT_COMPONENTS["sb"]), (["mh"], ["mh"], FORMAT_COMPONENTS["mh"]),
								(["bridgelink"], ["bridgelink"], "bridge"), (["full"], ["full"], "fetch")):
		rc, out, err = run(b, ["abcdef"] + words, work)
		available = format_available(words[0]) if words[0] in FORMAT_COMPONENTS else w(cap)
		if available:
			check(not any("'%s' is not included in this build" % e in err for e in errs), name + ": " + " ".join(words) + " is known", err)
		else:
			check(rc == 1 and out == b"" and err == nib(*errs), name + ": " + " ".join(words) + " is not in this build", (rc, err))
	if name == "no_singbox":
		rc, out, err = run(b, ["hello", "sb"], work)
		check(rc == 1 and err == nib("sb"), name + ": unavailable notice has no error prefix", err)
	rc, out, err = run(b, ["abcdef", "server"], work)
	if w("bridge"):
		check(err.startswith("warning: 'server' works only as the first argument, ignored\n"), name + ": server not first", err)
	else:
		check(rc == 1 and err == nib("server"), name + ": server is not in this build", err)

	# bridgelink: the address for an app, nothing is fetched (port 1 refuses connections)
	if w("bridge"):
		U = "https%3A%2F%2Fexample.com%2Fsub"
		P = "http://127.0.0.1:8166/url="
		for args, want_out, want_err in (
				(["https://example.com/sub", "bridgelink"], P + U, ""),
				(["http://127.0.0.1:1/sub", "bridgelink"], P + "http%3A%2F%2F127.0.0.1%3A1%2Fsub", ""),
				(["https://example.com/sub", "hwid", "123", "bridgelink"], P + U + "&hwid=123", ""),
				(["https://example.com/sub", "ua", "happ", "bridgelink"], P + U + "&ua=Happ%2F4.13.0", ""),
				(["https://example.com/sub", "ua", "a b", "bridgelink"], P + U + "&ua=a%20b", ""),
				(["https://example.com/sub", "header", "X-A", "b", "bridgelink"], P + U + "&h=X-A%3Ab", ""),
				(["https://example.com/sub", "header", "device", "Pixel 5", "header", "X-B", "c", "bridgelink"], P + U + "&h=device%3APixel%205&h=X-B%3Ac", ""),
				(["https://example.com/sub", "bridgelink", "8080"], "http://127.0.0.1:8080/url=" + U, ""),
				(["bridgelink", "1", "https://example.com/sub"], "http://127.0.0.1:1/url=" + U, ""),
				(["https://example.com/sub", "bridgelink", "70000"], None, "error: '70000' is not a port (use a number from 1 to 65535)\n"),
				(["https://example.com/sub", "bridgelink", "0"], None, "error: '0' is not a port (use a number from 1 to 65535)\n"),
				(["abcdef", "bridgelink"], None, "error: a bridge link needs an http(s) address or a link that holds one\n"),
				(["bridgelink"], None, "error: no URL or encrypted link provided\n")):
			rc, out, err = run(b, args, work)
			check(out == (want_out + "\n").encode() and err == want_err and rc == (0 if want_out else 1) if want_out else
					rc == 1 and out == b"" and err == want_err, name + ": bridgelink " + " ".join(args), (rc, out, err))
		if w("crypt5"):
			rc, out, err = run(b, [ENCURL, "hwid", "7", "bridgelink"], work)
			check(rc == 0 and out == (P + U + "%3Fa%3Db&hwid=7\n").encode() and err == "", name + ": bridgelink of an encrypted link", (rc, out, err))
		for words, f in ((["uri"], "uri"), (["sb"], "sb"), (["mh"], "mh"), (["uri", "sb"], "sb_uri")):
			if all(format_available(x) for x in words):
				rc, out, err = run(b, ["https://example.com/sub"] + words + ["bridgelink"], work)
				check(rc == 0 and out == (P + U + "&f=" + f + "\n").encode() and err == "", name + ": bridgelink " + f, (rc, out, err))
		rc, out, err = run(b, ["https://example.com/sub", "full", "bridgelink"], work)
		check(rc == 0 and out == (P + U + "\n").encode() and err == "warning: 'full' has no effect with 'bridgelink', ignored\n", name + ": bridgelink full", (rc, out, err))
		if format_available("b64"):
			rc, out, err = run(b, ["https://example.com/sub", "b64", "bridgelink"], work)
			check(rc == 0 and out == (P + U + "&f=b64\n").encode() and err == "", name + ": bridgelink b64", (rc, out, err))
			for words, f in ((["sb", "b64"], "sb_b64"), (["b64", "uri"], "uri_b64"),
								(["mh", "b64"], "mh_b64"), (["uri", "sb", "b64"], "sb_uri_b64")):
				if all(format_available(x) for x in words):
					rc, out, err = run(b, ["https://example.com/sub"] + words + ["bridgelink"], work)
					check(rc == 0 and out == (P + U + "&f=" + f + "\n").encode() and err == "", name + ": bridgelink " + f, (rc, out, err))
		if w("keynn"):
			rc, out, err = run(b, ["https://example.com/sub", "key03", "bridgelink"], work)
			check(rc == 0 and out == (P + U + "\n").encode() and err == "warning: 'key03' has no effect with 'bridgelink', ignored\n", name + ": bridgelink key03", (rc, out, err))
		if w("incy"):
			rc, out, err = run(b, ["https://example.com/sub", "incy", "bridgelink"], work)
			check(rc == 0 and out == (P + U + "\n").encode() and err == "warning: 'incy' has no effect with 'bridgelink', ignored\n", name + ": bridgelink after incy", (rc, out, err))

	# encrypting text: the newest key this build has, or the error
	rc, out, err = run(b, ["abcdef"], work)
	check(rc == 1 and not out and "no operation specified" in err, name + ": no implicit encryption", (rc, err))
	rc, out, err = run(b, ["abcdef", "happ"], work)
	if w("crypt5"):
		check(rc == 0 and out.startswith(b"happ://crypt5/"), name + ": default is crypt5", (rc, err))
	elif w("crypt14"):
		check(rc == 0 and out.startswith(b"happ://crypt4/"), name + ": default is crypt4 without crypt5", (rc, err))
	else:
		check(rc == 1 and err == nib("happ"), name + ": default needs happ", err)
	if w("v2"):
		rc, out, err = run(b, ["abcdef", "v2", "crypt4"], work)
		check(rc == 0 and out.startswith(b"v2raytun://"), name + ": v2 crypt4 stays", (rc, err))
	if w("crypt14"):
		rc, out, err = run(b, ["abcdef", "crypt3"], work)
		check(rc == 0 and out.startswith(b"happ://crypt3/"), name + ": crypt3", err)

	# links of every kind: opened when the part is there, named when it is not
	for tag, cap, text in (("crypt5", "crypt5", "abcdef"), ("crypt2", "crypt14", "abcdef"), ("v2", "v2", "abcdef"), ("incy", "incy", "abcdef")):
		rc, out, err = run(b, [LINKS[tag]], work)
		if w(cap):
			check(rc == 0 and out == (text + "\n").encode(), name + ": opens " + tag, (rc, out, err))
		else:
			check(rc == 1 and out == b"" and err == nib("v2raytun" if tag == "v2" else "crypt1-4" if cap == "crypt14" and w("happ") else "happ" if cap == "crypt14" else cap), name + ": " + tag + " link is not in this build", (rc, err))
	if w("happ") and w("v2") and w("incy"):
		rc, out, err = run(b, ["incy://add/" + base64.b64encode(b"https://example.com/sub").decode()], work)
		check(rc == 0 and out == b"https://example.com/sub\n", name + ": wrapped links open in every build", (rc, out, err))

	# converters
	for word in FORMAT_COMPONENTS:
		f = "f.txt" if word == "b64" else "x.json"
		rc, out, err = run(b, [f, word, "stdout"], work)
		if format_available(word):
			check(rc == 0 and out == CONV[word], name + ": " + word, (rc, err))
		else:
			check(rc == 1 and out == b"" and err == nib(word), name + ": " + word + " is not in this build", err)
	if format_available("b64"):
		for words in (["uri", "b64"], ["b64", "sb"], ["mh", "b64"]):
			if all(format_available(x) for x in words):
				plain = [x for x in words if x != "b64"][0]
				rc, out, err = run(b, ["x.json"] + words + ["stdout"], work)
				# YAML's final newline belongs to the encoded document; JSON/links are
				# trimmed by the converter, with only the CLI adding their printed newline.
				payload = CONV[plain] if plain == "mh" else CONV[plain].rstrip(b"\n")
				check(rc == 0 and out == base64.b64encode(payload) + b"\n",
						name + ": " + " ".join(words), (rc, out[:40], err))
	if format_available("uri") and format_available("sb"):
		rc, out, err = run(b, ["x.json", "sb", "uri", "stdout"], work)
		check(rc == 0 and out.startswith(b"trojan://"), name + ": sb and uri together", (rc, err))
	if format_available("uri") and format_available("mh"):
		rc, out, err = run(b, ["x.json", "mh", "uri", "stdout"], work)
		check(rc == 0 and out.startswith(b"trojan://"), name + ": mh and uri together", (rc, err))

	# keyNN: encrypt a file, open it again
	if w("keynn"):
		rc, out, err = run(b, ["f.txt", "key03"], work)
		check(rc == 0 and err == "saved to: f_key03.txt\n", name + ": file and key", err)
		os.remove(os.path.join(work, "f.txt"))
		rc, out, err = run(b, ["f_key03.txt", "decrypt"], work)
		check(rc == 0 and err == "decrypted with: key03\nsaved to: f.txt\n", name + ": decrypt back", err)
		with open(os.path.join(work, "f.txt"), "rb") as f:
			check(f.read() == LINK, name + ": round trip")
		rc, out, err = run(b, ["f_key03.txt", "key03", "decrypt"], work)
		check(rc == 0 and err == "saved to: f.txt\n", name + ": decrypt with the key named says nothing about it", err)
		rc, out, err = run(b, ["f_key03.txt", "key04", "decrypt"], work)
		check(rc == 1 and err == "error: could not decrypt with key04\n", name + ": a wrong key is the only one tried", err)
		os.remove(os.path.join(work, "f_key03.txt"))
	# a link with a key is fetched, and without fetch the key has no effect
	if w("keynn") and not w("fetch"):
		rc, out, err = run(b, ["https://example.com/sub", "key03"], work)
		check("'key03' has no effect" in err, name + ": link and key without fetch", err)

	# h and v work only on their own, in every build
	rc, out, err = run(b, ["abcdef", "-v"], work)
	check(err.startswith("warning: '-v' works only on its own, ignored\n"), name + ": -v not alone", err)

# Run each converter's suite on full, reduced and independent builds; the small
# convert preset checks fail-closed behavior when certificate parsing is absent.
conv_variants = [n for n in ("full", "no_net", "only_convert", "no_singbox", "no_mihomo", "only_singbox", "only_mihomo") if n in want]
conv_tests = [("sbtest", "sing-box"), ("convtest", "uri"), ("mhtest", "mihomo")]
suite_jobs = []
for name in conv_variants:
	_, have = variants[name]
	for t, need in conv_tests:
		if need not in have:
			continue
		# convtest also covers the YAML emitter and optional sing-box diagnostics.
		if t == "convtest" and ("mihomo" not in have or "sing-box" not in have):
			continue
		out_bin = os.path.join(tmp, "%s_%s%s" % (t, name, ext))
		suite_jobs.append((name, t, out_bin))


def build_suite(job):
	name, t, out_bin = job
	build(out_bin, variants[name][0] + ["-Dmain=hpwnr_main"],
			env=dict(os.environ, EXTRA_SRC="tests/" + t + ".c"))


# Independent binaries; do not serialize nine complete compiler invocations.
with ThreadPoolExecutor(max_workers=4) as ex:
	list(ex.map(build_suite, suite_jobs))
for name, t, out_bin in suite_jobs:
	rc, so, se = run(out_bin, [], work)
	check(rc == 0, "%s/%s passes its behavioral assertions" % (name, t), (rc, so.decode(), se))

# Parse public output independently in representative builds. Equality with a
# full build alone cannot catch a shared bug in both binaries.
for name in ("full", "no_net", "only_convert"):
	if name in bins:
		r = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "formats.py"), bins[name]],
			capture_output=True, text=True, timeout=120)
		check(r.returncode == 0, name + ": independently parsed converter output", r.stdout + r.stderr)

check.finish()
