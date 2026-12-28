import sys, re, base64, subprocess
# usage: genroots.py out.h pem-file    (the names in the comments need openssl in PATH)
out, pem = sys.argv[1], sys.argv[2]
blocks = re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', open(pem).read(), re.S)


def name(b64):
	try:
		r = subprocess.run(["openssl", "x509", "-inform", "der", "-noout", "-subject", "-nameopt", "RFC2253"],
							input=base64.b64decode(b64), capture_output=True, check=True)
		s = r.stdout.decode().strip().split("subject=", 1)[1]
		f = {k: v for k, v in re.findall(r'(?:^|,)(CN|OU|O)=([^,]+)', s)}
		n = f["OU"] if f.get("CN") == f.get("O") and "OU" in f else f.get("CN") or f.get("OU") or f.get("O") or s
		return n.replace("*/", "")
	except (OSError, subprocess.CalledProcessError, IndexError):
		return None


with open(out, 'w') as f:
	f.write("/* Root certificates (DER, base64), made by scripts/genroots.py */\nstatic const char *const root_b64[] = {\n")
	for b in blocks:
		b = "".join(b.split())
		n = name(b)
		if n:
			f.write("    /* %s */\n" % n)
		f.write('    "%s",\n' % b)
	f.write("};\n")
print(len(blocks), 'roots')
