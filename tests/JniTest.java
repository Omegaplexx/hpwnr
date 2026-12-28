/* The Java side of the library on a desktop JVM: see tests/README.md */
import io.github.omegaplexx.hpwnr.Hpwnr;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public class JniTest {
	static int checks, fails;

	static void ok(boolean c, String what) {
		checks++;
		if (!c) {
			fails++;
			System.out.println("FAIL " + what);
		}
	}

	static boolean has(Hpwnr.Result r, int kind, String text) {
		for (Hpwnr.Message m : r.messages) if (m.kind == kind && m.text.equals(text)) return true;
		return false;
	}

	static void awaitEvents(java.util.List<String> events, int count) throws InterruptedException {
		long deadline = System.nanoTime() + 5_000_000_000L;
		while (events.size() < count && System.nanoTime() < deadline) Thread.sleep(10);
	}

	static String get(int port, String path) throws Exception {
		HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:" + port + path).openConnection();
		c.setConnectTimeout(5000);
		c.setReadTimeout(5000);
		try {
			try (InputStream in = c.getResponseCode() < 400 ? c.getInputStream() : c.getErrorStream()) {
				ByteArrayOutputStream body = new ByteArrayOutputStream();
				byte[] buf = new byte[1024];
				int n;
				while ((n = in.read(buf)) != -1) body.write(buf, 0, n);
				return c.getResponseCode() + " " + new String(body.toByteArray(), StandardCharsets.UTF_8);
			}
		} finally {
			c.disconnect();
		}
	}

	public static void main(String[] a) throws Exception {
		Hpwnr.Result version = Hpwnr.run(new String[] {"version"}, null, null, null);
		ok(version.code == 0 && !Hpwnr.version().isEmpty() && version.outText().trim().equals(Hpwnr.version()), "JNI and CLI expose the same version");

		Hpwnr.Result enc = Hpwnr.run(new String[] {"https://example.com/sub", "crypt4"}, null, null, null);
		String link = enc.outText().trim();
		ok(enc.code == 0 && link.startsWith("happ://crypt4/"), "encrypt");
		Hpwnr.Result dec = Hpwnr.run(new String[] {link}, null, null, null);
		ok(dec.code == 0 && dec.outText().equals("https://example.com/sub\n"), "decrypt");

		Hpwnr.Result w = Hpwnr.run(new String[] {"hello", "key3", "happ"}, null, null, null);
		ok(w.code == 0 && w.messages.length == 1 && w.messages[0].kind == Hpwnr.WARNING
			&& w.messages[0].text.contains("key3"), "warning identifies the ignored argument");
		Hpwnr.Result bad = Hpwnr.run(new String[] {"b64"}, null, null, null);
		ok(bad.code == 1 && has(bad, Hpwnr.ERROR, "no text provided"), "error");

		String text = "Привет, мир 😀";
		Hpwnr.Result b = Hpwnr.run(new String[] {"b64"}, text.getBytes(StandardCharsets.UTF_8), null, null);
		ok(b.code == 0 && new String(java.util.Base64.getDecoder().decode(b.outText().trim()), StandardCharsets.UTF_8).equals(text), "stdin and stdout keep UTF-8");
		Hpwnr.Result named = Hpwnr.run(new String[] {"https://example.com/sub", "incy", "name", "Моя подписка"}, null, null, null);
		Hpwnr.Result back = Hpwnr.run(new String[] {named.outText().trim()}, null, null, null);
		ok(back.code == 0 && has(back, Hpwnr.NAME, "Моя подписка"), "non-ASCII argument and message");

		Hpwnr.Settings s = new Hpwnr.Settings();
		s.caFile = "/nonexistent/ca.pem";
		try (ServerSocket srv = new ServerSocket(0, 5, java.net.InetAddress.getLoopbackAddress())) {
			srv.setSoTimeout(5000);
			Thread t = new Thread(() -> {
				try (java.net.Socket peer = srv.accept()) {
					peer.setSoTimeout(5000);
					peer.getInputStream().read(new byte[100]);
				} catch (Exception e) { }
			});
			t.start();
			Hpwnr.Result r = Hpwnr.run(new String[] {"fetch", "https://127.0.0.1:" + srv.getLocalPort() + "/"}, null, s, null);
			ok(r.code == 1 && r.err.contains("could not read the file"), "settings reach the library");
			t.join(3000);
		}

		try (ServerSocket srv = new ServerSocket(0, 5, java.net.InetAddress.getLoopbackAddress());
				Hpwnr.Cancel c = new Hpwnr.Cancel()) {
			srv.setSoTimeout(5000);
			Thread t = new Thread(() -> {
				try (java.net.Socket peer = srv.accept()) {
					peer.setSoTimeout(5000);
					byte[] buf = new byte[1024];
					while (peer.getInputStream().read(buf) != -1) { /* stay open until cancellation closes the request */ }
				} catch (Exception e) { }
			});
			t.start();
			new Thread(() -> {
				try { Thread.sleep(300); } catch (InterruptedException e) { }
				c.cancel();
			}).start();
			long t0 = System.nanoTime();
			Hpwnr.Result r = Hpwnr.run(new String[] {"fetch", "http://127.0.0.1:" + srv.getLocalPort() + "/"}, null, null, c);
			ok(r.code == 1 && r.err.contains("cancelled") && System.nanoTime() - t0 < 3_000_000_000L, "cancel");
			t.join(3000);
		}

		java.util.List<String> seen = java.util.Collections.synchronizedList(new java.util.ArrayList<String>());
		int port = Hpwnr.bridgeStart(0, false, null, (u, code, t, ms) -> seen.add(u + "|" + code + "|" + t + "|" + (ms >= 0)));
		ok(port > 0, "bridge starts");
		ok(get(port, "/").startsWith("400 "), "bridge answers");
		awaitEvents(seen, 1);
		ok(seen.size() == 1 && seen.get(0).startsWith("/|400|") && seen.get(0).endsWith("|true"), "the listener gets URL, status and nonnegative duration: " + seen);
		boolean badUrl = get(port, "/url=ftp%3A%2F%2Fx%C3%A9").startsWith("400 ");
		awaitEvents(seen, 2);
		ok(badUrl && seen.size() == 2 && seen.get(1).startsWith("ftp://x\u00e9|400|"), "the listener gets UTF-8: " + seen);
		try {
			Hpwnr.bridgeStart(0, false, null);
			ok(false, "a second bridge is refused");
		} catch (IllegalStateException e) {
			ok(e.getMessage().contains("already running"), "a second bridge is refused");
		}
		Hpwnr.bridgeStop();
		int n = seen.size();
		port = Hpwnr.bridgeStart(0, false, null, (u, code, t, ms) -> { throw new RuntimeException("ignored"); });
		ok(get(port, "/").startsWith("400 "), "an exception of the listener is ignored");
		Hpwnr.bridgeStop();
		port = Hpwnr.bridgeStart(0, false, null);
		ok(get(port, "/").startsWith("400 ") && seen.size() == n, "no listener, no calls");
		Hpwnr.bridgeStop();
		try {
			get(port, "/");
			ok(false, "nothing listens after stop");
		} catch (java.net.ConnectException e) {
			ok(true, "nothing listens after stop");
		}

		boolean repeated = true;
		for (int i = 0; i < 2000; i++) {
			Hpwnr.Result result = Hpwnr.run(new String[] {"b64"}, text.getBytes(StandardCharsets.UTF_8), null, null);
			if (result.code != 0 || !new String(java.util.Base64.getDecoder().decode(result.outText().trim()), StandardCharsets.UTF_8).equals(text)) {
				repeated = false;
				break;
			}
		}
		ok(repeated, "repeated JNI calls preserve status and data (stress smoke, not a leak check)");
		System.out.println("JniTest: " + checks + " checks, " + fails + " failures");
		System.exit(fails == 0 ? 0 : 1);
	}
}
