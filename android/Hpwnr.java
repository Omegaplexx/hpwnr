package io.github.omegaplexx.hpwnr;

import java.nio.charset.StandardCharsets;

/** hpwnr as a library: the same commands as the program. */
public final class Hpwnr {
	static {
		System.loadLibrary("hpwnr");
	}

	public static final int INFO = 0, WARNING = 1, ERROR = 2, KEY = 3, SAVED = 4, NAME = 5, UNAVAILABLE = 6;

	public static final class Message {
		public final int kind;
		/** a sentence, key (KEY), path (SAVED), link name (NAME), or neutral unavailable-feature notice (UNAVAILABLE) */
		public final String text;

		Message(int kind, String text) {
			this.kind = kind;
			this.text = text;
		}
	}

	public static final class Result {
		/** 0 is success */
		public final int code;
		public final byte[] out;
		public final String err;
		public final Message[] messages;

		Result(int code, byte[] out, String err, Message[] messages) {
			this.code = code;
			this.out = out;
			this.err = err;
			this.messages = messages;
		}

		public String outText() {
			return new String(out, StandardCharsets.UTF_8);
		}
	}

	/** Null keeps the environment variable, "" means none, a time of 0 keeps the default. */
	public static final class Settings {
		/** replaces HTTPS_PROXY: http://host:port or socks5://host:port */
		public String proxy;
		/** replaces NO_PROXY */
		public String noProxy;
		/** replaces SSL_CERT_FILE: a PEM file with more trusted certificates */
		public String caFile;
		public int connectMs, readMs, totalMs;
	}

	/** Gets each request the bridge has answered. Called in a thread of the bridge, one request at a time: return soon. Exceptions are ignored. */
	public interface BridgeListener {
		/** url is the link asked for (or the request path), status what the client got, text the console line after "->", ms the time taken */
		void onRequest(String url, int status, String text, int ms);
	}

	/** Ends the call it is given to. One Cancel per call; close it after the call. */
	public static final class Cancel implements AutoCloseable {
		private long handle = newCancel0();

		public synchronized void cancel() {
			if (handle != 0) cancel0(handle);
		}

		@Override
		public synchronized void close() {
			if (handle != 0) freeCancel0(handle);
			handle = 0;
		}
	}

	private Hpwnr() {}

	public static native String version();

	/** Runs a command like the program. Arguments without the program name, stdin may be null. Blocks: call it off the main thread. */
	public static Result run(String[] args, byte[] stdin, Settings settings, Cancel cancel) {
		Settings s = settings != null ? settings : new Settings();
		byte[][] a = new byte[args.length][];
		for (int i = 0; i < args.length; i++) a[i] = utf8(args[i]);
		long h;
		if (cancel == null) h = 0;
		else synchronized (cancel) { h = cancel.handle; }
		return unpack(run0(a, stdin, utf8(s.proxy), utf8(s.noProxy), utf8(s.caFile), s.connectMs, s.readMs, s.totalMs, h));
	}

	/** Starts the bridge in the background and returns its port (0 chooses a free one). Throws with the reason on failure. */
	public static int bridgeStart(int port, boolean lan, Settings settings) {
		return bridgeStart(port, lan, settings, null);
	}

	/** Like bridgeStart, and listener (may be null) is told about every request until bridgeStop returns. */
	public static synchronized int bridgeStart(int port, boolean lan, Settings settings, BridgeListener listener) {
		Settings s = settings != null ? settings : new Settings();
		Object[] r = bridgeStart0(port, lan, utf8(s.proxy), utf8(s.noProxy), utf8(s.caFile), s.connectMs, s.readMs, listener);
		int p = ((int[]) r[0])[0];
		if (p == 0) throw new IllegalStateException(unpack(r).err.trim());
		return p;
	}

	/** Stops the bridge; the listener is not called after this returns. Do not call it from the listener. */
	public static synchronized void bridgeStop() {
		bridgeStop0();
	}

	/** the native code calls this in a thread of the bridge */
	private static void dispatch(BridgeListener l, byte[] url, int status, byte[] text, int ms) {
		l.onRequest(new String(url, StandardCharsets.UTF_8), status, new String(text, StandardCharsets.UTF_8), ms);
	}

	private static byte[] utf8(String s) {
		return s == null ? null : s.getBytes(StandardCharsets.UTF_8);
	}

	private static Result unpack(Object[] r) {
		int[] kinds = (int[]) r[3];
		byte[][] texts = (byte[][]) r[4];
		Message[] m = new Message[kinds.length];
		for (int i = 0; i < m.length; i++) m[i] = new Message(kinds[i], new String(texts[i], StandardCharsets.UTF_8));
		return new Result(((int[]) r[0])[0], (byte[]) r[1], new String((byte[]) r[2], StandardCharsets.UTF_8), m);
	}

	private static native Object[] run0(byte[][] args, byte[] stdin, byte[] proxy, byte[] noProxy, byte[] caFile,
										int connectMs, int readMs, int totalMs, long cancel);

	private static native Object[] bridgeStart0(int port, boolean lan, byte[] proxy, byte[] noProxy, byte[] caFile,
												int connectMs, int readMs, BridgeListener listener);

	private static native void bridgeStop0();

	private static native long newCancel0();

	private static native void cancel0(long handle);

	private static native void freeCancel0(long handle);
}
