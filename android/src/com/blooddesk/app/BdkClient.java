package com.blooddesk.app;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Ultra-lightweight native BDK1 + RFC 6455 WebSocket (ws:// and TLS 1.3 wss://) client for BloodDesk.
 * Zero external libraries:
 * - Dedicated background TX queue thread (zero NetworkOnMainThreadException + mouse-move coalescing)
 * - TCP_NODELAY socket + SNI TLS 1.3 + native C zlib Inflater + tile-granular dirty blitting
 * - Full Unicode key injection, live 4G/HD/RAW quality switching, and bidirectional clipboard sync
 */
public final class BdkClient {
    public static final int KIND_AUTH_CHALLENGE = 3;
    public static final int KIND_AUTH_PROOF = 4;
    public static final int KIND_AUTH_OK = 5;
    public static final int KIND_AUTH_REJECT = 6;
    public static final int KIND_KEYFRAME = 10;
    public static final int KIND_TILE_DELTA = 11;
    public static final int KIND_JPEG_FRAME = 12;
    public static final int KIND_FRAME_ACK = 13;
    public static final int KIND_H264_FRAME = 14;
    public static final int KIND_ENCRYPTED_FRAME = 15;
    public static final int KIND_MONITOR_INFO = 16;
    public static final int KIND_AUDIO_FRAME = 17;
    public static final int KIND_UDP_INFO = 18;
    public static final int KIND_MOUSE_MOVE = 20;
    public static final int KIND_MOUSE_BUTTON = 21;
    public static final int KIND_MOUSE_WHEEL = 22;
    public static final int KIND_KEY_EVENT = 23;
    public static final int KIND_CLIPBOARD = 24;
    public static final int KIND_CLIPBOARD_REQ = 25;
    public static final int KIND_CLIPBOARD_IMAGE = 39;

    /** Persistence hook for TLS SHA-256 TOFU pins on private LAN / Tailscale IP literals. */
    public interface PinStore {
        String get(String hostPortKey);
        void put(String hostPortKey, String sha256Hex);
    }

    private static volatile PinStore pinStore = new PinStore() {
        private final java.util.Map<String, String> mem = new java.util.HashMap<>();
        @Override public synchronized String get(String k) { return mem.get(k); }
        @Override public synchronized void put(String k, String fp) { mem.put(k, fp); }
    };

    public static void setPinStore(PinStore store) {
        if (store != null) pinStore = store;
    }

    public static String verifyOrSaveTofuPin(String host, int port, byte[] leafDer)
            throws java.security.cert.CertificateException {
        if (leafDer == null || leafDer.length == 0) {
            throw new java.security.cert.CertificateException("Empty server certificate");
        }
        String fp;
        try {
            fp = BdkCrypto.toHex(BdkCrypto.sha256(leafDer));
        } catch (Exception e) {
            throw new java.security.cert.CertificateException("SHA-256 unavailable", e);
        }
        String h = stripBrackets(host).toLowerCase(java.util.Locale.US);
        int pct = h.indexOf('%');
        if (pct >= 0 && h.indexOf(':') >= 0) h = h.substring(0, pct);
        if (h.indexOf(':') >= 0 && h.matches("[0-9a-f:.]+")) {
            try { h = java.net.InetAddress.getByName(h).getHostAddress().toLowerCase(java.util.Locale.US); }
            catch (Exception ignored) {}
        }
        String key = h + ":" + port;
        PinStore store = pinStore;
        String saved = store.get(key);
        if (saved == null || saved.isEmpty()) {
            store.put(key, fp);
            return fp;
        }
        byte[] savedB = saved.toLowerCase(Locale.US).getBytes(StandardCharsets.US_ASCII);
        byte[] fpB = fp.toLowerCase(Locale.US).getBytes(StandardCharsets.US_ASCII);
        if (!MessageDigest.isEqual(savedB, fpB)) {
            String oldP = saved.length() > 16 ? saved.substring(0, 16) : saved;
            String newP = fp.length() > 16 ? fp.substring(0, 16) : fp;
            throw new java.security.cert.CertificateException(
                    "TLS pin mismatch for " + key + " (saved " + oldP + "... != got " + newP
                            + "...). Clear bdk_tofu pin if the host cert was regenerated.");
        }
        return fp;
    }
    public static final int KIND_SET_QUALITY = 26;
    public static final int KIND_SWITCH_MONITOR = 27;
    public static final int KIND_SET_AUDIO = 28;
    public static final int KIND_KEY_REQ = 29;
    public static final int KIND_PING = 40;
    public static final int KIND_PONG = 41;

    public interface UdpEndpointHook {
        InetSocketAddress resolve(String host, int hostUdpPort);
    }

    public static final int QUALITY_RAW = 0;
    public static final int QUALITY_HD = 1;
    public static final int QUALITY_4G = 2;

    public static final int MAX_WS_PAYLOAD = 16 * 1024 * 1024;
    public static final int MAX_CLIPBOARD_BYTES = 1_048_544;
    private static final int MAX_HTTP_LINE = 8192;
    private static final int MAX_HTTP_HEADERS = 64;
    private static final int MAX_DATA_QUEUE = 1024;
    private static final int MAX_UNICODE_BURST = 512;
    private static final long UDP_SILENCE_TIMEOUT_NS = 2_500_000_000L;
    private static final long RX_INACTIVITY_TIMEOUT_NS = 10_000_000_000L;
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static volatile SSLSocketFactory selfSignedSslFactory;

    private static final class TxItem {
        final int opcode;
        final int kind;
        final int flags;
        final byte[] payload;
        final boolean forceTcp;
        TxItem(int opcode, int kind, int flags, byte[] payload, boolean forceTcp) {
            this.opcode = opcode;
            this.kind = kind;
            this.flags = flags;
            this.payload = payload;
            this.forceTcp = forceTcp;
        }
        TxItem(int opcode, int kind, int flags, byte[] payload) {
            this(opcode, kind, flags, payload, false);
        }
        TxItem(int opcode, int kind, byte[] payload) {
            this(opcode, kind, 0, payload, false);
        }
    }

    public interface TileSink {
        void onResize(int width, int height);
        void onTile(int x0, int y0, int tw, int th, int[] argbBuf);
        void onJpegRect(int x, int y, int w, int h, byte[] data, int off, int len);
        void onH264Frame(int w, int h, boolean isKey, byte[] data, int off, int len);
        void onFrameComplete(int width, int height, int dirtyTiles, int decodeUs, int wireBytes);
        default void runTileBatch(Runnable decode) { decode.run(); }
    }

    public interface Listener extends TileSink {
        void onAuthOk();
        void onAuthReject(String reason);
        void onStats(int fps, int kbps, int rttMs, int lastDirty, int lastDecodeUs);
        void onClipboardReceived(String text);
        void onDisconnected(String reason);
        default void onMonitorInfo(int count, int active) {}
        default void onAudioPcm(short[] samples, int count, int sampleRateHz) {}
        default void onAudioUnavailable() {}
    }

    private static final int[] IMA_STEP = {
        7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,
        130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,
        1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,
        5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,
        27086,29794,32767
    };
    private static final int[] IMA_IDX = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };

    private final Listener listener;
    private final SecureRandom rng = new SecureRandom();
    private final Inflater inflater = new Inflater(true); // raw deflate (RFC 1951)
    private final byte[] tileRawBuf = new byte[64 * 64 * 4];
    private final int[] tileArgbBuf = new int[64 * 64];
    private final short[] audioPcmBuf = new short[4096];
    private final Object txLock = new Object();
    private final ArrayDeque<TxItem> txCtrlQueue = new ArrayDeque<>();
    private final ArrayDeque<TxItem> txDataQueue = new ArrayDeque<>();
    // Pooled CSPRNG mask entropy + reusable TX frame buffer (eliminates 180+ SecureRandom/GC allocs/sec on Android).
    private final byte[] txMaskPool = new byte[4096];
    private int txMaskPos = 4096;
    private byte[] txWsBuf = new byte[2048];
    private byte[] rxScratch = new byte[65536];
    private final byte[] rxMask = new byte[4];
    private static final byte[] EMPTY_BYTES = new byte[0];
    private static final int RX_SHRINK_THRESHOLD = 2 * 1024 * 1024;

    public static final class UploadResult {
        public final long bytes;
        public final long elapsedMs;
        public UploadResult(long bytes, long elapsedMs) {
            this.bytes = bytes;
            this.elapsedMs = elapsedMs;
        }
    }

    private volatile boolean running;
    private volatile boolean userDisconnected;
    private volatile String connHost = "";
    private volatile int connPort = 21118;
    private volatile boolean connTls = false;
    private volatile String httpToken = "";
    private Socket socket;
    private volatile OutputStream out;
    private Thread rxThread;
    private Thread txThread;
    private int seq = 1;
    private int fbW;
    private int fbH;
    private volatile int lastRttMs;
    private final AtomicReference<TxItem> pendingMove = new AtomicReference<>(null);
    private volatile BdkCrypto.AesGcmSession e2eeSession;
    private BdkCrypto.AesGcmSession pendingE2eePin;
    private BdkCrypto.AesGcmSession pendingE2eePass;
    private byte[] lastChallengeNonce;
    private byte[] lastHostX25519Pk;
    private String lastChallengeSalt = "";
    private volatile boolean disableUdp;
    private volatile UdpEndpointHook udpEndpointHook;
    private volatile DatagramSocket udpSocket;
    private volatile InetSocketAddress udpTarget;
    private volatile int udpTokenVal;
    private Thread udpThread;
    private volatile boolean udpActive;
    private final AtomicInteger udpFramesStat = new AtomicInteger(0);
    private final AtomicLong udpBytesStat = new AtomicLong(0);
    private final AtomicInteger fecRecoveredFrames = new AtomicInteger(0);
    private final AtomicLong udpShardsRecv = new AtomicLong(0);
    private final AtomicLong udpShardsExpected = new AtomicLong(0);

    public void setDisableUdp(boolean disable) { this.disableUdp = disable; }
    public void setUdpEndpointHook(UdpEndpointHook hook) { this.udpEndpointHook = hook; }
    public boolean isUdpActive() { return udpActive; }
    public int getFecRecoveredFrames() { return fecRecoveredFrames.get(); }
    public long getUdpShardsReceived() { return udpShardsRecv.get(); }
    public long getUdpShardsExpected() { return udpShardsExpected.get(); }

    public BdkClient(Listener listener) {
        this.listener = listener;
    }

    public boolean isConnected() {
        return running && socket != null && !socket.isClosed();
    }

    public int getWidth() {
        return fbW;
    }

    public int getHeight() {
        return fbH;
    }

    public void connect(final String host, final int port, final String pin) {
        connect(host, port, pin, port == 443);
    }

    public void connect(final String host, final int port, final String pin, final boolean tls) {
        if (running && out != null) {
            submitPin(pin);
            return;
        }
        userDisconnected = false;
        running = true;
        clearTxQueues();
        rxThread = new Thread(() -> runLoop(host, port, pin, tls), "blooddesk-rx");
        rxThread.setPriority(Thread.MAX_PRIORITY);
        rxThread.start();
    }

    public boolean isE2eeActive() {
        return e2eeSession != null;
    }

    public String getHttpToken() {
        return httpToken;
    }

    public String getConnHost() {
        return connHost;
    }

    public int getConnPort() {
        return connPort;
    }

    public boolean isConnTls() {
        return connTls;
    }

    /**
     * Streams a file or photo directly to the PC's BloodHTTP endpoint (`POST /api/upload`),
     * using fixed-length 256 KB chunked streaming (zero OOM on multi-GB files, works over LAN http:// and 4G https://).
     */
    public UploadResult uploadFileHttp(InputStream src, String filename, long contentLength) throws IOException {
        String host = connHost;
        int port = connPort;
        boolean tls = connTls;
        String tok = httpToken;
        if (host == null || host.isEmpty() || tok == null || tok.isEmpty()) {
            throw new IOException("No active BloodHTTP session token");
        }
        String cleanName = (filename == null || filename.trim().isEmpty()) ? "upload.bin" : filename.trim();
        cleanName = cleanName.replace('/', '_').replace('\\', '_');
        String encName = URLEncoder.encode(cleanName, "UTF-8").replace("+", "%20");
        String bareHost = stripBrackets(host);
        String urlHost = formatHostForUrl(host);
        String hostPort = ((tls && port == 443) || (!tls && port == 80)) ? urlHost : (urlHost + ":" + port);
        String urlStr = (tls ? "https://" : "http://") + hostPort + "/api/upload?name=" + encName;

        boolean allowSelfSigned = false;
        if (tls && isIpLiteral(bareHost)) {
            try {
                allowSelfSigned = isPrivateOrTailscaleAddress(InetAddress.getByName(bareHost));
            } catch (UnknownHostException ignored) {}
        }
        if (tok.indexOf('\r') >= 0 || tok.indexOf('\n') >= 0) {
            throw new IOException("Invalid BloodHTTP session token");
        }

        byte[] bufferedFallback = null;
        long totalLen = contentLength;
        if (totalLen <= 0L) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(65536);
            byte[] tmp = new byte[65536];
            long cap = 64L * 1024L * 1024L;
            int r;
            while ((r = src.read(tmp)) != -1) {
                if (baos.size() + r > cap) throw new IOException("Unknown-length file exceeds 64 MiB buffer");
                baos.write(tmp, 0, r);
            }
            bufferedFallback = baos.toByteArray();
            totalLen = bufferedFallback.length;
        }
        if (totalLen <= 0L) throw new IOException("Empty file");

        long t0 = System.nanoTime();
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        if (allowSelfSigned && conn instanceof HttpsURLConnection) {
            HttpsURLConnection hconn = (HttpsURLConnection) conn;
            hconn.setSSLSocketFactory(createTofuSslSocketFactory(bareHost, port));
            hconn.setHostnameVerifier((h, sess) -> true);
        }
        try {
            conn.setRequestMethod("POST");
            conn.setInstanceFollowRedirects(false);
            conn.setDoOutput(true);
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(45000);
            conn.setRequestProperty("Content-Type", "application/octet-stream");
            conn.setRequestProperty("X-BloodDesk-Token", tok);
            conn.setRequestProperty("Connection", "close");
            conn.setFixedLengthStreamingMode(totalLen);

            long sent = 0L;
            try (OutputStream os = conn.getOutputStream()) {
                if (bufferedFallback != null) {
                    os.write(bufferedFallback);
                    sent = bufferedFallback.length;
                } else {
                    byte[] buf = new byte[262144];
                    int r;
                    while (sent < totalLen && (r = src.read(buf, 0, (int) Math.min(buf.length, totalLen - sent))) != -1) {
                        os.write(buf, 0, r);
                        sent += r;
                    }
                }
                os.flush();
            }

            int code = conn.getResponseCode();
            if (code != 200) {
                throw new IOException("HTTP " + code);
            }
            // Verify JSON response confirms ok:true and exact written byte count
            StringBuilder respBody = new StringBuilder();
            try (InputStream resp = conn.getInputStream()) {
                byte[] drain = new byte[256];
                int n;
                while ((n = resp.read(drain)) != -1 && respBody.length() < 1024) {
                    respBody.append(new String(drain, 0, n, StandardCharsets.UTF_8));
                }
            } catch (IOException ignored) {}
            String rb = respBody.toString();
            String wantBytes = "\"bytes\":" + sent;
            if (!rb.contains("\"ok\":true") || !(rb.contains(wantBytes + "}") || rb.contains(wantBytes + ","))) {
                throw new IOException("Incomplete upload: " + rb);
            }
            long ms = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
            return new UploadResult(sent, ms);
        } finally {
            conn.disconnect();
        }
    }

    public void submitPin(final String pin) {
        if (lastChallengeNonce == null || lastHostX25519Pk == null) return;
        try {
            String clean = (pin != null ? pin : "").trim();
            byte[] cliSk = BdkCrypto.generateX25519Private(rng);
            byte[] cliPk = BdkCrypto.x25519Public(cliSk);
            byte[] shared = BdkCrypto.x25519(cliSk, lastHostX25519Pk);
            byte[] pinProof = BdkCrypto.computeAuthProofV4(
                    lastChallengeNonce, lastHostX25519Pk, cliPk, clean.getBytes(StandardCharsets.UTF_8));
            byte[] passProof = BdkCrypto.computeUnattendedProofV4(
                    lastChallengeNonce, lastHostX25519Pk, cliPk, lastChallengeSalt, clean);

            byte[][] pinKeys = BdkCrypto.deriveE2eeV2KeysV4(
                    shared, lastChallengeNonce, pinProof, lastHostX25519Pk, cliPk);
            pendingE2eePin = new BdkCrypto.AesGcmSession(pinKeys[0], pinKeys[1], true);
            if (lastChallengeSalt != null && !lastChallengeSalt.isEmpty()) {
                byte[][] passKeys = BdkCrypto.deriveE2eeV2KeysV4(
                        shared, lastChallengeNonce, passProof, lastHostX25519Pk, cliPk);
                pendingE2eePass = new BdkCrypto.AesGcmSession(passKeys[0], passKeys[1], true);
            } else {
                pendingE2eePass = null;
            }

            byte[] pl = new byte[96];
            System.arraycopy(cliPk, 0, pl, 0, 32);
            System.arraycopy(pinProof, 0, pl, 32, 32);
            System.arraycopy(passProof, 0, pl, 64, 32);
            enqueueCtrl(new TxItem(0x02, KIND_AUTH_PROOF, 2, pl));
        } catch (Throwable t) {
            if (running && !userDisconnected) {
                String err = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
                closeTransport();
                if (listener != null) listener.onDisconnected("Auth setup failed: " + err);
            }
        }
    }

    public void switchMonitor(int idx) {
        enqueueCtrl(KIND_SWITCH_MONITOR, new byte[] { (byte) idx });
    }

    public void setAudioEnabled(boolean enable) {
        enqueueCtrl(KIND_SET_AUDIO, new byte[] { (byte) (enable ? 1 : 0) });
    }

    public void disconnect() {
        userDisconnected = true;
        closeTransport();
    }

    private void clearTxQueues() {
        synchronized (txLock) {
            txCtrlQueue.clear();
            txDataQueue.clear();
            pendingMove.set(null);
            txLock.notifyAll();
        }
    }

    private void closeTransport() {
        running = false;
        udpActive = false;
        httpToken = "";
        e2eeSession = null;
        pendingE2eePin = null;
        pendingE2eePass = null;
        lastChallengeNonce = null;
        lastHostX25519Pk = null;
        clearTxQueues();
        DatagramSocket us = udpSocket;
        udpSocket = null;
        udpTarget = null;
        udpTokenVal = 0;
        if (udpThread != null) {
            udpThread.interrupt();
            udpThread = null;
        }
        if (us != null) {
            try { us.close(); } catch (Exception ignored) {}
        }
        Socket s = socket;
        socket = null;
        out = null;
        if (txThread != null) {
            txThread.interrupt();
            txThread = null;
        }
        if (s != null) {
            try { s.close(); } catch (IOException ignored) {}
        }
    }

    public void sendMouseMove(int x, int y, int w, int h) {
        if (!running) return;
        byte[] b = new byte[8];
        putU16LE(b, 0, x);
        putU16LE(b, 2, y);
        putU16LE(b, 4, w);
        putU16LE(b, 6, h);
        // Coalesce mouse moves so high-rate 120Hz touch input never builds queue lag.
        TxItem move = new TxItem(0x02, KIND_MOUSE_MOVE, b);
        if (pendingMove.getAndSet(move) == null) {
            synchronized (txLock) {
                txLock.notify();
            }
        }
    }

    /** button: 0 = left, 1 = right, 2 = middle (matches platform_win32.c). */
    public void sendMouseButton(int button, boolean down) {
        enqueueData(KIND_MOUSE_BUTTON, new byte[] { (byte) button, (byte) (down ? 1 : 0) }, !down, false);
    }

    public void sendMouseWheel(int deltaY) {
        byte[] b = new byte[4];
        putU16LE(b, 0, 0);
        putU16LE(b, 2, deltaY & 0xFFFF);
        enqueueData(KIND_MOUSE_WHEEL, b, false, false);
    }

    public void sendKeyEvent(int vk, boolean down) {
        sendKeyEvent(vk, down, false);
    }

    public void sendKeyEventTcp(int vk, boolean down) {
        sendKeyEvent(vk, down, true);
    }

    private void sendKeyEvent(int vk, boolean down, boolean forceTcp) {
        byte[] b = new byte[6];
        putU16LE(b, 0, vk);
        putU16LE(b, 2, 0);
        b[4] = (byte) (down ? 1 : 0);
        b[5] = 0;
        enqueueData(KIND_KEY_EVENT, b, !down, forceTcp);
    }

    private byte[] makeUnicodeKeyPayload(char ch, boolean down) {
        byte[] b = new byte[6];
        putU16LE(b, 0, ch);
        putU16LE(b, 2, 0xFFFF);
        b[4] = (byte) (down ? 1 : 0);
        b[5] = 0;
        return b;
    }

    /** Sends a UTF-16 character using Windows KEYEVENTF_UNICODE (`scan = 0xFFFF`). */
    public void sendUnicodeChar(char ch) {
        sendUnicodeCodePoint(ch);
    }

    /** Sends a Unicode code point; emits surrogate pairs as (high down, low down, high up, low up). */
    public boolean sendUnicodeCodePoint(int codePoint) {
        if (!running || !Character.isValidCodePoint(codePoint)) return false;
        if (Character.isBmpCodePoint(codePoint)) {
            char ch = (char) codePoint;
            if (Character.isSurrogate(ch)) return false;
            if (!enqueueData(KIND_KEY_EVENT, makeUnicodeKeyPayload(ch, true), false, false)) return false;
            enqueueData(KIND_KEY_EVENT, makeUnicodeKeyPayload(ch, false), true, false);
            return true;
        }
        char high = Character.highSurrogate(codePoint);
        char low = Character.lowSurrogate(codePoint);
        if (!enqueueDataPair(
                new TxItem(0x02, KIND_KEY_EVENT, makeUnicodeKeyPayload(high, true)),
                new TxItem(0x02, KIND_KEY_EVENT, makeUnicodeKeyPayload(low, true)))) {
            return false;
        }
        enqueueData(KIND_KEY_EVENT, makeUnicodeKeyPayload(high, false), true, false);
        enqueueData(KIND_KEY_EVENT, makeUnicodeKeyPayload(low, false), true, false);
        return true;
    }

    public void sendUnicodeText(String text) {
        if (!running || text == null || text.isEmpty()) return;
        int sent = 0;
        for (int i = 0; i < text.length() && sent < MAX_UNICODE_BURST; ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\r') continue;
            if (cp == '\n') {
                sendKeyEvent(0x0D, true);
                sendKeyEvent(0x0D, false);
            } else if (cp == '\t') {
                sendKeyEvent(0x09, true);
                sendKeyEvent(0x09, false);
            } else if (!sendUnicodeCodePoint(cp)) {
                break;
            }
            sent++;
        }
    }

    /** Trims UTF-8 output on a Unicode code-point boundary to at most `maxBytes`. */
    public static byte[] trimUtf8ToBytes(String text, int maxBytes) {
        if (text == null || text.isEmpty() || maxBytes <= 0) return new byte[0];
        int bytes = 0;
        int end = 0;
        int len = text.length();
        while (end < len) {
            int cp = text.codePointAt(end);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (bytes + cpBytes > maxBytes) break;
            bytes += cpBytes;
            end += Character.charCount(cp);
        }
        if (end == 0) return new byte[0];
        return (end == len ? text : text.substring(0, end)).getBytes(StandardCharsets.UTF_8);
    }

    public boolean sendClipboard(String text) {
        if (!running || text == null || text.isEmpty()) return false;
        byte[] utf8 = trimUtf8ToBytes(text, MAX_CLIPBOARD_BYTES);
        if (utf8.length == 0) return false;
        return enqueueData(KIND_CLIPBOARD, utf8, false, true);
    }

    public void requestClipboard() {
        enqueueCtrl(KIND_CLIPBOARD_REQ, new byte[0]);
    }

    /** Switches host stream preset live: 0 = RAW Lossless, 1 = HD Balanced, 2 = Turbo 4G. */
    public void setQuality(int preset) {
        int clamped = Math.max(0, Math.min(2, preset));
        enqueueCtrl(KIND_SET_QUALITY, new byte[] { (byte) clamped });
    }

    /** Requests an immediate IDR keyframe without resetting the encoder or congestion bitrate. */
    public void requestKeyframe() {
        enqueueCtrl(KIND_KEY_REQ, new byte[0]);
    }

    public void sendFrameAck(int frameSeq) {
        byte[] b = new byte[4];
        putU32LE(b, 0, frameSeq);
        enqueueCtrl(KIND_FRAME_ACK, b);
    }

    public void sendPing() {
        long now = System.nanoTime();
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) ((now >>> (i * 8)) & 0xFFL);
        enqueueCtrl(KIND_PING, b);
    }

    private void enqueueCtrl(int kind, byte[] payload) {
        enqueueCtrl(new TxItem(0x02, kind, payload));
    }

    private void enqueueCtrl(TxItem item) {
        if (!running) return;
        synchronized (txLock) {
            if (!running) return;
            txCtrlQueue.addLast(item);
            txLock.notify();
        }
    }

    private boolean enqueueData(int kind, byte[] payload, boolean critical, boolean forceTcp) {
        if (!running) return false;
        synchronized (txLock) {
            if (!running) return false;
            if (!critical && txDataQueue.size() >= MAX_DATA_QUEUE) return false;
            txDataQueue.addLast(new TxItem(0x02, kind, 0, payload, forceTcp));
            txLock.notify();
            return true;
        }
    }

    private boolean enqueueDataPair(TxItem a, TxItem b) {
        if (!running) return false;
        synchronized (txLock) {
            if (!running || txDataQueue.size() + 2 > MAX_DATA_QUEUE) return false;
            txDataQueue.addLast(a);
            txDataQueue.addLast(b);
            txLock.notify();
            return true;
        }
    }

    private byte[] encodeOutPacket(int kind, int flags, byte[] payload) {
        byte[] inner = encodeBdkPacket(kind, flags, seq++, payload);
        BdkCrypto.AesGcmSession ch = e2eeSession;
        if (ch != null && kind != KIND_AUTH_PROOF) {
            try {
                long[] s = new long[1];
                byte[] sealed = ch.seal(inner, s);
                return encodeBdkPacket(KIND_ENCRYPTED_FRAME, 1, (int) s[0], sealed);
            } catch (Throwable t) {
                if (running && !userDisconnected) {
                    String err = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
                    closeTransport();
                    if (listener != null) listener.onDisconnected("Encryption failed: " + err);
                }
                return null;
            }
        }
        return inner;
    }

    private boolean trySendUdpInput(int kind, byte[] payload) {
        if (!udpActive) return false;
        if (kind != KIND_MOUSE_MOVE && kind != KIND_MOUSE_BUTTON && kind != KIND_MOUSE_WHEEL && kind != KIND_KEY_EVENT) {
            return false;
        }
        DatagramSocket ds = udpSocket;
        InetSocketAddress tgt = udpTarget;
        BdkCrypto.AesGcmSession ch = e2eeSession;
        int tok = udpTokenVal;
        if (ds == null || tgt == null || ch == null || tok == 0) return false;
        try {
            byte[] inner = encodeBdkPacket(kind, 0, seq++, payload);
            long[] s = new long[1];
            byte[] sealed = ch.sealUdp(inner, s);
            byte[] pkt = new byte[16 + sealed.length];
            pkt[0] = 'B'; pkt[1] = 'D'; pkt[2] = 'U'; pkt[3] = '1';
            putU32LE(pkt, 4, tok);
            pkt[8] = 4; // UDP_KIND_INPUT
            pkt[9] = 0;
            putU16LE(pkt, 10, sealed.length);
            putU32LE(pkt, 12, (int) s[0]);
            System.arraycopy(sealed, 0, pkt, 16, sealed.length);
            DatagramPacket dp = new DatagramPacket(pkt, pkt.length, tgt);
            ds.send(dp);
            if (kind == KIND_MOUSE_BUTTON || kind == KIND_KEY_EVENT) {
                ds.send(dp); // 2x copy deduplicated by host's 64-bit sliding window -> 99.96% 0 ms delivery at 2% loss!
            }
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private void startTxThread(final OutputStream os) {
        txThread = new Thread(() -> {
            try {
                while (running) {
                    TxItem item;
                    boolean flushOnlyMove = false;
                    synchronized (txLock) {
                        while (running && txCtrlQueue.isEmpty() && txDataQueue.isEmpty() && pendingMove.get() == null) {
                            txLock.wait();
                        }
                        if (!running) break;
                        if (!txCtrlQueue.isEmpty()) {
                            item = txCtrlQueue.pollFirst();
                        } else if (!txDataQueue.isEmpty()) {
                            item = txDataQueue.pollFirst();
                        } else {
                            item = null;
                            flushOnlyMove = true;
                        }
                    }

                    // Flush latest coalesced mouse move before any button/key/wheel event so clicks land accurately!
                    if (flushOnlyMove || (item != null && (item.kind == KIND_MOUSE_BUTTON
                            || item.kind == KIND_KEY_EVENT || item.kind == KIND_MOUSE_WHEEL))) {
                        TxItem mv = pendingMove.getAndSet(null);
                        if (mv != null && !trySendUdpInput(KIND_MOUSE_MOVE, mv.payload)) {
                            byte[] mvPkt = encodeOutPacket(KIND_MOUSE_MOVE, 0, mv.payload);
                            writeMaskedWsFramePooled(os, 0x02, mvPkt);
                        }
                    }
                    if (item != null && item.opcode >= 0) {
                        boolean sentUdp = (item.opcode == 0x02 && !item.forceTcp
                                && trySendUdpInput(item.kind, item.payload));
                        if (!sentUdp) {
                            byte[] wire = (item.opcode == 0x02)
                                    ? encodeOutPacket(item.kind, item.flags, item.payload)
                                    : item.payload;
                            writeMaskedWsFramePooled(os, item.opcode, wire);
                        }
                    }
                    boolean idle;
                    synchronized (txLock) {
                        idle = txCtrlQueue.isEmpty() && txDataQueue.isEmpty() && pendingMove.get() == null;
                    }
                    if (idle) os.flush();
                }
            } catch (InterruptedException ignored) {
            } catch (Throwable t) {
                if (running && !userDisconnected) {
                    String err = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
                    closeTransport();
                    if (listener != null) listener.onDisconnected("Send failed: " + err);
                }
            }
        }, "blooddesk-tx");
        txThread.setPriority(Thread.MAX_PRIORITY);
        txThread.start();
    }

    /**
     * Resolves a hostname via HTTPS DNS-over-HTTPS (Cloudflare 1.1.1.1 -> Google 8.8.8.8) when
     * the phone's 4G carrier DNS has a stale NXDOMAIN negative cache or slow Quick-Tunnel propagation.
     */
    public static String resolveViaDoh(String host) {
        String encHost;
        try {
            encHost = URLEncoder.encode(host, "UTF-8");
        } catch (Exception e) {
            return null;
        }
        String[] endpoints = new String[] {
                "https://1.1.1.1/dns-query?name=" + encHost + "&type=A",
                "https://8.8.8.8/resolve?name=" + encHost + "&type=A"
        };
        for (String urlStr : endpoints) {
            HttpURLConnection conn = null;
            try {
                conn = (HttpURLConnection) new URL(urlStr).openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(4000);
                conn.setReadTimeout(4000);
                conn.setRequestProperty("Accept", "application/dns-json");
                if (conn.getResponseCode() != 200) continue;
                StringBuilder sb = new StringBuilder(512);
                try (InputStream is = conn.getInputStream()) {
                    byte[] buf = new byte[512];
                    int r;
                    while ((r = is.read(buf)) != -1 && sb.length() < 8192) {
                        sb.append(new String(buf, 0, r, StandardCharsets.UTF_8));
                    }
                }
                String ip = parseDohIpv4(sb.toString());
                if (ip != null) return ip;
            } catch (Exception ignored) {
            } finally {
                if (conn != null) conn.disconnect();
            }
        }
        return null;
    }

    /** Parses the first IPv4 A-record from a Cloudflare/Google DNS-over-HTTPS JSON response. */
    public static String parseDohIpv4(String body) {
        if (body == null) return null;
        int ansIdx = body.indexOf("\"Answer\"");
        if (ansIdx < 0) return null;
        int p = ansIdx;
        while ((p = body.indexOf("\"data\"", p)) >= 0) {
            int q1 = body.indexOf('"', p + 6);
            int q2 = (q1 >= 0) ? body.indexOf('"', q1 + 1) : -1;
            if (q2 < 0) break;
            String cand = body.substring(q1 + 1, q2).trim();
            if (isIpv4Literal(cand) && cand.indexOf('.') > 0) return cand;
            p = q2 + 1;
        }
        return null;
    }

    private static SSLSocketFactory createTofuSslSocketFactory(final String host, final int port) {
        try {
            TrustManager[] tm = new TrustManager[] {
                new X509TrustManager() {
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                    @Override public void checkServerTrusted(X509Certificate[] c, String a)
                            throws java.security.cert.CertificateException {
                        if (c == null || c.length == 0) {
                            throw new java.security.cert.CertificateException("No server certificate");
                        }
                        verifyOrSaveTofuPin(host, port, c[0].getEncoded());
                    }
                }
            };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tm, new SecureRandom());
            return ctx.getSocketFactory();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot init LAN/Tailscale TOFU SSL context", e);
        }
    }

    /** Returns true only for loopback, RFC 1918 LAN, link-local, or Tailscale CGNAT/ULA ranges. */
    public static boolean isPrivateOrTailscaleAddress(InetAddress addr) {
        if (addr == null) return false;
        if (addr.isLoopbackAddress() || addr.isLinkLocalAddress()) return true;
        byte[] b = addr.getAddress();
        if (b.length == 4) {
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            if (b0 == 127 || b0 == 10) return true;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 192 && b1 == 168) return true;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // Tailscale 100.64.0.0/10
            if (b0 == 169 && b1 == 254) return true;
            return false;
        }
        if (b.length == 16) {
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            if ((b0 & 0xFE) == 0xFC) return true; // fc00::/7 (includes Tailscale fd7a::)
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return true; // fe80::/10
        }
        return false;
    }

    private Socket openConnectedSocket(String host, int port, boolean tls, boolean forceDoh) throws Exception {
        String bareHost = stripBrackets(host);
        String lowerHost = bareHost.toLowerCase(Locale.US);
        boolean ipLit = isIpLiteral(bareHost);
        boolean isQuickTunnel = lowerHost.endsWith(".trycloudflare.com");
        boolean isMagicDns = lowerHost.endsWith(".ts.net");
        InetAddress addr;
        if (forceDoh && tls && !ipLit && isQuickTunnel) {
            String dohIp = resolveViaDoh(bareHost);
            addr = (dohIp != null) ? InetAddress.getByName(dohIp) : InetAddress.getByName(bareHost);
        } else {
            try {
                addr = InetAddress.getByName(bareHost);
            } catch (UnknownHostException dnsErr) {
                if (!tls || ipLit || isMagicDns) throw dnsErr;
                String dohIp = resolveViaDoh(bareHost);
                if (dohIp == null) throw dnsErr;
                addr = InetAddress.getByName(dohIp);
            }
        }
        Socket raw = new Socket();
        raw.setTcpNoDelay(true);
        raw.setReceiveBufferSize(1024 * 1024);
        raw.setSendBufferSize(256 * 1024);
        raw.connect(new InetSocketAddress(addr, port), tls ? 10000 : 5000);
        if (!tls) return raw;

        // Only trust TOFU-pinned self-signed certs for explicit private/loopback/Tailscale IP literals.
        boolean allowSelfSigned = ipLit && isPrivateOrTailscaleAddress(addr);
        SSLSocketFactory sf = allowSelfSigned
                ? createTofuSslSocketFactory(bareHost, port)
                : (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) sf.createSocket(raw, bareHost, port, true);
        ssl.setTcpNoDelay(true);
        SSLParameters params = ssl.getSSLParameters();
        if (!ipLit) {
            params.setServerNames(Collections.singletonList(new SNIHostName(bareHost)));
        }
        if (!allowSelfSigned) {
            params.setEndpointIdentificationAlgorithm("HTTPS");
        }
        ssl.setSSLParameters(params);
        ssl.startHandshake();
        return ssl;
    }

    private void runLoop(String host, int port, String pin, boolean tls) {
        String reason = "Disconnected";
        String stage = "connecting";
        connHost = host;
        connPort = port;
        connTls = tls;
        httpToken = "";
        try {
            Socket s = null;
            OutputStream os = null;
            DataInputStream in = null;
            // On 4G/WAN TLS tunnels, transparently retry transient DNS/502/530 edge-warmup errors (up to 3 attempts).
            int maxTries = tls ? 3 : 1;
            Exception lastErr = null;
            for (int attempt = 1; attempt <= maxTries && running; attempt++) {
                try {
                    s = openConnectedSocket(host, port, tls, attempt >= 2);
                    socket = s;
                    os = s.getOutputStream();
                    out = os;
                    in = new DataInputStream(new BufferedInputStream(s.getInputStream(), 131072));
                    performWsHandshake(host, port, tls, in, os);
                    lastErr = null;
                    break;
                } catch (Exception e) {
                    lastErr = e;
                    if (s != null) { try { s.close(); } catch (IOException ignored) {} s = null; }
                    socket = null;
                    out = null;
                    if (attempt < maxTries && running) {
                        try { Thread.sleep(1200L * attempt); } catch (InterruptedException ie) { break; }
                    }
                }
            }
            if (lastErr != null || s == null || in == null || os == null) {
                if (lastErr != null) throw lastErr;
                return;
            }
            // 1 s read timeout keeps Ping RTT & FPS stats live even when the remote desktop is completely idle!
            s.setSoTimeout(1000);
            startTxThread(os);
            stage = "waiting for auth challenge";
            // Host immediately sends KIND_AUTH_CHALLENGE (3); client responds with X25519 + SHA-256 AuthProof (no plaintext PIN!).

            int frames = 0;
            long bytesRx = 0;
            int lastDirty = 0;
            int lastDecodeUs = 0;
            long statStart = System.nanoTime();
            long lastPing = 0;
            long lastRxNs = System.nanoTime();
            ByteArrayOutputStream fragBuf = null;
            int fragOpcode = 0;
            boolean challenged = false;
            boolean authOkSeen = false;

            while (running) {
                int b0;
                try {
                    b0 = in.readUnsignedByte();
                } catch (SocketTimeoutException idleTick) {
                    if (rxScratch.length > RX_SHRINK_THRESHOLD) {
                        rxScratch = new byte[65536];
                    }
                    long nowIdle = System.nanoTime();
                    if (nowIdle - lastRxNs > RX_INACTIVITY_TIMEOUT_NS) {
                        reason = "Connection timed out";
                        break;
                    }
                    if (lastPing > 0 && nowIdle - lastPing >= 2_000_000_000L) {
                        lastPing = nowIdle;
                        sendPing();
                    }
                    if (nowIdle - statStart >= 1_000_000_000L) {
                        int totalFrames = frames + udpFramesStat.getAndSet(0);
                        long totalBytes = bytesRx + udpBytesStat.getAndSet(0);
                        int kbps = (int) Math.round(totalBytes / 1024.0);
                        if (listener != null) listener.onStats(totalFrames, kbps, lastRttMs, lastDirty, lastDecodeUs);
                        frames = 0;
                        bytesRx = 0;
                        statStart = nowIdle;
                    }
                    continue;
                }
                int b1 = in.readUnsignedByte();
                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long len = b1 & 0x7F;
                if (len == 126) len = in.readUnsignedShort();
                else if (len == 127) len = in.readLong();
                if (len < 0 || len > MAX_WS_PAYLOAD) throw new IOException("WS frame too large: " + len);
                if (masked) {
                    in.readFully(rxMask);
                }
                int dataLen = (int) len;
                byte[] data;
                if (dataLen == 0) {
                    data = EMPTY_BYTES;
                } else {
                    if (rxScratch.length < dataLen) {
                        rxScratch = new byte[Math.max(dataLen, rxScratch.length * 2)];
                    }
                    data = rxScratch;
                    in.readFully(data, 0, dataLen);
                    if (masked) {
                        for (int i = 0; i < dataLen; i++) data[i] ^= rxMask[i & 3];
                    }
                }
                lastRxNs = System.nanoTime();

                if (opcode == 0x08) {
                    reason = "Host closed connection";
                    break;
                } else if (opcode == 0x09) {
                    byte[] pongPayload = dataLen == 0 ? EMPTY_BYTES : Arrays.copyOf(data, dataLen);
                    enqueueCtrl(new TxItem(0x0A, 0, pongPayload));
                    continue;
                } else if (opcode == 0x0A) {
                    continue;
                }

                if (opcode == 0x00) {
                    if (fragBuf == null) continue;
                    if (fragBuf.size() + dataLen > MAX_WS_PAYLOAD) {
                        throw new IOException("WS fragmented message too large");
                    }
                    fragBuf.write(data, 0, dataLen);
                    if (!fin) continue;
                    data = fragBuf.toByteArray();
                    dataLen = data.length;
                    opcode = fragOpcode;
                    fragBuf = null;
                    fragOpcode = 0;
                } else if (!fin) {
                    if (opcode != 0x01 && opcode != 0x02) continue;
                    fragOpcode = opcode;
                    fragBuf = new ByteArrayOutputStream(Math.max(dataLen, 4096));
                    fragBuf.write(data, 0, dataLen);
                    continue;
                } else if (fragBuf != null) {
                    fragBuf = null;
                    fragOpcode = 0;
                }

                if (opcode != 0x02 || dataLen < 16) {
                    continue;
                }

                bytesRx += dataLen;
                if (data[0] != 'B' || data[1] != 'D' || data[2] != 'K' || data[3] != '1') continue;
                int kind = data[4] & 0xFF;
                int flags = data[5] & 0xFF;
                int pktSeq = getU32LE(data, 8);
                int plen = getU32LE(data, 12);
                if (plen < 0 || plen > dataLen - 16) continue;

                // Transparently decrypt AES-256-GCM EncryptedFrame (15) when E2EE v2 is active!
                if (kind == KIND_ENCRYPTED_FRAME) {
                    byte[] plain = null;
                    if (e2eeSession != null) {
                        plain = e2eeSession.open(pktSeq & 0xFFFFFFFFL, data, 16, plen);
                    } else if (pendingE2eePin != null) {
                        // First encrypted frame after AuthOk(flags=1): resolve whether PIN or Unattended Password matched!
                        try {
                            plain = pendingE2eePin.open(pktSeq & 0xFFFFFFFFL, data, 16, plen);
                            e2eeSession = pendingE2eePin;
                        } catch (Exception pinErr) {
                            if (pendingE2eePass != null) {
                                plain = pendingE2eePass.open(pktSeq & 0xFFFFFFFFL, data, 16, plen);
                                e2eeSession = pendingE2eePass;
                            } else {
                                throw pinErr;
                            }
                        }
                        pendingE2eePin = null;
                        pendingE2eePass = null;
                        stage = "live";
                        if (listener != null) listener.onAuthOk();
                        lastPing = System.nanoTime();
                        sendPing();
                    } else {
                        continue;
                    }
                    if (plain == null || plain.length < 16 || plain[0] != 'B' || plain[1] != 'D' || plain[2] != 'K' || plain[3] != '1') {
                        continue;
                    }
                    data = plain;
                    dataLen = plain.length;
                    kind = data[4] & 0xFF;
                    flags = data[5] & 0xFF;
                    pktSeq = getU32LE(data, 8);
                    plen = getU32LE(data, 12);
                    if (plen < 0 || plen > dataLen - 16) continue;
                } else if (e2eeSession != null) {
                    reason = "Protocol downgrade rejected";
                    break;
                } else if (kind != KIND_AUTH_CHALLENGE && kind != KIND_AUTH_OK && kind != KIND_AUTH_REJECT) {
                    reason = "Rejected unencrypted packet before E2EE";
                    break;
                }

                if (kind == KIND_AUTH_CHALLENGE && plen >= 65) {
                    if (challenged || authOkSeen || e2eeSession != null) {
                        reason = "Duplicate auth challenge";
                        break;
                    }
                    challenged = true;
                    lastChallengeNonce = Arrays.copyOfRange(data, 16, 16 + 32);
                    lastHostX25519Pk = Arrays.copyOfRange(data, 16 + 32, 16 + 64);
                    int slen = data[16 + 64] & 0xFF;
                    lastChallengeSalt = (slen > 0 && 65 + slen <= plen)
                            ? new String(data, 16 + 65, slen, StandardCharsets.US_ASCII)
                            : "";
                    submitPin(pin);
                    stage = "awaiting auth response";
                } else if (kind == KIND_AUTH_OK) {
                    if ((flags & 1) == 0 || pendingE2eePin == null) {
                        reason = "Host refused E2EE encryption";
                        break;
                    }
                    authOkSeen = true;
                    stage = "awaiting encrypted stream";
                    if (plen > 0) {
                        httpToken = new String(data, 16, plen, StandardCharsets.UTF_8).trim();
                    }
                    // When flags==1 (E2EE), host immediately follows AuthOk with encrypted MonitorInfo;
                    // we decrypt it above to disambiguate PIN vs Unattended Password key and fire onAuthOk()!
                } else if (kind == KIND_AUTH_REJECT) {
                    userDisconnected = true;
                    String msg = plen > 0 ? new String(data, 16, plen, StandardCharsets.UTF_8) : "";
                    if (listener != null) {
                        listener.onAuthReject(formatAuthRejectReason(msg));
                    }
                    break;
                } else if (kind == KIND_MONITOR_INFO && plen >= 2) {
                    if (listener != null) listener.onMonitorInfo(data[16] & 0xFF, data[17] & 0xFF);
                } else if (kind == KIND_UDP_INFO && plen >= 6 && !disableUdp && !tls) {
                    int uport = getU16LE(data, 16);
                    int utoken = getU32LE(data, 18);
                    if (uport > 0 && utoken != 0) {
                        startUdpReceiver(host, uport, utoken);
                    }
                } else if (kind == KIND_AUDIO_FRAME) {
                    if (plen == 0) {
                        if (listener != null) listener.onAudioUnavailable();
                    } else if (plen >= 5) {
                        decodeAdpcmFrame(data, 16, plen);
                    }
                } else if (kind == KIND_CLIPBOARD) {
                    String clip = plen > 0 ? new String(data, 16, plen, StandardCharsets.UTF_8) : "";
                    if (listener != null) listener.onClipboardReceived(clip);
                } else if (kind == KIND_CLIPBOARD_IMAGE) {
                    // PNG image clipboard payload acknowledged/ignored cleanly on mobile.
                } else if (kind == KIND_PONG && plen >= 8) {
                    long sentNs = 0;
                    for (int i = 0; i < 8; i++) sentNs |= ((long) (data[16 + i] & 0xFF)) << (i * 8);
                    long rttNs = Math.max(0L, System.nanoTime() - sentNs);
                    lastRttMs = (int) Math.max(1L, Math.round(rttNs / 1_000_000.0));
                } else if (kind == KIND_H264_FRAME) {
                    long t0 = System.nanoTime();
                    boolean ok = decodeH264Frame(data, 16, plen, listener);
                    int decodeUs = (int) ((System.nanoTime() - t0) / 1000L);
                    sendFrameAck(pktSeq);
                    if (ok) {
                        frames++;
                        lastDirty = 1;
                        lastDecodeUs = decodeUs;
                        if (listener != null) listener.onFrameComplete(fbW, fbH, 1, decodeUs, dataLen);
                    }
                } else if (kind == KIND_JPEG_FRAME) {
                    long t0 = System.nanoTime();
                    int rects = decodeJpegFrame(data, 16, plen, listener);
                    int decodeUs = (int) ((System.nanoTime() - t0) / 1000L);
                    sendFrameAck(pktSeq);
                    if (rects >= 0) {
                        frames++;
                        lastDirty = rects;
                        lastDecodeUs = decodeUs;
                        if (listener != null) listener.onFrameComplete(fbW, fbH, rects, decodeUs, dataLen);
                    }
                } else if (kind == KIND_KEYFRAME || kind == KIND_TILE_DELTA) {
                    long t0 = System.nanoTime();
                    final byte[] fData = data;
                    final int fPlen = plen;
                    final int[] dirtyOut = new int[] { -1 };
                    final DataFormatException[] errOut = new DataFormatException[1];
                    Runnable job = () -> {
                        try {
                            dirtyOut[0] = decodeTileFrame(fData, 16, fPlen, listener);
                        } catch (DataFormatException e) {
                            errOut[0] = e;
                        }
                    };
                    if (listener != null) listener.runTileBatch(job);
                    else job.run();
                    if (errOut[0] != null) throw errOut[0];
                    int dirty = dirtyOut[0];
                    int decodeUs = (int) ((System.nanoTime() - t0) / 1000L);
                    // Send ACK after decoding so host throttles lossless RAW to the phone's real decode speed.
                    sendFrameAck(pktSeq);
                    if (dirty >= 0) {
                        frames++;
                        lastDirty = dirty;
                        lastDecodeUs = decodeUs;
                        if (listener != null) listener.onFrameComplete(fbW, fbH, dirty, decodeUs, dataLen);
                    }
                }

                long now = System.nanoTime();
                if (now - lastRxNs > RX_INACTIVITY_TIMEOUT_NS) {
                    reason = "Connection timed out";
                    break;
                }
                if (lastPing > 0 && now - lastPing >= 2_000_000_000L) {
                    lastPing = now;
                    sendPing();
                }
                if (now - statStart >= 1_000_000_000L) {
                    int totalFrames = frames + udpFramesStat.getAndSet(0);
                    long totalBytes = bytesRx + udpBytesStat.getAndSet(0);
                    int kbps = (int) Math.round(totalBytes / 1024.0);
                    if (listener != null) listener.onStats(totalFrames, kbps, lastRttMs, lastDirty, lastDecodeUs);
                    frames = 0;
                    bytesRx = 0;
                    statStart = now;
                }
            }
        } catch (java.net.UnknownHostException e) {
            if (running && !userDisconnected) reason = "DNS not found: " + host;
        } catch (java.net.SocketTimeoutException e) {
            if (running && !userDisconnected) reason = "Timeout: " + host + ":" + port;
        } catch (Exception e) {
            if (running && !userDisconnected) {
                reason = formatDisconnectError(e, stage);
            }
        } finally {
            boolean notify = running && !userDisconnected;
            closeTransport();
            if (notify && listener != null) listener.onDisconnected(reason);
        }
    }

    private static final class UdpFrameSlot {
        final int frameId;
        final int k;
        final int m;
        final int aeadSeq;
        final int totalLen;
        final int shardLen;
        final boolean isKey;
        final byte[][] shards;
        final long firstSeenNs;
        int received;
        int dataReceived;
        boolean accounted;
        boolean decoded;
        byte[] h264Bdk;

        UdpFrameSlot(int frameId, int k, int m, int aeadSeq, int totalLen, int shardLen, boolean isKey, long nowNs) {
            this.frameId = frameId;
            this.k = k;
            this.m = m;
            this.aeadSeq = aeadSeq;
            this.totalLen = totalLen;
            this.shardLen = shardLen;
            this.isKey = isKey;
            this.shards = new byte[k + m][];
            this.firstSeenNs = nowNs;
        }
    }

    private void startUdpReceiver(final String host, final int hostUdpPort, final int token) {
        if (udpThread != null) return;
        udpThread = new Thread(() -> {
            DatagramSocket ds = null;
            try {
                ds = new DatagramSocket();
                ds.setReceiveBufferSize(2 * 1024 * 1024);
                ds.setSendBufferSize(512 * 1024);
                int curSoTimeout = 25;
                ds.setSoTimeout(curSoTimeout);
                udpSocket = ds;

                UdpEndpointHook hook = udpEndpointHook;
                InetSocketAddress target = (hook != null)
                        ? hook.resolve(host, hostUdpPort)
                        : new InetSocketAddress(stripBrackets(host), hostUdpPort);
                udpTarget = target;
                udpTokenVal = token;

                byte[] hello = new byte[12];
                hello[0] = 'B'; hello[1] = 'D'; hello[2] = 'U'; hello[3] = '1';
                putU32LE(hello, 4, token);
                hello[8] = 0; // UDP_KIND_HELLO
                DatagramPacket helloPkt = new DatagramPacket(hello, hello.length, target);
                ds.send(helloPkt);
                long lastHelloNs = System.nanoTime();
                long lastUdpRxNs = 0L;

                byte[] ackBuf = new byte[16];
                ackBuf[0] = 'B'; ackBuf[1] = 'D'; ackBuf[2] = 'U'; ackBuf[3] = '1';
                putU32LE(ackBuf, 4, token);
                ackBuf[8] = 2; // UDP_KIND_ACK

                byte[] rx = new byte[2048];
                DatagramPacket pkt = new DatagramPacket(rx, rx.length);
                TreeMap<Integer, UdpFrameSlot> window = new TreeMap<>();
                // Zero-GC shard buffer pool (eliminates 1,000-3,000 byte[] allocations/sec on Android ART!).
                ArrayDeque<byte[]> shardPool = new ArrayDeque<>(192);
                int lastDeliveredId = 0;
                long winExp = 0L;
                long winRec = 0L;
                int lossPermille = 0;
                long lastKeyReqNs = 0L;

                while (running) {
                    int wantTimeout = window.isEmpty() ? 25 : 2;
                    if (wantTimeout != curSoTimeout) {
                        ds.setSoTimeout(wantTimeout);
                        curSoTimeout = wantTimeout;
                    }
                    long now = System.nanoTime();
                    if (!udpActive && now - lastHelloNs >= 200_000_000L) {
                        ds.send(helloPkt);
                        lastHelloNs = now;
                    }
                    try {
                        ds.receive(pkt);
                        int n = pkt.getLength();
                        if (n >= 28 && rx[0] == 'B' && rx[1] == 'D' && rx[2] == 'U' && rx[3] == '1') {
                            int tok = getU32LE(rx, 4);
                            int kind = rx[8] & 0xFF;
                            if (tok == token && kind == 1) {
                                udpActive = true;
                                lastUdpRxNs = System.nanoTime();
                                udpBytesStat.addAndGet(n);
                                int flags = rx[9] & 0xFF;
                                int k = rx[10] & 0xFF;
                                int m = rx[11] & 0xFF;
                                int frameId = getU32LE(rx, 12);
                                int aeadSeq = getU32LE(rx, 16);
                                int totalLen = getU32LE(rx, 20);
                                int sidx = getU16LE(rx, 24);
                                int slen = getU16LE(rx, 26);

                                if (frameId > lastDeliveredId && k > 0 && k <= 96 && m <= 32
                                        && sidx < k + m && slen > 0 && slen <= 1200
                                        && totalLen > 0 && totalLen <= MAX_WS_PAYLOAD
                                        && 28 + slen <= n) {
                                    UdpFrameSlot slot = window.get(frameId);
                                    if (slot == null) {
                                        if ((long) k * (long) slen >= (long) totalLen) {
                                            slot = new UdpFrameSlot(frameId, k, m, aeadSeq, totalLen, slen, (flags & 1) != 0, System.nanoTime());
                                            window.put(frameId, slot);
                                        }
                                    }
                                    if (slot != null && slen <= slot.shardLen && slot.shards[sidx] == null) {
                                        byte[] copy = !shardPool.isEmpty() ? shardPool.pollLast() : new byte[1200];
                                        System.arraycopy(rx, 28, copy, 0, slen);
                                        if (slen < slot.shardLen) {
                                            Arrays.fill(copy, slen, slot.shardLen, (byte) 0);
                                        }
                                        slot.shards[sidx] = copy;
                                        slot.received++;
                                        if (sidx < k) slot.dataReceived++;
                                        udpShardsRecv.incrementAndGet();
                                    }
                                    if (slot != null && !slot.decoded && slot.received >= slot.k) {
                                        boolean usedFec = (slot.dataReceived < slot.k);
                                        byte[] ct = BdkFec.reconstruct(slot.shards, slot.k, slot.m, slot.shardLen, slot.totalLen);
                                        BdkCrypto.AesGcmSession ch = e2eeSession;
                                        boolean dropFailedSlot = false;
                                        if (ct != null && ch != null) {
                                            try {
                                                byte[] plain = ch.open(slot.aeadSeq & 0xFFFFFFFFL, ct, 0, ct.length);
                                                if (plain != null && plain.length >= 16 && plain[0] == 'B' && plain[1] == 'D' && plain[2] == 'K' && plain[3] == '1') {
                                                    slot.h264Bdk = plain;
                                                    slot.decoded = true;
                                                    if (usedFec) fecRecoveredFrames.incrementAndGet();
                                                    // Send immediate UDP FrameAck with live measured shard loss rate!
                                                    putU16LE(ackBuf, 10, lossPermille);
                                                    putU32LE(ackBuf, 12, frameId);
                                                    ds.send(new DatagramPacket(ackBuf, ackBuf.length, target));
                                                } else {
                                                    dropFailedSlot = true;
                                                }
                                            } catch (Exception ignored) {
                                                // Never kill the TCP session on stale/replayed/corrupt UDP video shards.
                                                dropFailedSlot = true;
                                            }
                                        }
                                        if (slot.decoded) {
                                            recycleSlotShards(slot, shardPool);
                                        } else if (dropFailedSlot) {
                                            window.remove(frameId);
                                            recycleSlotShards(slot, shardPool);
                                        }
                                    }
                                }
                            }
                        }
                    } catch (SocketTimeoutException ignored) {
                    }

                    long flushNow = System.nanoTime();
                    if (udpActive && lastUdpRxNs > 0L && (flushNow - lastUdpRxNs) > UDP_SILENCE_TIMEOUT_NS) {
                        udpActive = false;
                        lastUdpRxNs = 0L;
                        lastHelloNs = 0L;
                    }
                    long baseAgedMs = Math.max(45L, Math.min(120L, Math.round(lastRttMs * 1.2)));
                    // Flush ready frames in strict order (RTT-scaled reorder grace balances jitter vs tail lag).
                    while (!window.isEmpty()) {
                        Map.Entry<Integer, UdpFrameSlot> first = window.firstEntry();
                        UdpFrameSlot s = first.getValue();
                        boolean inOrder = (lastDeliveredId == 0) || (s.frameId == lastDeliveredId + 1);
                        boolean ready = s.decoded && s.h264Bdk != null;
                        long maxAgeNs = (s.isKey ? Math.min(250L, baseAgedMs * 2L) : baseAgedMs) * 1_000_000L;
                        boolean agedOut = (flushNow - s.firstSeenNs) > maxAgeNs;

                        if (ready && (inOrder || s.isKey || agedOut)) {
                            window.remove(first.getKey());
                            recycleSlotShards(s, shardPool);
                            if (!s.accounted) {
                                s.accounted = true;
                                int expShards = s.k + s.m;
                                udpShardsExpected.addAndGet(expShards);
                                winExp += expShards;
                                winRec += Math.min(expShards, s.received);
                                if (winExp >= 200) {
                                    long lost = Math.max(0L, winExp - winRec);
                                    lossPermille = (int) Math.min(500L, (lost * 1000L) / winExp);
                                    winExp = 0L;
                                    winRec = 0L;
                                }
                            }
                            lastDeliveredId = s.frameId;
                            int plen = getU32LE(s.h264Bdk, 12);
                            if (plen >= 0 && plen <= s.h264Bdk.length - 16) {
                                long t0 = System.nanoTime();
                                boolean ok = decodeH264Frame(s.h264Bdk, 16, plen, listener);
                                int decUs = (int) ((System.nanoTime() - t0) / 1000L);
                                if (ok) {
                                    udpFramesStat.incrementAndGet();
                                    if (listener != null) listener.onFrameComplete(fbW, fbH, 1, decUs, s.totalLen);
                                }
                            }
                        } else if (!ready && (agedOut || window.size() > 14)) {
                            // Unrecoverable burst loss (>M parity shards): drop cleanly without freezing & ask for IDR!
                            window.remove(first.getKey());
                            recycleSlotShards(s, shardPool);
                            int expShards = s.k + s.m;
                            udpShardsExpected.addAndGet(expShards);
                            winExp += expShards;
                            winRec += Math.min(expShards, s.received);
                            if (winExp >= 200) {
                                long lost = Math.max(0L, winExp - winRec);
                                lossPermille = (int) Math.min(500L, (lost * 1000L) / winExp);
                                winExp = 0L;
                                winRec = 0L;
                            }
                            lastDeliveredId = Math.max(lastDeliveredId, s.frameId);
                            if (flushNow - lastKeyReqNs > 800_000_000L) {
                                lastKeyReqNs = flushNow;
                                byte[] kreq = new byte[12];
                                kreq[0] = 'B'; kreq[1] = 'D'; kreq[2] = 'U'; kreq[3] = '1';
                                putU32LE(kreq, 4, token);
                                kreq[8] = 3; // UDP_KIND_KEY_REQ
                                ds.send(new DatagramPacket(kreq, kreq.length, target));
                                enqueueCtrl(KIND_KEY_REQ, new byte[0]);
                            }
                        } else {
                            break;
                        }
                    }
                    // Prune any straggler frames older than 300 ms
                    if (window.size() > 24) {
                        Iterator<Map.Entry<Integer, UdpFrameSlot>> it = window.entrySet().iterator();
                        while (window.size() > 16 && it.hasNext()) {
                            recycleSlotShards(it.next().getValue(), shardPool);
                            it.remove();
                        }
                    }
                }
            } catch (Exception ignored) {
            } finally {
                if (ds != null) {
                    try { ds.close(); } catch (Exception ignored) {}
                }
                udpSocket = null;
                udpActive = false;
                if (udpThread == Thread.currentThread()) udpThread = null;
            }
        }, "blooddesk-udp-rx");
        udpThread.setPriority(Thread.MAX_PRIORITY);
        udpThread.start();
    }

    private void performWsHandshake(String host, int port, boolean tls, DataInputStream in, OutputStream out) throws Exception {
        byte[] nonce = new byte[16];
        rng.nextBytes(nonce);
        String key = base64Encode(nonce);
        String urlHost = formatHostForUrl(host);
        String hostHdr = ((tls && port == 443) || (!tls && port == 80)) ? urlHost : (urlHost + ":" + port);
        String origin = (tls ? "https://" : "http://") + hostHdr;
        String req = "GET /ws HTTP/1.1\r\n"
                + "Host: " + hostHdr + "\r\n"
                + "Origin: " + origin + "\r\n"
                + "User-Agent: BloodDesk-Android/0.4\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + key + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();

        String status = readHttpLine(in);
        if (status == null || !status.contains("101")) {
            throw new IOException("WebSocket upgrade rejected: " + status);
        }
        String expectedAccept = computeWsAccept(key);
        String gotAccept = null;
        int headers = 0;
        while (true) {
            String line = readHttpLine(in);
            if (line == null || line.isEmpty()) break;
            if (++headers > MAX_HTTP_HEADERS) {
                throw new IOException("Too many HTTP headers");
            }
            int idx = line.indexOf(':');
            if (idx > 0 && line.substring(0, idx).trim().equalsIgnoreCase("Sec-WebSocket-Accept")) {
                gotAccept = line.substring(idx + 1).trim();
            }
        }
        if (gotAccept == null || !gotAccept.equals(expectedAccept)) {
            throw new IOException("Invalid Sec-WebSocket-Accept header");
        }
    }

    private static boolean isValidRange(byte[] buf, int off, int len, int minLen) {
        return buf != null && len >= minLen && off >= 0 && off <= buf.length - len;
    }

    /** Dispatches a hardware Annex-B H.264 access unit (`PacketKind.H264Frame = 14`). */
    public boolean decodeH264Frame(byte[] buf, int off, int len, TileSink sink) {
        if (!isValidRange(buf, off, len, 10)) return false;
        int w = getU16LE(buf, off);
        int h = getU16LE(buf, off + 2);
        boolean isKey = (buf[off + 4] & 1) != 0;
        int nlen = getU32LE(buf, off + 6);
        if (w <= 0 || h <= 0 || nlen <= 0 || nlen > len - 10) return false;
        if (fbW != w || fbH != h) {
            fbW = w;
            fbH = h;
            if (sink != null) sink.onResize(w, h);
        }
        if (sink != null) sink.onH264Frame(w, h, isKey, buf, off + 10, nlen);
        return true;
    }

    /** Decodes a merged dirty-rect Baseline JPEG frame (`PacketKind.JpegFrame = 12`). */
    public int decodeJpegFrame(byte[] buf, int off, int len, TileSink sink) {
        if (!isValidRange(buf, off, len, 8)) return -1;
        int w = getU16LE(buf, off);
        int h = getU16LE(buf, off + 2);
        int count = getU16LE(buf, off + 6);
        if (w <= 0 || h <= 0) return -1;
        if (fbW != w || fbH != h) {
            fbW = w;
            fbH = h;
            if (sink != null) sink.onResize(w, h);
        }
        int pos = off + 8;
        int end = off + len;
        for (int i = 0; i < count && end - pos >= 12; i++) {
            int rx = getU16LE(buf, pos);
            int ry = getU16LE(buf, pos + 2);
            int rw = getU16LE(buf, pos + 4);
            int rh = getU16LE(buf, pos + 6);
            int jlen = getU32LE(buf, pos + 8);
            pos += 12;
            if (jlen <= 0 || jlen > end - pos) break;
            if (sink != null) sink.onJpegRect(rx, ry, rw, rh, buf, pos, jlen);
            pos += jlen;
        }
        return count;
    }

    /**
     * Decodes a BDK1 64x64 dirty-tile payload and streams only dirty tiles directly to `sink`.
     * Zero per-tile heap allocations: reuses `tileRawBuf`, `tileArgbBuf`, and native C `Inflater`.
     */
    public int decodeTileFrame(byte[] buf, int off, int len, TileSink sink) throws DataFormatException {
        if (!isValidRange(buf, off, len, 8)) return -1;
        int w = getU16LE(buf, off);
        int h = getU16LE(buf, off + 2);
        int tileSz = buf[off + 5] & 0xFF;
        int dirty = getU16LE(buf, off + 6);
        if (w <= 0 || h <= 0 || tileSz <= 0 || tileSz > 64) return -1;

        if (fbW != w || fbH != h) {
            fbW = w;
            fbH = h;
            if (sink != null) sink.onResize(w, h);
        }

        int pos = off + 8;
        int end = off + len;

        for (int i = 0; i < dirty && end - pos >= 14; i++) {
            int tx = getU16LE(buf, pos);
            int ty = getU16LE(buf, pos + 2);
            int tw = getU16LE(buf, pos + 4);
            int th = getU16LE(buf, pos + 6);
            int enc = buf[pos + 8] & 0xFF;
            int dlen = getU32LE(buf, pos + 10);
            pos += 14;
            if (dlen < 0 || dlen > end - pos) break;

            int x0 = tx * tileSz;
            int y0 = ty * tileSz;
            if (tw <= 0 || th <= 0 || x0 + tw > w || y0 + th > h || tw > tileArgbBuf.length / th) {
                pos += dlen;
                continue;
            }
            int count = tw * th;

            if (enc == 0 && dlen == 4) {
                int argb = 0xFF000000
                        | ((buf[pos] & 0xFF) << 16)
                        | ((buf[pos + 1] & 0xFF) << 8)
                        | (buf[pos + 2] & 0xFF);
                Arrays.fill(tileArgbBuf, 0, count, argb);
                if (sink != null) sink.onTile(x0, y0, tw, th, tileArgbBuf);
            } else if (enc == 1 && dlen == count * 4) {
                rgbaToArgb(buf, pos, tileArgbBuf, count);
                if (sink != null) sink.onTile(x0, y0, tw, th, tileArgbBuf);
            } else if (enc == 2) {
                inflater.reset();
                inflater.setInput(buf, pos, dlen);
                int need = count * 4;
                int filled = 0;
                while (filled < need && !inflater.finished()) {
                    int n = inflater.inflate(tileRawBuf, filled, need - filled);
                    if (n == 0) break;
                    filled += n;
                }
                if (filled == need) {
                    rgbaToArgb(tileRawBuf, 0, tileArgbBuf, count);
                    if (sink != null) sink.onTile(x0, y0, tw, th, tileArgbBuf);
                }
            }
            pos += dlen;
        }
        return dirty;
    }

    private static void rgbaToArgb(byte[] rgba, int off, int[] argb, int count) {
        int sp = off;
        for (int i = 0; i < count; i++) {
            argb[i] = 0xFF000000
                    | ((rgba[sp] & 0xFF) << 16)
                    | ((rgba[sp + 1] & 0xFF) << 8)
                    | (rgba[sp + 2] & 0xFF);
            sp += 4;
        }
    }

    private void decodeAdpcmFrame(byte[] buf, int off, int len) {
        if (listener == null || len < 5) return;
        int rateHz = (buf[off] & 0xFF) * 1000;
        if (rateHz < 8000) rateHz = 24000;
        int pred = (short) ((buf[off + 1] & 0xFF) | ((buf[off + 2] & 0xFF) << 8));
        int idx = Math.max(0, Math.min(88, buf[off + 3] & 0xFF));
        int nibBytes = Math.min(len - 4, audioPcmBuf.length / 2);
        int out = 0;
        for (int i = 0; i < nibBytes; i++) {
            int b = buf[off + 4 + i] & 0xFF;
            for (int n = 0; n < 2; n++) {
                int code = (n == 0) ? (b & 0x0F) : (b >>> 4);
                int step = IMA_STEP[idx];
                int diff = step >>> 3;
                if ((code & 4) != 0) diff += step;
                if ((code & 2) != 0) diff += (step >>> 1);
                if ((code & 1) != 0) diff += (step >>> 2);
                pred += ((code & 8) != 0) ? -diff : diff;
                if (pred > 32767) pred = 32767;
                else if (pred < -32768) pred = -32768;
                idx = Math.max(0, Math.min(88, idx + IMA_IDX[code]));
                audioPcmBuf[out++] = (short) pred;
            }
        }
        listener.onAudioPcm(audioPcmBuf, out, rateHz);
    }

    public static byte[] encodeBdkPacket(int kind, int seq, byte[] payload) {
        return encodeBdkPacket(kind, 0, seq, payload);
    }

    public static byte[] encodeBdkPacket(int kind, int flags, int seq, byte[] payload) {
        int plen = payload != null ? payload.length : 0;
        byte[] out = new byte[16 + plen];
        out[0] = 'B'; out[1] = 'D'; out[2] = 'K'; out[3] = '1';
        out[4] = (byte) kind; out[5] = (byte) flags; out[6] = 0; out[7] = 0;
        putU32LE(out, 8, seq);
        putU32LE(out, 12, plen);
        if (plen > 0) System.arraycopy(payload, 0, out, 16, plen);
        return out;
    }

    private static void recycleSlotShards(UdpFrameSlot s, ArrayDeque<byte[]> pool) {
        if (s == null) return;
        for (int i = 0; i < s.shards.length; i++) {
            byte[] b = s.shards[i];
            if (b != null) {
                s.shards[i] = null;
                if (b.length == 1200 && pool.size() < 192) pool.addLast(b);
            }
        }
    }

    static String formatAuthRejectReason(String msg) {
        if ("locked".equals(msg)) return "Session locked after 3 invalid attempts";
        if ("busy".equals(msg)) return "Another viewer is connected";
        if ("taken_over".equals(msg)) return "Session taken over by another viewer";
        if ("upgrade_required".equals(msg)) return "Protocol version mismatch — update host and Android app to matching v4.x versions";
        if ("denied".equals(msg)) return "Connection denied on host";
        if ("invalid_state".equals(msg)) return "Invalid session state";
        if ("rng_error".equals(msg)) return "Host RNG error";
        return "Invalid session PIN";
    }

    static String formatDisconnectError(Exception e, String stage) {
        if (e instanceof java.io.EOFException) {
            return "Connection closed by host during " + stage + " (EOF — verify host and Android versions match)";
        }
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    private void writeMaskedWsFramePooled(OutputStream out, int opcode, byte[] payload) throws IOException {
        if (payload == null) return;
        if (txMaskPos + 4 > txMaskPool.length) {
            rng.nextBytes(txMaskPool);
            txMaskPos = 0;
        }
        byte m0 = txMaskPool[txMaskPos++];
        byte m1 = txMaskPool[txMaskPos++];
        byte m2 = txMaskPool[txMaskPos++];
        byte m3 = txMaskPool[txMaskPos++];
        int n = payload.length;
        int hdrLen = n < 126 ? 6 : (n <= 65535 ? 8 : 14);
        int total = hdrLen + n;
        if (txWsBuf.length < total) {
            txWsBuf = new byte[Math.max(total, txWsBuf.length * 2)];
        }
        byte[] frame = txWsBuf;
        frame[0] = (byte) (0x80 | (opcode & 0x0F));
        int p;
        if (n < 126) {
            frame[1] = (byte) (0x80 | n);
            p = 2;
        } else if (n <= 65535) {
            frame[1] = (byte) (0x80 | 126);
            frame[2] = (byte) ((n >>> 8) & 0xFF);
            frame[3] = (byte) (n & 0xFF);
            p = 4;
        } else {
            frame[1] = (byte) (0x80 | 127);
            frame[2] = 0; frame[3] = 0; frame[4] = 0; frame[5] = 0;
            frame[6] = (byte) ((n >>> 24) & 0xFF);
            frame[7] = (byte) ((n >>> 16) & 0xFF);
            frame[8] = (byte) ((n >>> 8) & 0xFF);
            frame[9] = (byte) (n & 0xFF);
            p = 10;
        }
        frame[p] = m0; frame[p + 1] = m1; frame[p + 2] = m2; frame[p + 3] = m3;
        p += 4;
        int i = 0;
        int n4 = n & ~3;
        for (; i < n4; i += 4) {
            frame[p + i]     = (byte) (payload[i]     ^ m0);
            frame[p + i + 1] = (byte) (payload[i + 1] ^ m1);
            frame[p + i + 2] = (byte) (payload[i + 2] ^ m2);
            frame[p + i + 3] = (byte) (payload[i + 3] ^ m3);
        }
        for (; i < n; i++) {
            byte mk = (i & 3) == 0 ? m0 : ((i & 3) == 1 ? m1 : ((i & 3) == 2 ? m2 : m3));
            frame[p + i] = (byte) (payload[i] ^ mk);
        }
        out.write(frame, 0, total);
        if (txWsBuf.length > 256 * 1024) {
            txWsBuf = new byte[2048];
        }
    }

    public static void writeMaskedWsFrame(OutputStream out, int opcode, byte[] payload, SecureRandom rng) throws IOException {
        int n = payload.length;
        byte[] mask = new byte[4];
        rng.nextBytes(mask);
        int hdrLen = n < 126 ? 6 : (n <= 65535 ? 8 : 14);
        byte[] frame = new byte[hdrLen + n];
        frame[0] = (byte) (0x80 | (opcode & 0x0F));
        int p;
        if (n < 126) {
            frame[1] = (byte) (0x80 | n);
            p = 2;
        } else if (n <= 65535) {
            frame[1] = (byte) (0x80 | 126);
            frame[2] = (byte) ((n >>> 8) & 0xFF);
            frame[3] = (byte) (n & 0xFF);
            p = 4;
        } else {
            frame[1] = (byte) (0x80 | 127);
            frame[2] = 0; frame[3] = 0; frame[4] = 0; frame[5] = 0;
            frame[6] = (byte) ((n >>> 24) & 0xFF);
            frame[7] = (byte) ((n >>> 16) & 0xFF);
            frame[8] = (byte) ((n >>> 8) & 0xFF);
            frame[9] = (byte) (n & 0xFF);
            p = 10;
        }
        System.arraycopy(mask, 0, frame, p, 4);
        p += 4;
        for (int i = 0; i < n; i++) frame[p + i] = (byte) (payload[i] ^ mask[i & 3]);
        out.write(frame);
    }

    public static String computeWsAccept(String clientKey) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] digest = sha1.digest((clientKey.trim() + WS_GUID).getBytes(StandardCharsets.US_ASCII));
        return base64Encode(digest);
    }

    public static String base64Encode(byte[] data) {
        final char[] tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
        StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        for (int i = 0; i < data.length; i += 3) {
            int b0 = data[i] & 0xFF;
            int b1 = (i + 1 < data.length) ? (data[i + 1] & 0xFF) : 0;
            int b2 = (i + 2 < data.length) ? (data[i + 2] & 0xFF) : 0;
            sb.append(tbl[b0 >>> 2]);
            sb.append(tbl[((b0 & 3) << 4) | (b1 >>> 4)]);
            sb.append(i + 1 < data.length ? tbl[((b1 & 0x0F) << 2) | (b2 >>> 6)] : '=');
            sb.append(i + 2 < data.length ? tbl[b2 & 0x3F] : '=');
        }
        return sb.toString();
    }

    private static String readHttpLine(DataInputStream in) throws IOException {
        StringBuilder sb = new StringBuilder(64);
        int prev = -1;
        while (true) {
            int c = in.read();
            if (c == -1) return sb.length() == 0 ? null : sb.toString();
            if (c == '\n') {
                if (prev == '\r' && sb.length() > 0) sb.setLength(sb.length() - 1);
                return sb.toString();
            }
            if (sb.length() >= MAX_HTTP_LINE) {
                throw new IOException("HTTP header line too long");
            }
            sb.append((char) c);
            prev = c;
        }
    }

    private static int getU16LE(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8);
    }

    private static int getU32LE(byte[] b, int o) {
        return (b[o] & 0xFF)
                | ((b[o + 1] & 0xFF) << 8)
                | ((b[o + 2] & 0xFF) << 16)
                | ((b[o + 3] & 0xFF) << 24);
    }

    private static void putU16LE(byte[] b, int o, int v) {
        b[o] = (byte) (v & 0xFF);
        b[o + 1] = (byte) ((v >>> 8) & 0xFF);
    }

    static String stripBrackets(String h) {
        if (h == null) return "";
        if (h.length() >= 2 && h.charAt(0) == '[' && h.charAt(h.length() - 1) == ']') {
            return h.substring(1, h.length() - 1);
        }
        return h;
    }

    static String formatHostForUrl(String h) {
        String bare = stripBrackets(h);
        return bare.indexOf(':') >= 0 ? ("[" + bare + "]") : bare;
    }

    static boolean isIpLiteral(String h) {
        String bare = stripBrackets(h);
        if (bare.isEmpty()) return false;
        return isIpv4Literal(bare) || isIpv6Literal(bare);
    }

    private static boolean isIpv6Literal(String h) {
        int colon = h.indexOf(':');
        if (colon < 0) return false;
        int pct = h.indexOf('%');
        String core = (pct >= 0) ? h.substring(0, pct) : h;
        if (core.isEmpty() || core.indexOf(':') < 0) return false;
        for (int i = 0; i < core.length(); i++) {
            char c = core.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.') return false;
        }
        return true;
    }

    private static boolean isIpv4Literal(String h) {
        if (h == null || h.isEmpty()) return false;
        int parts = 0;
        int val = 0;
        int digits = 0;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (c >= '0' && c <= '9') {
                val = val * 10 + (c - '0');
                if (++digits > 3 || val > 255) return false;
            } else if (c == '.') {
                if (digits == 0 || ++parts > 3) return false;
                val = 0;
                digits = 0;
            } else {
                return false;
            }
        }
        return parts == 3 && digits > 0;
    }

    private static void putU32LE(byte[] b, int o, int v) {
        b[o] = (byte) (v & 0xFF);
        b[o + 1] = (byte) ((v >>> 8) & 0xFF);
        b[o + 2] = (byte) ((v >>> 16) & 0xFF);
        b[o + 3] = (byte) ((v >>> 24) & 0xFF);
    }
}
