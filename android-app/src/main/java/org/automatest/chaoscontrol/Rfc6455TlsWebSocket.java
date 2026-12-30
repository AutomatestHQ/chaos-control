package org.automatest.chaoscontrol;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Pure-Java RFC 6455 WebSocket client over TLS 1.3/1.2 with SNI and HTTPS hostname verification
 * (plus localhost ws:// support strictly for local unit/integration tests).
 */
public final class Rfc6455TlsWebSocket implements AutoCloseable {
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final int MAX_FRAME_BYTES = 6 * 1024 * 1024;

    static final int LAN_IP_CONNECT_TIMEOUT_MS = 1_500;
    static final int WAN_IP_CONNECT_TIMEOUT_MS = 3_500;
    static final int WAN_TOTAL_CONNECT_CAP_MS = 7_000;
    static final int HANDSHAKE_SO_TIMEOUT_MS = 5_000;
    static final int SO_TIMEOUT_MS = 65_000;
    static final long STALE_IDLE_THRESHOLD_MS = 55_000L;
    private static final int MAX_CONNECT_IPS = 4;

    public interface AddressResolver {
        InetAddress[] resolveAll(String host) throws UnknownHostException;
    }

    private static final AddressResolver DEFAULT_RESOLVER = InetAddress::getAllByName;

    public interface Listener {
        void onTextMessage(String text);
        void onClosed(String reason);
    }

    private final URI uri;
    private final SSLSocketFactory customSslFactory;
    private final boolean hasExplicitSpkiPin;
    private final AddressResolver addressResolver;
    private final SecureRandom rng = new SecureRandom();
    private final Object writeLock = new Object();
    private final AtomicReference<Socket> activeSocket = new AtomicReference<>();
    private final AtomicBoolean cancelled = new AtomicBoolean(false);

    private volatile Socket rawSocket;
    private volatile InputStream in;
    private volatile OutputStream out;
    private volatile boolean closed = false;
    private volatile long lastInboundMonoNs = 0L;
    private volatile int readSoTimeoutMs = SO_TIMEOUT_MS;

    public Rfc6455TlsWebSocket(URI uri) {
        this(uri, null, false, DEFAULT_RESOLVER);
    }

    public Rfc6455TlsWebSocket(URI uri, SSLSocketFactory customSslFactory) {
        this(uri, customSslFactory, false, DEFAULT_RESOLVER);
    }

    public Rfc6455TlsWebSocket(URI uri, SSLSocketFactory customSslFactory, boolean hasExplicitSpkiPin) {
        this(uri, customSslFactory, hasExplicitSpkiPin, DEFAULT_RESOLVER);
    }

    public Rfc6455TlsWebSocket(
            URI uri,
            SSLSocketFactory customSslFactory,
            boolean hasExplicitSpkiPin,
            AddressResolver addressResolver
    ) {
        this.uri = uri;
        this.customSslFactory = customSslFactory;
        this.hasExplicitSpkiPin = hasExplicitSpkiPin;
        this.addressResolver = addressResolver != null ? addressResolver : DEFAULT_RESOLVER;
    }

    public void connect(int connectTimeoutMs) throws IOException {
        connect(connectTimeoutMs, connectTimeoutMs, HANDSHAKE_SO_TIMEOUT_MS);
    }

    public void connect(int perIpTimeoutMs, int totalCapMs, int handshakeSoTimeoutMs) throws IOException {
        if (cancelled.get() || closed) {
            throw new IOException("WebSocket connect cancelled");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean tls = "wss".equals(scheme);
        if (!tls && !"ws".equals(scheme)) {
            throw new IOException("Unsupported WebSocket scheme: " + scheme);
        }
        String host = uri.getHost();
        int rawPort = uri.getPort();
        if (host == null || host.isEmpty() || uri.getRawUserInfo() != null
                || uri.getRawFragment() != null
                || (rawPort != -1 && (rawPort < 1 || rawPort > 65535))) {
            throw new IOException("Invalid WebSocket URI: " + uri);
        }
        String socketHost = (host.startsWith("[") && host.endsWith("]") && host.length() > 2)
                ? host.substring(1, host.length() - 1)
                : host;
        if (!tls && !("127.0.0.1".equals(socketHost)
                || "localhost".equalsIgnoreCase(socketHost)
                || "::1".equals(socketHost))) {
            throw new IOException("Cleartext ws:// is forbidden for non-loopback hosts.");
        }
        int port = rawPort != -1 ? rawPort : (tls ? 443 : 80);

        int effPerIp = Math.max(1, perIpTimeoutMs);
        int effCap = totalCapMs > 0 ? Math.max(effPerIp, totalCapMs) : effPerIp;
        int effHsTimeout = handshakeSoTimeoutMs > 0 ? handshakeSoTimeoutMs : HANDSHAKE_SO_TIMEOUT_MS;

        InetAddress[] resolved = addressResolver.resolveAll(socketHost);
        if (resolved == null || resolved.length == 0) {
            throw new UnknownHostException("No addresses resolved for " + socketHost);
        }
        int ipLimit = Math.min(MAX_CONNECT_IPS, resolved.length);
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(effCap);
        Socket connectedTcp = null;
        IOException lastConnectErr = null;
        for (int i = 0; i < ipLimit; i++) {
            if (cancelled.get() || closed) {
                throw new IOException("WebSocket connect cancelled");
            }
            long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
            if (i > 0 && remainingMs <= 0L) {
                lastConnectErr = new SocketTimeoutException("Connect timeout cap exceeded");
                break;
            }
            int attemptTimeoutMs = (int) Math.max(1L, Math.min(effPerIp, remainingMs > 0L ? remainingMs : effPerIp));
            Socket tcp = new Socket();
            activeSocket.set(tcp);
            if (cancelled.get() || closed) {
                activeSocket.compareAndSet(tcp, null);
                safeClose(tcp);
                throw new IOException("WebSocket connect cancelled");
            }
            try {
                tcp.connect(new InetSocketAddress(resolved[i], port), attemptTimeoutMs);
                if (cancelled.get() || closed) {
                    activeSocket.compareAndSet(tcp, null);
                    safeClose(tcp);
                    throw new IOException("WebSocket connect cancelled");
                }
                connectedTcp = tcp;
                break;
            } catch (IOException ex) {
                activeSocket.compareAndSet(tcp, null);
                safeClose(tcp);
                if (cancelled.get() || closed) {
                    throw new IOException("WebSocket connect cancelled", ex);
                }
                lastConnectErr = ex;
            }
        }
        if (connectedTcp == null) {
            if (lastConnectErr != null) {
                throw lastConnectErr;
            }
            throw new IOException("Failed to connect to " + socketHost);
        }

        boolean connected = false;
        try {
            connectedTcp.setTcpNoDelay(true);
            connectedTcp.setKeepAlive(true);
            connectedTcp.setSoTimeout(effHsTimeout);

            if (tls) {
                SSLSocketFactory factory = customSslFactory != null
                        ? customSslFactory
                        : (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket ssl = (SSLSocket) factory.createSocket(connectedTcp, socketHost, port, true);
                activeSocket.set(ssl);
                if (cancelled.get() || closed) {
                    activeSocket.compareAndSet(ssl, null);
                    safeClose(ssl);
                    throw new IOException("WebSocket connect cancelled");
                }
                SSLParameters params = ssl.getSSLParameters();
                boolean isIpLiteral = socketHost.matches("^\\d+\\.\\d+\\.\\d+\\.\\d+$") || socketHost.contains(":");
                boolean isLoopback = "127.0.0.1".equals(socketHost)
                        || "localhost".equalsIgnoreCase(socketHost)
                        || "::1".equals(socketHost);
                if (!socketHost.matches("^\\d+\\.\\d+\\.\\d+\\.\\d+$") && !socketHost.contains(":")) {
                    params.setServerNames(Collections.singletonList(new SNIHostName(socketHost)));
                }
                if (!isLoopback && (!isIpLiteral || !hasExplicitSpkiPin)) {
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                }
                ssl.setSSLParameters(params);
                ssl.setSoTimeout(effHsTimeout);
                ssl.startHandshake();
                this.rawSocket = ssl;
            } else {
                this.rawSocket = connectedTcp;
            }

            if (cancelled.get() || closed) {
                throw new IOException("WebSocket connect cancelled");
            }
            this.in = new BufferedInputStream(this.rawSocket.getInputStream(), 32768);
            this.out = new BufferedOutputStream(this.rawSocket.getOutputStream(), 32768);
            performOpeningHandshake(host, port, tls);
            if (cancelled.get() || closed) {
                throw new IOException("WebSocket connect cancelled");
            }
            this.rawSocket.setSoTimeout(this.readSoTimeoutMs);
            this.lastInboundMonoNs = System.nanoTime();
            connected = true;
        } catch (IOException ex) {
            if (cancelled.get()) {
                throw new IOException("WebSocket connect cancelled", ex);
            }
            throw ex;
        } finally {
            if (!connected) {
                close();
                safeClose(connectedTcp);
            }
        }
    }

    private void performOpeningHandshake(String host, int port, boolean tls) throws IOException {
        byte[] keyBytes = new byte[16];
        rng.nextBytes(keyBytes);
        String secKey = Base64.getEncoder().encodeToString(keyBytes);

        String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            path += "?" + uri.getRawQuery();
        }
        boolean defaultPort = (tls && port == 443) || (!tls && port == 80);
        String hostHeader = defaultPort ? host : (host + ":" + port);

        String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + secKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "User-Agent: ChaosControl-Android/1.0\r\n\r\n";

        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();

        String statusLine = readAsciiLine(in);
        if (statusLine == null || !statusLine.contains(" 101 ")) {
            throw new IOException("WebSocket upgrade rejected: " + statusLine);
        }
        Map<String, String> headers = new HashMap<>();
        while (true) {
            String line = readAsciiLine(in);
            if (line == null || line.isEmpty()) break;
            int idx = line.indexOf(':');
            if (idx > 0) {
                headers.put(
                        line.substring(0, idx).trim().toLowerCase(Locale.ROOT),
                        line.substring(idx + 1).trim());
            }
        }
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            String expected = Base64.getEncoder().encodeToString(
                    sha1.digest((secKey + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
            String got = headers.getOrDefault("sec-websocket-accept", "");
            if (!MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.US_ASCII),
                    got.getBytes(StandardCharsets.US_ASCII))) {
                throw new IOException("Invalid Sec-WebSocket-Accept header");
            }
        } catch (IOException ioe) {
            throw ioe;
        } catch (Exception e) {
            throw new IOException("Handshake digest failure", e);
        }
    }

    public void readLoop(Listener listener) {
        ByteArrayOutputStream fragBuf = new ByteArrayOutputStream();
        int fragOpcode = 0;
        try {
            while (!closed) {
                int b0 = in.read();
                if (b0 < 0) throw new EOFException("Server closed stream");
                int b1 = in.read();
                if (b1 < 0) throw new EOFException("Truncated frame header");

                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long len = b1 & 0x7F;

                if (len == 126) {
                    len = ((readByte(in) & 0xFF) << 8) | (readByte(in) & 0xFF);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | (readByte(in) & 0xFF);
                    }
                }
                if (len < 0 || len > MAX_FRAME_BYTES) {
                    throw new IOException("Frame exceeds safety cap: " + len);
                }
                if (opcode >= 0x8) {
                    if (!fin || len > 125 || (opcode == 0x8 && len == 1)) {
                        throw new IOException("Invalid RFC 6455 control frame");
                    }
                }
                byte[] maskKey = null;
                if (masked) {
                    maskKey = readExact(in, 4);
                }
                byte[] payload = readExact(in, (int) len);
                if (masked && maskKey != null) {
                    for (int i = 0; i < payload.length; i++) {
                        payload[i] ^= maskKey[i & 3];
                    }
                }

                if (opcode != 0x8) {
                    this.lastInboundMonoNs = System.nanoTime();
                }

                if (opcode == 0x8) { // CLOSE
                    sendControlFrame(0x8, new byte[0]);
                    break;
                } else if (opcode == 0x9) { // PING
                    sendControlFrame(0xA, payload);
                } else if (opcode == 0xA) { // PONG
                    // heartbeat ok (lastInboundMonoNs updated above)
                } else if (opcode == 0x2) { // BINARY
                    // binary frame observed (lastInboundMonoNs updated above)
                } else if (opcode == 0x1 || opcode == 0x0) {
                    if (opcode == 0x1) {
                        fragBuf.reset();
                        fragOpcode = 0x1;
                    }
                    if (fragOpcode == 0x1) {
                        if (fragBuf.size() + payload.length > MAX_FRAME_BYTES) {
                            throw new IOException("Fragmented message exceeds safety cap");
                        }
                        fragBuf.write(payload);
                        if (fin) {
                            String msg = fragBuf.toString(StandardCharsets.UTF_8.name());
                            fragBuf.reset();
                            fragOpcode = 0;
                            listener.onTextMessage(msg);
                        }
                    }
                }
            }
            listener.onClosed("clean");
        } catch (Exception e) {
            if (!closed) {
                listener.onClosed(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        } finally {
            close();
        }
    }

    public void sendText(String text) throws IOException {
        sendFrame(0x1, text.getBytes(StandardCharsets.UTF_8));
    }

    public void sendPing() {
        sendControlFrame(0x9, "hb".getBytes(StandardCharsets.US_ASCII));
    }

    private void sendControlFrame(int opcode, byte[] payload) {
        try {
            sendFrame(opcode, payload);
        } catch (IOException ignored) {
        }
    }

    private void sendFrame(int opcode, byte[] payload) throws IOException {
        synchronized (writeLock) {
            if (closed || out == null) throw new IOException("WebSocket closed");
            out.write(0x80 | (opcode & 0x0F));
            int len = payload.length;
            if (len <= 125) {
                out.write(0x80 | len);
            } else if (len <= 65535) {
                out.write(0x80 | 126);
                out.write((len >>> 8) & 0xFF);
                out.write(len & 0xFF);
            } else {
                out.write(0x80 | 127);
                long l = len;
                for (int i = 7; i >= 0; i--) {
                    out.write((int) ((l >>> (8 * i)) & 0xFF));
                }
            }
            byte[] mask = new byte[4];
            rng.nextBytes(mask);
            out.write(mask);
            byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) {
                masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
        }
    }

    public static String computeHmacHex(String secret, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (byte b : raw) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String readAsciiLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int prev = -1;
        while (true) {
            int c = in.read();
            if (c < 0) return bos.size() == 0 ? null : bos.toString(StandardCharsets.US_ASCII.name());
            if (c == '\n' && prev == '\r') {
                byte[] b = bos.toByteArray();
                return new String(b, 0, b.length - 1, StandardCharsets.US_ASCII);
            }
            bos.write(c);
            prev = c;
            if (bos.size() > 16384) throw new IOException("HTTP header line too long");
        }
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException();
        return b;
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
        return buf;
    }

    private static void safeClose(Socket s) {
        if (s != null) {
            try { s.close(); } catch (IOException ignored) {}
        }
    }

    public boolean isStale(long maxIdleMs) {
        return isStale(maxIdleMs, System.nanoTime());
    }

    boolean isStale(long maxIdleMs, long nowMonoNs) {
        long last = this.lastInboundMonoNs;
        if (last == 0L || maxIdleMs <= 0L) {
            return false;
        }
        return (nowMonoNs - last) > TimeUnit.MILLISECONDS.toNanos(maxIdleMs);
    }

    long lastInboundMonoNs() {
        return this.lastInboundMonoNs;
    }

    void setReadSoTimeoutMs(int timeoutMs) {
        this.readSoTimeoutMs = timeoutMs > 0 ? timeoutMs : SO_TIMEOUT_MS;
    }

    public void closeQuietly() {
        try {
            close();
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void close() {
        cancelled.set(true);
        closed = true;
        Socket active = activeSocket.getAndSet(null);
        Socket raw = rawSocket;
        rawSocket = null;
        if (active != null) {
            safeClose(active);
        }
        if (raw != null && raw != active) {
            safeClose(raw);
        }
    }
}
